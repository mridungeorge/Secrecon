import { execFile, spawn } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import type { AssessCtx } from "./context";

const run = promisify(execFile);

/**
 * Live source for the repo assessor: an authenticated, read-only clone of a
 * GitHub repo into a private temp dir, plus a streaming walk of its history.
 *
 * Hardening: no shell; the token travels in git's env-based config (never in
 * argv or the URL, so it can't leak via `ps` or .git/config); hooks, LFS
 * smudge, external diff and textconv are disabled; only https is allowed;
 * symlinks are checked out as plain files; time and size are capped; the
 * clone is deleted afterwards (only ever under the OS temp dir).
 */

const CLONE_PREFIX = "secrecon-repo-";
const MAX_REPO_KB = 1_000_000; // ~1 GB as reported by the GitHub API
const CLONE_TIMEOUT_MS = 180_000;
const HISTORY_TIMEOUT_MS = 120_000;

const HARDEN = [
  "-c", "core.hooksPath=/dev/null",
  "-c", "core.symlinks=false",
  "-c", "core.fsmonitor=false",
  "-c", "filter.lfs.smudge=",
  "-c", "filter.lfs.process=",
  "-c", "filter.lfs.required=false",
  "-c", "protocol.allow=never",
];

function gitEnv(token?: string): NodeJS.ProcessEnv {
  // Minimal environment: nothing from the server process leaks into git.
  const env: Record<string, string | undefined> = {
    PATH: process.env.PATH,
    GIT_TERMINAL_PROMPT: "0",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ASKPASS: "/bin/false",
  };
  if (token) {
    env.GIT_CONFIG_COUNT = "1";
    env.GIT_CONFIG_KEY_0 = "http.https://github.com/.extraheader";
    env.GIT_CONFIG_VALUE_0 = `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`;
  }
  return env as NodeJS.ProcessEnv;
}

export interface ClonedRepo {
  dir: string;
  cleanup(): void;
}

/** Remove a clone dir. Refuses anything that isn't one of our own temp dirs. */
function removeClone(dir: string): void {
  const root = realpathSync(tmpdir());
  let real: string;
  try { real = realpathSync(dir); } catch { return; } // already gone
  if (!real.startsWith(root + sep + CLONE_PREFIX)) throw new Error(`refusing to delete ${real}: not a SecRecon clone dir`);
  rmSync(real, { recursive: true, force: true });
}

/** Clone `url` (full history, default branch + all its ancestors). `allowFile` is for tests only. */
export async function gitClone(url: string, token?: string, allowFile = false): Promise<ClonedRepo> {
  const dir = mkdtempSync(join(tmpdir(), CLONE_PREFIX));
  const cleanup = () => removeClone(dir);
  try {
    await run(
      "git",
      [...HARDEN, "-c", `protocol.${allowFile ? "file" : "https"}.allow=always`, "clone", "--quiet", "--no-tags", "--", url, dir],
      { env: gitEnv(token), timeout: CLONE_TIMEOUT_MS, maxBuffer: 1 << 20 },
    );
    return { dir, cleanup };
  } catch (e) {
    cleanup();
    // Never surface stderr verbatim: keep the message generic (it can echo URLs).
    throw new Error(`git clone failed${(e as { killed?: boolean }).killed ? " (timed out)" : ""}`);
  }
}

/**
 * Clone an in-scope GitHub repo after proving the token holder has rights on
 * it. A token can READ any public repo, so read access alone proves nothing:
 * we require admin / maintain / push rights, or a private repo the token was
 * explicitly granted.
 */
export async function cloneGithubRepo(ownerRepo: string, ctx: AssessCtx): Promise<ClonedRepo | null> {
  const token = ctx.env.GITHUB_TOKEN;
  if (!token) {
    ctx.note(`repo scan of ${ownerRepo} skipped: GITHUB_TOKEN is not set`);
    return null;
  }
  let meta: { private?: boolean; size?: number; permissions?: { admin?: boolean; maintain?: boolean; push?: boolean } };
  try {
    const res = await ctx.fetchImpl(`https://api.github.com/repos/${ownerRepo}`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "user-agent": "SecRecon", "x-github-api-version": "2022-11-28" },
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) {
      ctx.note(`repo scan of ${ownerRepo} skipped: GitHub returned HTTP ${res.status} (token can't see this repo)`);
      return null;
    }
    meta = (await res.json()) as typeof meta;
  } catch {
    ctx.note(`repo scan of ${ownerRepo} skipped: api.github.com was unreachable`);
    return null;
  }
  const p = meta.permissions ?? {};
  if (!(p.admin || p.maintain || p.push || meta.private)) {
    ctx.note(`repo scan of ${ownerRepo} refused: the token shows no admin/push rights on this public repo, so ownership isn't established`);
    return null;
  }
  if ((meta.size ?? 0) > MAX_REPO_KB) {
    ctx.note(`repo scan of ${ownerRepo} skipped: repository is larger than ${MAX_REPO_KB / 1000} MB`);
    return null;
  }
  try {
    return await gitClone(`https://github.com/${ownerRepo}.git`, token);
  } catch (e) {
    ctx.note(`repo scan of ${ownerRepo} skipped: ${(e as Error).message}`);
    return null;
  }
}

export interface AddedLine {
  commit: string;
  file: string;
  text: string;
}

/**
 * True only when `dir` is the top of its own git repository. A folder that merely sits inside some other
 * repository (a fixture inside this project, say) must not have that other repository's history scanned.
 */
export async function isRepoRoot(dir: string): Promise<boolean> {
  try {
    const { stdout } = await promisify(execFile)("git", [...HARDEN, "-C", dir, "rev-parse", "--show-toplevel"], { env: gitEnv(), timeout: 10_000 });
    return realpathSync(stdout.trim()) === realpathSync(dir);
  } catch {
    return false; // not a repository at all
  }
}

/**
 * Stream every line ADDED anywhere in history (all refs) to `onLine`.
 * Returns false if it stopped early (timeout / line cap), true if complete.
 */
export function walkHistory(dir: string, onLine: (l: AddedLine) => void, maxLines = 5_000_000): Promise<boolean> {
  return new Promise((resolve) => {
    const child = spawn(
      "git",
      [...HARDEN, "-C", dir, "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--format=%x00commit %h"],
      { env: gitEnv(), stdio: ["ignore", "pipe", "ignore"] },
    );
    let commit = "", file = "", n = 0, complete = true;
    const stop = () => { complete = false; child.kill("SIGKILL"); };
    const timer = setTimeout(stop, HISTORY_TIMEOUT_MS);
    const rl = createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      if (line.startsWith("\0commit ")) commit = line.slice(8);
      else if (line.startsWith("+++ ")) file = line.startsWith("+++ b/") ? line.slice(6) : "";
      else if (line.startsWith("+") && file) {
        if (++n > maxLines) return stop();
        if (line.length <= 2000) onLine({ commit, file, text: line.slice(1) }); // skip minified blobs
      }
    });
    child.on("close", () => { clearTimeout(timer); resolve(complete); });
    child.on("error", () => { clearTimeout(timer); resolve(false); });
  });
}
