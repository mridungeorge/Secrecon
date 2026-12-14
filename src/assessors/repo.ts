import { appsecFindings, importedDeps } from "./appsec";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Severity } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { defaultCtx, type AssessCtx } from "./context";
import { cloneGithubRepo, isRepoRoot, walkHistory } from "./repoSource";
import { depsFromNpmLock, depsFromRequirements, queryOsv, type Dep, type VulnHit } from "./osv";

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

/** Values that are obviously placeholders or references, not secrets. */
const PLACEHOLDER = /^(?:x{4,}|\*{4,}|<.*>|\$\{.*|process\.env.*|os\.environ.*|your[-_ ]?.*|example.*|changeme|placeholder|undefined|null|true|false|string|number|redacted)$/i;

export const SECRET_RULES: { name: string; re: RegExp }[] = [
  { name: "AWS access key id", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "private key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: "Stripe live key", re: /\b[sr]k_live_[0-9a-zA-Z]{20,}/ },
  { name: "NVIDIA API key", re: /\bnvapi-[A-Za-z0-9_-]{40,}/ },
  { name: "live API key", re: /\bsk-[a-zA-Z0-9-]{16,}/ },
  // Quoted literal assigned to a secret-looking name. Unquoted values are too noisy on real code.
  { name: "hardcoded password/secret", re: /(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[=:]\s*["']([^\s"']{8,})["']/i },
];

/** First 4 characters only; the rest of the secret never leaves this module. */
const maskHit = (s: string) => s.slice(0, 4) + "***";
const fingerprint = (rule: string, match: string) => rule + ":" + createHash("sha256").update(match).digest("hex").slice(0, 16);

interface Hit {
  rule: string;
  masked: string;
  key: string;
}

/** Shannon entropy in bits per character. A random base64 token sits near 6; English prose near 4. */
export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

// Token-shaped runs that could be a key/token, long enough to matter.
const TOKEN_RE = /[A-Za-z0-9+/=_-]{24,}/g;
/**
 * A high-entropy token the named rules did not catch: catches credentials that
 * carry no recognisable vendor prefix. Tuned to keep real source quiet —
 * git SHAs/hashes and single-class or low-entropy strings are excluded.
 */
function looksLikeSecret(token: string): boolean {
  if (token.length < 24 || PLACEHOLDER.test(token)) return false;
  if (/^[a-f0-9]+$/i.test(token) && (token.length === 32 || token.length === 40 || token.length === 64)) return false; // md5 / git sha / sha256
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/].filter((re) => re.test(token)).length;
  if (classes < 2) return false; // all-lowercase words, all-digits ids
  return shannonEntropy(token) >= 4.0;
}

/**
 * Each secret is reported once. Named rules run most-specific first; a match that overlaps one
 * already taken is the same secret seen by a vaguer rule and is skipped. A private key spans its
 * whole PEM block, so its body is not counted again as a high-entropy string. Every occurrence of
 * a rule counts (two different AWS keys in one file are two secrets).
 */
export function scanText(text: string): Hit[] {
  const hits: Hit[] = [];
  const spans: [number, number][] = [];
  const overlaps = (a: number, b: number) => spans.some(([x, y]) => a < y && x < b);
  for (const rule of SECRET_RULES) {
    for (const m of text.matchAll(new RegExp(rule.re.source, rule.re.flags.replace("g", "") + "g"))) {
      if (m[1] !== undefined && PLACEHOLDER.test(m[1])) continue;
      const start = m.index ?? 0;
      let end = start + m[0].length;
      if (rule.name === "private key") {
        const close = text.indexOf("-----END", end);
        const tail = close === -1 ? -1 : text.indexOf("-----", close + 8);
        if (tail !== -1) end = tail + 5;
      }
      if (overlaps(start, end)) continue;
      spans.push([start, end]);
      hits.push({ rule: rule.name, masked: maskHit(m[0]), key: fingerprint(rule.name, m[1] ?? m[0]) });
    }
  }
  const seen = new Set<string>();
  for (const m of text.matchAll(TOKEN_RE)) {
    const token = m[0];
    const start = m.index ?? 0;
    if (seen.has(token) || !looksLikeSecret(token) || overlaps(start, start + token.length)) continue;
    seen.add(token);
    hits.push({ rule: "high-entropy string", masked: maskHit(token), key: fingerprint("high-entropy string", token) });
  }
  return hits;
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "vendor", ".venv", "__pycache__"]);
const TEXT_FILE = /\.(env|js|jsx|mjs|cjs|ts|tsx|json|py|rb|go|java|kt|php|cs|rs|tf|tfvars|yaml|yml|toml|txt|sh|cfg|ini|conf|properties|pem|key|config|xml|md)$|(^|\/)\.env[\w.]*$|(^|\/)id_(rsa|dsa|ecdsa|ed25519)$|(^|\/)dockerfile[\w.-]*$|\.dockerfile$/i;
const MAX_FILE_BYTES = 1_000_000;

/** Regular text files under `dir` (no symlinks, no vendored/build dirs). */
function walk(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isSymbolicLink()) continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && !(e.name.startsWith(".") && e.name !== ".github")) walk(full, out);
    } else if (e.isFile() && TEXT_FILE.test(full)) {
      out.push(full);
    }
  }
  return out;
}

function readSmall(file: string): string | null {
  try {
    return statSync(file).size <= MAX_FILE_BYTES ? readFileSync(file, "utf8") : null;
  } catch {
    return null;
  }
}

/** Secret hits in the current working tree. */
export function scanTree(root: string, files = walk(root)): { evidence: string[]; keys: Set<string> } {
  const evidence: string[] = [];
  const keys = new Set<string>();
  for (const file of files) {
    const text = readSmall(file);
    if (text === null) continue;
    for (const h of scanText(text)) {
      keys.add(h.key);
      evidence.push(`${file.slice(root.length + 1)}: ${h.rule} (${h.masked})`);
    }
  }
  return { evidence, keys };
}

/** Secrets that were committed at some point but are no longer in the tree. */
export async function scanHistory(dir: string, inTree: Set<string>, max = 50): Promise<{ evidence: string[]; complete: boolean }> {
  const seen = new Set<string>(inTree);
  const evidence: string[] = [];
  const complete = await walkHistory(dir, ({ commit, file, text }) => {
    if (evidence.length >= max || !TEXT_FILE.test(file)) return;
    for (const h of scanText(text)) {
      if (seen.has(h.key)) continue;
      seen.add(h.key);
      evidence.push(`commit ${commit} · ${file}: ${h.rule} (${h.masked})`);
    }
  });
  return { evidence, complete };
}

// Curated advisory for the offline fixture only. Real repos use OSV.
const FIXTURE_ADVISORIES = [{ name: "minimist", version: "1.2.0", cve: "CVE-2021-44906", note: "prototype pollution", fixed: "1.2.6" }];

const SEV_ORDER = ["CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "UNKNOWN"];
const toSeverity = (s: string): Severity => (s === "CRITICAL" ? "critical" : s === "HIGH" ? "high" : s === "LOW" ? "low" : "medium");

function vulnFinding(assetRef: string, hits: VulnHit[], depCount: number, imported: Set<string>): Finding {
  // Imported packages first: a vulnerability in code you actually load matters more.
  hits.sort((a, b) => Number(imported.has(b.dep.name)) - Number(imported.has(a.dep.name)) || SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
  const pkgs = new Set(hits.map((h) => `${h.dep.name}@${h.dep.version}`));
  const lines = hits.map((h) => {
    const cve = h.aliases.find((a) => a.startsWith("CVE-"));
    const reach = imported.has(h.dep.name) ? "imported by your code" : "not imported directly (transitive or unused)";
    return `${h.dep.name}@${h.dep.version} — ${h.id}${cve ? ` / ${cve}` : ""} [${h.severity}] (${reach})${h.fixed ? ` — fixed in ${h.fixed}` : ""}${h.summary ? ` ${h.summary}` : ""}`;
  });
  return {
    id: hash(assetRef + "repo.deps"),
    checkId: "repo.vulnerable_dependency",
    assetKind: "repo",
    assetRef,
    title: `${pkgs.size} dependency version(s) with known vulnerabilities (${hits.length} advisories)`,
    description:
      `OSV lists known vulnerabilities for ${pkgs.size} of the ${depCount} locked dependency versions. Defend: upgrade to patched versions (start with critical/high), and enable automated dependency alerts (Dependabot / OSV-Scanner) in CI.`,
    severity: toSeverity([...hits].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity))[0]!.severity),
    evidence: lines.length > 40 ? [...lines.slice(0, 40), `…and ${lines.length - 40} more`] : lines,
    mapping: { owaspWeb: ["A06"], attack: ["T1195.001"], ism: ["ISM-1690", "ISM-1876", "ISM-1698"] },
    confidence: "high",
    cves: [...new Set(hits.flatMap((h) => h.aliases.filter((x) => x.startsWith("CVE-"))))],
  };
}

function secretsFinding(assetRef: string, evidence: string[]): Finding {
  return {
    id: hash(assetRef + "repo.secrets"),
    checkId: "repo.hardcoded_secrets",
    assetKind: "repo",
    assetRef,
    title: `${evidence.length} hardcoded secret(s) in the repository`,
    description:
      "Credentials committed to source are exposed to anyone with repo access and persist in git history. Defend: remove them, rotate the exposed keys, move secrets to a manager (e.g. a vault / Infisical), and add pre-commit secret scanning.",
    severity: "critical",
    evidence: evidence.length > 40 ? [...evidence.slice(0, 40), `…and ${evidence.length - 40} more`] : evidence,
    mapping: { attack: ["T1552", "T1552.001"], owaspWeb: ["A05"] },
    confidence: "high",
  };
}

/** Scan a checked-out repo with full history. Exported for tests. */
export async function assessCheckout(assetRef: string, root: string, ctx: AssessCtx): Promise<Finding[]> {
  const findings: Finding[] = [];
  const files = walk(root);

  const tree = scanTree(root, files);
  if (tree.evidence.length) findings.push(secretsFinding(assetRef, tree.evidence));

  const ownRepo = await isRepoRoot(root);
  if (!ownRepo) ctx.note(`${assetRef}: not the top of its own git repository; history was not scanned`);
  const history = ownRepo ? await scanHistory(root, tree.keys) : { evidence: [], complete: true };
  if (!history.complete) ctx.note(`${assetRef}: history scan stopped early (time/size cap); results are partial`);
  if (history.evidence.length) {
    findings.push({
      id: hash(assetRef + "repo.secrets.history"),
      checkId: "repo.secrets_in_history",
      assetKind: "repo",
      assetRef,
      title: `${history.evidence.length} secret(s) still recoverable from git history`,
      description:
        "These secrets were removed from the current files but remain in git history, where anyone with a clone can read them. Deleting the file did not revoke them. Defend: rotate every one of these credentials now; then, if needed, purge history (git filter-repo) and force-push.",
      severity: "high",
      evidence: history.evidence,
      mapping: { attack: ["T1552", "T1552.001"], owaspWeb: ["A05"] },
      confidence: "high",
    });
  }

  // Dependencies: every lockfile in the tree → OSV.
  const deps = new Map<string, Dep>();
  for (const f of files) {
    const text = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|requirements[\w.-]*\.txt)$/.test(f) ? readLockfile(f) : null;
    if (!text) continue;
    try {
      for (const d of f.endsWith(".json") ? depsFromNpmLock(JSON.parse(text)) : depsFromRequirements(text)) deps.set(`${d.ecosystem}:${d.name}@${d.version}`, d);
    } catch {
      ctx.note(`${assetRef}: could not parse ${f.slice(root.length + 1)}`);
    }
  }
  if (deps.size === 0) {
    ctx.note(`${assetRef}: no npm lockfile or pinned requirements.txt found; dependency check skipped`);
  } else {
    const hits = await queryOsv([...deps.values()], ctx);
    if (hits?.length) findings.push(vulnFinding(assetRef, hits, deps.size, importedDeps(files, hits.map((h) => h.dep))));
  }

  // SAST, IaC, container images, API specs (see ./appsec). Static only.
  findings.push(...(await appsecFindings(assetRef, root, files, ctx)));
  return findings;
}

/** Lockfiles can exceed the 1 MB source-file cap; allow up to 30 MB for them. */
function readLockfile(file: string): string | null {
  try {
    return statSync(file).size <= 30_000_000 ? readFileSync(file, "utf8") : null;
  } catch {
    return null;
  }
}

/**
 * Repo / secrets assessor (secret scanning + vulnerable dependencies), the
 * Infisical-style capability. Evidence is masked; no secret is stored in clear.
 *   - labOnly fixture repo → the bundled fixture (self-test only).
 *   - a real GitHub repo → authenticated read-only clone (see ./repoSource),
 *     secret rules over the working tree AND full history, lockfile → OSV.
 *     The clone is deleted afterwards, whatever happens.
 */
export async function repoAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "repo") return [];
  scope.assertInScope(asset.value);

  if (!asset.labOnly) {
    const clone = await cloneGithubRepo(asset.value, ctx);
    if (!clone) return [];
    try {
      return await assessCheckout(asset.value, clone.dir, ctx);
    } finally {
      clone.cleanup();
    }
  }

  // --- offline fixture ---
  const root = join(process.cwd(), "targets/repo-fixture");
  let files: string[];
  try {
    files = walk(root);
  } catch {
    return [];
  }
  const findings: Finding[] = [];
  const tree = scanTree(root, files);
  if (tree.evidence.length) findings.push(secretsFinding(asset.value, tree.evidence));

  const pkgFile = files.find((f) => f.endsWith("package.json"));
  if (pkgFile) {
    try {
      const pkg = JSON.parse(readFileSync(pkgFile, "utf8"));
      const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) } as Record<string, string>;
      const hits = FIXTURE_ADVISORIES.filter((a) => (deps[a.name] ?? "").replace(/[^\d.]/g, "") === a.version);
      if (hits.length) {
        findings.push({
          id: hash(asset.value + "repo.deps"),
          checkId: "repo.vulnerable_dependency",
          assetKind: "repo",
          assetRef: asset.value,
          title: `${hits.length} known-vulnerable dependency(ies)`,
          description:
            "A pinned dependency has a known CVE. Defend: upgrade to a patched version and enable automated dependency alerts (Dependabot / OSV).",
          severity: "high",
          evidence: hits.map((a) => `${a.name}@${a.version} — ${a.cve} (${a.note}) — fixed in ${a.fixed}`),
          cves: hits.map((a) => a.cve), // let KEV/EPSS enrichment rank the fixture finding too
          mapping: { owaspWeb: ["A06"], ism: ["ISM-1690", "ISM-1876"] },
          confidence: "high",
        });
      }
    } catch {
      /* ignore unparseable manifest */
    }
  }
  return findings;
}
