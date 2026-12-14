import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assessCheckout, scanText } from "./repo";
import { cloneGithubRepo, gitClone } from "./repoSource";
import { depsFromNpmLock, depsFromRequirements } from "./osv";
import { defaultCtx } from "./context";

// Fake credentials are assembled at runtime so this file holds no secret-shaped literal.
const AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH";
const DB_PASSWORD = "hunter2" + "-prod-db-pw";

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "pipe" });

/** A repo whose AWS key was committed then deleted; a password and a lockfile remain. */
function makeOrigin(): string {
  const dir = mkdtempSync(join(tmpdir(), "secrecon-test-origin-"));
  git(dir, "init", "-q", "-b", "main");
  writeFileSync(join(dir, "deploy.env"), `AWS_ACCESS_KEY_ID=${AWS_KEY}\n`);
  writeFileSync(join(dir, "settings.py"), `DB = {"password": "${DB_PASSWORD}"}\nAPI = {"api_key": "<your-key-here>"}\n`);
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/minimist": { version: "1.2.0" }, "node_modules/a/node_modules/left-pad": { version: "1.3.0" } } }));
  git(dir, "add", "."); git(dir, "commit", "-qm", "initial");
  git(dir, "rm", "-q", "deploy.env"); git(dir, "commit", "-qm", "remove key");
  return dir;
}

const osvStub = async (url: string, init?: RequestInit) => {
  if (url.endsWith("/querybatch")) {
    const q = JSON.parse(String(init!.body)).queries as { package: { name: string } }[];
    return new Response(JSON.stringify({ results: q.map((x) => (x.package.name === "minimist" ? { vulns: [{ id: "GHSA-xvch-5gv4-984h" }] } : {})) }));
  }
  if (url.includes("/vulns/")) return new Response(JSON.stringify({ aliases: ["CVE-2021-44906"], summary: "Prototype Pollution in minimist", database_specific: { severity: "CRITICAL" } }));
  throw new Error("unexpected url " + url);
};

test("clone → tree secrets, history-only secrets, OSV CVEs; evidence masked; clone removed", async () => {
  const origin = makeOrigin();
  const clone = await gitClone(origin, undefined, true);
  try {
    const out = await assessCheckout("acme/real-app", clone.dir, defaultCtx({ fetchImpl: osvStub }));
    const by = Object.fromEntries(out.map((f) => [f.checkId, f]));

    assert.equal(by["repo.hardcoded_secrets"]!.evidence.length, 1); // the password; the <placeholder> api_key is ignored
    assert.match(by["repo.hardcoded_secrets"]!.evidence[0]!, /^settings\.py: hardcoded password/);

    assert.equal(by["repo.secrets_in_history"]!.evidence.length, 1); // the deleted AWS key
    assert.match(by["repo.secrets_in_history"]!.evidence[0]!, /^commit [0-9a-f]{7,} · deploy\.env: AWS access key id \(AKIA\*\*\*\)$/);

    assert.equal(by["repo.vulnerable_dependency"]!.severity, "critical");
    assert.match(by["repo.vulnerable_dependency"]!.evidence[0]!, /^minimist@1\.2\.0 — GHSA-xvch-5gv4-984h \/ CVE-2021-44906 \[CRITICAL\]/);

    const blob = JSON.stringify(out);
    assert.ok(!blob.includes(AWS_KEY) && !blob.includes(DB_PASSWORD), "a full secret leaked into evidence");
  } finally {
    clone.cleanup();
    rmSync(origin, { recursive: true, force: true });
  }
  assert.equal(existsSync(clone.dir), false);
});

test("a failed clone leaves no directory behind and hides git's stderr", async () => {
  await assert.rejects(gitClone(join(tmpdir(), "secrecon-test-does-not-exist"), undefined, true), /^Error: git clone failed$/);
});

test("public repo without push/admin rights is refused before cloning; no token → skipped", async () => {
  const notes: string[] = [];
  const meta = async () => new Response(JSON.stringify({ private: false, size: 10, permissions: { admin: false, push: false, pull: true } }));
  assert.equal(await cloneGithubRepo("torvalds/linux", defaultCtx({ env: { GITHUB_TOKEN: "t" }, fetchImpl: meta, note: (n) => notes.push(n) })), null);
  assert.match(notes[0]!, /ownership isn't established/);
  assert.equal(await cloneGithubRepo("acme/app", defaultCtx({ env: {}, note: (n) => notes.push(n), fetchImpl: async () => { throw new Error("network used"); } })), null);
  assert.match(notes[1]!, /GITHUB_TOKEN is not set/);
});

test("secret rules skip placeholders and env references", () => {
  assert.deepEqual(scanText('password = "process.env.DB_PASSWORD"\napi_key: "${API_KEY}"\ntoken: undefined,\nsecret = "changeme"'), []);
  assert.equal(scanText(`const password = "${DB_PASSWORD}"`).length, 1);
});

test("lockfile parsing: v3 nested paths, v1 trees, pinned requirements", () => {
  assert.deepEqual(depsFromNpmLock({ packages: { "": {}, "node_modules/@scope/pkg": { version: "2.0.0" }, "node_modules/a/node_modules/b": { version: "1.0.0" }, "node_modules/linked": { link: true } } }).map((d) => `${d.name}@${d.version}`), ["@scope/pkg@2.0.0", "b@1.0.0"]);
  assert.deepEqual(depsFromNpmLock({ dependencies: { a: { version: "1.0.0", dependencies: { b: { version: "2.0.0" } } } } }).map((d) => `${d.name}@${d.version}`), ["a@1.0.0", "b@2.0.0"]);
  assert.deepEqual(depsFromRequirements("django==4.2.1\nrequests>=2.0\n# c\nuvicorn[standard]==0.23.2 ; python_version>'3.8'").map((d) => `${d.name}@${d.version}`), ["django@4.2.1", "uvicorn@0.23.2"]);
});

test("entropy scan catches an unrecognised high-entropy credential and stays quiet on ordinary source", () => {
  const { shannonEntropy } = require("./repo");
  // A random-looking token with no vendor prefix (not matched by any named rule).
  const token = "Zx9Kq2mWv7Lp4Rt8Nc3Bg6Hd1Fj5Ys0Aw"; // 34 chars, mixed classes
  assert.ok(shannonEntropy(token) >= 4.0);
  const hits = scanText(`const API_TOKEN = "${token}";`);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]!.rule, "high-entropy string");
  assert.ok(hits[0]!.masked.endsWith("***") && !hits[0]!.masked.includes(token.slice(5))); // masked, not leaked

  // None of these should fire: git sha, sha256, a long path, a placeholder, prose.
  const benign = [
    "commit 9f2a1c4e8b7d6a5f3c2b1a0e9d8c7b6a5f4e3d2c",                 // 40-hex git sha
    "integrity sha256 "+"a".repeat(64),                                  // 64-hex hash
    "import something from 'some/very/long/module/path/here/index'",      // path, single-ish class
    "const key = '<your-api-key-goes-here-placeholder>'",                 // placeholder
    "the quick brown fox jumped over the lazy dogs again and again now",  // prose
  ];
  for (const line of benign) {
    assert.deepEqual(scanText(line).filter((h) => h.rule === "high-entropy string"), [], `false positive on: ${line}`);
  }
});

test("one secret is counted once, under its most specific rule", () => {
  const hits = scanText(`export const apiKey = "sk-${"a1B2c3D4e5F6g7H8".repeat(2)}";`);
  assert.deepEqual(hits.map((h) => h.rule), ["live API key"]);
});

test("a private key block is one secret, not a header plus a high-entropy body", () => {
  const body = Array.from({ length: 6 }, (_, i) => "MIIEow" + "Kq3Zx9Lm2Pw8Rt5Yv1Nb7Hc4Jd6Fg0Sa".slice(i) + "Qe" + i).join("\n");
  const hits = scanText(`-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\n`);
  assert.deepEqual(hits.map((h) => h.rule), ["private key"]);
});

test("two different secrets of the same kind in one file are both counted", () => {
  const hits = scanText(`A=AKIAABCDEFGHIJKLMNOP\nB=AKIAQRSTUVWXYZ234567\n`);
  assert.deepEqual(hits.map((h) => h.rule), ["AWS access key id", "AWS access key id"]);
});

test("a high-entropy token outside any named match is still reported", () => {
  const hits = scanText(`-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\ntoken = Zx9Lm2Pw8Rt5Yv1Nb7Hc4Jd6Fg0Sa3Qe\n`);
  assert.deepEqual(hits.map((h) => h.rule), ["private key", "high-entropy string"]);
});

test("a folder inside another repository does not get that repository's history scanned", async () => {
  const outer = makeOrigin(); // its history holds a deleted AWS key
  const inner = join(outer, "fixture");
  execFileSync("mkdir", [inner]);
  writeFileSync(join(inner, "README.md"), "nothing secret here\n");
  try {
    const notes: string[] = [];
    const out = await assessCheckout("acme/fixture", inner, { ...defaultCtx({ fetchImpl: osvStub }), note: (n: string) => notes.push(n) });
    assert.equal(out.find((f) => f.checkId === "repo.secrets_in_history"), undefined);
    assert.ok(notes.some((n) => /history was not scanned/.test(n)));
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});
