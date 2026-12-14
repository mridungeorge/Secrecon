import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { appsecFindings, importedDeps, openApiFindings, referencedImages, semgrepFindings, trivyConfigFindings, trivyImageFinding } from "./appsec";
import { defaultCtx } from "./context";

test("semgrep results are grouped per rule, de-duplicated, and mapped to OWASP", () => {
  const out = semgrepFindings("o/r", "/repo", { results: [
    { check_id: "js.lang.sqli", path: "/repo/a.js", start: { line: 3 }, extra: { message: "SQL built from input", severity: "ERROR", metadata: { owasp: ["A03:2021 - Injection"] } } },
    { check_id: "js.lang.sqli", path: "/repo/a.js", start: { line: 3 }, extra: { message: "SQL built from input", severity: "ERROR" } },
    { check_id: "js.lang.sqli", path: "/repo/b.js", start: { line: 9 }, extra: { message: "SQL built from input", severity: "ERROR" } },
  ] });
  assert.equal(out.length, 1);
  assert.equal(out[0]!.checkId, "appsec.sast.sqli");
  assert.equal(out[0]!.severity, "high");
  assert.deepEqual(out[0]!.evidence, ["a.js:3", "b.js:9"]);
  assert.deepEqual(out[0]!.mapping.owaspWeb, ["A03"]);
});

test("trivy config and image reports become IaC and container findings with CVEs", () => {
  const iac = trivyConfigFindings("o/r", { Results: [{ Target: "main.tf", Misconfigurations: [{ ID: "AVD-AWS-0086", Title: "S3 bucket is public", Severity: "HIGH", CauseMetadata: { StartLine: 4 } }] }] });
  assert.equal(iac[0]!.checkId, "appsec.iac.avd-aws-0086");
  assert.deepEqual(iac[0]!.mapping.owaspWeb, ["A05"]);
  const img = trivyImageFinding("o/r", "node:14", { Results: [{ Vulnerabilities: [{ VulnerabilityID: "CVE-2021-1", PkgName: "openssl", InstalledVersion: "1.1", Severity: "CRITICAL" }, { VulnerabilityID: "GHSA-x", PkgName: "zlib", InstalledVersion: "1", Severity: "LOW" }] }] })!;
  assert.equal(img.severity, "critical");
  assert.deepEqual(img.cves, ["CVE-2021-1"]);
  assert.equal(trivyImageFinding("o/r", "x", { Results: [] }), null);
});

test("image references: build stages, variables and flag-like values are ignored", () => {
  const imgs = referencedImages([
    { path: "/r/Dockerfile", text: "FROM node:20 AS build\nFROM build\nFROM scratch\nFROM $BASE\nFROM --platform=linux/amd64 nginx:1.25" },
    { path: "/r/docker-compose.yml", text: "services:\n  db:\n    image: postgres:16\n  x:\n    image: --privileged" },
  ]);
  assert.deepEqual(imgs.sort(), ["nginx:1.25", "node:20", "postgres:16"]);
});

test("OpenAPI: unauthenticated operations, secrets in examples, no rate limit, plain HTTP", () => {
  const spec = {
    openapi: "3.0.0", servers: [{ url: "http://api.example.org" }],
    paths: {
      "/users": { get: { responses: { "200": {} } }, post: { security: [{ bearer: [] }], responses: { "200": {} } } },
      "/health": { get: { security: [], responses: { "200": { content: { example: "sk-abcdefghijklmnopqrstuvwx" } } } } },
    },
  };
  const ids = openApiFindings("o/r", "openapi.json", spec).map((f) => f.checkId).sort();
  assert.deepEqual(ids, ["appsec.api.no_rate_limit_documented", "appsec.api.plaintext_server", "appsec.api.secret_in_spec", "appsec.api.unauthenticated_operations"]);
  const text = JSON.stringify(openApiFindings("o/r", "openapi.json", spec));
  assert.ok(!text.includes("sk-abcdefghijklmnopqrstuvwx"));
  assert.deepEqual(openApiFindings("o/r", "x.json", { openapi: "3.0.0", security: [{ k: [] }], paths: { "/a": { get: { responses: { "200": {}, "429": {} } } } } }), []);
});

test("reachability: only dependencies that source files import are marked", () => {
  const dir = mkdtempSync(join(tmpdir(), "secrecon-reach-"));
  try {
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src/a.ts"), `import x from "lodash";\nconst y = require('express/lib/router');\n`);
    writeFileSync(join(dir, "src/b.py"), "import requests\nfrom flask_cors import CORS\n");
    const files = [join(dir, "src/a.ts"), join(dir, "src/b.py")];
    const dep = (name: string, ecosystem: "npm" | "PyPI" = "npm") => ({ name, version: "1.0.0", ecosystem });
    const got = importedDeps(files, [dep("lodash"), dep("express"), dep("left-pad"), dep("requests", "PyPI"), dep("flask-cors", "PyPI"), dep("django", "PyPI")]);
    assert.deepEqual([...got].sort(), ["express", "flask-cors", "lodash", "requests"]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("missing tools are skipped with a note; nothing is installed or executed from the repo", async () => {
  const notes: string[] = [];
  const ran: string[] = [];
  const ctx = defaultCtx({ env: {}, note: (n) => notes.push(n), run: async (bin, args) => { ran.push(`${bin} ${args.join(" ")}`); return null; } });
  assert.deepEqual(await appsecFindings("o/r", "/nonexistent", [], ctx), []);
  assert.deepEqual(ran, ["semgrep --version", "trivy --version"]);
  assert.ok(notes.some((n) => n.includes("semgrep is not installed")) && notes.some((n) => n.includes("trivy is not installed")));
});

test("a pinned tool version that doesn't match is refused", async () => {
  const notes: string[] = [];
  const ctx = defaultCtx({ env: { SEMGREP_VERSION: "1.90.0" }, note: (n) => notes.push(n), run: async (bin, args) => (bin === "semgrep" && args[0] === "--version" ? { code: 0, stdout: "1.50.0" } : null) });
  await appsecFindings("o/r", "/nonexistent", [], ctx);
  assert.ok(notes.some((n) => n.includes("not the pinned version 1.90.0")));
});
