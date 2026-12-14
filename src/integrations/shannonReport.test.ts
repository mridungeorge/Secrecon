import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { parseScope } from "../authorization/loadScope";
import { importShannonSarif, SHANNON_REPORT_MAX_BYTES } from "./shannonReport";

const target = "http://localhost:8098";
function scope() { return parseScope(parse(readFileSync("authorization/scope.active-lab.yaml", "utf8"))); }
function result(overrides: Record<string, unknown> = {}) {
  return {
    ruleId: "shannon/injection", level: "error", message: { text: "password=secret-report-value" },
    webRequest: { method: "GET", target: target + "/search?token=secret-query" },
    properties: { findingId: "INJ-01", status: "exploited" },
    ...overrides,
  };
}
function report(results = [result()], origin = target) {
  return {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "Shannon" } }, properties: { target: origin }, results }],
  };
}
test("real-format Shannon SARIF maps to external, low-confidence passive findings without copying raw evidence", () => {
  const input = report();
  input.runs[0]!.results[0]!.message = { text: "password=secret-report-value Authorization: Bearer secret-header" };
  const output = importShannonSarif(JSON.stringify(input), scope(), target);
  assert.equal(output.findings.length, 1);
  const finding = output.findings[0]!;
  assert.equal(finding.severity, "high");
  assert.equal(finding.validation?.adapter, "keygraph-shannon-sarif-import");
  assert.equal(finding.validation?.mode, "passive");
  assert.equal(finding.confidence, "low");
  assert.equal(output.independentlyVerified, false);
  assert.equal(output.assessmentCompleteness, "not-established");
  for (const secret of ["secret-report-value", "secret-query", "secret-header"]) assert.ok(!JSON.stringify(output).includes(secret));
});
test("unconfirmed, unknown-class, out-of-scope and duplicate results are counted explicitly", () => {
  const output = importShannonSarif(JSON.stringify(report([
    result(), result(),
    result({ properties: { status: "hypothesis" } }),
    result({ ruleId: "unknown" }),
    result({ webRequest: { target: "https://example.com/secret" } }),
  ])), scope(), target);
  assert.equal(output.findings.length, 1);
  assert.deepEqual(output.skipped, { unconfirmed: 1, unsupported: 1, outOfScope: 1, duplicate: 1 });
});
test("Docker origin rewriting requires explicit operator mapping and never contacts the source", () => {
  const source = "http://host.docker.internal:8000";
  const raw = JSON.stringify(report([result({ webRequest: { target: source + "/search" } })], source));
  assert.throws(() => importShannonSarif(raw, scope(), target));
  const output = importShannonSarif(raw, scope(), target, source);
  assert.equal(output.findings.length, 1);
  assert.equal(output.findings[0]!.target, target);
  assert.equal(output.reportOrigin, source);
});
test("external imports enforce exact protocol, port, lab flag and loopback target", () => {
  const raw = JSON.stringify(report());
  assert.throws(() => importShannonSarif(raw, scope(), "http://localhost:8099"));
  assert.throws(() => importShannonSarif(raw, scope(), "https://localhost:8098"));
  assert.throws(() => importShannonSarif(raw, scope(), "http://example.com"));
  const nonlab = scope();
  nonlab.manifest.assets[0]!.labOnly = false;
  assert.throws(() => importShannonSarif(raw, nonlab, target));
});
test("report endpoint userinfo, scheme changes, external origins and disallowed paths are rejected", () => {
  const constrained = scope();
  constrained.manifest.policy.activeTesting!.allowlist = [{ host: "localhost", paths: ["/allowed"] }];
  for (const url of ["http://user:pass@localhost:8098/allowed", "file:///etc/passwd", "https://localhost:8098/allowed", target + "/blocked"]) {
    const output = importShannonSarif(JSON.stringify(report([result({ webRequest: { target: url } })])), constrained, target);
    assert.equal(output.findings.length, 0);
    assert.equal(output.skipped.outOfScope, 1);
  }
});
test("malformed, wrong-tool, wrong-version and missing-result reports fail instead of appearing clean", () => {
  assert.throws(() => importShannonSarif("{", scope(), target));
  assert.throws(() => importShannonSarif(JSON.stringify({ version: "2.0", runs: [] }), scope(), target));
  const other = report();
  other.runs[0]!.tool.driver.name = "NotShannon";
  assert.throws(() => importShannonSarif(JSON.stringify(other), scope(), target));
  const missing = JSON.parse(JSON.stringify(report()));
  delete missing.runs[0].results;
  assert.throws(() => importShannonSarif(JSON.stringify(missing), scope(), target));
});
test("empty and unsuccessful assessments are not labeled verified or complete", () => {
  const input = JSON.parse(JSON.stringify(report([])));
  input.runs[0].invocations = [{ executionSuccessful: false }];
  const output = importShannonSarif(JSON.stringify(input), scope(), target);
  assert.equal(output.assessmentCompleteness, "reported-failure");
  assert.equal(output.independentlyVerified, false);
  assert.equal(output.findings.length, 0);
});
test("oversized reports and excessive result counts are refused", () => {
  assert.throws(() => importShannonSarif(" ".repeat(SHANNON_REPORT_MAX_BYTES + 1), scope(), target), /cap/);
  assert.throws(() => importShannonSarif(JSON.stringify(report(Array.from({ length: 501 }, () => result()))), scope(), target), /cap/);
});
test("finding IDs are stable and query values never influence exported evidence", () => {
  const first = importShannonSarif(JSON.stringify(report()), scope(), target);
  const second = importShannonSarif(JSON.stringify(report([result({ webRequest: { target: target + "/search?token=changed" } })])), scope(), target);
  assert.equal(first.findings[0]!.id, second.findings[0]!.id);
});
