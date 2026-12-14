import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { enrichFindings } from "./enrich";
import type { Finding } from "../types";

const f = (id: string, severity: Finding["severity"], cves?: string[]): Finding => ({
  id, checkId: "repo.vulnerable_dependency", assetKind: "repo", assetRef: "o/r", title: id, description: "", severity, evidence: [], mapping: {}, confidence: "high", cves,
});
const kevIds = Array.from({ length: 150 }, (_, i) => `CVE-2020-${10000 + i}`);

function deps(requests: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "secrecon-intel-"));
  return {
    dir,
    fetchImpl: async (url: string) => {
      requests.push(url);
      if (url.includes("cisa.gov")) return new Response(JSON.stringify({ catalogVersion: "t", vulnerabilities: kevIds.map((cveID) => ({ cveID })) }));
      return new Response(JSON.stringify({ data: [{ cve: "CVE-2023-11111", epss: "0.90" }] }));
    },
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

test("a KEV-listed CVE is flagged and outranks a higher-severity finding that is not exploited", async () => {
  const reqs: string[] = [];
  const d = deps(reqs);
  try {
    const out = await enrichFindings([f("plain-critical", "critical", ["CVE-2024-99999"]), f("kev-high", "high", ["CVE-2020-10005"])], d);
    assert.equal(out[0]!.id, "kev-high");
    assert.deepEqual(out[0]!.intel?.kev, ["CVE-2020-10005"]);
    assert.ok(out[0]!.evidence[0]!.includes("EXPLOITED IN THE WILD"));
    assert.deepEqual(out[1]!.intel?.kev, []);
  } finally { d.cleanup(); }
});

test("a known-exploited medium is raised to high", async () => {
  const d = deps([]);
  try {
    const [x] = await enrichFindings([f("m", "medium", ["CVE-2020-10001"])], d);
    assert.equal(x!.severity, "high");
  } finally { d.cleanup(); }
});

test("EPSS lifts priority; only CVE ids are sent out", async () => {
  const reqs: string[] = [];
  const d = deps(reqs);
  try {
    const out = await enrichFindings([f("no-epss", "high", ["CVE-2023-22222"]), f("epss", "high", ["CVE-2023-11111"])], d);
    assert.equal(out[0]!.id, "epss");
    assert.equal(out[0]!.intel?.epss, 0.9);
    const epssReq = reqs.find((r) => r.includes("first.org"))!;
    assert.match(new URL(epssReq).searchParams.get("cve")!, /^CVE-[\d-]+(,CVE-[\d-]+)*$/);
    assert.ok(!reqs.some((r) => r.includes("o/r")));
  } finally { d.cleanup(); }
});

test("findings without CVEs get a priority and trigger no network calls", async () => {
  const reqs: string[] = [];
  const d = deps(reqs);
  try {
    const out = await enrichFindings([f("a", "low"), f("b", "critical")], d);
    assert.equal(out[0]!.id, "b");
    assert.equal(reqs.length, 0);
  } finally { d.cleanup(); }
});
