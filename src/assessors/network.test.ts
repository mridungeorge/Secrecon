import { test } from "node:test";
import assert from "node:assert/strict";
import { networkAssessor } from "./network";
import { identityRisk } from "./identityRisk";
import { defaultCtx } from "./context";
import { parseScope } from "../authorization/loadScope";

const scope = (asset: object, policy: object = {}) => parseScope({
  version: 1, scopeId: "net-test",
  attestation: { owner: "Test Co", signatory: "Tester", statement: "I own or am authorised to assess every asset here.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86400_000).toISOString() },
  policy: { approvers: ["Tester"], allowValidation: true, allowPortScan: true, ...policy },
  assets: [{ kind: "surface", type: "host", value: "https://app.example.org", labOnly: true, owned: true, ...asset }],
});
function ctxFor(openPorts: Record<number, string | undefined>, probed: string[], notes: string[], ip = "93.184.216.34", owns = false) {
  return defaultCtx({
    env: { SECRECON_SCAN_DELAY_MS: "0" },
    note: (n) => notes.push(n),
    ownsHost: async () => owns,
    resolve: async () => [ip],
    tcpProbe: async (host, port) => { probed.push(`${host}:${port}`); return port in openPorts ? { open: true, banner: openPorts[port] } : { open: false }; },
    fetchImpl: async (url) => {
      assert.ok(String(url).startsWith("https://services.nvd.nist.gov/"));
      assert.ok(!String(url).includes("example.org")); // the asset's name is never sent to NVD
      return new Response(JSON.stringify({ vulnerabilities: [{ cve: { id: "CVE-2023-38408", metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8 } }] } } }] }));
    },
  });
}

test("reports exposed services and matches an announced version to CVEs", async () => {
  const probed: string[] = [], notes: string[] = [];
  const s = scope({});
  const out = await networkAssessor(s.manifest.assets[0]!, s, ctxFor({ 22: "SSH-2.0-OpenSSH_8.2p1 Ubuntu", 443: undefined, 3306: undefined }, probed, notes));
  const exposed = out.find((f) => f.checkId === "network.exposed_service")!;
  assert.equal(exposed.severity, "high"); // MySQL is internet-facing
  assert.equal(exposed.evidence.length, 2); // 443 is expected, not reported
  const cve = out.find((f) => f.checkId === "network.service_cve")!;
  assert.deepEqual(cve.cves, ["CVE-2023-38408"]);
  assert.equal(cve.confidence, "low");
  assert.ok(probed.every((p) => p.startsWith("93.184.216.34:"))); // scans the resolved address only
});

for (const [name, asset, policy, why] of [
  ["not attested as owned", { owned: false }, {}, "not attested as owned"],
  ["a real host whose ownership is not DNS-verified", { labOnly: false }, {}, "not DNS-verified"],
  ["validation not allowed", {}, { allowValidation: false }, "allowValidation"],
  ["on the exclude list", {}, { portScanExclude: ["app.example.org"] }, "exclude list"],
] as const) {
  test(`refuses to connect when ${name}`, async () => {
    const probed: string[] = [], notes: string[] = [];
    const s = scope(asset, policy);
    assert.deepEqual(await networkAssessor(s.manifest.assets[0]!, s, ctxFor({ 22: "x" }, probed, notes)), []);
    assert.deepEqual(probed, []);
    assert.ok(notes.some((n) => n.includes(why)), notes.join("|"));
  });
}

test("does nothing, silently, when the port scan is not enabled (the default)", async () => {
  const probed: string[] = [], notes: string[] = [];
  const s = scope({}, { allowPortScan: false });
  assert.deepEqual(await networkAssessor(s.manifest.assets[0]!, s, ctxFor({ 22: "x" }, probed, notes)), []);
  assert.deepEqual([probed, notes], [[], []]);
});

test("refuses a host that resolves to a private address", async () => {
  const probed: string[] = [], notes: string[] = [];
  const s = scope({});
  assert.deepEqual(await networkAssessor(s.manifest.assets[0]!, s, ctxFor({ 22: "x" }, probed, notes, "10.0.0.5")), []);
  assert.deepEqual(probed, []);
});

test("identity risk: aggregate counts only, capped, and 'not assessed' is not zero risk", () => {
  const f = (metrics: Record<string, number>) => ({ id: "x", checkId: "c", assetKind: "cloud" as const, assetRef: "t", title: "", description: "", severity: "high" as const, evidence: [], mapping: {}, confidence: "high" as const, metrics });
  const r = identityRisk([f({ exposedAccounts: 3, passwordExposure: 1 }), f({ noMfa: 4, adminsNoMfa: 1 }), f({ legacyAuth: 1 })], true);
  assert.equal(r.score, 12 + 10 + 12 + 15 + 15);
  assert.equal(r.band, "high");
  assert.ok(r.factors.every((x) => !/@/.test(x.label)));
  assert.deepEqual(identityRisk([], false), { score: 0, band: "low", factors: [], assessed: false });
  assert.equal(identityRisk([f({ exposedAccounts: 500, noMfa: 500, adminsNoMfa: 50, legacyAuth: 1, admins: 40, longLivedAppCredentials: 90, passwordExposure: 1 })], true).score, 100);
});

test("scans a real (non-labOnly) host once its ownership is DNS-verified, and only that host's resolved address", async () => {
  const probed: string[] = [], notes: string[] = [];
  const s = scope({ labOnly: false }, {});
  const out = await networkAssessor(s.manifest.assets[0]!, s, ctxFor({ 22: "SSH-2.0-OpenSSH_9.9" }, probed, notes, "93.184.216.34", true));
  assert.ok(out.some((f) => f.checkId === "network.exposed_service"));
  assert.ok(probed.length > 0 && probed.every((p) => p.startsWith("93.184.216.34:")));
});

test("a real host listed by IP address is refused: ownership can't be verified", async () => {
  const probed: string[] = [], notes: string[] = [];
  const s = scope({ labOnly: false, value: "93.184.216.34" }, {});
  assert.deepEqual(await networkAssessor(s.manifest.assets[0]!, s, ctxFor({ 22: "x" }, probed, notes, "93.184.216.34", true)), []);
  assert.deepEqual(probed, []);
});
