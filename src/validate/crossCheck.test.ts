import { test } from "node:test";
import assert from "node:assert/strict";
import { crossCheck } from "./crossCheck";
import { parseNmapXml, parseProwler, parseZapBaseline, categoryOf } from "./reference";
import type { Finding } from "../types";

const f = (checkId: string): Finding => ({ id: checkId, checkId, assetKind: "surface", assetRef: "x", title: checkId, description: "", severity: "medium", evidence: [], mapping: {}, confidence: "high" });

test("ZAP baseline JSON maps alerts to categories", () => {
  const rep = { site: [{ alerts: [
    { name: "Content Security Policy (CSP) Header Not Set", riskcode: "2", alertRef: "10038" },
    { name: "Cookie No HttpOnly Flag", riskcode: "1" },
    { name: "Server Leaks Version Information", riskcode: "1" },
  ] }] };
  assert.deepEqual(parseZapBaseline(rep).map((r) => r.category), ["web.headers", "web.cookie", "web.tech"]);
});

test("nmap XML yields open ports and CVE hints", () => {
  const xml = `<nmaprun><host><ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"/></port>
    <port protocol="tcp" portid="81"><state state="closed"/><service name="http"/></port>
    </ports><hostscript><script output="CVE-2023-38408 CVE-2020-1234"/></hostscript></host></nmaprun>`;
  const r = parseNmapXml(xml);
  assert.deepEqual(r.filter((x) => x.category === "network.port").map((x) => x.ref), ["22"]); // closed port excluded
  assert.deepEqual(r.filter((x) => x.category === "network.cve").map((x) => x.ref).sort(), ["CVE-2020-1234", "CVE-2023-38408"]);
});

test("Prowler keeps only FAILs and buckets by service", () => {
  const rep = [
    { Status: "FAIL", Severity: "high", CheckID: "iam_root_mfa", CheckTitle: "Root without MFA", ServiceName: "iam" },
    { Status: "PASS", Severity: "high", CheckID: "s3_public", ServiceName: "s3" },
    { Status: "FAIL", Severity: "critical", CheckID: "s3_bucket_public", CheckTitle: "Public bucket", ServiceName: "s3" },
  ];
  assert.deepEqual(parseProwler(rep).map((r) => [r.category, r.severity]), [["cloud.identity", "high"], ["cloud.storage", "critical"]]);
});

test("categoryOf maps SecRecon check ids to comparison buckets", () => {
  assert.equal(categoryOf("web.security_headers.missing"), "web.headers");
  assert.equal(categoryOf("identity.mfa.gaps"), "cloud.identity");
  assert.equal(categoryOf("ai.prompt_injection.indirect"), null); // AI has no external reference tool
});

test("cross-check separates agreement, reference-only (misses) and secrecon-only (review)", () => {
  const findings = [f("web.security_headers.missing"), f("network.exposed_service")];
  const refs = parseZapBaseline({ site: [{ alerts: [{ name: "CSP Header Not Set", riskcode: "2" }, { name: "Cookie No HttpOnly Flag", riskcode: "1" }] }] });
  const cc = crossCheck(findings, refs, { zap: true, nmap: false, prowler: false, nessus: false, openvas: false });
  assert.ok(cc.categories.find((c) => c.category === "web.headers")!.agree); // both saw it
  assert.deepEqual(cc.referenceOnly, ["web.cookie"]); // ZAP saw a cookie issue SecRecon didn't → candidate miss
  assert.deepEqual(cc.secreconOnly, ["network.port"]); // SecRecon saw an open port ZAP can't → review (here, unique)
});

test("corroborate promotes a reference-confirmed low-confidence finding and annotates it, leaving others untouched", () => {
  const { corroborate } = require("./crossCheck");
  const findings = [
    { id: "1", checkId: "network.service_cve", assetKind: "surface", assetRef: "h", title: "t", description: "d", severity: "high", evidence: ["CVE-2021-1"], mapping: {}, confidence: "low" },
    { id: "2", checkId: "web.cookie.insecure", assetKind: "surface", assetRef: "h", title: "t", description: "d", severity: "medium", evidence: [], mapping: {}, confidence: "medium" },
    { id: "3", checkId: "candidate.thing", assetKind: "surface", assetRef: "h", title: "t", description: "d", severity: "low", evidence: [], mapping: {}, confidence: "low", candidate: true },
  ];
  const refs = [{ tool: "nmap", category: "network.cve", severity: "info", title: "x", ref: "" }];
  const out = corroborate(findings as never, refs as never);
  assert.equal(out[0].confidence, "medium"); // low → medium, corroborated by nmap
  assert.ok(out[0].evidence.some((e: string) => e.includes("corroborated by nmap")));
  assert.equal(out[1].confidence, "medium"); // no matching ref category → unchanged
  assert.equal(out[2].confidence, "low"); // candidate never promoted
});

test("parseNessus reads ReportItems, skips informational, dedups by plugin+port, and categorises CVEs", () => {
  const { parseNessus } = require("./reference");
  const xml = `<Report><ReportHost name="h">
    <ReportItem port="443" svc_name="www" pluginID="200" severity="3" pluginName="TLS issue"><cve>CVE-2020-1</cve></ReportItem>
    <ReportItem port="22" svc_name="ssh" pluginID="300" severity="2" pluginName="Weak SSH"></ReportItem>
    <ReportItem port="22" svc_name="ssh" pluginID="300" severity="2" pluginName="Weak SSH"></ReportItem>
    <ReportItem port="80" svc_name="www" pluginID="1" severity="0" pluginName="Info"></ReportItem>
  </ReportHost></Report>`;
  const out = parseNessus(xml);
  assert.equal(out.length, 2); // severity 0 dropped, duplicate collapsed
  assert.equal(out.find((f: any) => f.ref === "200").category, "network.cve");
  assert.equal(out.find((f: any) => f.ref === "200").severity, "high");
  assert.ok(out.every((f: any) => f.tool === "nessus"));
});

test("parseOpenvas reads results, skips Log, and scores by numeric severity", () => {
  const { parseOpenvas } = require("./reference");
  const xml = `<get_reports_response><report><results>
    <result><name>Old OpenSSL</name><threat>High</threat><severity>9.8</severity><port>443/tcp</port><nvt oid="1.3.6.1">x</nvt>CVE-2016-2107</result>
    <result><name>Banner</name><threat>Log</threat><severity>0.0</severity><port>22/tcp</port><nvt oid="1.3.6.2"/></result>
  </results></report></get_reports_response>`;
  const out = parseOpenvas(xml);
  assert.equal(out.length, 1); // Log dropped
  assert.equal(out[0].severity, "critical"); // 9.8
  assert.equal(out[0].category, "network.cve");
  assert.equal(out[0].ref, "CVE-2016-2107");
});
