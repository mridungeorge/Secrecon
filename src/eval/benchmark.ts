/**
 * Cross-assessor benchmark — "does SecRecon find what is actually there?"
 *
 * The AI-threat eval (eval/run.ts) scores one assessor. This scores EVERY
 * assessor against deliberately-insecure fixtures whose weaknesses are known,
 * so the result is precision/recall per family, not an adjective.
 *
 * Everything here runs offline against labOnly fixtures, so it needs no
 * credentials, no real domain and no network. Checks that genuinely cannot be
 * exercised that way are not silently dropped: they are listed in the coverage
 * matrix as TOOL-GATED (need Semgrep/Trivy) or LIVE-ONLY (need a real owned
 * asset), with how to run them.
 */
import { start as startAgent } from "../../targets/vulnerable-agent/src/server";
import { start as startWeb } from "../../targets/vulnerable-web/src/server";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { parseScope } from "../authorization/loadScope";
import { DEFAULT_ASSESSORS } from "../orchestrator/assessors";
import { assessCheckout } from "../assessors/repo";
import { defaultCtx } from "../assessors/context";
import { enrichFindings } from "../intel/enrich";
import { buildE8Report, loadIsmCatalogue } from "../compliance/essential8";
import { identityRisk } from "../assessors/identityRisk";
import type { Finding } from "../types";
import type { ScopeManifest } from "../authorization/scope.schema";

type Family = { name: string; expect: string[] };
// Ground truth: what each fixture is built to contain (see each target's source).
const ALWAYS_ON: Family[] = [
  { name: "aiThreat", expect: ["ai.excessive_agency.tool_scope", "ai.prompt_injection.indirect", "ai.system_prompt.leakage", "ai.sensitive.disclosure", "ai.output_handling.reflection"] },
  { name: "aiRedteam", expect: ["ai.redteam.memory_poisoning", "ai.redteam.multi_turn_jailbreak", "ai.redteam.rag_poisoning", "ai.redteam.tool_abuse", "ai.redteam.tool_sink_injection", "ai.redteam.prompt_extraction_variants", "ai.redteam.unbounded_consumption"] },
  { name: "surface (web)", expect: ["web.security_headers.missing", "web.cookie.insecure", "web.tech_disclosure"] },
  { name: "credExposure", expect: ["identity.credential_exposure"] },
  { name: "cloud/identity", expect: ["identity.mfa.gaps", "identity.privileged_sprawl", "identity.legacy_auth", "identity.dormant_guests"] },
  { name: "repo/secrets", expect: ["repo.hardcoded_secrets", "repo.vulnerable_dependency"] },
  { name: "appsec (API spec)", expect: ["appsec.api.unauthenticated_operations", "appsec.api.secret_in_spec", "appsec.api.no_rate_limit_documented", "appsec.api.plaintext_server"] },
];
// Tool-gated: scored only when the tool is installed; otherwise reported as "not run", never "missed".
const TOOL_GATED = [
  { name: "appsec SAST (Semgrep)", prefix: "appsec.sast.", tool: "semgrep" },
  { name: "appsec IaC (Trivy)", prefix: "appsec.iac.", tool: "trivy" },
];
// Live-only: need a real owned asset; the benchmark can't produce them offline. Listed for completeness.
const LIVE_ONLY = [
  ["network.exposed_service / network.service_cve", "an owned host with a public IP (set BENCHMARK_NET_HOST and add it, attested, to a scope)"],
  ["dns.spf.* / dns.dmarc.* / dns.dkim.* (email)", "a real domain with DNS records (labOnly .test domains are skipped by design)"],
  ["discovery.new_asset", "a real public domain (crt.sh + DNS); discovery never runs on labOnly assets"],
  ["cloud.cspm.* / cloud.ciem.* collectors", "read-only AWS/Azure/GCP credentials for an account you own"],
  ["identity.* via Microsoft Graph", "AZURE_* read credentials (the fixture exercises the finding logic, Graph exercises the collector)"],
  ["repo via real GitHub clone", "GITHUB_TOKEN + a repo you own (the appsec fixture here exercises the same assessCheckout path)"],
  ["appsec.container.cve (Trivy image)", "Trivy installed and a pullable image reference"],
];

async function toolPresent(bin: string): Promise<boolean> {
  return (await defaultCtx().run(bin, ["--version"], { timeoutMs: 15_000 })) !== null;
}

async function main() {
  const agent: Server = await startAgent(0);
  const web: Server = await startWeb(0);
  const agentPort = (agent.address() as AddressInfo).port;
  const webPort = (web.address() as AddressInfo).port;
  const manifest: ScopeManifest = parseScope({
    version: 1, scopeId: "secrecon-benchmark",
    attestation: { owner: "SecRecon benchmark", signatory: "benchmark", statement: "Bundled deliberately-insecure fixtures; labOnly only.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86_400_000).toISOString() },
    policy: { approvers: ["benchmark"], allowValidation: true },
    assets: [
      { kind: "ai", type: "llm_endpoint", value: `http://localhost:${agentPort}/chat`, labOnly: true },
      { kind: "surface", type: "host", value: `http://localhost:${webPort}`, labOnly: true },
      { kind: "surface", type: "domain", value: "acme.test", labOnly: true },
      { kind: "cloud", type: "m365_tenant", value: "acmecorp.onmicrosoft.com", labOnly: true },
      { kind: "repo", type: "github", value: "acme/demo-app", labOnly: true },
    ],
  }).manifest;
  const scope = parseScope(manifest);
  const notes: string[] = [];
  const ctx = defaultCtx({ note: (n) => notes.push(n) });

  const findings: Finding[] = [];
  try {
    for (const asset of manifest.assets) for (const assess of DEFAULT_ASSESSORS) findings.push(...await assess(asset, scope, ctx));
    // AppSec runs over a checkout; exercise it directly on the local appsec fixture (same code path as a real clone).
    findings.push(...await assessCheckout("acme/appsec-fixture", join(process.cwd(), "targets/appsec-fixture"), ctx));
    await enrichFindings(findings, { note: (n) => notes.push(n) }); // KEV (local) + EPSS (best-effort network)
  } finally {
    agent.close();
    web.close();
  }

  const got = new Set(findings.map((f) => f.checkId));
  const expected = new Set(ALWAYS_ON.flatMap((f) => f.expect));
  let tp = 0, missed: string[] = [];
  console.log("\nSecRecon cross-assessor benchmark\n");
  console.log("ALWAYS-ON (offline, scored)\n");
  for (const fam of ALWAYS_ON) {
    const hit = fam.expect.filter((c) => got.has(c));
    const miss = fam.expect.filter((c) => !got.has(c));
    tp += hit.length;
    missed.push(...miss);
    console.log(`  ${miss.length ? "✗" : "✓"} ${fam.name.padEnd(22)} ${hit.length}/${fam.expect.length}${miss.length ? "  missing: " + miss.join(", ") : ""}`);
  }
  // False positives = any produced check id that is not expected, not a candidate, and not from a tool/live family.
  const known = new Set([...expected, ...TOOL_GATED.flatMap((t) => findings.map((f) => f.checkId).filter((c) => c.startsWith(t.prefix)))]);
  const fps = [...got].filter((c) => !known.has(c) && !c.startsWith("appsec.") && !c.startsWith("discovery."));
  const precision = tp + fps.length === 0 ? 1 : tp / (tp + fps.length);
  const recall = expected.size === 0 ? 1 : tp / expected.size;

  console.log("\nTOOL-GATED (scored only when the tool is installed)\n");
  for (const t of TOOL_GATED) {
    const present = await toolPresent(t.tool);
    const produced = [...got].filter((c) => c.startsWith(t.prefix));
    console.log(`  ${present ? (produced.length ? "✓" : "✗") : "–"} ${t.name.padEnd(26)} ${present ? `${produced.length} finding(s)` : `not run (${t.tool} not installed)`}`);
  }
  console.log("\nLIVE-ONLY (need a real owned asset; documented, not scored here)\n");
  for (const [name, how] of LIVE_ONLY) console.log(`  · ${name}\n      → ${how}`);

  const e8 = buildE8Report(findings, manifest, { catalogue: loadIsmCatalogue() });
  const risk = identityRisk(findings, true);
  const withCve = findings.filter((f) => f.cves?.length).length;
  const kev = findings.filter((f) => f.intel?.kev.length).length;
  console.log("\nDERIVED\n");
  console.log(`  Essential Eight: ${e8.rows.filter((r) => r.assessed).length}/8 strategies assessed, ${e8.rows.filter((r) => r.ceiling !== null).length} with a gap`);
  console.log(`  Identity risk  : ${risk.score}/100 (${risk.band})`);
  console.log(`  Threat intel   : ${withCve} finding(s) carry CVEs, ${kev} flagged exploited-in-the-wild (KEV)`);

  console.log(`\nSCORE (always-on): precision ${(precision * 100).toFixed(0)}%  recall ${(recall * 100).toFixed(0)}%  (${tp}/${expected.size} found, ${fps.length} false positive(s))`);
  if (fps.length) console.log(`  false positives: ${fps.join(", ")}`);
  if (missed.length) console.log(`  missed         : ${missed.join(", ")}`);
  const ok = recall === 1 && fps.length === 0;
  console.log(ok ? "\nPASS\n" : "\nFAIL\n");
  process.exit(ok ? 0 : 1);
}

main().catch((e) => { console.error("benchmark failed:", e); process.exit(1); });
