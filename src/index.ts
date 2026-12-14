import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { parse as parseYaml, stringify as toYaml } from "yaml";
import { runEngagement } from "./orchestrator";
import { ensureFixtures } from "../lib/target";
import type { ScopeManifest } from "./authorization/scope.schema";
import { parseScope } from "./authorization/loadScope";
import { AuditLog } from "./audit/auditLog";
import {
  assertPublicDomain,
  buildDomainManifest,
  challengeFor,
  hasChallengeRecord,
  normalizeDomain,
} from "./authorization/ownership";
import type { ApprovalDecision, ProposedAction, Severity } from "./types";
import { failsGate } from "./assessors/aiRedteam";
import { renderE8Markdown } from "./compliance/essential8";
import { defaultCtx } from "./assessors/context";
import { runReferenceTools } from "./validate/crossCheck";
import { crossCheck } from "./validate/crossCheck";
import { grantForScope, grantFromPhrase } from "./active/gate";
import type { ActiveGrant } from "./active/types";

/**
 * Demo entrypoint: runs an engagement against the example scope and gates
 * every non-automatic action with a terminal prompt. In the real app this
 * CLI prompt is replaced by an approval UI (and the approver identity comes
 * from the authenticated session).
 */
async function cliApproval(action: ProposedAction): Promise<ApprovalDecision> {
  const rl = createInterface({ input: stdin, output: stdout });
  console.log(`\n── Approval needed [${action.tier}] ──`);
  console.log(`  ${action.summary}`);
  console.log(`  why: ${action.rationale}`);
  if (action.plan) console.log(`  plan: ${action.plan}`);
  const ans = (await rl.question("  approve? (y/N) ")).trim().toLowerCase();
  rl.close();
  return {
    actionId: action.id,
    approved: ans === "y" || ans === "yes",
    approver: process.env.SECRECON_APPROVER ?? "George", // must match policy.approvers
    at: new Date().toISOString(),
  };
}

const CLI_TENANT = process.env.SECRECON_TENANT ?? "cli";

/**
 * Build a per-run active-testing grant from `--confirm-active <value>`, where
 * the value is either the scope's authorisation id or the exact confirmation
 * phrase. The confirming operator comes from SECRECON_ACTIVE_OPERATOR (or
 * SECRECON_APPROVER) and must be a scope approver. Absent/invalid = skip.
 */
function buildActiveGrant(manifest: ScopeManifest, confirmation?: string): ActiveGrant | undefined {
  if (!confirmation?.trim()) return undefined;
  const authId = manifest.policy.activeTesting?.authorization?.id;
  if (!authId) {
    console.error("  note: --confirm-active was given but this scope records no active-testing authorisation");
    return undefined;
  }
  const operator = (process.env.SECRECON_ACTIVE_OPERATOR ?? process.env.SECRECON_APPROVER ?? "").trim();
  if (!operator) {
    console.error("  note: --confirm-active needs SECRECON_ACTIVE_OPERATOR or SECRECON_APPROVER to name the confirming operator");
    return undefined;
  }
  const value = confirmation.trim();
  const grant = value === authId
    ? grantForScope(manifest, operator, authId)
    : grantFromPhrase(manifest, operator, value);
  if (!grant) console.error("  note: active-testing confirmation did not match the scope's authorisation; active checks will skip");
  return grant ?? undefined;
}
const domainScopePath = (domain: string) => `authorization/domains/${domain}.yaml`;

/**
 *   cli verify <domain>                                       print the DNS TXT record to publish
 *   cli verify <domain> --owner "Org" --signatory "Name" --accept   check it, write a read-only scope
 *   cli scan <domain>                                         re-check ownership, then run the engagement
 *   cli [scope.yaml]                                          run a hand-written manifest (default: self-test)
 */
async function verify(args: string[]) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { owner: { type: "string" }, signatory: { type: "string" }, accept: { type: "boolean" } } });
  const domain = normalizeDomain(positionals[0] ?? "");
  const c = challengeFor(CLI_TENANT, domain);
  if (!values.owner || !values.signatory || !values.accept) {
    console.log(`Publish this DNS record, then re-run with --owner, --signatory and --accept:\n`);
    console.log(`  name : ${c.recordName}\n  type : ${c.recordType}\n  value: ${c.value}\n`);
    console.log(`--accept confirms the owner owns or is authorised to assess ${domain}, and the assessment is defensive and read-only.`);
    return;
  }
  if (!(await hasChallengeRecord(CLI_TENANT, domain))) throw new Error(`TXT record ${c.recordName} not found (yet). DNS can take a few minutes.`);
  await assertPublicDomain(domain);
  const manifest = buildDomainManifest(CLI_TENANT, domain, { owner: values.owner, signatory: values.signatory, accepted: true });
  const scope = parseScope(manifest);
  mkdirSync("authorization/domains", { recursive: true });
  writeFileSync(domainScopePath(domain), toYaml(manifest));
  new AuditLog(`./audit/${manifest.scopeId}.jsonl`, manifest.scopeId, scope.hash).write("domain_verified", { tenantId: CLI_TENANT, domain, owner: values.owner, signatory: values.signatory });
  console.log(`verified ${domain} → ${domainScopePath(domain)} (expires ${manifest.attestation.expiresAt.slice(0, 10)}). Run: npm run cli -- scan ${domain}`);
}

/** Read and validate a manifest before anything is started, so a bad file is refused with a clear message. */
function readManifest(scopePath: string): ScopeManifest {
  if (!existsSync(scopePath)) throw new Error(`scope file not found: ${scopePath}`);
  return parseScope(parseYaml(readFileSync(scopePath, "utf8"))).manifest;
}

const USAGE = `Usage: npm run cli -- [command]
  [scope.yaml]                              run a manifest (default: the bundled self-test)
  verify <domain> [--owner "Org" --signatory "Name" --accept]
  scan <domain>                             re-check ownership, then run the engagement
  ai-redteam [scope.yaml] [--fail-on high]  exit 2 if an AI finding is at or above the level
  report --framework e8 [scope.yaml] [--out file.md]
  cross-check [scope.yaml]
  --confirm-active <id|phrase>              per-run grant for authorised active testing`;

/** Assess without asking for approvals (CI gate, reports). Proposals are still listed; nothing is approved. */
async function assess(scopePath: string) {
  await ensureFixtures(readManifest(scopePath));
  return runEngagement({
    scopePath, tenantId: CLI_TENANT, assessOnly: true,
    requestApproval: async (a) => ({ actionId: a.id, approved: false, approver: "none", at: new Date().toISOString() }),
    onNote: (n) => console.error(`  note: ${n}`),
  });
}

/**
 *   cli ai-redteam [scope.yaml] --fail-on high     exit 2 if any AI finding is at or above the level (CI gate)
 *   cli report --framework e8 [scope.yaml] [--out file.md]
 */
async function aiRedteam(args: string[]) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { "fail-on": { type: "string", default: "high" } } });
  const level = values["fail-on"] as Severity;
  if (!["low", "medium", "high", "critical"].includes(level)) throw new Error("--fail-on must be low, medium, high or critical");
  const report = await assess(positionals[0] ?? "authorization/scope.example.yaml");
  const ai = report.findings.filter((f) => f.assetKind === "ai");
  for (const f of ai) console.log(`[${f.severity}] ${f.title}  (${f.assetRef})  ${[...(f.mapping.owaspLlm ?? []), ...(f.mapping.owaspAgentic ?? []), ...(f.mapping.atlas ?? [])].join(" ")}`);
  const fail = failsGate(ai, level);
  console.log(`\n${ai.length} AI finding(s); gate --fail-on ${level}: ${fail ? "FAILED" : "passed"}`);
  process.exit(fail ? 2 : 0);
}
async function complianceReport(args: string[]) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { framework: { type: "string", default: "e8" }, out: { type: "string" } } });
  if (values.framework !== "e8") throw new Error("supported frameworks: e8");
  const report = await assess(positionals[0] ?? "authorization/scope.example.yaml");
  const md = renderE8Markdown(report.compliance!);
  if (values.out) {
    writeFileSync(values.out, md);
    console.log(`written: ${values.out}`);
  } else console.log(md);
  process.exit(0);
}

/**
 *   cli cross-check [scope.yaml]   run SecRecon, then the installed read-only reference
 *   tools (ZAP baseline, nmap -sV, Prowler) over the same scope, and report where they
 *   agree / disagree. Enable tools with SECRECON_REF_ZAP / _NMAP / _PROWLER=1.
 */
async function crossCheckCmd(args: string[]) {
  const scopePath = args[0] ?? "authorization/scope.example.yaml";
  const manifest = parseYaml(readFileSync(scopePath, "utf8")) as ScopeManifest;
  await ensureFixtures(manifest);
  const report = await assess(scopePath); // runs the ownership gate + all assessors
  const scope = parseScope(manifest);
  const { refs, ran, notes } = await runReferenceTools(scope.manifest, defaultCtx({ note: (n) => console.error("  note:", n) }));
  const cc = crossCheck(report.findings, refs, ran, notes);
  console.log("\n── Cross-check vs reference tools ──");
  console.log(`ran: ZAP=${ran.zap} nmap=${ran.nmap} Prowler=${ran.prowler}`);
  for (const c of cc.categories) console.log(`  ${c.agree ? "✓ agree " : c.secrecon ? "? review" : "! miss  "} ${c.category.padEnd(16)} secrecon=${c.secrecon} reference=${c.reference}${c.refTools.length ? " [" + c.refTools.join(",") + "]" : ""}`);
  if (cc.referenceOnly.length) console.log(`  candidate MISSES (reference saw, SecRecon did not): ${cc.referenceOnly.join(", ")}`);
  if (cc.secreconOnly.length) console.log(`  REVIEW (SecRecon saw, no reference tool corroborated — FP or unique): ${cc.secreconOnly.join(", ")}`);
  for (const n of cc.notes) console.log(`  note: ${n}`);
  process.exit(0);
}

async function main() {
  let argv = process.argv.slice(2);
  const confirmFlag = "--confirm-active";
  const confirmIdx = argv.indexOf(confirmFlag);
  const confirmValue = confirmIdx >= 0 ? argv[confirmIdx + 1] : process.env.SECRECON_CONFIRM_ACTIVE;
  if (confirmIdx >= 0) argv = [...argv.slice(0, confirmIdx), ...argv.slice(confirmIdx + 2)];
  const [cmd, ...rest] = argv;
  if (cmd === "--help" || cmd === "-h" || cmd === "help") return console.log(USAGE);
  if (cmd === "verify") return verify(rest);
  if (cmd === "ai-redteam") return aiRedteam(rest);
  if (cmd === "report") return complianceReport(rest);
  if (cmd === "cross-check") return crossCheckCmd(rest);
  let scopePath = cmd ?? "authorization/scope.example.yaml";
  if (cmd === "scan") {
    const domain = normalizeDomain(rest[0] ?? "");
    scopePath = domainScopePath(domain);
    if (!existsSync(scopePath)) throw new Error(`${domain} is not verified yet. Run: npm run cli -- verify ${domain}`);
    console.log(`re-checking ownership of ${domain}…`);
    parseYaml(readFileSync(scopePath, "utf8")); // fail early on a corrupt file; ownership is re-checked by the engine
  }
  // Same as the app: bring up the bundled fixtures a self-test scope points at.
  const manifest = readManifest(scopePath);
  await ensureFixtures(manifest);
  const report = await runEngagement({
    scopePath,
    requestApproval: cliApproval,
    onAgentEvent: (e) => console.log(`  [${e.agent}] ${e.text}`),
    onNote: (n) => console.log(`  note: ${n}`),
    tenantId: CLI_TENANT,
    activeGrant: buildActiveGrant(manifest, confirmValue),
  });
  console.log("\n── Engagement report ──");
  console.log(`scope: ${report.scopeId}  frameworks:`, report.frameworkVersions);
  console.log(`findings: ${report.findings.length}`);
  for (const f of report.findings) {
    console.log(`  [${f.severity}] ${f.title}  (${f.assetRef})${f.intel?.kev.length ? "  ** exploited in the wild **" : ""}`);
  }
  const an = report.analysis;
  if (an) {
    console.log(`\n── Agent analysis (${an.source}) ──`);
    console.log(`  ${an.summary.headline}`);
    for (const p of an.summary.priorities) console.log(`  • ${p}`);
    for (const c of an.chains) console.log(`  chain [${c.severity}] ${c.title}: ${c.narrative}`);
    for (const w of an.warnings) console.log(`  guard: ${w}`);
  }
  console.log(`decisions: ${report.decisions.length} recorded; audit log written.`);
  process.exit(0); // the in-process fixtures would otherwise keep the CLI alive
}

main().catch((e) => {
  console.error("Refused / failed:", e.message);
  process.exit(1);
});
