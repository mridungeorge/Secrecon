import { createHash, randomUUID } from "node:crypto";
import { loadScope, parseScope } from "../src/authorization/loadScope";
import type { ScopeManifest } from "../src/authorization/scope.schema";
import { loadFrameworks, validateMapping } from "../src/frameworks";
import { DEFAULT_ASSESSORS } from "../src/orchestrator/assessors";
import { AuditLog } from "../src/audit/auditLog";
import type { Finding } from "../src/types";
import { getStore, type ActionItem } from "./store";
import { generateDetections } from "./detections";
import { buildCoverage, coverageSummary } from "./validation";
import { ensureFixtures } from "./target";
import { runAgents, type AgentEvent, type EngagementAnalysis } from "../src/agents";
import { assertAssetsVerified } from "../src/authorization/ownership";
import { defaultCtx } from "../src/assessors/context";
import { resolveInference } from "../src/agents/inference";
import { enrichFindings } from "../src/intel/enrich";
import { buildE8Report, ismFor, loadIsmCatalogue } from "../src/compliance/essential8";
import { identityRisk } from "../src/assessors/identityRisk";
import { diffFindings } from "../src/alerts/drift";
import { sendAlerts } from "../src/alerts/notify";
import { remediatorFor } from "../src/remediation";
import { EmergencyStop } from "../src/active/budget";
import type { ActiveGrant, ActiveRunContext } from "../src/active/types";

export type TraceEvent =
  | { t: "phase"; i: number; name: string; state: "run" | "done" }
  | { t: "line"; cls: "dim" | "ag" | "warnc" | "critc"; ag?: string; text: string }
  | { t: "finding"; finding: Finding }
  | { t: "summary"; posture: number; counts: { crit: number; high: number; med: number }; total: number; coverage: number }
  | { t: "done" }
  | { t: "error"; message: string };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

/** No evidence, no finding: anything an assessor returns without a recorded observation is dropped and noted, never reported. */
export function withEvidence(found: Finding[], notes: string[]): Finding[] {
  return found.filter((f) => {
    const ok = f.evidence.some((e) => e.trim().length > 0);
    if (!ok) notes.push(`dropped "${f.title}" (${f.checkId}): the assessor recorded no evidence for it`);
    return ok;
  });
}

/** Points each open finding takes off a posture of 100, by severity. The console shows these as the score's basis. */
export const POSTURE_WEIGHTS = { critical: 22, high: 12, medium: 5, low: 2, info: 0 } as const;
function posture(findings: Finding[]): number {
  const w: Record<string, number> = POSTURE_WEIGHTS;
  return Math.max(0, 100 - findings.reduce((a, f) => a + (w[f.severity] ?? 0), 0));
}
const clsFor = (sev: string) => (sev === "critical" ? "critc" : sev === "high" ? "warnc" : "dim");

/**
 * Streaming orchestrator. Runs a real engagement over the scope manifest,
 * yields trace events for the SSE route, persists the result to the store for
 * `tenantId`, and generates detections + a coverage matrix (v4).
 */
export async function* runEngagementStream(
  /** A YAML path, or a stored manifest (e.g. from domain verification; already revalidated). */
  scopeSource: string | ScopeManifest = "authorization/scope.example.yaml",
  tenantId = "dev",
  /**
   * "scheduled" = an unattended run. It assesses and alerts only: tier-1 active
   * probing is switched off for the run, and nothing is approved or applied.
   */
  opts: {
    trigger?: "manual" | "scheduled";
    /**
     * Explicit per-run confirmation for active testing. Only honoured for manual
     * runs when the scope's policy enables active testing; absent means active
     * checks skip. A scheduled (unattended) run never carries one.
     */
    activeGrant?: ActiveGrant;
  } = {},
): AsyncGenerator<TraceEvent> {
  const trigger = opts.trigger ?? "manual";
  const startedAt = new Date().toISOString();
  let scope: ReturnType<typeof loadScope>;
  try {
    scope = typeof scopeSource === "string" ? loadScope(scopeSource) : parseScope(scopeSource);
  } catch (e) {
    yield { t: "error", message: (e as Error).message };
    return;
  }
  // Ownership gate: no assessor runs until every surface/AI asset is verified.
  try {
    await assertAssetsVerified(tenantId, scope.manifest);
  } catch (e) {
    yield { t: "error", message: (e as Error).message };
    return;
  }
  // The scope is stored first: approvals are checked against its approvers, and
  // (in Supabase) engagements reference it.
  const store = getStore();
  try {
    await store.saveScope(tenantId, scope.manifest);
  } catch (e) {
    yield { t: "error", message: `could not store scope: ${(e as Error).message}` };
    return;
  }
  const audit = new AuditLog(`./audit/${tenantId}.${scope.manifest.scopeId}.jsonl`, scope.manifest.scopeId, scope.hash, (entry) => {
    store.appendAudit(tenantId, entry).catch((err) => console.error("audit mirror failed:", (err as Error).message));
  });
  const fw = await loadFrameworks();
  const ismCat = loadIsmCatalogue();
  audit.write("engagement_start", { tenantId, trigger, assets: scope.manifest.assets.length, frameworkVersions: fw.versions });
  // What the assessors see. An unattended run gets a copy with active probing off.
  const assessScope = trigger === "scheduled"
    ? parseScope({ ...scope.manifest, policy: { ...scope.manifest.policy, allowValidation: false, allowPortScan: false } })
    : scope;
  if (trigger === "scheduled") audit.write("scheduled_run", { note: "unattended: read-only assessment, active probing off, no approvals" });
  const previous = await store.previousFindings(tenantId, scope.manifest.scopeId).catch(() => null);

  // Active testing is off unless the scope enables it AND a manual run carried a
  // matching per-run confirmation. Scheduled runs never carry one.
  const activeTesting = scope.manifest.policy.activeTesting;
  let active: ActiveRunContext | undefined;
  let activeNote: string | null = null;
  if (activeTesting?.enabled) {
    if (trigger === "scheduled") {
      activeNote = "active testing skipped for an unattended scheduled run";
    } else if (opts.activeGrant) {
      const runId = randomUUID();
      const stop = new EmergencyStop({ runId });
      active = {
        grant: opts.activeGrant,
        runId,
        stop,
        audit: (event, data) => audit.write(event as Parameters<AuditLog["write"]>[0], data),
      };
      audit.write("active_gate", {
        runId,
        scopeId: scope.manifest.scopeId,
        authorizationId: activeTesting.authorization?.id,
        operator: opts.activeGrant.operator,
        confirmedAt: opts.activeGrant.confirmedAt,
        labOnlyOnly: true,
        checks: activeTesting.checks,
      });
    } else {
      activeNote = "active testing is enabled in the scope but no per-run confirmation was supplied; skipped";
      audit.write("active_gate", { enabled: true, reason: activeNote });
    }
    if (activeNote) audit.write("assessor_note", { note: activeNote });
  }

  // 0 Authorize
  yield { t: "phase", i: 0, name: "Authorize", state: "run" };
  yield { t: "line", cls: "dim", text: `load scope ${scope.manifest.scopeId} · attestation valid · hash ${scope.hash}` };
  await sleep(200);
  yield { t: "line", cls: "ag", ag: "orchestrator", text: ` tenant ${tenantId} · ${scope.manifest.assets.length} asset(s) in scope` };
  yield { t: "phase", i: 0, name: "Authorize", state: "done" };

  // 1 Inventory
  yield { t: "phase", i: 1, name: "Inventory", state: "run" };
  for (const a of scope.manifest.assets) {
    await sleep(130);
    yield { t: "line", cls: "dim", text: `${a.kind}/${a.type} ${a.value}${(a as { labOnly?: boolean }).labOnly ? " [labOnly]" : ""}` };
  }
  yield { t: "phase", i: 1, name: "Inventory", state: "done" };

  // 2 Assess
  yield { t: "phase", i: 2, name: "Assess", state: "run" };
  if (active) {
    yield { t: "line", cls: "warnc", text: `active testing confirmed by ${active.grant.operator} · checks: ${(activeTesting?.checks ?? []).join(", ")}` };
  } else if (activeNote) {
    yield { t: "line", cls: "dim", text: `active testing: ${activeNote}` };
  }
  // The bundled vulnerable fixtures start only for scopes that contain labOnly
  // assets (the self-test); a real-domain scan never brings them up.
  try {
    await ensureFixtures(scope.manifest);
  } catch (e) {
    audit.write("engagement_end", { aborted: (e as Error).message });
    yield { t: "error", message: (e as Error).message };
    return;
  }
  const findings: Finding[] = [];
  const notes: string[] = [];
  const ctx = defaultCtx({ note: (m) => notes.push(m), tenantId, active });
  for (const asset of scope.manifest.assets) {
    for (const assess of DEFAULT_ASSESSORS) {
      let out: Finding[] = [];
      try {
        out = await assess(asset, assessScope, ctx);
      } catch (e) {
        yield { t: "line", cls: "warnc", text: `! assessor error on ${asset.value}: ${(e as Error).message}` };
      }
      for (const n of notes.splice(0)) {
        audit.write("assessor_note", { asset: asset.value, note: n });
        yield { t: "line", cls: "dim", text: `note: ${n}` };
      }
      const unevidenced: string[] = [];
      const evidenced = withEvidence(out, unevidenced);
      for (const n of unevidenced) {
        audit.write("assessor_note", { asset: asset.value, note: n });
        yield { t: "line", cls: "warnc", text: `guard: ${n}` };
      }
      for (const f of evidenced) {
        const ism = [...new Set([...(f.mapping.ism ?? []), ...ismFor(f.checkId, ismCat)])];
        f.mapping = validateMapping({ ...f.mapping, ism: ism.length ? ism : undefined }, fw);
        findings.push(f);
        audit.write(f.candidate ? "asset_discovered" : "finding", f);
        await sleep(f.candidate ? 40 : 240);
        yield f.candidate
          ? { t: "line", cls: "dim", text: `discovered (not in scope, not scanned): ${f.title.replace("Unlisted asset: ", "")}` }
          : { t: "line", cls: clsFor(f.severity), text: `! ${f.severity}: ${f.title}` };
        yield { t: "finding", finding: f };
      }
    }
  }
  yield { t: "phase", i: 2, name: "Assess", state: "done" };

  // 3 Correlate — mapping, then the AI agent team (analyst / blue-team / soc).
  yield { t: "phase", i: 3, name: "Correlate", state: "run" };
  await sleep(180);
  yield { t: "line", cls: "ag", ag: "mapper", text: ` map → ATT&CK ${fw.versions.attackEnterprise} · ATLAS ${fw.versions.atlas} · OWASP-LLM ${fw.versions.owaspLlm}` };
  // Threat intel: exploited-in-the-wild (KEV) and exploit probability (EPSS), then rank.
  const intelNotes: string[] = [];
  await enrichFindings(findings, { note: (m) => intelNotes.push(m) });
  for (const n of intelNotes) yield { t: "line", cls: "dim", text: `note: ${n}` };
  const exploited = findings.filter((f) => f.intel?.kev.length);
  if (findings.some((f) => f.cves?.length)) {
    yield { t: "line", cls: exploited.length ? "critc" : "ag", ag: "intel", text: ` ${exploited.length} finding(s) include vulnerabilities exploited in the wild (CISA KEV)` };
  }
  // Discovered-but-unlisted assets are information for the operator, not findings to analyse or harden.
  const real = findings.filter((f) => !f.candidate);
  const agentEvents: AgentEvent[] = [];
  let wake: () => void = () => {};
  let agentsDone = false;
  const routed = resolveInference(scope.manifest.policy.inference, tenantId, process.env, scope.manifest.assets.every((a) => a.labOnly));
  audit.write("inference_routed", { mode: scope.manifest.policy.inference, reason: routed.reason });
  yield { t: "line", cls: "dim", text: `inference: ${routed.reason}` };
  const agentRun = runAgents(real, fw, { cfg: routed.cfg, onEvent: (e) => { agentEvents.push(e); wake(); } })
    .finally(() => { agentsDone = true; wake(); });
  agentRun.catch(() => {}); // surfaced below via await
  while (!agentsDone || agentEvents.length) {
    const e = agentEvents.shift();
    if (e) yield { t: "line", cls: "ag", ag: e.agent, text: ` ${e.text}` };
    else await new Promise<void>((r) => (wake = r));
  }
  const analysis: EngagementAnalysis = await agentRun;
  audit.write("agent_analysis", analysis);
  for (const c of analysis.chains) {
    yield { t: "line", cls: clsFor(c.severity), text: `chain [${c.severity}] ${c.title} (${c.findingIds.length} findings)` };
  }
  for (const w of analysis.warnings) yield { t: "line", cls: "warnc", text: `guard: ${w}` };
  yield { t: "phase", i: 3, name: "Correlate", state: "done" };

  // 5 Defend — generate detections (done before validation so coverage can use them)
  const detections = generateDetections(real);

  // 4 Validate — coverage: which findings have a generated detection rule?
  yield { t: "phase", i: 4, name: "Validate", state: "run" };
  const coverage = buildCoverage(real, detections);
  const cov = coverageSummary(coverage);
  await sleep(180);
  yield { t: "line", cls: "ag", ag: "validator", text: ` detection coverage ${cov.covered}/${cov.total} findings (${cov.pct}%) have a generated rule` };
  for (const row of coverage.filter((r) => !r.covered)) {
    yield { t: "line", cls: "dim", text: `  blind spot: ${row.checkId} (addressed by hardening, not a runtime detection)` };
  }
  yield { t: "phase", i: 4, name: "Validate", state: "done" };

  // 5 Defend
  yield { t: "phase", i: 5, name: "Defend", state: "run" };
  await sleep(160);
  yield { t: "line", cls: "ag", ag: "blue-team", text: ` ${detections.length} detection(s) generated · D3FEND-mapped hardening drafted` };
  yield { t: "phase", i: 5, name: "Defend", state: "done" };

  // 6 Report
  yield { t: "phase", i: 6, name: "Report", state: "run" };
  const counts = {
    crit: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    med: findings.filter((f) => f.severity === "medium").length,
  };
  const score = posture(findings);
  await sleep(160);
  yield { t: "line", cls: "ag", ag: "soc", text: ` posture ${score}/100 · ${counts.crit} critical, ${counts.high} high, ${counts.med} medium` };
  yield { t: "line", cls: "ag", ag: "soc", text: ` ${analysis.summary.headline}` };
  // Compliance view, identity risk, and what changed since the last run of this scope.
  const compliance = buildE8Report(findings, scope.manifest, { catalogue: ismCat });
  const idRisk = identityRisk(findings, Boolean(compliance.rows.find((r) => r.strategy === "mfa")?.assessed));
  const failing = compliance.rows.filter((r) => r.ceiling !== null).length;
  yield { t: "line", cls: "ag", ag: "compliance", text: ` Essential Eight: ${compliance.rows.filter((r) => r.assessed).length}/8 strategies assessed (partial), ${failing} with a gap` };
  if (idRisk.assessed) yield { t: "line", cls: "ag", ag: "identity", text: ` identity risk ${idRisk.score}/100 (${idRisk.band})` };
  const drift = diffFindings(previous?.findings ?? null, findings, { passiveOnly: trigger === "scheduled" });
  audit.write("drift", { firstRun: drift.firstRun, added: drift.added, resolved: drift.resolved, worsened: drift.worsened });
  yield {
    t: "line", cls: drift.alertable.length ? "warnc" : "dim",
    text: drift.firstRun ? "drift: first run of this scope (baseline)" : `drift: ${drift.added.length} new, ${drift.worsened.length} worse, ${drift.resolved.length} resolved since ${previous!.startedAt.slice(0, 10)}`,
  };
  if (trigger === "scheduled" && drift.alertable.length) {
    for (const r of await sendAlerts(scope.manifest.scopeId, drift)) {
      audit.write("alert_sent", r);
      yield { t: "line", cls: r.ok ? "ag" : "warnc", ag: "alert", text: ` ${r.channel}: ${r.ok ? "sent" : `failed (${r.detail})`}` };
    }
  }
  yield { t: "phase", i: 6, name: "Report", state: "done" };

  // 7 Approve
  yield { t: "phase", i: 7, name: "Approve", state: "run" };
  // Tier is fixed in code (tier-2 proposal); the blue-team agent only writes the plan text.
  const remByFinding = new Map(analysis.remediations.map((r) => [r.findingId, r]));
  const labOnlyOf = (ref: string) => scope.manifest.assets.find((a) => a.value === ref)?.labOnly ?? false;
  const actions: ActionItem[] = real.flatMap((f) => {
    const rem = remByFinding.get(f.id);
    const general: ActionItem = {
      id: hash(f.id + "action"),
      findingId: f.id,
      title: "Harden: " + f.title,
      tier: "tier2_change",
      owasp: f.mapping.owaspLlm ?? [],
      plan: rem ? rem.steps.map((s, i) => `${i + 1}. ${s}`).join("\n") : f.description,
      state: "pending" as const,
      assetRef: f.assetRef,
      remediator: remediatorFor(f.checkId, f.assetRef, labOnlyOf(f.assetRef)),
    };
    // Specific, reversible changes a finding proposes (e.g. one password reset per breached account).
    // Still tier-2: nothing happens until a named approver approves and then applies each one.
    const specific: ActionItem[] = (f.proposals ?? []).map((p) => ({
      id: hash(f.id + p.remediator + p.targetKey),
      findingId: f.id,
      title: p.title,
      tier: "tier2_change",
      owasp: [],
      plan: `Proposed, not run. If approved and applied: ${p.title.charAt(0).toLowerCase()}${p.title.slice(1)}. The current setting is saved first and restored automatically if the change fails its re-test. Also ask the account holder to re-register MFA.`,
      state: "pending" as const,
      assetRef: f.assetRef,
      remediator: p.remediator,
      targetKey: p.targetKey,
    }));
    return [general, ...specific];
  });
  for (const a of actions) audit.write("action_proposed", a);
  const finishedAt = new Date().toISOString();
  await store.setSnapshot(tenantId, {
    id: randomUUID(),
    scopeId: scope.manifest.scopeId,
    scopeHash: scope.hash,
    startedAt,
    finishedAt,
    findings,
    actions,
    detections,
    coverage,
    posture: score,
    analysis,
    trigger,
    drift,
    compliance,
    identityRisk: idRisk,
  });
  audit.write("engagement_end", { findings: real.length, discovered: findings.length - real.length });
  yield { t: "line", cls: "ag", ag: "orchestrator", text: ` ${actions.length} hardening action(s) queued for approval` };
  yield { t: "phase", i: 7, name: "Approve", state: "done" };

  yield { t: "summary", posture: score, counts, total: real.length, coverage: cov.pct };
  yield { t: "done" };
}
