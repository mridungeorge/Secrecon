import { loadScope } from "../authorization/loadScope";
import { loadFrameworks, validateMapping } from "../frameworks";
import { AuditLog } from "../audit/auditLog";
import { DEFAULT_ASSESSORS, type Assessor } from "./assessors";
import { runAgents, type EngagementAnalysis } from "../agents";
import { assertAssetsVerified } from "../authorization/ownership";
import { defaultCtx } from "../assessors/context";
import { resolveInference } from "../agents/inference";
import { enrichFindings } from "../intel/enrich";
import { buildE8Report, ismFor, loadIsmCatalogue } from "../compliance/essential8";
import { EmergencyStop } from "../active/budget";
import type { ActiveGrant, ActiveRunContext } from "../active/types";
import type { Remediation } from "../agents/schemas";
import {
  ActionTier,
  type ApprovalDecision,
  type EngagementReport,
  type Finding,
  type ProposedAction,
  type RequestApproval,
} from "../types";

export interface OrchestratorOptions {
  scopePath: string;
  requestApproval: RequestApproval; // host supplies the human-in-the-loop gate
  assessors?: Assessor[];
  auditPath?: string;
  onAgentEvent?: (e: { agent: string; text: string }) => void;
  /** Tenant the DNS ownership challenge is bound to. */
  tenantId?: string;
  onNote?: (note: string) => void;
  /** Assess and report only: propose actions but ask for no approvals (CI gates, reports). */
  assessOnly?: boolean;
  /**
   * Explicit per-run confirmation for active testing. Required when the scope
   * enables policy.activeTesting; absent means active checks skip.
   */
  activeGrant?: ActiveGrant;
}

import { createHash, randomUUID } from "node:crypto";
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

/**
 * The principal orchestrator. Pipeline:
 *   load scope  ->  assess (read-only, in-scope only)  ->  correlate + map
 *   ->  propose actions (tiered)  ->  human gate for anything non-automatic
 *   ->  report.  Everything is written to an append-only audit log.
 *
 * It never applies a change itself and never emits a FORBIDDEN action.
 */
export async function runEngagement(
  opts: OrchestratorOptions,
): Promise<EngagementReport> {
  const scope = loadScope(opts.scopePath);
  // Ownership gate: no assessor runs until every surface/AI asset is verified.
  await assertAssetsVerified(opts.tenantId ?? "cli", scope.manifest);
  const fw = await loadFrameworks();
  const audit = new AuditLog(
    opts.auditPath ?? `./audit/${scope.manifest.scopeId}.jsonl`,
    scope.manifest.scopeId,
    scope.hash,
  );
  const assessors = opts.assessors ?? DEFAULT_ASSESSORS;
  const startedAt = new Date().toISOString();
  audit.write("engagement_start", {
    assets: scope.manifest.assets.length,
    frameworkVersions: fw.versions,
  });

  // 1) ASSESS — read-only, strictly in-scope.
  const findings: Finding[] = [];
  const auditWrite = (event: string, data: unknown) =>
    audit.write(event as Parameters<AuditLog["write"]>[0], data);
  const activeTesting = scope.manifest.policy.activeTesting;
  let active: ActiveRunContext | undefined;
  if (activeTesting?.enabled) {
    if (opts.activeGrant) {
      const runId = randomUUID();
      const stop = new EmergencyStop({ runId });
      active = {
        grant: opts.activeGrant,
        runId,
        stop,
        audit: auditWrite,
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
      audit.write("active_gate", {
        enabled: true,
        reason: "no per-run confirmation was supplied; active checks will skip",
      });
      opts.onNote?.("active testing is enabled in the scope but no per-run confirmation was supplied; skipped");
    }
  }
  const ctx = defaultCtx({
    note: (n) => {
      audit.write("assessor_note", { note: n });
      opts.onNote?.(n);
    },
    tenantId: opts.tenantId ?? "cli",
    active,
  });
  const ismCat = loadIsmCatalogue();
  for (const asset of scope.manifest.assets) {
    for (const assess of assessors) {
      const out = await assess(asset, scope, ctx);
      for (const f of out) {
        const ism = [...new Set([...(f.mapping.ism ?? []), ...ismFor(f.checkId, ismCat)])];
        f.mapping = validateMapping({ ...f.mapping, ism: ism.length ? ism : undefined }, fw); // strip unverified IDs
        findings.push(f);
        audit.write(f.candidate ? "asset_discovered" : "finding", f);
      }
    }
  }

  // 2) ANALYSE — the AI agent team (advisory; see src/agents). Inference is routed by
  //    resolveInference (local-first); with no model routed the analysis is deterministic.
  const routed = resolveInference(scope.manifest.policy.inference, opts.tenantId ?? "cli");
  audit.write("inference_routed", { mode: scope.manifest.policy.inference, reason: routed.reason });
  opts.onNote?.(`inference: ${routed.reason}`);
  await enrichFindings(findings, { note: (n) => opts.onNote?.(n) }); // KEV / EPSS, then rank
  const real = findings.filter((f) => !f.candidate); // discovered assets are not analysed or hardened
  const analysis: EngagementAnalysis = await runAgents(real, fw, { cfg: routed.cfg, onEvent: opts.onAgentEvent });
  audit.write("agent_analysis", analysis);
  const remByFinding = new Map(analysis.remediations.map((r) => [r.findingId, r]));

  // 3) PROPOSE — turn findings into tiered actions. Hardening is a proposal.
  const proposedActions: ProposedAction[] = real.map((f) =>
    toProposedAction(f, remByFinding.get(f.id)),
  );
  for (const a of proposedActions) audit.write("action_proposed", a);

  // 4) GATE — tier-0 runs automatically; everything else needs a human;
  //    FORBIDDEN is rejected without ever being offered for approval.
  const decisions: ApprovalDecision[] = [];
  for (const action of proposedActions) {
    if (action.tier === ActionTier.FORBIDDEN) {
      audit.write("action_refused", { actionId: action.id, reason: "forbidden_tier" });
      continue;
    }
    if (action.tier === ActionTier.READ) continue; // no approval needed
    if (opts.assessOnly) continue; // proposals are reported; nobody is asked to approve

    // Tier-1 validation is refused unless policy allows it AND target is labOnly.
    if (action.tier === ActionTier.VALIDATE) {
      const allowed =
        scope.manifest.policy.allowValidation &&
        !!action.target &&
        scope.isLabOnly(action.target);
      if (!allowed) {
        audit.write("action_refused", {
          actionId: action.id,
          reason: "validation_not_permitted_or_target_not_labOnly",
        });
        continue;
      }
    }

    audit.write("approval_requested", { actionId: action.id, tier: action.tier });
    const decision = await opts.requestApproval(action);
    // Only a declared approver can approve.
    const validApprover = scope.manifest.policy.approvers.includes(decision.approver);
    const finalDecision: ApprovalDecision = {
      ...decision,
      approved: decision.approved && validApprover,
    };
    decisions.push(finalDecision);
    audit.write("approval_decided", finalDecision);
    // NOTE: actually applying an approved CHANGE is the host app's job,
    //       using its own least-privilege credentials. The orchestrator
    //       only records the authorised intent.
  }

  const finishedAt = new Date().toISOString();
  audit.write("engagement_end", { findings: findings.length });

  return {
    scopeId: scope.manifest.scopeId,
    startedAt,
    finishedAt,
    findings,
    proposedActions,
    decisions,
    frameworkVersions: fw.versions,
    analysis,
    compliance: buildE8Report(findings, scope.manifest, { catalogue: ismCat }),
  };
}

/**
 * Map a finding to a defensive action and assign its tier.
 * Default and only auto-generated change is a HARDENING proposal (tier-2).
 * Detection content (Sigma/KQL) is itself read-only output, so it ships
 * inside the report, not as a runnable action.
 */
function toProposedAction(f: Finding, rem: Remediation | undefined): ProposedAction {
  const base = {
    id: hash(f.id + "action"),
    findingId: f.id,
    d3fend: rem?.d3fend.length ? rem.d3fend : f.mapping.d3fend,
  };
  // A hardening change to the operator's own asset — proposed, never applied here.
  return {
    ...base,
    tier: ActionTier.CHANGE,
    summary: `Harden ${f.assetRef}: ${f.title}`,
    rationale:
      `Addresses finding ${f.checkId} ` +
      `(ATLAS ${f.mapping.atlas?.join(",") ?? "-"}, OWASP ${f.mapping.owaspLlm?.join(",") ?? "-"}).`,
    // Written by the blue-team agent (or the finding text offline). The tier
    // above is fixed in code; the agent only supplies the human-readable plan.
    plan: rem ? rem.steps.map((s, i) => `${i + 1}. ${s}`).join("\n") : f.description,
  };
}
