import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { defaultCtx, type AssessCtx } from "../assessors/context";
import type { Finding } from "../types";
import { ActiveStopError, BudgetExceededError } from "./budget";
import { webInjectionFindings } from "./webInjection";
import { authzFindings } from "./authz";
import { cveValidationFindings } from "./cve";
import { credentialFindings } from "./credentials";
import { pocFindings } from "./poc";
import { shannonMockFindings } from "../integrations/shannon";
import { ACTIVE_ENGINE_VERSION } from "./types";

/**
 * The active-testing assessor. It does nothing unless the scope explicitly
 * enables active testing AND the current run carries a matching per-run grant.
 *
 * The modules are deliberately separate so each can be disabled by check
 * allowlist, and so a stop/budget failure in one ends the whole active phase.
 * Everything they send goes through ScopedHttp and RunBudget.
 */
export async function activeAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const policy = scope.manifest.policy.activeTesting;
  if (!policy?.enabled) return [];
  if (!ctx.active) {
    ctx.note("active testing is enabled in the scope but no per-run confirmation was supplied; skipped");
    return [];
  }
  scope.assertInScope(asset.value);

  const run = ctx.active;
  run.audit("active_gate", {
    runId: run.runId,
    engineVersion: ACTIVE_ENGINE_VERSION,
    scopeId: scope.manifest.scopeId,
    authorizationId: policy.authorization?.id,
    operator: run.grant.operator,
    checks: policy.checks,
    asset: asset.value,
    labOnly: asset.labOnly,
    allowCredentialAttempts: policy.allowCredentialAttempts,
    allowStateChanging: policy.allowStateChanging,
    liveCredentialAttempts: policy.liveCredentialAttempts,
  });

  const findings: Finding[] = [];
  const modules = [
    webInjectionFindings,
    authzFindings,
    cveValidationFindings,
    credentialFindings,
    pocFindings,
    shannonMockFindings,
  ];
  for (const mod of modules) {
    try {
      findings.push(...(await mod(asset, scope, ctx, run)));
    } catch (e) {
      if (e instanceof ActiveStopError || e instanceof BudgetExceededError) {
        ctx.note(`active testing ended: ${e.message}`);
        run.audit("active_stop", { runId: run.runId, reason: e.message });
        break;
      }
      ctx.note(`active module failed: ${(e as Error).message}`);
    }
  }
  return findings;
}
