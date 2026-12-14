import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import type { Finding } from "../types";
import { activeFinding } from "./findings";
import { evaluateActiveGate } from "./gate";
import { ScopedHttp } from "./http";
import { ActiveStopError, BudgetExceededError, RedirectBlockedError, ScopeViolationError, budgetForRun } from "./budget";
import type { ActiveGateResult, ActiveRunContext } from "./types";

/**
 * State-changing PoC validation, explicitly opt-in and lab-only.
 *
 * Safety rules:
 *   - policy.activeTesting.allowStateChanging must be true;
 *   - every PoC touches a disposable resource whose id starts with a
 *     `sec-recon-lab-` prefix (enforced by the schema and re-checked here);
 *   - the change is previewed first (dry-run), then applied, verified, and
 *     always cleaned up in a finally block; a rollback adapter is tried if the
 *     cleanup does not remove the resource;
 *   - traffic is transparently labelled `X-SecRecon-Validation: <runId>` (and a
 *     SecRecon user agent) so detection tooling can validate its rules. There is
 *     no stealth, evasion, persistence or destructive action;
 *   - if cleanup cannot be verified, that is reported as a high-severity
 *     finding rather than hidden.
 */

type ActiveAsset = Extract<Asset, { kind: "surface" }>;
type Poc = NonNullable<ActiveAsset["active"]>["pocs"][number];

function parseJson(body: string): Record<string, unknown> | null {
  try {
    const v = JSON.parse(body);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function stateValue(body: string): string | null {
  const j = parseJson(body);
  if (!j) return null;
  if (typeof j.value === "string") return j.value;
  if (j.value === null || j.value === undefined) return null;
  return JSON.stringify(j.value);
}

function withParams(path: string, params: Record<string, string>): string {
  const u = new URL(path, "http://active.invalid");
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  return `${u.pathname}${u.search}`;
}

export async function pocFindings(
  asset: Asset,
  scope: LoadedScope,
  ctx: AssessCtx,
  run: ActiveRunContext,
): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const pocs = asset.active?.pocs ?? [];
  if (!pocs.length) return [];

  const validatedGate = evaluateActiveGate(asset, scope, "poc.state_change.validated", run.grant);
  const cleanupGate = evaluateActiveGate(asset, scope, "poc.cleanup.failed", run.grant);
  if (!validatedGate.allowed && !cleanupGate.allowed) {
    ctx.note(`active state-changing PoCs skipped: ${validatedGate.reason}`);
    return [];
  }
  const first = validatedGate.allowed ? validatedGate : cleanupGate;
  if (!first.allowed) return []; // both gates denied above; narrows the union
  const budget = budgetForRun(first.gate.budget, run);
  const clientFor = (gate: Extract<ActiveGateResult, { allowed: true }>) =>
    new ScopedHttp({ asset, scope, ctx, gate: gate.gate, budget, run });

  const findings: Finding[] = [];
  let index = 0;
  try {
    for (const poc of pocs) {
      index++;
      if (!poc.resourcePrefix.startsWith("sec-recon-lab-")) {
        ctx.note(`state-changing PoC ${poc.id} refused: the resource prefix is not a disposable SecRecon lab prefix`);
        continue;
      }
      const resource = `${poc.resourcePrefix}${run.runId.replace(/-/g, "").slice(0, 8)}-${index}`;
      const value = `validated-${run.runId.replace(/-/g, "").slice(0, 8)}`;
      const pocGate = validatedGate.allowed ? validatedGate : cleanupGate;
      if (!pocGate.allowed) continue;
      const client = clientFor(pocGate);
      let previewLine = "";
      let applyLine = "";
      let stateLine = "";
      let applied = false;
      let cleanupOk = false;

      const verifyState = async (): Promise<string | null> => {
        const st = await client.request(withParams(poc.statePath, { resource }), { method: "GET" });
        return stateValue(st.body);
      };

      try {
        // 1) Preview. Dry-run only; the fixture returns the planned change.
        const previewRes = await client.request(withParams(poc.previewPath, { resource, value }), { method: "GET" });
        const preview = parseJson(previewRes.body);
        if (previewRes.status !== 200 || !preview) {
          ctx.note(`state-changing PoC ${poc.id} skipped: preview was not available (HTTP ${previewRes.status})`);
          continue;
        }
        const planned = typeof preview.preview === "string" ? preview.preview : typeof preview.wouldSet === "string" ? preview.wouldSet : "planned change accepted";
        previewLine = `preview: ${planned.slice(0, 120)} (disposable resource ${resource})`;
        run.audit("active_poc", { runId: run.runId, poc: poc.id, step: "preview", resource });

        // 2) Apply the previewed change to the disposable resource only.
        const applyRes = await client.request(poc.applyPath, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ resource, value }),
        });
        const applyBody = parseJson(applyRes.body);
        applied = applyRes.status === 200 && (applyRes.body.includes(poc.expectedMarker) || applyBody?.applied === true);
        if (!applied) {
          ctx.note(`state-changing PoC ${poc.id}: apply did not return the expected fixture marker (HTTP ${applyRes.status})`);
          continue;
        }
        applyLine = `apply: HTTP ${applyRes.status}, fixture marker matched; only ${resource} was changed`;
        run.audit("active_poc", { runId: run.runId, poc: poc.id, step: "apply", resource });

        // 3) Verify the state change, then clean up in finally.
        const current = await verifyState();
        stateLine = `state: ${current === value ? "the disposable resource reflects the previewed value" : "the fixture did not report the new value"}`;
        if (current !== value) {
          ctx.note(`state-changing PoC ${poc.id}: state verification did not match`);
          continue;
        }
      } catch (e) {
        if (e instanceof ActiveStopError || e instanceof BudgetExceededError) throw e;
        if (e instanceof RedirectBlockedError || e instanceof ScopeViolationError) {
          ctx.note(`state-changing PoC refused: ${e.message}`);
          continue;
        }
        ctx.note(`state-changing PoC ${poc.id} failed: ${(e as Error).message}`);
        continue;
      } finally {
        // 4) Always attempt cleanup and verify it, even after a failure above.
        try {
          await client.request(poc.cleanupPath, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ resource }),
          });
          let remaining = await verifyState();
          if (remaining !== null && poc.rollbackPath) {
            run.audit("active_poc", { runId: run.runId, poc: poc.id, step: "rollback", resource });
            await client.request(poc.rollbackPath, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ resource }),
            });
            remaining = await verifyState();
          }
          cleanupOk = remaining === null;
          run.audit("active_cleanup", { runId: run.runId, poc: poc.id, resource, cleaned: cleanupOk });
        } catch (e) {
          cleanupOk = false;
          run.audit("active_cleanup", {
            runId: run.runId,
            poc: poc.id,
            resource,
            cleaned: false,
            error: (e as Error).message,
          });
        }
        if (!cleanupOk && cleanupGate.allowed) {
          findings.push(
            activeFinding({
              gate: cleanupGate.gate,
              ctx: run,
              checkId: "poc.cleanup.failed",
              target: `${client.baseUrl}${poc.cleanupPath}`,
              title: `State-changing PoC cleanup could not be verified (${poc.id})`,
              description:
                "The disposable lab resource created by the PoC could not be verified as removed after cleanup (and rollback, where configured). This is an operational safety failure: stop and clean the lab fixture before continuing.",
              evidence: [
                `resource ${resource} was still present after cleanup`,
                `cleanup path: ${poc.cleanupPath}${poc.rollbackPath ? "; rollback path attempted" : ""}`,
                "no real target was involved; this is a loopback fixture",
              ],
              impact: "Left-over lab state can distort subsequent tests and, in a real system, would mean a change outlived its authorisation.",
              remediation: "Fix or restore the fixture, verify the resource is gone, and do not run further state-changing tests until cleanup succeeds.",
              confidence: "high",
              severity: "high",
            }),
          );
        }
      }

      if (applied && cleanupOk && validatedGate.allowed) {
        findings.push(
          activeFinding({
            gate: validatedGate.gate,
            ctx: run,
            checkId: "poc.state_change.validated",
            target: `${client.baseUrl}${poc.applyPath}`,
            title: `${poc.title} (validated on a disposable lab resource)`,
            description:
              "A previewed state change was applied to a disposable fixture resource, verified, and cleaned up. The traffic was labelled for detection validation; no stealth or evasion was used and no real service was touched.",
            evidence: [
              previewLine,
              applyLine,
              stateLine,
              `cleanup: verified; ${resource} is absent`,
              `traffic label: X-SecRecon-Validation=${run.runId}`,
            ],
            impact:
              "The state change was possible with a single request against the lab fixture. On a real app, state-changing routes need CSRF protection, object-level authorization and an audit trail.",
            remediation:
              "Require an anti-CSRF token and re-authentication for sensitive changes, enforce authorization on the target object, log the change, and make it reversible.",
            confidence: "high",
            severity: "low",
          }),
        );
      }
    }
  } catch (e) {
    if (e instanceof ActiveStopError || e instanceof BudgetExceededError) {
      ctx.note(`active state-changing PoCs stopped: ${e.message}`);
    } else {
      ctx.note(`active state-changing PoC failed: ${(e as Error).message}`);
    }
  }
  return findings;
}
