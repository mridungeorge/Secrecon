import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import type { Finding } from "../types";
import { activeFinding } from "./findings";
import { evaluateActiveGate } from "./gate";
import { ScopedHttp } from "./http";
import { ActiveStopError, BudgetExceededError, RedirectBlockedError, ScopeViolationError, budgetForRun } from "./budget";
import { maskIdentity } from "./redact";
import type { ActiveGateResult, ActiveRunContext } from "./types";

/**
 * Auth-bypass and IDOR checks using exactly the identities and seeded resources
 * the operator declared. It never enumerates, fuzzes IDs, or reads unrelated
 * users' data:
 *   - two identities are required; both credentials come from env vars;
 *   - each resource is fetched once per identity (plus anonymous when the
 *     manifest states an expectation for it);
 *   - expected permission is compared with observed (HTTP 200 + seed marker);
 *   - evidence records expected/observed/status/marker only, never a response
 *     body, token or cookie.
 * Loopback lab fixtures only, behind the active gate.
 */

type ActiveAsset = Extract<Asset, { kind: "surface" }>;
type ActiveConfig = NonNullable<ActiveAsset["active"]>;
type Identity = ActiveConfig["identities"][number];
type Resource = ActiveConfig["resources"][number];

const ANON: Identity = { id: "anonymous", role: "anonymous", credentialEnv: "", header: "" };

function display(id: string): string {
  return id.includes("@") ? maskIdentity(id) : id;
}

export async function authzFindings(
  asset: Asset,
  scope: LoadedScope,
  ctx: AssessCtx,
  run: ActiveRunContext,
): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const cfg = asset.active;
  if (!cfg || !cfg.resources.length) return [];
  if (cfg.identities.length < 2) {
    ctx.note("active authz checks skipped: two explicitly declared test identities are required");
    return [];
  }

  // Every declared identity must have its credential present. Missing means the
  // comparison is incomplete; refuse rather than guess or fall back.
  const credentials = new Map<string, string>();
  for (const identity of cfg.identities) {
    const value = ctx.env[identity.credentialEnv];
    if (!value?.trim()) {
      ctx.note(`active authz checks skipped: ${identity.credentialEnv} is not set (${identity.id})`);
      return [];
    }
    credentials.set(identity.id, value.trim());
  }

  const idorGate = evaluateActiveGate(asset, scope, "authz.idor.cross_identity", run.grant);
  const bypassGate = evaluateActiveGate(asset, scope, "authz.auth_bypass.identity", run.grant);
  if (!idorGate.allowed && !bypassGate.allowed) {
    ctx.note(`active authz checks skipped: ${idorGate.reason}`);
    return [];
  }
  const first = idorGate.allowed ? idorGate : bypassGate;
  if (!first.allowed) return []; // both gates denied above; narrows the union
  const budget = budgetForRun(first.gate.budget, run);
  const clientFor = (gate: Extract<ActiveGateResult, { allowed: true }>) =>
    new ScopedHttp({ asset, scope, ctx, gate: gate.gate, budget, run });

  const identities: Identity[] = [...cfg.identities];
  if (cfg.resources.some((r) => r.expected.anonymous)) identities.push(ANON);

  const findings: Finding[] = [];
  try {
    for (const resource of cfg.resources) {
      for (const identity of identities) {
        const expected = resource.expected[identity.id];
        if (!expected) continue; // no declared expectation: do not touch it
        // Never use permission for one check to authorize a different check.
        const gate = resource.kind === "admin" || identity.role === "anonymous"
          ? bypassGate
          : idorGate;
        if (!gate.allowed) continue;

        const headers: Record<string, string> = {};
        const credential = credentials.get(identity.id);
        if (credential && identity.header) headers[identity.header] = credential;
        const client = clientFor(gate);
        const res = await client.request(resource.path, { method: "GET", headers });
        const markerMatched = res.body.includes(resource.seedMarker);
        const observed = res.status === 200 && markerMatched ? "allow" : "deny";
        if (observed === expected) continue;
        if (expected === "allow") {
          // A missing positive control is inconclusive, not an access bypass.
          ctx.note(`active authz positive control failed: ${resource.id} for ${display(identity.id)}; HTTP ${res.status}`);
          run.audit("active_authz_inconclusive", {
            runId: run.runId, resource: resource.id, identity: display(identity.id), status: res.status,
          });
          continue;
        }

        const checkId = gate.gate.checkId as "authz.idor.cross_identity" | "authz.auth_bypass.identity";
        const isIdor = checkId === "authz.idor.cross_identity";
        const who = `${display(identity.id)} (role ${identity.role})`;
        findings.push(
          activeFinding({
            gate: gate.gate,
            ctx: run,
            checkId,
            target: `${client.baseUrl}${resource.path}`,
            title: isIdor
              ? `IDOR: ${who} can read resource ${resource.id}`
              : `Authorization bypass: ${who} reached ${resource.kind} resource ${resource.id}`,
            description: isIdor
              ? `The manifest expected ${who} to be denied resource ${resource.id}, owned by ${display(resource.owner)}, but the request returned the seeded marker. The second declared identity read another identity's resource.`
              : `The manifest expected ${who} to be denied ${resource.kind} resource ${resource.id}, but the request returned the seeded marker. The required role was not enforced.`,
            evidence: [
              `resource ${resource.id} (${resource.kind}); expected ${expected}, observed ${observed}`,
              `identity ${who}; HTTP ${res.status}; seed marker ${markerMatched ? "matched" : "absent"}`,
              "no unrelated resource was requested; only the declared seeded resource id was used",
              "response body, credentials and cookies are not stored",
            ],
            impact: isIdor
              ? "One user can read data belonging to another. In the fixture this is a seeded marker; in a real app it would be another customer's record."
              : "A non-privileged or unauthenticated caller can reach a privileged function, so administrative actions are not protected by authorization.",
            remediation: isIdor
              ? "Enforce object-level authorization on every request (check the authenticated subject against the record owner), use unguessable identifiers, and test with two real roles in CI."
              : "Require server-side role/permission checks on every privileged route, deny by default, and add tests for anonymous and low-privilege callers.",
            confidence: "high",
            metrics: { expectedDeny: expected === "deny" ? 1 : 0 },
          }),
        );
      }
    }
  } catch (e) {
    if (e instanceof ActiveStopError || e instanceof BudgetExceededError) {
      ctx.note(`active authz checks stopped: ${e.message}`);
    } else if (e instanceof RedirectBlockedError || e instanceof ScopeViolationError) {
      ctx.note(`active authz check refused: ${e.message}`);
    } else {
      ctx.note(`active authz check failed: ${(e as Error).message}`);
    }
  }
  return findings;
}
