import type { ScopeManifest } from "../src/authorization/scope.schema";
import { isAuthEnabled } from "./auth/config";
import { resolveActor } from "./tenant";

/**
 * The acting person, if they are an approver named in the scope; otherwise null.
 * With sign-in off (single-user local dev) the operator acts as SECRECON_APPROVER,
 * or as the scope's first approver.
 */
export async function approverFor(scope: ScopeManifest | null): Promise<string | null> {
  const approvers = scope?.policy.approvers ?? [];
  const actor = (await resolveActor()) ?? (isAuthEnabled() ? null : (approvers[0] ?? null));
  return actor && approvers.map((a) => a.toLowerCase()).includes(actor.toLowerCase()) ? actor : null;
}
