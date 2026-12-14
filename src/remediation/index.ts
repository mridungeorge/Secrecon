import { accountKey } from "../assessors/credExposure";
import type { ScopeManifest } from "../authorization/scope.schema";

/**
 * Remediation loop: apply an APPROVED tier-2 change, prove it, or undo it.
 *
 * This is the only code in SecRecon that changes anything, so every rule is
 * enforced here, in code, on every call:
 *   1. never unattended: a scheduled / background caller is refused;
 *   2. the action must already be approved, by an approver named in the scope;
 *   3. one remediation at a time per tenant;
 *   4. the inverse (how to undo) is captured and STORED before anything changes;
 *   5. after applying, the original check is re-run; if it is not resolved, or
 *      anything throws, the stored inverse is applied automatically;
 *   6. staging first: a change to a non-labOnly asset is offered only after the
 *      same remediator has completed a full apply + rollback rehearsal on a
 *      labOnly asset for this tenant;
  *   6b. a real (non-labOnly) apply is refused unless SECRECON_REMEDIATION_APPLY=1
 *       is set on the server (a kill switch that needs host access, not just a
 *       console session);
 *   7. write credentials are separate from the read credentials the assessors
 *      use, and a remediator refuses to run if they are the same.
 * There is no remediator for anything outside the operator's own estate.
 */
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
export interface RemediationCtx { env: Record<string, string | undefined>; fetchImpl: Fetch }
export interface Target { assetRef: string; labOnly: boolean; targetKey?: string }
export type Inverse = Record<string, unknown>;

export interface Remediator {
  id: string;
  title: string;
  /** Throw with a clear reason if this target can't be handled (wrong asset, missing write credentials). */
  preflight(t: Target, c: RemediationCtx): Promise<void>;
  /** Read the current state and return exactly what `rollback` needs. Must not change anything. */
  snapshot(t: Target, c: RemediationCtx): Promise<Inverse>;
  apply(t: Target, c: RemediationCtx): Promise<void>;
  rollback(t: Target, inverse: Inverse, c: RemediationCtx): Promise<void>;
  /** Re-run the check. True = the weakness is gone. */
  retest(t: Target, c: RemediationCtx): Promise<boolean>;
}

export type RemediationState = "applied" | "rehearsed" | "rolled_back" | "rollback_failed" | "refused";
export interface RemediationRecord {
  id: string;
  actionId: string;
  remediator: string;
  assetRef: string;
  labOnly: boolean;
  mode: "apply" | "rehearse";
  state: RemediationState;
  inverse: Inverse | null;
  approver: string;
  detail: string;
  at: string;
}

export interface RemediationStore {
  saveRemediation(tenantId: string, rec: RemediationRecord): Promise<void>;
  listRemediations(tenantId: string): Promise<RemediationRecord[]>;
}

export class RemediationRefused extends Error {}
const busy = new Set<string>();

export interface ExecuteInput {
  tenantId: string;
  action: { id: string; state: string; remediator?: string; targetKey?: string; assetRef?: string };
  scope: ScopeManifest;
  approver: string | null;
  mode: "apply" | "rehearse";
  /** True for any scheduled / background caller. Always refused. */
  unattended: boolean;
  store: RemediationStore;
  audit: (data: Record<string, unknown>) => void;
  registry?: Record<string, Remediator>;
  ctx?: RemediationCtx;
  newId?: () => string;
}

export async function executeRemediation(i: ExecuteInput): Promise<RemediationRecord> {
  const registry = i.registry ?? REMEDIATORS;
  const ctx = i.ctx ?? { env: process.env, fetchImpl: (u, init) => fetch(u, init) };
  const refuse = (why: string): never => {
    i.audit({ step: "refused", actionId: i.action.id, reason: why });
    throw new RemediationRefused(why);
  };

  if (i.unattended) refuse("changes are never applied by a scheduled or unattended run");
  if (i.action.state !== "approved") refuse("the action has not been approved");
  const approvers = i.scope.policy.approvers.map((a) => a.toLowerCase());
  if (!i.approver || !approvers.includes(i.approver.toLowerCase())) refuse("you are not an approver for this scope");
  const rem = i.action.remediator ? registry[i.action.remediator] : undefined;
  if (!rem) refuse("this action has no automated remediation; apply it by hand and re-run the engagement");
  const asset = i.scope.assets.find((a) => a.value === i.action.assetRef);
  if (!asset) refuse("the action's asset is not in the scope manifest");
  const target: Target = { assetRef: asset!.value, labOnly: asset!.labOnly, targetKey: i.action.targetKey };

  if (i.mode === "rehearse" && !target.labOnly) refuse("a rehearsal (apply then roll back) only runs on a labOnly asset");
  if (i.mode === "apply" && !target.labOnly) {
    // Kill switch: writing to a real (non-labOnly) asset is OFF unless an operator has
    // explicitly enabled it on the server. A compromised console or API caller alone
    // cannot turn it on; it takes shell access to the box.
    const env = (i.ctx ?? { env: process.env }).env;
    if (env.SECRECON_REMEDIATION_APPLY !== "1") refuse("applying changes to a non-labOnly asset is disabled on this server (set SECRECON_REMEDIATION_APPLY=1 to enable); rehearse on a labOnly asset instead");
    const rehearsed = (await i.store.listRemediations(i.tenantId)).some((r) => r.remediator === rem!.id && r.labOnly && r.state === "rehearsed");
    if (!rehearsed) refuse(`staging first: rehearse "${rem!.title}" on a labOnly asset (apply + rollback) before it can be applied here`);
  }
  if (busy.has(i.tenantId)) refuse("another remediation is in progress; one at a time");

  busy.add(i.tenantId);
  const rec: RemediationRecord = {
    id: (i.newId ?? (() => crypto.randomUUID()))(), actionId: i.action.id, remediator: rem!.id, assetRef: target.assetRef, labOnly: target.labOnly,
    mode: i.mode, state: "refused", inverse: null, approver: i.approver!, detail: "", at: new Date().toISOString(),
  };
  const finish = async (state: RemediationState, detail: string) => {
    rec.state = state;
    rec.detail = detail;
    await i.store.saveRemediation(i.tenantId, rec);
    i.audit({ step: state, remediationId: rec.id, actionId: rec.actionId, remediator: rec.remediator, assetRef: rec.assetRef, approver: rec.approver, detail });
    return rec;
  };
  const undo = async (why: string) => {
    try {
      await rem!.rollback(target, rec.inverse!, ctx);
      return await finish("rolled_back", `${why}; the previous state was restored`);
    } catch (e) {
      return await finish("rollback_failed", `${why}; ROLLBACK FAILED (${(e as Error).message}). Restore manually using the stored inverse.`);
    }
  };

  try {
    try {
      await rem!.preflight(target, ctx);
    } catch (e) {
      i.audit({ step: "refused", actionId: i.action.id, reason: (e as Error).message });
      throw new RemediationRefused((e as Error).message);
    }
    // The inverse is captured and stored BEFORE any change.
    rec.inverse = await rem!.snapshot(target, ctx);
    await i.store.saveRemediation(i.tenantId, { ...rec, detail: "inverse stored; about to apply" });
    i.audit({ step: "inverse_stored", remediationId: rec.id, actionId: rec.actionId, remediator: rec.remediator, assetRef: rec.assetRef, approver: rec.approver });

    try {
      await rem!.apply(target, ctx);
    } catch (e) {
      return await undo(`apply failed (${(e as Error).message})`);
    }
    let resolved = false;
    try {
      resolved = await rem!.retest(target, ctx);
    } catch (e) {
      return await undo(`re-test could not run (${(e as Error).message})`);
    }
    if (!resolved) return await undo("re-test still shows the weakness");
    if (i.mode === "apply") return await finish("applied", "applied and re-tested: resolved");

    // Rehearsal: prove the rollback works too, and that it really restores the earlier state.
    try {
      await rem!.rollback(target, rec.inverse, ctx);
    } catch (e) {
      return await finish("rollback_failed", `rehearsal rollback failed (${(e as Error).message})`);
    }
    const restored = !(await rem!.retest(target, ctx));
    return restored
      ? await finish("rehearsed", "apply, re-test and rollback all succeeded on the labOnly asset")
      : await finish("rollback_failed", "rehearsal rollback ran but the previous state was not restored");
  } finally {
    busy.delete(i.tenantId);
  }
}

// ----------------------------------------------------------------- remediators

/** Staging remediator for the bundled web fixture: turn on its security headers. Loopback only. */
const fixtureHeaders: Remediator = {
  id: "fixture.web.harden_headers",
  title: "Enable security headers on the web fixture",
  async preflight(t, c) {
    const u = new URL(t.assetRef);
    if (!t.labOnly || !["localhost", "127.0.0.1"].includes(u.hostname)) throw new Error("this remediator only works on the bundled loopback fixture");
    const res = await c.fetchImpl(`${u.origin}/__fixture/config`, { signal: AbortSignal.timeout(5000) });
    if (res.headers.get("x-secrecon-fixture") !== "web") throw new Error("the target is not the SecRecon web fixture");
  },
  async snapshot(t, c) {
    const res = await c.fetchImpl(`${new URL(t.assetRef).origin}/__fixture/config`, { signal: AbortSignal.timeout(5000) });
    return { hardened: ((await res.json()) as { hardened: boolean }).hardened };
  },
  async apply(t, c) { await putFixture(t, true, c); },
  async rollback(t, inverse, c) { await putFixture(t, inverse.hardened === true, c); },
  async retest(t, c) {
    const res = await c.fetchImpl(t.assetRef, { signal: AbortSignal.timeout(5000) });
    return Boolean(res.headers.get("content-security-policy") && res.headers.get("x-content-type-options"));
  },
};
async function putFixture(t: Target, hardened: boolean, c: RemediationCtx): Promise<void> {
  const res = await c.fetchImpl(`${new URL(t.assetRef).origin}/__fixture/config`, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ hardened }), signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`fixture returned HTTP ${res.status}`);
}

/**
 * Entra ID: require a password change at next sign-in for ONE breached account
 * on the attested domain. Reversible (the flag is restored on rollback).
 * Uses its own write app registration (AZURE_WRITE_CLIENT_ID / _SECRET, needs
 * User.ReadWrite.All), never the read-only assessment credentials.
 */
const GRAPH = "https://graph.microsoft.com/v1.0";
async function graphWrite(c: RemediationCtx): Promise<(path: string, init?: RequestInit) => Promise<Response>> {
  const { AZURE_TENANT_ID: tenant, AZURE_WRITE_CLIENT_ID: id, AZURE_WRITE_CLIENT_SECRET: secret, AZURE_CLIENT_ID: readId } = c.env;
  if (!tenant || !id || !secret || !/^[\w.-]+$/.test(tenant)) throw new Error("write credentials are not configured (AZURE_WRITE_CLIENT_ID / AZURE_WRITE_CLIENT_SECRET)");
  if (id === readId) throw new Error("the write credentials must be a different app registration from the read-only assessment credentials");
  const res = await c.fetchImpl(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "client_credentials", client_id: id, client_secret: secret, scope: "https://graph.microsoft.com/.default" }).toString(),
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`token request for the write credentials failed (HTTP ${res.status})`);
  const token = ((await res.json()) as { access_token: string }).access_token;
  return (path, init = {}) => c.fetchImpl(`${GRAPH}${path}`, { ...init, headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...(init.headers as Record<string, string> | undefined) }, signal: AbortSignal.timeout(30_000) });
}
/** Find the one account the approved action refers to, by keyed hash. It must be on the attested domain. */
async function findAccount(t: Target, c: RemediationCtx): Promise<{ id: string; force: boolean; call: Awaited<ReturnType<typeof graphWrite>> }> {
  if (!t.targetKey) throw new Error("the action does not identify an account");
  const call = await graphWrite(c);
  const domain = t.assetRef.toLowerCase();
  let url: string | undefined = `/users?$select=id,userPrincipalName,mail,passwordProfile&$top=999`;
  for (let page = 0; url && page < 50; page++) {
    const res = await call(url);
    if (!res.ok) throw new Error(`could not list users (HTTP ${res.status})`);
    const body = (await res.json()) as { value: { id: string; userPrincipalName?: string; mail?: string; passwordProfile?: { forceChangePasswordNextSignIn?: boolean } }[]; "@odata.nextLink"?: string };
    for (const u of body.value) {
      const names = [u.userPrincipalName, u.mail].filter((n): n is string => !!n && n.toLowerCase().endsWith(`@${domain}`));
      if (names.some((n) => accountKey(n, c.env) === t.targetKey)) return { id: u.id, force: u.passwordProfile?.forceChangePasswordNextSignIn === true, call };
    }
    const next: string | undefined = body["@odata.nextLink"];
    url = next?.startsWith(GRAPH) ? next.slice(GRAPH.length) : undefined;
  }
  throw new Error("the account is no longer present on the attested domain");
}
async function setForce(t: Target, c: RemediationCtx, value: boolean): Promise<void> {
  const acct = await findAccount(t, c);
  const res = await acct.call(`/users/${encodeURIComponent(acct.id)}`, { method: "PATCH", body: JSON.stringify({ passwordProfile: { forceChangePasswordNextSignIn: value } }) });
  if (!res.ok) throw new Error(`Graph refused the change (HTTP ${res.status})`);
}
const entraForceReset: Remediator = {
  id: "entra.force_password_reset",
  title: "Require a password change at next sign-in (Entra ID)",
  async preflight(t, c) { await findAccount(t, c); },
  async snapshot(t, c) { return { forceChangePasswordNextSignIn: (await findAccount(t, c)).force }; },
  async apply(t, c) { await setForce(t, c, true); },
  async rollback(t, inverse, c) { await setForce(t, c, inverse.forceChangePasswordNextSignIn === true); },
  async retest(t, c) { return (await findAccount(t, c)).force; },
};

export const REMEDIATORS: Record<string, Remediator> = { [fixtureHeaders.id]: fixtureHeaders, [entraForceReset.id]: entraForceReset };

/** Which remediator (if any) can act on a finding, beyond the proposals the finding itself carries. */
export function remediatorFor(checkId: string, assetRef: string, labOnly: boolean): string | undefined {
  if (checkId === "web.security_headers.missing" && labOnly && /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?/.test(assetRef)) return fixtureHeaders.id;
  return undefined;
}
