import { isIP } from "node:net";
import type { Asset, ScopeManifest } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import {
  ACTIVE_CONFIRMATION_PREFIX,
  ACTIVE_GRANT_MAX_AGE_MS,
  ACTIVE_HARD_LIMITS,
  type ActiveBudgetLimits,
  type ActiveGate,
  type ActiveGateResult,
  type ActiveGrant,
} from "./types";

/**
 * The active-testing authorisation gate.
 *
 * ALL of these must hold, every time, before a single active request:
 *   1. policy.activeTesting.enabled is true;
 *   2. the scope records a separate, unexpired authorisation (id + signatory);
 *   3. the current run supplies a matching per-run grant (operator + phrase + time);
 *   4. the operator is a scope approver;
 *   5. the asset is labOnly and resolves to loopback only;
 *   6. the host is on the explicit allowlist and the check is allowed;
 *   7. credential checks have their own opt-in and live attempts stay disabled;
 *   8. state-changing checks have their own opt-in;
 *   9. the budget is clamped to hard ceilings.
 *
 * A missing grant is a normal, silent skip: active testing is off by default.
 */

export function confirmationPhrase(scopeId: string, authorizationId: string): string {
  return `${ACTIVE_CONFIRMATION_PREFIX} ${scopeId} ${authorizationId}`;
}

/** Build a grant for an API/CLI caller that has explicitly confirmed this run. */
export function grantForScope(
  manifest: ScopeManifest,
  operator: string,
  authorizationId: string,
  now = new Date(),
): ActiveGrant | null {
  const auth = manifest.policy.activeTesting?.authorization;
  if (!auth || auth.id !== authorizationId || !operator.trim()) return null;
  return {
    scopeId: manifest.scopeId,
    authorizationId: auth.id,
    operator: operator.trim(),
    confirmation: confirmationPhrase(manifest.scopeId, auth.id),
    confirmedAt: now.toISOString(),
  };
}

/** Build a grant only when the caller typed the exact confirmation phrase. */
export function grantFromPhrase(manifest: ScopeManifest, operator: string, phrase: string, now = new Date()): ActiveGrant | null {
  const auth = manifest.policy.activeTesting?.authorization;
  if (!auth || !operator.trim()) return null;
  if (phrase.trim() !== confirmationPhrase(manifest.scopeId, auth.id)) return null;
  return {
    scopeId: manifest.scopeId,
    authorizationId: auth.id,
    operator: operator.trim(),
    confirmation: phrase.trim(),
    confirmedAt: now.toISOString(),
  };
}

export function hostOf(value: string): string {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`).hostname.toLowerCase();
  } catch {
    return value.toLowerCase();
  }
}

/** Active testing is loopback-only. No public host, ever, even if "owned". */
export function isLoopbackHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || h === "::1") return true;
  return isIP(h) === 4 && /^127(\.\d{1,3}){3}$/.test(h);
}

export function checkAllowed(patterns: string[], checkId: string): boolean {
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p) continue;
    if (p === "*" || p === checkId) return true;
    if (p.endsWith(".*") && checkId.startsWith(p.slice(0, -1))) return true;
  }
  return false;
}

export function pathAllowed(prefixes: string[], path: string): boolean {
  if (prefixes.length === 0) return true;
  return prefixes.some((p) => {
    if (p === "/") return true;
    const base = p.endsWith("/") ? p.slice(0, -1) : p;
    return path === base || path.startsWith(base + "/");
  });
}

function clampBudget(raw: Partial<ActiveBudgetLimits> | undefined): ActiveBudgetLimits {
  const pick = <K extends keyof ActiveBudgetLimits>(k: K): ActiveBudgetLimits[K] => {
    const v = raw?.[k];
    const hard = ACTIVE_HARD_LIMITS[k];
    if (typeof v !== "number" || !Number.isFinite(v) || v <= 0) return hard;
    return Math.min(v, hard) as ActiveBudgetLimits[K];
  };
  return {
    maxRequests: Math.floor(pick("maxRequests")),
    maxAttempts: Math.floor(pick("maxAttempts")),
    requestsPerSecond: pick("requestsPerSecond"),
    timeoutMs: Math.floor(pick("timeoutMs")),
    maxRedirects: Math.floor(pick("maxRedirects")),
    maxResponseBytes: Math.floor(pick("maxResponseBytes")),
    maxDurationMs: Math.floor(pick("maxDurationMs")),
  };
}

export interface EvaluateActiveGateOptions {
  /** For tests and deterministic replays. */
  now?: Date;
  /** Skip the loopback check only in isolated unit tests of other layers. Never used in production paths. */
  allowNonLoopbackForTest?: boolean;
}

export function evaluateActiveGate(
  asset: Asset,
  scope: LoadedScope,
  checkId: string,
  grant: ActiveGrant | undefined,
  opts: EvaluateActiveGateOptions = {},
): ActiveGateResult {
  if (asset.kind !== "surface") return { allowed: false, reason: "active testing only applies to surface assets" };
  const policy = scope.manifest.policy.activeTesting;
  if (!policy?.enabled) return { allowed: false, reason: "active testing is disabled in the scope policy" };
  if (!asset.labOnly) return { allowed: false, reason: "active testing refuses non-labOnly assets" };

  const auth = policy.authorization;
  if (!auth) return { allowed: false, reason: "no active-testing authorisation is recorded in the scope" };
  const now = (opts.now ?? new Date()).getTime();
  const approvedAt = Date.parse(auth.approvedAt);
  const expiresAt = Date.parse(auth.expiresAt);
  if (Number.isNaN(approvedAt) || Number.isNaN(expiresAt)) return { allowed: false, reason: "active-testing authorisation has invalid timestamps" };
  if (approvedAt > now) return { allowed: false, reason: "active-testing authorisation is not valid yet" };
  if (expiresAt < now) return { allowed: false, reason: "active-testing authorisation has expired" };

  const host = hostOf(asset.value);
  if (!host) return { allowed: false, reason: "the asset has no valid host" };
  if (!opts.allowNonLoopbackForTest && !isLoopbackHost(host)) {
    return { allowed: false, reason: `${host} is not loopback; active testing only runs against local lab fixtures` };
  }

  if (!grant) return { allowed: false, reason: "no per-run active-testing confirmation was supplied" };
  if (grant.scopeId !== scope.manifest.scopeId) return { allowed: false, reason: "the per-run confirmation belongs to another scope" };
  if (grant.authorizationId !== auth.id) return { allowed: false, reason: "the per-run confirmation names another authorisation" };
  const expectedPhrase = confirmationPhrase(scope.manifest.scopeId, auth.id);
  if (grant.confirmation.trim() !== expectedPhrase) return { allowed: false, reason: "the per-run confirmation phrase does not match" };
  const confirmedAt = Date.parse(grant.confirmedAt);
  if (Number.isNaN(confirmedAt)) return { allowed: false, reason: "the per-run confirmation time is invalid" };
  if (confirmedAt > now + 60_000) return { allowed: false, reason: "the per-run confirmation is in the future" };
  if (now - confirmedAt > ACTIVE_GRANT_MAX_AGE_MS) return { allowed: false, reason: "the per-run confirmation has expired; confirm again" };
  const approvers = scope.manifest.policy.approvers.map((a) => a.toLowerCase());
  if (!approvers.includes(grant.operator.trim().toLowerCase())) return { allowed: false, reason: "the confirming operator is not an approver for this scope" };

  if (!checkAllowed(policy.checks, checkId)) return { allowed: false, reason: `check ${checkId} is not on the scope's active-check allowlist` };

  const entry = policy.allowlist.find((e) => e.host.trim().toLowerCase() === host);
  if (!entry) return { allowed: false, reason: `${host} is not on the active-testing allowlist` };

  if (checkId.startsWith("cred.")) {
    if (policy.liveCredentialAttempts) return { allowed: false, reason: "live credential attempts are disabled; this build never makes them" };
    if (!policy.allowCredentialAttempts) return { allowed: false, reason: "credential assessment needs policy.activeTesting.allowCredentialAttempts" };
  }
  if (checkId.startsWith("poc.") && !policy.allowStateChanging) {
    return { allowed: false, reason: "state-changing PoCs need policy.activeTesting.allowStateChanging" };
  }

  // scope.assertInScope is re-run here so an active check can never reach an
  // asset that the manifest does not declare, even if a caller constructed one.
  try {
    scope.assertInScope(asset.value);
  } catch {
    return { allowed: false, reason: `${asset.value} is not in scope` };
  }

  const gate: ActiveGate = {
    checkId,
    assetRef: asset.value,
    host,
    authorization: auth,
    paths: entry.paths,
    allowlist: policy.allowlist.map((e) => ({ host: e.host.trim().toLowerCase(), paths: e.paths })),
    budget: clampBudget(policy.budget),
  };
  return { allowed: true, gate };
}
