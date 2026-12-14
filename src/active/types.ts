import type { Severity, FrameworkMapping } from "../types";
import type { ActiveBudgetSchema, ActiveAuthorizationSchema } from "../authorization/scope.schema";
import type { z } from "zod";
import type { EmergencyStop } from "./budget";

/**
 * Types and versioned metadata for the active-testing layer.
 *
 * Active testing is deliberately narrow: it is lab-only, loopback-only, and
 * inert unless the scope records an explicit authorisation and the current run
 * supplies a matching per-run grant. Nothing here represents a weaponised
 * exploit; every check is a bounded, non-destructive canary whose success is a
 * fixture-owned marker, not extraction, persistence or shell execution.
 */

export type ActiveBudgetLimits = z.infer<typeof ActiveBudgetSchema>;
export type ActiveAuthorization = z.infer<typeof ActiveAuthorizationSchema>;

/** The explicit per-run confirmation. It is never stored in the manifest. */
export interface ActiveGrant {
  scopeId: string;
  authorizationId: string;
  /** Named human who confirmed this run; must be a scope approver. */
  operator: string;
  /** Exact confirmation phrase: AUTHORIZE ACTIVE TESTING <scopeId> <authorizationId> */
  confirmation: string;
  confirmedAt: string;
}

export interface ActiveGate {
  checkId: string;
  assetRef: string;
  host: string;
  authorization: ActiveAuthorization;
  /** Path prefixes permitted for this host. Empty = any path on the host. */
  paths: string[];
  /** Full explicit host/path allowlist, re-checked on every redirect hop. */
  allowlist: { host: string; paths: string[] }[];
  budget: ActiveBudgetLimits;
}

export type ActiveGateResult = { allowed: true; gate: ActiveGate } | { allowed: false; reason: string };

export interface ActiveRunContext {
  grant: ActiveGrant;
  runId: string;
  stop: EmergencyStop;
  /** Append-only audit sink supplied by the orchestrator / app. */
  audit(event: string, data: unknown): void;
}

export type ActiveCheckMode = "passive" | "active" | "mock";

export interface ActiveCheckMetadata {
  version: string;
  mode: ActiveCheckMode;
  title: string;
  severity: Severity;
  mapping: FrameworkMapping;
  adapter: string;
}

export const ACTIVE_ENGINE_VERSION = "1.0.0";

/**
 * Every active check has a version. Findings carry it so a result can be
 * reproduced against the definition that produced it.
 */
export const ACTIVE_CHECK_METADATA = {
  "web.sqli.canary": {
    version: "1.0.0",
    mode: "active",
    title: "SQL injection: boolean tautology returns a fixture-owned marker",
    severity: "high",
    adapter: "http-canary",
    mapping: { owaspWeb: ["A03"], attack: ["T1190"], ism: ["ISM-1690"] },
  },
  "web.xss.reflection": {
    version: "1.0.0",
    mode: "active",
    title: "Cross-site scripting: HTML canary is reflected unescaped",
    severity: "high",
    adapter: "http-canary",
    mapping: { owaspWeb: ["A03", "A05"], attack: ["T1059.007"] },
  },
  "web.ssti.canary": {
    version: "1.0.0",
    mode: "active",
    title: "Server-side template injection: arithmetic canary is evaluated",
    severity: "high",
    adapter: "http-canary",
    mapping: { owaspWeb: ["A03"], attack: ["T1190"] },
  },
  "web.cmdi.canary": {
    version: "1.0.0",
    mode: "active",
    title: "Command injection: synthetic echo marker appears in the response",
    severity: "critical",
    adapter: "http-canary",
    mapping: { owaspWeb: ["A03"], attack: ["T1059"] },
  },
  "web.path_traversal.canary": {
    version: "1.0.0",
    mode: "active",
    title: "Path traversal: a fixture-owned marker file is readable",
    severity: "high",
    adapter: "http-canary",
    mapping: { owaspWeb: ["A01", "A05"], attack: ["T1005"] },
  },
  "authz.idor.cross_identity": {
    version: "1.0.0",
    mode: "active",
    title: "IDOR: a second test identity can read another identity's seeded resource",
    severity: "high",
    adapter: "identity-differential",
    mapping: { owaspWeb: ["A01"], attack: ["T1078"] },
  },
  "authz.auth_bypass.identity": {
    version: "1.0.0",
    mode: "active",
    title: "Authorization bypass: a seeded resource is reachable without the required role",
    severity: "high",
    adapter: "identity-differential",
    mapping: { owaspWeb: ["A01"], attack: ["T1078"] },
  },
  "network.cve.passive": {
    version: "1.0.0",
    mode: "passive",
    title: "Known-vulnerable component identified from fixture metadata",
    severity: "medium",
    adapter: "cve-fixture-identify",
    mapping: { owaspWeb: ["A06"], attack: ["T1592"] },
  },
  "network.cve.active_validation": {
    version: "1.0.0",
    mode: "active",
    title: "Fixture validation protocol confirmed; exploitability not tested",
    severity: "info",
    adapter: "cve-fixture-validate",
    mapping: { owaspWeb: ["A06"], attack: ["T1190"], ism: ["ISM-1690"] },
  },
  "cred.default_credentials": {
    version: "1.0.0",
    mode: "active",
    title: "Default credentials accepted by a synthetic lab account",
    severity: "critical",
    adapter: "credential-fixture",
    mapping: { owaspWeb: ["A07"], attack: ["T1078.004"] },
  },
  "cred.password_spray": {
    version: "1.0.0",
    mode: "active",
    title: "Password spray succeeds against a synthetic lab account",
    severity: "high",
    adapter: "credential-fixture",
    mapping: { owaspWeb: ["A07"], attack: ["T1110.003"] },
  },
  "cred.brute_force": {
    version: "1.0.0",
    mode: "active",
    title: "Bounded brute force succeeds against a synthetic lab account",
    severity: "high",
    adapter: "credential-fixture",
    mapping: { owaspWeb: ["A07"], attack: ["T1110.001"] },
  },
  "cred.lockout_observed": {
    version: "1.0.0",
    mode: "active",
    title: "Account lockout stopped credential attempts (positive control)",
    severity: "info",
    adapter: "credential-fixture",
    mapping: { owaspWeb: ["A07"], attack: ["T1110"] },
  },
  "poc.state_change.validated": {
    version: "1.0.0",
    mode: "active",
    title: "State-changing PoC executed against a disposable lab resource and cleaned up",
    severity: "low",
    adapter: "state-change-fixture",
    mapping: { owaspWeb: ["A01", "A04"], attack: ["T1565"] },
  },
  "poc.cleanup.failed": {
    version: "1.0.0",
    mode: "active",
    title: "State-changing PoC cleanup failed",
    severity: "high",
    adapter: "state-change-fixture",
    mapping: { owaspWeb: ["A04"], attack: ["T1565"] },
  },
  "integration.shannon.mock": {
    version: "1.0.0",
    mode: "mock",
    title: "External exploit-framework adapter (local mock)",
    severity: "medium",
    adapter: "shannon-mock",
    mapping: {},
  },
} as const satisfies Record<string, ActiveCheckMetadata>;

export type ActiveCheckId = keyof typeof ACTIVE_CHECK_METADATA;

/** Absolute ceilings. A manifest cannot raise these. */
export const ACTIVE_HARD_LIMITS: ActiveBudgetLimits = {
  maxRequests: 500,
  maxAttempts: 100,
  requestsPerSecond: 20,
  timeoutMs: 30_000,
  maxRedirects: 5,
  maxResponseBytes: 1_048_576,
  maxDurationMs: 600_000,
};

export const ACTIVE_CONFIRMATION_PREFIX = "AUTHORIZE ACTIVE TESTING";
export const ACTIVE_GRANT_MAX_AGE_MS = 15 * 60_000;
