/**
 * Core domain types for SecRecon.
 *
 * Defence-only community AI security platform. Everything here points
 * INWARD at assets the operator owns or is authorised to assess.
 * No type in this system represents a weaponised exploit or an action
 * taken against a third party.
 */

export type Severity = "info" | "low" | "medium" | "high" | "critical";

/**
 * Where a finding came from and what kind of asset it concerns.
 * `ai` is the differentiator: LLM apps, agents, RAG stores we own.
 */
export type AssetKind =
  | "cloud" // AWS / Azure / GCP / M365 config
  | "repo" // source code, IaC, secrets
  | "surface" // externally reachable hosts/endpoints we own
  | "ai"; // our own LLM apps, agents, tools, vector stores

/**
 * Framework coordinates for a finding. We attach whichever apply.
 * IDs are validated at ingest against the pinned official data files
 * (see src/frameworks) — never trusted from free text.
 */
export interface FrameworkMapping {
  attack?: string[]; // ATT&CK technique IDs, e.g. "T1566", "T1059.001"
  atlas?: string[]; // ATLAS technique IDs, e.g. "AML.T0051", "AML.T0051.001"
  owaspLlm?: string[]; // OWASP LLM Top 10, e.g. "LLM01", "LLM06"
  owaspWeb?: string[]; // OWASP Web Top 10 (2021), e.g. "A05", "A07"
  d3fend?: string[]; // D3FEND countermeasure IDs that address this finding
  owaspAgentic?: string[]; // OWASP Top 10 for Agentic Applications, e.g. "ASI01"
  nistAiRmf?: string[]; // NIST AI RMF functions: GOVERN | MAP | MEASURE | MANAGE
  ism?: string[]; // ASD ISM control ids, e.g. "ISM-1504" (validated against the official OSCAL catalogue)
}

/** Real-world exploitation signal for a finding that carries CVEs (see src/intel). */
export interface ThreatIntel {
  kev: string[]; // CVEs listed in CISA Known Exploited Vulnerabilities
  epss?: number; // highest EPSS probability (0..1) across the finding's CVEs
}

export interface Finding {
  id: string; // stable hash of (assetRef + checkId)
  checkId: string; // which assessor rule produced it
  assetKind: AssetKind;
  assetRef: string; // in-scope identifier the finding concerns
  title: string;
  description: string;
  severity: Severity;
  evidence: string[]; // what we observed (read-only); never secrets in clear
  mapping: FrameworkMapping;
  confidence: "low" | "medium" | "high";
  /** CVE ids this finding concerns, when it is a known-vulnerability finding. */
  cves?: string[];
  intel?: ThreatIntel;
  /** Ranking score (higher = fix first): severity, exposure and exploitation signal. */
  priority?: number;
  /** Exact redacted target (URL/endpoint) the evidence came from. */
  target?: string;
  /** Plain-language impact if this weakness is exploited. */
  impact?: string;
  /** Specific remediation guidance (defensive). */
  remediation?: string;
  /** Version of the check definition that produced the finding. */
  checkVersion?: string;
  /** How an active finding was validated, and by which adapter version. */
  validation?: {
    mode: "passive" | "active" | "mock";
    adapter: string;
    version: string;
  };
  /** Recorded authorisation and run that permitted an active check. */
  authorizationId?: string;
  runId?: string;
  /**
   * A discovered asset that is NOT in scope. Informational only: no assessor
   * may touch it until the operator adds it to the manifest and attests.
   */
  candidate?: boolean;
  /** Aggregate counts behind the finding (never identities), e.g. { exposedAccounts: 4 }. */
  metrics?: Record<string, number>;
  /**
   * Specific tier-2 changes this finding suggests beyond generic hardening.
   * Proposals only: nothing runs without a named approver (see src/remediation).
   * `targetKey` is a keyed hash of the target; `label` is masked. No identity is stored in clear.
   */
  proposals?: ActionProposal[];
}

export interface ActionProposal {
  remediator: string; // id in the remediation registry, e.g. "entra.force_password_reset"
  title: string;
  targetKey: string;
  label: string;
}

/**
 * Action tiers. This enum is the safety spine of the whole platform.
 * The orchestrator decides what may run automatically, what needs a
 * human, and what is categorically refused.
 */
export enum ActionTier {
  /** Read-only assessment of in-scope assets. Runs automatically. */
  READ = "tier0_read",
  /**
   * Benign, documented adversary-emulation / detection validation
   * (e.g. an Atomic Red Team atomic) run ONLY against a target the
   * scope manifest explicitly flags `labOnly: true`. Human approval
   * required every time.
   */
  VALIDATE = "tier1_validate",
  /**
   * A change to the operator's own configuration (a hardening step).
   * Proposed, never auto-applied. Human approval required.
   */
  CHANGE = "tier2_change",
  /**
   * Weaponised exploitation, or any action against a system not owned
   * by the operator. Never generated, never runnable. Present only so
   * the guard can name and reject it.
   */
  FORBIDDEN = "forbidden",
}

export interface ProposedAction {
  id: string;
  tier: ActionTier;
  findingId: string;
  summary: string; // plain-language: what this does and to what
  rationale: string; // which finding/technique it addresses
  d3fend?: string[]; // countermeasure(s) it implements
  /** Populated only for CHANGE/VALIDATE: the concrete, reviewable plan. */
  plan?: string;
  /** For VALIDATE: the lab-only target this runs against. */
  target?: string;
}

export type ApprovalDecision = {
  actionId: string;
  approved: boolean;
  approver: string;
  note?: string;
  at: string; // ISO timestamp
};

/** The function the host app supplies to gate non-automatic actions. */
export type RequestApproval = (
  action: ProposedAction,
) => Promise<ApprovalDecision>;

export interface EngagementReport {
  scopeId: string;
  startedAt: string;
  finishedAt: string;
  findings: Finding[];
  proposedActions: ProposedAction[];
  decisions: ApprovalDecision[];
  frameworkVersions: Record<string, string>;
  /** AI agent team output (advisory). */
  analysis?: import("./agents/schemas").EngagementAnalysis;
  compliance?: import("./compliance/essential8").E8Report;
}
