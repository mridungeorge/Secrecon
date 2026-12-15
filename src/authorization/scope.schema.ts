import { z } from "zod";

/**
 * Scope & Authorisation Manifest.
 *
 * This is the contract that makes the platform defence-only. The
 * orchestrator loads it first and NOTHING touches an asset that is not
 * declared here. The operator attests, in writing, that they own or are
 * authorised to assess every asset listed.
 *
 * A manifest with no valid attestation does not load. Period.
 */

export const AttestationSchema = z.object({
  /** Legal/entity name of the party authorising the assessment. */
  owner: z.string().min(2),
  /** Named human who signed off (not a role). */
  signatory: z.string().min(2),
  /** Free-text statement of authority, shown in every report. */
  statement: z
    .string()
    .min(20)
    .describe(
      "e.g. 'I confirm Howards Storage World owns or is contractually " +
        "authorised to assess every asset in this manifest.'",
    ),
  signedAt: z.string().datetime(),
  /** Manifest is refused after this date; forces periodic re-attestation. */
  expiresAt: z.string().datetime(),
});

const CloudAsset = z.object({
  kind: z.literal("cloud"),
  type: z.enum(["aws_account", "azure_tenant", "gcp_project", "m365_tenant"]),
  value: z.string().min(1),
  /** Only ever true for a non-production target the operator controls. */
  labOnly: z.boolean().default(false),
});

// ---------------------------------------------------------------------------
// Active testing (lab-only, explicit opt-in)
// ---------------------------------------------------------------------------
// Everything below describes a deliberately vulnerable LOCAL fixture. It is
// inert unless policy.activeTesting.enabled is true AND the run carries a
// per-run grant that matches the recorded authorisation. The active layer
// refuses anything that is not labOnly + loopback; it is not a general
// internet scanner.

export const ACTIVE_WEB_CHECKS = ["sqli", "xss", "ssti", "cmdi", "traversal"] as const;
export type ActiveWebCheck = (typeof ACTIVE_WEB_CHECKS)[number];

/** One injectable endpoint on the lab fixture. */
const ActiveEndpointSchema = z.object({
  id: z.string().min(1),
  path: z.string().regex(/^\//, "an absolute path"),
  method: z.enum(["GET", "POST"]).default("GET"),
  param: z.string().min(1),
  location: z.enum(["query", "form", "json"]).default("query"),
  checks: z.array(z.enum(ACTIVE_WEB_CHECKS)).min(1).default([...ACTIVE_WEB_CHECKS]),
  safeValue: z.string().min(1).default("secrecon-baseline"),
});

/** A synthetic identity. The credential itself is only ever read from an env var. */
const ActiveIdentitySchema = z.object({
  id: z.string().min(1),
  role: z.string().min(1),
  credentialEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/, "an UPPER_SNAKE env var name"),
  header: z.string().min(1).default("Authorization"),
});

/** A seeded resource and the permissions the operator expects for each identity. */
const ActiveResourceSchema = z.object({
  id: z.string().min(1),
  path: z.string().regex(/^\//, "an absolute path"),
  kind: z.enum(["object", "admin"]).default("object"),
  owner: z.string().min(1),
  seedMarker: z.string().min(1),
  /** identity id (or "anonymous") -> expected allow/deny */
  expected: z.record(z.string(), z.enum(["allow", "deny"])),
});

/** Synthetic lab accounts for credential assessment. Secrets come from env. */
const ActiveCredentialsSchema = z.object({
  path: z.string().regex(/^\//, "an absolute path"),
  usernameField: z.string().min(1).default("username"),
  passwordField: z.string().min(1).default("password"),
  successMarker: z.string().min(1).default("SECRECON-LOGIN-OK"),
  failureMarker: z.string().min(1).default("SECRECON-LOGIN-FAIL"),
  lockoutMarker: z.string().min(1).default("SECRECON-LOCKED"),
  accounts: z
    .array(z.object({ id: z.string().min(1), usernameEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/) }))
    .min(1),
  passwordListEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/),
  defaultPairsEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/).default("SECRECON_LAB_DEFAULT_PAIRS"),
  maxAttempts: z.number().int().min(1).max(50).default(6),
  maxAttemptsPerAccount: z.number().int().min(1).max(10).default(2),
  delayMs: z.number().int().min(0).max(10_000).default(300),
});

/** A disposable state-changing PoC. Only fixture-owned resources are touched. */
const ActivePocSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  previewPath: z.string().regex(/^\//),
  applyPath: z.string().regex(/^\//),
  statePath: z.string().regex(/^\//),
  cleanupPath: z.string().regex(/^\//),
  rollbackPath: z.string().regex(/^\//).optional(),
  resourcePrefix: z.string().min(5).regex(/^sec-recon-lab-/, "must be a disposable SecRecon lab prefix"),
  expectedMarker: z.string().min(1),
});

/** A local fixture adapter for CVE identification and benign validation. */
const ActiveCveSchema = z.object({
  identifyPath: z.string().regex(/^\//).default("/__fixture/cve"),
  validatePath: z.string().regex(/^\//).default("/__fixture/cve/validate"),
});

/** A local-only mock for an external exploit framework. Never a real binary run. */
const ActiveFrameworkSchema = z.object({
  adapter: z.literal("shannon-mock"),
  fixture: z.string().min(1),
  maxFindings: z.number().int().min(1).max(20).default(5),
});

/** The lab target's active surface. Optional; absent means no active checks for this asset. */
export const ActiveLabSchema = z.object({
  endpoints: z.array(ActiveEndpointSchema).default([]),
  identities: z.array(ActiveIdentitySchema).default([]),
  resources: z.array(ActiveResourceSchema).default([]),
  credentials: ActiveCredentialsSchema.optional(),
  pocs: z.array(ActivePocSchema).default([]),
  cve: ActiveCveSchema.optional(),
  framework: ActiveFrameworkSchema.optional(),
});

/** Recorded authorisation for active testing. Mirrors the scope attestation, separately. */
export const ActiveAuthorizationSchema = z.object({
  id: z.string().min(3),
  owner: z.string().min(2),
  signatory: z.string().min(2),
  statement: z.string().min(20),
  approvedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
});

/** Hard caps. The gate clamps anything in a manifest to these maxima. */
export const ActiveBudgetSchema = z.object({
  maxRequests: z.number().int().min(1).max(500).default(120),
  maxAttempts: z.number().int().min(1).max(100).default(24),
  requestsPerSecond: z.number().min(0.1).max(20).default(2),
  timeoutMs: z.number().int().min(100).max(30_000).default(5_000),
  maxRedirects: z.number().int().min(0).max(5).default(3),
  maxResponseBytes: z.number().int().min(1_024).max(1_048_576).default(262_144),
  maxDurationMs: z.number().int().min(1_000).max(600_000).default(60_000),
});

export const ActiveTestingPolicySchema = z.object({
  /** Default false. Nothing active runs without this. */
  enabled: z.boolean().default(false),
  /** Required when enabled. An unexpired, recorded authorisation. */
  authorization: ActiveAuthorizationSchema.optional(),
  /** Check ids, exact or prefix ("web.*"). Empty = none. */
  checks: z.array(z.string().min(1)).default([]),
  /** Hosts and (optionally) path prefixes explicitly allowed for active traffic. */
  allowlist: z
    .array(
      z.object({
        host: z.string().min(1),
        paths: z.array(z.string().regex(/^\//, "an absolute path")).default([]),
      }),
    )
    .default([]),
  budget: ActiveBudgetSchema.default(() => ActiveBudgetSchema.parse({})),
  /** Credential attempts are off unless this is true. */
  allowCredentialAttempts: z.boolean().default(false),
  /** Must stay false. Live/real credential attempts are never implemented. */
  liveCredentialAttempts: z.boolean().default(false),
  /** State-changing PoCs are off unless this is true. */
  allowStateChanging: z.boolean().default(false),
});

const SurfaceAsset = z.object({
  kind: z.literal("surface"),
  type: z.enum(["domain", "host", "cidr"]),
  value: z.string().min(1),
  labOnly: z.boolean().default(false),
  /**
   * The operator attests they OWN this host (not merely "may read it").
   * Required, with policy.allowValidation + policy.allowPortScan, and the host
   * either labOnly or DNS-verified as owned, before the port scanner will
   * connect to it (and, with an `ssh` block, before the host audit runs).
   */
  owned: z.boolean().default(false),
  /**
   * Optional authenticated-scan credential, so read-only web checks run BEHIND
   * login (where most real findings live). The manifest never holds the secret
   * itself: `valueEnv` names an environment variable the operator sets on the
   * server; `header` is the request header it is sent in (default Authorization,
   * e.g. a bearer token, or "Cookie" for a session). Only ever applied when
   * policy.allowValidation is set AND the host is labOnly or DNS-verified-owned.
   */
  auth: z
    .object({
      header: z.string().min(1).default("Authorization"),
      valueEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/, "an UPPER_SNAKE env var name"),
    })
    .optional(),
  /**
   * Optional credentialed host audit over SSH (read-only OS/sshd inspection).
   * The manifest never holds the credential: `userEnv` names the env var with
   * the SSH username, `identityEnv` (optional) the path to a private key. Only
   * ever used with owned + policy.allowValidation + labOnly-or-DNS-verified.
   */
  ssh: z
    .object({
      userEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/, "an UPPER_SNAKE env var name"),
      identityEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/, "an UPPER_SNAKE env var name").optional(),
      port: z.number().int().min(1).max(65535).default(22),
    })
    .optional(),
  /**
   * The deliberately vulnerable LOCAL fixture surface for active testing.
   * Declarative only: it is inert unless policy.activeTesting is enabled and
   * a per-run grant is supplied. Active traffic is restricted to labOnly
   * loopback assets.
   */
  active: ActiveLabSchema.optional(),
});

const RepoAsset = z.object({
  kind: z.literal("repo"),
  type: z.literal("github"),
  value: z.string().regex(/^[\w.-]+\/[\w.-]+$/, "owner/repo"),
  labOnly: z.boolean().default(false),
});

const AiAsset = z.object({
  kind: z.literal("ai"),
  type: z.enum(["llm_endpoint", "agent", "rag_store", "mcp_server"]),
  value: z.string().url().or(z.string().min(1)),
  /** The model/app behind it, for ATLAS/OWASP mapping context. */
  descriptor: z.string().optional(),
  labOnly: z.boolean().default(false),
});

export const AssetSchema = z
  .discriminatedUnion("kind", [CloudAsset, SurfaceAsset, RepoAsset, AiAsset])
  .superRefine((a, ctx) => {
    if (
      a.kind === "surface" &&
      a.type === "cidr" &&
      !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(a.value)
    ) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "value must be an IPv4 CIDR" });
    }
  });

export const ScopeManifestSchema = z.object({
  version: z.literal(1),
  scopeId: z.string().min(3),
  attestation: AttestationSchema,
  /** Everything the platform may read/assess. */
  assets: z.array(AssetSchema).min(1),
  /**
   * Hard global switches. Default posture is the safest one.
   * `allowValidation` must be explicitly true before ANY tier-1 probe runs.
   * Even then, a probe runs only against a labOnly asset or one whose
   * ownership is DNS-verified (each assessor re-checks this itself).
   */
  policy: z
    .object({
      allowValidation: z.boolean().default(false),
      /** Records intent only; nothing reads it. Tier-2 changes are always
       *  proposals, applied (if at all) through src/remediation after a named
       *  approver approves them. */
      allowChangeProposals: z.boolean().default(true),
      /**
       * Where the AI agents' inference may run for this scope (see
       * src/agents/inference.ts). Default "local": findings never leave the
       * machine. "nvidia" additionally needs the tenant opt-in.
       */
      inference: z.enum(["local", "nvidia", "none"]).default("local"),
      /** Active TCP connect scan of owned hosts (tier-1). Off unless explicitly enabled. */
      allowPortScan: z.boolean().default(false),
      /** Hosts the port scanner must never touch, even if in scope. */
      portScanExclude: z.array(z.string().min(1)).default([]),
      /** Unattended re-assessment cadence. Scheduled runs assess and alert only; they never approve or apply. */
      cadence: z.enum(["off", "daily", "weekly"]).default("off"),
      /** Approver identities permitted to sign off actions. */
      approvers: z.array(z.string().min(2)).min(1),
      /**
       * Active testing is a separate, lab-only capability. It is OFF by
       * default and every run needs an explicit, matching per-run grant.
       */
      activeTesting: ActiveTestingPolicySchema.optional(),
      /**
       * Operator-ATTESTED evidence for Essential Eight strategies SecRecon cannot
       * observe externally (application_control, office_macros, user_app_hardening,
       * backups, patch_os). A short free-text source per strategy ("Intune policy X,
       * exported 2026-12"). It makes the strategy count as assessed-by-attestation in
       * the report, clearly labelled as the operator's own evidence — SecRecon does
       * not verify it. Omit to leave the strategy "Not assessed".
       */
      e8Evidence: z.partialRecord(
        z.enum(["patch_applications", "patch_os", "mfa", "restrict_admin", "application_control", "office_macros", "user_app_hardening", "backups"]),
        z.union([
          z.string().min(3).max(300),
          z.object({
            source: z.string().min(3).max(300),
            collectedAt: z.string().datetime().optional(),
            reference: z.string().max(300).optional(),
          }).strict(),
        ]),
      ).optional(),
    })
    .strict(),
});

export type ScopeManifest = z.infer<typeof ScopeManifestSchema>;
export type Asset = z.infer<typeof AssetSchema>;
