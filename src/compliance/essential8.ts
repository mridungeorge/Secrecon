import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding } from "../types";
import type { ScopeManifest } from "../authorization/scope.schema";

/**
 * ASD Essential Eight maturity INDICATION + ISM control evidence.
 *
 * This is an assessment aid, not an ASD-endorsed assessment or certification.
 * SecRecon sees only part of each strategy (mostly what is visible from the
 * identity provider, source repos and the internet), so:
 *   - a strategy with no data source is "not assessed", never "compliant";
 *   - an assessed strategy can show that a maturity level is NOT met (a control
 *     required at that level failed), but can never prove a level IS met.
 * ISM control ids and their maturity levels come from ASD's official OSCAL
 * catalogue (data/frameworks/ism-e8.json, written by `npm run ingest`).
 */
export type E8Strategy =
  | "patch_applications" | "patch_os" | "mfa" | "restrict_admin"
  | "application_control" | "office_macros" | "user_app_hardening" | "backups";

export const E8_STRATEGIES: { id: E8Strategy; name: string; needs: string }[] = [
  { id: "patch_applications", name: "Patch applications", needs: "a repository with a lockfile, a container image, or an attested host with the port scan enabled" },
  { id: "patch_os", name: "Patch operating systems", needs: "authenticated host or endpoint-management data (not collected by SecRecon)" },
  { id: "mfa", name: "Multi-factor authentication", needs: "a Microsoft 365 / Entra tenant in scope with Graph credentials" },
  { id: "restrict_admin", name: "Restrict administrative privileges", needs: "a Microsoft 365 / Entra tenant or cloud account in scope with read credentials" },
  { id: "application_control", name: "Application control", needs: "endpoint configuration data (not collected by SecRecon)" },
  { id: "office_macros", name: "Restrict Microsoft Office macros", needs: "endpoint / Intune policy data (not collected by SecRecon)" },
  { id: "user_app_hardening", name: "User application hardening", needs: "endpoint / browser policy data (not collected by SecRecon)" },
  { id: "backups", name: "Regular backups", needs: "backup system data (not collected by SecRecon)" },
];

/** Which check proves a gap in which strategy, and which ISM controls it is evidence against. */
const RULES: { prefix: string; strategy: E8Strategy; ism: string[] }[] = [
  { prefix: "identity.mfa.gaps", strategy: "mfa", ism: ["ISM-1504", "ISM-1173", "ISM-0974"] },
  { prefix: "identity.legacy_auth", strategy: "mfa", ism: ["ISM-1504"] },
  { prefix: "identity.privileged_sprawl", strategy: "restrict_admin", ism: ["ISM-1883", "ISM-1508"] },
  { prefix: "cloud.ciem.", strategy: "restrict_admin", ism: ["ISM-1883", "ISM-1508"] },
  { prefix: "identity.nhi.", strategy: "restrict_admin", ism: ["ISM-1685"] },
  { prefix: "repo.vulnerable_dependency", strategy: "patch_applications", ism: ["ISM-1690", "ISM-1876"] },
  { prefix: "appsec.container.cve", strategy: "patch_applications", ism: ["ISM-1690", "ISM-1876"] },
  { prefix: "network.service_cve", strategy: "patch_applications", ism: ["ISM-1690", "ISM-1876"] },
];

interface IsmControl { topic: string; statement: string; level: number }
export interface IsmCatalogue { version: string; controls: Record<string, IsmControl> }

export function loadIsmCatalogue(): IsmCatalogue {
  try {
    const raw = JSON.parse(readFileSync(join(process.cwd(), "data", "frameworks", "ism-e8.json"), "utf8"));
    return { version: raw.version ?? "unavailable", controls: raw.controls ?? {} };
  } catch {
    return { version: "unavailable", controls: {} };
  }
}

export interface E8Row {
  strategy: E8Strategy;
  name: string;
  assessed: boolean;
  /** Plain statement of what the evidence shows. */
  indication: string;
  /** Highest maturity level the evidence still allows (0..2: one below the lowest failed level), or null when not assessed / nothing failed. */
  ceiling: 0 | 1 | 2 | null;
  controls: { id: string; level: number; statement: string; failed: boolean }[];
  evidence: { findingId: string; title: string; severity: string }[];
  gap: string;
}
export interface E8Report {
  framework: "ASD Essential Eight";
  ismVersion: string;
  scopeId: string;
  assessedAt: string;
  sources: string[];
  rows: E8Row[];
  disclaimer: string;
}

/** Which strategies had a data source in this engagement. Decided from the scope and configured credentials, not from findings. */
export function e8Coverage(m: ScopeManifest, env: Record<string, string | undefined> = process.env): Record<E8Strategy, string | null> {
  const has = (pred: (a: ScopeManifest["assets"][number]) => boolean) => m.assets.some(pred);
  const graph = Boolean(env.AZURE_TENANT_ID && env.AZURE_CLIENT_ID && env.AZURE_CLIENT_SECRET);
  const identity = has((a) => a.kind === "cloud" && (a.type === "m365_tenant" || a.type === "azure_tenant") && (a.labOnly || graph));
  const fixtureIdentity = has((a) => a.kind === "cloud" && a.labOnly);
  const repo = has((a) => a.kind === "repo" && (a.labOnly || Boolean(env.GITHUB_TOKEN)));
  const identitySource = identity ? (fixtureIdentity ? "bundled identity fixture (self-test)" : "Microsoft Graph (read-only)") : null;
  type Ev = string | { source: string; collectedAt?: string; reference?: string };
  const att: Partial<Record<E8Strategy, Ev>> = m.policy.e8Evidence ?? {};
  // Render structured or free-text evidence to a single human string. Structured form keeps source + date + reference.
  const describe = (ev: Ev): string =>
    typeof ev === "string" ? ev : [ev.source, ev.collectedAt ? `collected ${ev.collectedAt.slice(0, 10)}` : null, ev.reference ? `ref ${ev.reference}` : null].filter(Boolean).join("; ");
  // Operator-attested evidence is clearly marked; SecRecon observed it only as the operator's own statement.
  const or = (observed: string | null, strategy: E8Strategy) => observed ?? (att[strategy] ? `operator-attested: ${describe(att[strategy]!)}` : null);
  return {
    patch_applications: or(repo ? "repository dependency lockfiles checked against OSV" : null, "patch_applications"),
    patch_os: or(null, "patch_os"),
    mfa: or(identitySource, "mfa"),
    restrict_admin: or(identitySource, "restrict_admin"),
    application_control: or(null, "application_control"),
    office_macros: or(null, "office_macros"),
    user_app_hardening: or(null, "user_app_hardening"),
    backups: or(null, "backups"),
  };
}

export function buildE8Report(
  findings: Finding[],
  m: ScopeManifest,
  opts: { catalogue?: IsmCatalogue; coverage?: Record<E8Strategy, string | null>; assessedAt?: string } = {},
): E8Report {
  const cat = opts.catalogue ?? loadIsmCatalogue();
  const coverage = opts.coverage ?? e8Coverage(m);
  const rows: E8Row[] = E8_STRATEGIES.map(({ id, name, needs }) => {
    const rules = RULES.filter((r) => r.strategy === id);
    const hits = findings.filter((f) => !f.candidate && rules.some((r) => f.checkId.startsWith(r.prefix)));
    const failedIds = new Set(hits.flatMap((f) => rules.filter((r) => f.checkId.startsWith(r.prefix)).flatMap((r) => r.ism)));
    const controls = [...new Set(rules.flatMap((r) => r.ism))]
      .filter((cid) => cat.controls[cid]) // only controls present in the official catalogue
      .map((cid) => ({ id: cid, level: cat.controls[cid]!.level, statement: cat.controls[cid]!.statement, failed: failedIds.has(cid) }))
      .sort((a, b) => a.level - b.level || a.id.localeCompare(b.id));
    const evidence = hits.map((f) => ({ findingId: f.id, title: f.title, severity: f.severity }));
    // A finding with no data source behind the strategy still counts: evidence of a gap is evidence.
    const assessed = Boolean(coverage[id]) || hits.length > 0;
    if (!assessed) {
      return { strategy: id, name, assessed: false, indication: "Not assessed", ceiling: null, controls: [], evidence: [], gap: `Needs ${needs}.` };
    }
    const attestedOnly = (coverage[id] ?? "").startsWith("operator-attested:") && hits.length === 0;
    if (attestedOnly) {
      return { strategy: id, name, assessed: true, ceiling: null, controls, evidence: [],
        indication: "Operator-attested only (not independently verified by SecRecon)",
        gap: `Based on evidence the operator supplied (${coverage[id]!.replace("operator-attested: ", "")}); SecRecon did not observe it.` };
    }
    const failedLevels = controls.filter((c) => c.failed).map((c) => c.level);
    if (failedLevels.length === 0) {
      return {
        strategy: id, name, assessed: true, ceiling: null, controls, evidence,
        indication: "No gap found by the checks that ran (partial assessment; this does not establish a maturity level)",
        gap: `SecRecon has checks for ${controls.length} ISM control(s) in this strategy, and each runs only when its data is available; the rest need evidence SecRecon does not collect.`,
      };
    }
    const ceiling = (Math.min(...failedLevels) - 1) as 0 | 1 | 2;
    return {
      strategy: id, name, assessed: true, ceiling, controls, evidence,
      indication: ceiling === 0 ? "Maturity Level 1 is not met (indicative: ML0)" : `Maturity Level ${ceiling + 1} is not met (indicative: no higher than ML${ceiling})`,
      gap: `A control required at ML${ceiling + 1} failed. Other controls for this strategy were not examined.`,
    };
  });
  return {
    framework: "ASD Essential Eight",
    ismVersion: cat.version,
    scopeId: m.scopeId,
    assessedAt: opts.assessedAt ?? new Date().toISOString(),
    sources: [...new Set(Object.values(coverage).filter((s): s is string => !!s))],
    rows,
    disclaimer:
      "Indicative only. This is an assessment aid produced by an automated tool from a partial view of the environment. " +
      "It is not an ASD-endorsed Essential Eight assessment and is not a certification. Strategies marked \"Not assessed\" have no evidence either way.",
  };
}

/** ISM control ids a finding is evidence against (for the finding card). Only ids in the official catalogue. */
export function ismFor(checkId: string, cat: IsmCatalogue = loadIsmCatalogue()): string[] {
  return [...new Set(RULES.filter((r) => checkId.startsWith(r.prefix)).flatMap((r) => r.ism))].filter((cid) => cat.controls[cid]);
}

export function renderE8Markdown(r: E8Report): string {
  const lines = [
    `# Essential Eight maturity indication: ${r.scopeId}`,
    "",
    `- Assessed: ${r.assessedAt.slice(0, 10)}`,
    `- ISM version: ${r.ismVersion} (ASD OSCAL catalogue, Essential Eight baselines)`,
    `- Data sources: ${r.sources.length ? r.sources.join("; ") : "none"}`,
    "",
    `> ${r.disclaimer}`,
    "",
    "| Strategy | Assessed | Indication | ISM controls SecRecon has checks for (✗ = gap found) |",
    "|---|---|---|---|",
    ...r.rows.map((row) => `| ${row.name} | ${row.assessed ? "Yes (partial)" : "No"} | ${row.indication} | ${row.controls.map((c) => `${c.id}${c.failed ? " ✗" : ""}`).join(", ") || "none"} |`),
    "",
  ];
  for (const row of r.rows.filter((x) => x.assessed)) {
    lines.push(`## ${row.name}`, "", row.indication + ".", "");
    for (const c of row.controls) lines.push(`- **${c.id}** (required from ML${c.level}) ${c.failed ? "**gap found**" : "not shown to fail (SecRecon may not have had the data to check it)"}: ${c.statement}`);
    if (row.evidence.length) lines.push("", "Evidence (findings):", ...row.evidence.map((e) => `- [${e.severity}] ${e.title}`));
    lines.push("", `Limits: ${row.gap}`, "");
  }
  const not = r.rows.filter((x) => !x.assessed);
  if (not.length) lines.push("## Not assessed", "", ...not.map((x) => `- **${x.name}**: ${x.gap}`), "");
  return lines.join("\n");
}
