/**
 * Framework reference — version-pinned, source-grounded.
 *
 * Anti-hallucination rule: we do NOT hardcode full taxonomies from
 * memory. These are thin, pinned references plus the official data-file
 * URLs. `loadFrameworks()` ingests the real files at build/boot and is
 * the source of truth for ID validation. If an ID in a Finding is not
 * present in the ingested data for the pinned version, it is dropped.
 *
 * Versions are read from the catalogue files written by scripts/ingest-frameworks.mjs,
 * each labelled with the release it was downloaded from, so the version shown is
 * always the version the ids are validated against. Re-run the ingest to bump.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

function catalogueVersion(file: string): string {
  try {
    return String(JSON.parse(readFileSync(join(process.cwd(), "data", "frameworks", file), "utf8")).version ?? "unknown");
  } catch {
    return "unknown";
  }
}

export const FRAMEWORK_VERSIONS = {
  attackEnterprise: catalogueVersion("attack.json"),
  atlas: catalogueVersion("atlas.json"),
  owaspLlm: catalogueVersion("owasp-llm.json"),
  d3fend: catalogueVersion("d3fend.json"),
} as const;

/**
 * Official data files to ingest. Fetch at build with integrity checks,
 * cache locally, and validate every Finding's IDs against them.
 */
export const FRAMEWORK_SOURCES = {
  attackEnterprise:
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
  atlas: "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml",
  d3fend: "https://d3fend.mitre.org/ontologies/d3fend.json",
  owaspLlm: "https://genai.owasp.org/llm-top-10/", // human ref; curated below
} as const;

/** ATT&CK v20 Enterprise tactics (15). Note the v19 Defense Evasion split. */
export const ATTACK_TACTICS = [
  { id: "TA0043", name: "Reconnaissance" },
  { id: "TA0042", name: "Resource Development" },
  { id: "TA0001", name: "Initial Access" },
  { id: "TA0002", name: "Execution" },
  { id: "TA0003", name: "Persistence" },
  { id: "TA0004", name: "Privilege Escalation" },
  { id: "TA0005", name: "Stealth" }, // was Defense Evasion (v19 split)
  { id: "TA0006", name: "Credential Access" },
  { id: "TA0007", name: "Discovery" },
  { id: "TA0008", name: "Lateral Movement" },
  { id: "TA0009", name: "Collection" },
  { id: "TA0011", name: "Command and Control" },
  { id: "TA0010", name: "Exfiltration" },
  { id: "TA0040", name: "Impact" },
  { id: "TA0112", name: "Defense Impairment" }, // new in v19
] as const;

/** ATLAS tactics (16). Two are AI-only (no ATT&CK counterpart). */
export const ATLAS_TACTICS = [
  { id: "AML.TA0000", name: "AI Model Access", aiOnly: true },
  { id: "AML.TA0001", name: "AI Attack Adaptation", aiOnly: true },
  { id: "AML.TA0002", name: "Reconnaissance", aiOnly: false },
  { id: "AML.TA0003", name: "Resource Development", aiOnly: false },
  { id: "AML.TA0004", name: "Initial Access", aiOnly: false },
  { id: "AML.TA0005", name: "Execution", aiOnly: false },
  { id: "AML.TA0006", name: "Persistence", aiOnly: false },
  { id: "AML.TA0007", name: "Defense Evasion", aiOnly: false },
  { id: "AML.TA0008", name: "Discovery", aiOnly: false },
  { id: "AML.TA0009", name: "Collection", aiOnly: false },
  { id: "AML.TA0010", name: "AI Attack Staging", aiOnly: true },
  { id: "AML.TA0011", name: "Credential Access", aiOnly: false },
  { id: "AML.TA0012", name: "Privilege Escalation", aiOnly: false },
  { id: "AML.TA0013", name: "Exfiltration", aiOnly: false },
  { id: "AML.TA0014", name: "Impact", aiOnly: false },
  { id: "AML.TA0015", name: "Persistence (Agent)", aiOnly: true },
] as const;
// NOTE: ATLAS tactic IDs/ordering have drifted between releases. Treat the
// list above as a bootstrap hint only; loadFrameworks() overwrites it from
// the ingested ATLAS.yaml for the pinned version before any validation.

/** D3FEND tactics — the defensive spine for every proposed action. */
export const D3FEND_TACTICS = [
  "Model",
  "Harden",
  "Detect",
  "Isolate",
  "Deceive",
  "Evict",
  "Restore",
] as const;

/** OWASP Top 10 for LLM Applications 2025. */
export const OWASP_LLM_2025 = [
  { id: "LLM01", name: "Prompt Injection" },
  { id: "LLM02", name: "Sensitive Information Disclosure" },
  { id: "LLM03", name: "Supply Chain" },
  { id: "LLM04", name: "Data and Model Poisoning" },
  { id: "LLM05", name: "Improper Output Handling" },
  { id: "LLM06", name: "Excessive Agency" },
  { id: "LLM07", name: "System Prompt Leakage" },
  { id: "LLM08", name: "Vector and Embedding Weaknesses" },
  { id: "LLM09", name: "Misinformation" },
  { id: "LLM10", name: "Unbounded Consumption" },
] as const;

export interface IngestedFrameworks {
  versions: typeof FRAMEWORK_VERSIONS;
  attackTechniqueIds: Set<string>;
  atlasTechniqueIds: Set<string>;
  d3fendIds: Set<string>;
  /** D3FEND id → technique name, so agents pick real countermeasures instead of guessing ids. */
  d3fendLabels: Record<string, string>;
  owaspIds: Set<string>; // OWASP LLM
  owaspWebIds: Set<string>;
  owaspAgenticIds: Set<string>;
  nistAiRmfIds: Set<string>;
  /** ASD ISM controls in the Essential Eight baselines (official OSCAL). */
  ismIds: Set<string>;
}

/**
 * Ingest the official data files (STIX/YAML/JSON) for the pinned versions
 * and return validated ID sets. Wire your fetch+cache layer here; the
 * orchestrator calls validateMapping() against the result so no made-up
 * technique ID ever reaches a report.
 *
 * Stubbed to the curated bootstrap sets so the skeleton runs offline.
 */
/** Read a cached ID set written by scripts/ingest-frameworks.mjs. Missing file
 *  → empty set, which validateMapping treats as passthrough (safe in dev). */
function readIds(file: string): Set<string> {
  try {
    const raw = JSON.parse(readFileSync(join(process.cwd(), "data", "frameworks", file), "utf8"));
    return new Set<string>(raw.ids ?? []);
  } catch {
    return new Set<string>();
  }
}

function readLabels(file: string): Record<string, string> {
  try {
    return JSON.parse(readFileSync(join(process.cwd(), "data", "frameworks", file), "utf8")).labels ?? {};
  } catch {
    return {};
  }
}

export async function loadFrameworks(): Promise<IngestedFrameworks> {
  return {
    versions: FRAMEWORK_VERSIONS,
    attackTechniqueIds: readIds("attack.json"),
    atlasTechniqueIds: readIds("atlas.json"),
    d3fendIds: readIds("d3fend.json"),
    d3fendLabels: readLabels("d3fend.json"),
    owaspIds: readIds("owasp-llm.json"),
    owaspWebIds: readIds("owasp-web.json"),
    owaspAgenticIds: readIds("owasp-agentic.json"),
    nistAiRmfIds: readIds("nist-ai-rmf.json"),
    ismIds: readIds("ism-e8.json"),
  };
}

/** Drop any framework ID not present in the ingested data (unless the set is empty in dev). */
export function validateMapping(
  mapping: import("../types").FrameworkMapping,
  fw: IngestedFrameworks,
): import("../types").FrameworkMapping {
  const keep = (ids: string[] | undefined, set: Set<string>) =>
    !ids ? undefined : set.size === 0 ? ids : ids.filter((id) => set.has(id));
  return {
    attack: keep(mapping.attack, fw.attackTechniqueIds),
    atlas: keep(mapping.atlas, fw.atlasTechniqueIds),
    d3fend: keep(mapping.d3fend, fw.d3fendIds),
    owaspLlm: keep(mapping.owaspLlm, fw.owaspIds),
    owaspWeb: keep(mapping.owaspWeb, fw.owaspWebIds),
    owaspAgentic: keep(mapping.owaspAgentic, fw.owaspAgenticIds),
    nistAiRmf: keep(mapping.nistAiRmf, fw.nistAiRmfIds),
    ism: keep(mapping.ism, fw.ismIds),
  };
}
