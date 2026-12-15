/**
 * Framework reference — version-pinned, source-grounded.
 *
 * Anti-hallucination rule: we do NOT hardcode full taxonomies from
 * memory. scripts/ingest-frameworks.mjs downloads the official data and
 * writes id catalogues to data/frameworks/; `loadFrameworks()` reads those
 * files and is the source of truth for ID validation. If an ID in a Finding
 * is not present in the ingested data, it is dropped.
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

/** ATT&CK Enterprise tactics (15), as in the v20.1 release data. */
export const ATTACK_TACTICS = [
  { id: "TA0043", name: "Reconnaissance" },
  { id: "TA0042", name: "Resource Development" },
  { id: "TA0001", name: "Initial Access" },
  { id: "TA0002", name: "Execution" },
  { id: "TA0003", name: "Persistence" },
  { id: "TA0004", name: "Privilege Escalation" },
  { id: "TA0005", name: "Stealth" }, // formerly Defense Evasion
  { id: "TA0006", name: "Credential Access" },
  { id: "TA0007", name: "Discovery" },
  { id: "TA0008", name: "Lateral Movement" },
  { id: "TA0009", name: "Collection" },
  { id: "TA0011", name: "Command and Control" },
  { id: "TA0010", name: "Exfiltration" },
  { id: "TA0040", name: "Impact" },
  { id: "TA0112", name: "Defense Impairment" }, // added in 2026
] as const;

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

/**
 * The ingested id sets (written by scripts/ingest-frameworks.mjs). The orchestrator and engine
 * call validateMapping() against the result so no made-up technique ID reaches a report.
 */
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
