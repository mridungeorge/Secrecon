import type { Finding, FrameworkMapping, Severity } from "../src/types";
import { redact } from "../src/redactText";

/**
 * Ready-to-paste prompts for a general AI assistant (Claude, ChatGPT), so an
 * operator can get a second opinion on a fix. Runs in the browser: nothing is
 * sent anywhere until the operator presses a button. Evidence is redacted again
 * here, and every prompt asks for defensive help only.
 */

export type Assistant = "claude" | "chatgpt";

/** The fields a prompt uses, so the console's lighter finding type fits too. */
export type PromptFinding = Pick<Finding, "checkId" | "assetRef" | "title" | "description" | "severity" | "evidence" | "mapping" | "cves" | "priority"> & {
  confidence?: Finding["confidence"];
};

/** Longest prompt sent inside a link; longer ones are pasted from the clipboard. */
export const MAX_URL_PROMPT = 3500;
const EVIDENCE_LINES = 12;
const EVIDENCE_CHARS = 240;
const RUN_FINDINGS = 15;

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const FRAMEWORKS: [keyof FrameworkMapping, string][] = [
  ["attack", "MITRE ATT&CK"], ["atlas", "MITRE ATLAS"], ["owaspLlm", "OWASP LLM Top 10"],
  ["owaspWeb", "OWASP Top 10"], ["owaspAgentic", "OWASP Agentic Top 10"], ["d3fend", "MITRE D3FEND"],
  ["ism", "ASD ISM"], ["nistAiRmf", "NIST AI RMF"],
];

const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

function mappings(m: FrameworkMapping): string[] {
  return FRAMEWORKS.flatMap(([k, name]) => (m[k]?.length ? [`${name}: ${m[k]!.join(", ")}`] : []));
}

const PREAMBLE =
  "I am securing a system I own or am authorised to assess. A defensive scanner (SecRecon) reported the finding below. " +
  "Help me fix it. Do not write exploit code or attack steps; defensive guidance only.";

const ASK = [
  "Please:",
  "1. Explain the risk in plain language and how likely it is to matter.",
  "2. Say how I can confirm the finding is real, using read-only checks.",
  "3. Give the exact fix, with configuration or code for common stacks, and how to verify it worked.",
  "4. List anything the fix could break, and how to roll it back.",
];

/** A prompt for one finding, with its proposed fix when there is one. */
export function findingPrompt(f: PromptFinding, plan?: string): string {
  const shown = f.evidence.slice(0, EVIDENCE_LINES).map((l) => "- " + clip(redact(l), EVIDENCE_CHARS));
  const hidden = f.evidence.length - shown.length;
  const lines = [
    PREAMBLE,
    "",
    `Finding: ${f.title}`,
    `Severity: ${f.severity}${f.confidence ? ` (confidence: ${f.confidence})` : ""}`,
    `Asset: ${redact(f.assetRef)}`,
    `Check: ${f.checkId}`,
    "",
    clip(redact(f.description), 800),
    "",
    "Evidence:",
    ...shown,
    ...(hidden > 0 ? [`(${hidden} more evidence line${hidden === 1 ? "" : "s"} not shown)`] : []),
    ...(f.cves?.length ? ["", `CVEs: ${f.cves.slice(0, 12).join(", ")}`] : []),
    ...(mappings(f.mapping).length ? ["", "Framework mappings:", ...mappings(f.mapping).map((m) => "- " + m)] : []),
    ...(plan ? ["", "Proposed fix from the scanner:", clip(redact(plan), 1200)] : []),
    "",
    ...ASK,
  ];
  return lines.join("\n");
}

/** A prompt for a whole run: the most severe findings first, to prioritise the work. */
export function runPrompt(findings: PromptFinding[]): string {
  const sorted = [...findings].sort((a, b) => RANK[a.severity] - RANK[b.severity] || (b.priority ?? 0) - (a.priority ?? 0));
  const top = sorted.slice(0, RUN_FINDINGS);
  const left = sorted.length - top.length;
  return [
    "I am securing systems I own or am authorised to assess. A defensive scanner (SecRecon) reported the findings below. " +
      "Help me plan the fixes. Do not write exploit code or attack steps; defensive guidance only.",
    "",
    `${sorted.length} findings in total, most severe first:`,
    ...top.map((f, i) => `${i + 1}. [${f.severity}] ${f.title} (${redact(f.assetRef)}; ${f.checkId})`),
    ...(left > 0 ? [`(${left} lower-priority finding${left === 1 ? "" : "s"} not listed)`] : []),
    "",
    "Please:",
    "1. Group related findings and say which ones could combine into a bigger risk.",
    "2. Give a fix order: what to do today, this week and this month, with the reason.",
    "3. For the top three, give concrete fixes and how to verify each one.",
    "4. Point out anything that looks like a false positive I should check first.",
  ].join("\n");
}

/** Open the assistant with the prompt prefilled, or empty when the prompt is too long for a link. */
export function assistantUrl(a: Assistant, prompt: string): string {
  const base = a === "claude" ? "https://claude.ai/new" : "https://chatgpt.com/";
  return prompt.length > MAX_URL_PROMPT ? base : `${base}?q=${encodeURIComponent(prompt)}`;
}
