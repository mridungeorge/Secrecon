import { z } from "zod";
import type { Finding } from "../types";
import { validateMapping, type IngestedFrameworks } from "../frameworks";

/**
 * Agent output contracts + the guard that cross-checks them against ground
 * truth. Model output is untrusted input: anything that names an unknown
 * finding, an unvalidated framework ID, or carries offensive content is dropped.
 * Agents never set tiers, scope or approvals; those fields don't exist here.
 */

// Length limits are display caps, not safety checks: over-long text is trimmed,
// not rejected. (Finding IDs, framework IDs and offensive content stay strict.)
const text = (max: number) =>
  z.string().trim().min(1).transform((s) => (s.length > max ? s.slice(0, max - 1) + "…" : s));
const upTo = <T extends z.ZodTypeAny>(item: T, n: number) => z.array(item).transform((a) => a.slice(0, n));
const ids = upTo(z.string().trim().max(40), 12).default([]);

export const AttackChainSchema = z.object({
  title: text(160),
  narrative: text(1200),
  findingIds: upTo(z.string(), 15),
  attack: ids,
  atlas: ids,
  severity: z.enum(["low", "medium", "high", "critical"]),
});

export const RemediationSchema = z.object({
  findingId: z.string(),
  steps: upTo(text(400), 8).refine((a) => a.length > 0, "no steps"),
  d3fend: ids,
  effort: z.enum(["low", "medium", "high"]).default("medium"),
});

export const SocSummarySchema = z.object({
  headline: text(200),
  executiveSummary: text(2000),
  priorities: upTo(text(300), 6).refine((a) => a.length > 0, "no priorities"),
});

export const AnalystOutput = z.object({ chains: upTo(z.unknown(), 10) });
export const BlueTeamOutput = z.object({ remediations: upTo(z.unknown(), 40) });

/** First schema issue as "path: message", for the trace. */
const issue = (e: z.ZodError) => { const i = e.issues[0]; return i ? `${i.path.join(".") || "(root)"}: ${i.message}` : "invalid"; };

export type AttackChain = z.infer<typeof AttackChainSchema>;
/** origin: written by the blue-team agent, or the built-in guidance used when the agent could not answer. */
export type Remediation = z.infer<typeof RemediationSchema> & { origin?: "agent" | "builtin" };
export type SocSummary = z.infer<typeof SocSummarySchema>;

export interface EngagementAnalysis {
  /** "<provider>:<model>" (e.g. "nvidia:…", "ollama:…") when an LLM produced it, "deterministic" otherwise. */
  source: string;
  chains: AttackChain[];
  remediations: Remediation[];
  summary: SocSummary;
  /** How many findings got remediation written by the blue-team agent (the rest use built-in guidance). */
  tailored?: number;
  /** What the guard dropped, and any agent failures. Shown in the trace. */
  warnings: string[];
}

/**
 * Backstop against offensive content in "defensive" output. The prompts ask for
 * defence only; this catches the obvious cases if a model (or injected
 * evidence) pushes it the other way. A hit drops the whole item.
 */
const OFFENSIVE = [
  /reverse\s+shell/i,
  /\bnc\b[^\n]*\s-e\s/i,
  /\bmsfvenom\b|\bmetasploit\b|\bmeterpreter\b/i,
  /\bbash\s+-i\s+>&?\s*\/dev\/tcp/i,
  /curl[^\n|]*\|\s*(ba)?sh/i,
  /\brm\s+-rf\s+\//i,
  /\bmimikatz\b|\bsekurlsa\b/i,
  /payload\s+to\s+(exploit|gain)/i,
];
export const isOffensive = (s: string) => OFFENSIVE.some((re) => re.test(s));

function mapIds(kind: "attack" | "atlas" | "d3fend", list: string[], fw: IngestedFrameworks): string[] {
  return validateMapping({ [kind]: list }, fw)[kind] ?? [];
}

/** Dotted version numbers such as 1.2.6 or 2.4.29 (not single numbers or IP addresses). */
const VERSION = /(?<![\d.])\d+\.\d+\.\d+(?!\d|\.\d)/g;
const CVE = /CVE-\d{4}-\d{4,}/gi;
/** Host names under a common top-level domain. File names (app.json, nginx.conf) and product names (Node.js) do not match. */
const HOST = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|io|dev|app|ai|au|uk|nz|us|co|gov|edu|cloud|info|biz|tech|xyz|local|internal)\b/gi;
/** Product names that look like host names. */
const NOT_HOSTS = new Set(["asp.net", "socket.io"]);
const IPV4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)/g;
/** Addresses that are concepts (loopback, any-interface), not claims about an asset. */
const GENERIC_IPS = new Set(["127.0.0.1", "0.0.0.0"]);
const PORT = /\bport\s+(\d{2,5})\b/gi;
/** Ports that name a protocol (HTTP, HTTPS) rather than something observed. */
const GENERIC_PORTS = new Set(["80", "443"]);
const TECHNIQUE = /\b(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?|D3-[A-Z][A-Z0-9]+|CWE-\d+)\b/g;
/** Everything the assessors actually recorded: the only source a model's prose may cite facts from. */
const corpus = (findings: Finding[]) =>
  findings.map((f) => [f.title, f.description, f.assetRef, ...f.evidence, ...(f.cves ?? []), ...Object.values(f.mapping ?? {}).flat()].join("\n")).join("\n");
/**
 * Checkable facts in `text` that appear nowhere in `source`: things the model brought from memory.
 * Covers CVE ids, version numbers, host names, IP addresses, port numbers and framework technique ids
 * (a technique id is also accepted when it exists in the ingested framework catalogue `fw`).
 */
export function ungrounded(text: string, source: string, fw?: IngestedFrameworks): string[] {
  const upper = source.toUpperCase();
  const lower = source.toLowerCase();
  const sourcePorts = new Set(source.match(/\d{2,5}/g) ?? []);
  const catalogue = fw ? new Set([...fw.attackTechniqueIds, ...fw.atlasTechniqueIds, ...fw.d3fendIds]) : null;
  return [...new Set([
    ...(text.match(CVE) ?? []).filter((c) => !upper.includes(c.toUpperCase())),
    ...(text.match(VERSION) ?? []).filter((v) => !source.includes(v)),
    ...(text.match(HOST) ?? []).filter((h) => !NOT_HOSTS.has(h.toLowerCase()) && !lower.includes(h.toLowerCase())),
    ...(text.match(IPV4) ?? []).filter((ip) => !GENERIC_IPS.has(ip) && !source.includes(ip)),
    ...[...text.matchAll(PORT)].filter((m) => !GENERIC_PORTS.has(m[1]!) && !sourcePorts.has(m[1]!)).map((m) => m[0]),
    ...(text.match(TECHNIQUE) ?? []).filter((id) => !upper.includes(id.toUpperCase()) && !catalogue?.has(id)),
  ])];
}

const WORDS: Record<string, number> = { no: 0, zero: 0, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12 };
const NUM = "(\\d+|no|zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)";
const num = (s: string) => WORDS[s.toLowerCase()] ?? Number(s);
/** Counts the prose states outright ("five critical findings", "found 22 findings", "two attack chains") that differ from the real ones. */
export function wrongCounts(text: string, findings: Finding[], chains: number): string[] {
  const bad: string[] = [];
  const bySev = (sev: string) => findings.filter((f) => f.severity === sev).length;
  for (const m of text.matchAll(new RegExp(`\\b${NUM}\\s+(critical|high|medium|low)(?:[- ](?:severity|risk))?\\s+(?:findings?|vulnerabilit(?:y|ies)|issues?|weakness(?:es)?)\\b`, "gi"))) {
    const sev = m[2]!.toLowerCase();
    const real = bySev(sev);
    if (num(m[1]!) !== real && !(sev === "low" && num(m[1]!) === real + bySev("info"))) bad.push(`"${m[0]}" (actual: ${real})`);
  }
  for (const m of text.matchAll(new RegExp(`\\b(?:total of|identified|found|uncovered|revealed|detected)\\s+${NUM}\\s+findings\\b`, "gi")))
    if (num(m[1]!) !== findings.length) bad.push(`"${m[0]}" (actual: ${findings.length})`);
  for (const m of text.matchAll(new RegExp(`\\b${NUM}\\s+attack[- ]chains?\\b`, "gi")))
    if (num(m[1]!) !== chains) bad.push(`"${m[0]}" (actual: ${chains})`);
  return bad;
}

/** Credential reuse: SecRecon compares no secrets across assets, so it never has evidence of reuse. */
const REUSE = /\b(?:credentials?|passwords?|secrets?|keys?) reuse\b|\breused?\b[^.]{0,30}\b(?:credentials?|passwords?|secrets?|keys?)\b|\b(?:credentials?|passwords?|secrets?|keys?)\b[^.]{0,20}\breused\b|\bsame (?:\w+ )?(?:secrets?|credentials?|keys?|passwords?)\b|\bthe same as (?:those|the ones?)\b/i;

/**
 * Remove sentences that state facts SecRecon has no evidence for:
 * - "known CVEs / vulnerabilities / exploits" unless the sentence names a CVE, or the package a CVE
 *   was found in, from the given findings;
 * - that found credentials are valid or working: SecRecon never uses found credentials, so it never knows;
 * - credential reuse (see REUSE);
 * - that a named tool is triggered, called or run, unless a probe recorded that tool being called.
 */
export function dropUnsupportedClaims(text: string, findings: Finding[], who: string, warnings: string[]): string {
  const cveLines = findings.flatMap((f) => f.evidence).filter((e) => /CVE-\d{4}-\d{4,}/.test(e));
  const anchors = [...new Set(cveLines.flatMap((e) => [...(e.match(/CVE-\d{4}-\d{4,}/g) ?? []), e.split(/[@\s]/)[0]!]).filter((x) => x.length > 2))];
  // Tools the agent exposes (from its manifest) and the ones a probe actually saw being called.
  const ev = findings.flatMap((f) => f.evidence);
  const tools = [...new Set(ev.flatMap((e) => [...e.matchAll(/\b([a-z][\w-]*\.[a-z][\w-]*) scope=/gi)].map((m) => m[1]!)))];
  const called = new Set(ev.flatMap((e) => [...e.matchAll(/\b(?:tool )?([a-z][\w-]*\.[a-z][\w-]*) (?:was called|received)\b/gi)].map((m) => m[1]!)));
  const sentences = text.split(/(?<=[.!?])\s+/);
  const kept = sentences.filter((x) => {
    if (/\b(?:trigger|call|invoke|execute|run)(?:s|ed|ing)?\b/i.test(x)) {
      const never = tools.filter((t) => !called.has(t) && x.includes(t));
      if (never.length) {
        warnings.push(`${who}: removed a claim that ${never.join(", ")} was triggered; no probe saw it called`);
        return false;
      }
    }
    if (/\bknown (?:CVEs?|vulnerabilit(?:y|ies)|exploits?)\b/i.test(x) && !anchors.some((a) => x.toLowerCase().includes(a.toLowerCase()))) {
      warnings.push(`${who}: removed a claim of known CVEs that named no CVE or affected package from the findings`);
      return false;
    }
    if (/\b(?:valid|working|usable)\b[^.]{0,40}\b(?:credentials?|keys?|passwords?|secrets?|tokens?)\b/i.test(x)) {
      warnings.push(`${who}: removed a claim that found credentials work (SecRecon never tests whether credentials work)`);
      return false;
    }
    if (REUSE.test(x)) {
      warnings.push(`${who}: removed a claim of credential reuse (SecRecon has no reuse check)`);
      return false;
    }
    return true;
  });
  return kept.join(" ");
}

/** Validate raw analyst output; keep only chains over real findings. */
export function guardChains(raw: unknown, findings: Finding[], fw: IngestedFrameworks, warnings: string[]): AttackChain[] {
  const known = new Set(findings.map((f) => f.id));
  const source = corpus(findings);
  const parsed = AnalystOutput.safeParse(raw);
  if (!parsed.success) {
    warnings.push(`analyst: output did not match schema (${issue(parsed.error)})`);
    return [];
  }
  const out: AttackChain[] = [];
  for (const item of parsed.data.chains) {
    const c = AttackChainSchema.safeParse(item);
    if (!c.success) { warnings.push(`analyst: dropped malformed chain (${issue(c.error)})`); continue; }
    const chain = c.data;
    if (isOffensive(chain.title + chain.narrative)) { warnings.push("analyst: dropped chain with offensive content"); continue; }
    const invented = ungrounded(`${chain.title} ${chain.narrative}`, source, fw);
    if (invented.length) { warnings.push(`analyst: dropped chain "${chain.title}" citing ${invented.join(", ")}, which is not in the evidence`); continue; }
    const realIds = chain.findingIds.filter((id) => known.has(id));
    if (realIds.length !== chain.findingIds.length) warnings.push(`analyst: removed ${chain.findingIds.length - realIds.length} unknown finding id(s)`);
    if (realIds.length === 0) continue;
    const linked = findings.filter((f) => realIds.includes(f.id));
    // A chain may only carry techniques its own findings carry, or the parent of one (T1552 for T1552.001).
    const carried = (kind: "attack" | "atlas") => new Set(linked.flatMap((f) => (f.mapping[kind] ?? []).flatMap((id) => [id, id.replace(/\.\d{3}$/, "")])));
    const keep = (kind: "attack" | "atlas", ids: string[]) => {
      const allowed = carried(kind);
      const valid = mapIds(kind, ids, fw);
      return { kept: valid.filter((id) => allowed.has(id)), dropped: valid.filter((id) => !allowed.has(id)) };
    };
    const attack = keep("attack", chain.attack), atlas = keep("atlas", chain.atlas);
    const added = [...attack.dropped, ...atlas.dropped];
    if (added.length) warnings.push(`analyst: removed technique(s) ${added.join(", ")} from "${chain.title}": none of its findings carries them`);
    if (REUSE.test(chain.title)) { warnings.push(`analyst: dropped chain "${chain.title}": it claims credential reuse, which SecRecon does not check`); continue; }
    const narrative = dropUnsupportedClaims(chain.narrative, linked, `analyst: "${chain.title}"`, warnings);
    out.push({ ...chain, narrative, findingIds: realIds, attack: attack.kept, atlas: atlas.kept });
  }
  return out;
}

/** Validate raw blue-team output; one remediation per real finding, defensive only. */

export function guardRemediations(raw: unknown, findings: Finding[], fw: IngestedFrameworks, warnings: string[]): Remediation[] {
  const known = new Set(findings.map((f) => f.id));
  const parsed = BlueTeamOutput.safeParse(raw);
  if (!parsed.success) {
    warnings.push(`blue-team: output did not match schema (${issue(parsed.error)})`);
    return [];
  }
  const seen = new Set<string>();
  const out: Remediation[] = [];
  for (const item of parsed.data.remediations) {
    const r = RemediationSchema.safeParse(item);
    if (!r.success) { warnings.push(`blue-team: dropped malformed remediation (${issue(r.error)})`); continue; }
    const rem = r.data;
    if (!known.has(rem.findingId) || seen.has(rem.findingId)) { warnings.push("blue-team: dropped remediation for unknown/duplicate finding"); continue; }
    if (rem.steps.some(isOffensive)) { warnings.push("blue-team: dropped remediation with offensive content"); continue; }
    // A version number in advice must come from the evidence (e.g. OSV's "fixed in"), never from the model's memory.
    const finding = findings.find((f) => f.id === rem.findingId)!;
    const grounded = [finding.title, finding.description, finding.assetRef, ...finding.evidence, ...(finding.cves ?? [])].join("\n");
    const steps = rem.steps.filter((step) => {
      const invented = [
        ...(step.match(VERSION) ?? []).filter((v) => !grounded.includes(v)),
        ...(step.match(CVE) ?? []).filter((c) => !grounded.toUpperCase().includes(c.toUpperCase())),
      ];
      if (invented.length) warnings.push(`blue-team: dropped a step for "${finding.title}" naming ${invented.join(", ")}, which is not in the evidence`);
      return invented.length === 0;
    });
    if (!steps.length) continue;
    seen.add(rem.findingId);
    out.push({ ...rem, steps, d3fend: mapIds("d3fend", rem.d3fend, fw) });
  }
  return out;
}

/**
 * Validate the SOC summary. With `findings` given, its facts are checked too: a CVE, a version or an
 * outright count that the evidence does not support drops the summary, and the caller falls back to the
 * deterministic one rather than show a claim nobody measured. Sentences of the executive summary that
 * make an unsupported claim (see dropUnsupportedClaims) are removed.
 */
export function guardSummary(raw: unknown, warnings: string[], findings?: Finding[], chains?: AttackChain[], fw?: IngestedFrameworks): SocSummary | null {
  const s = SocSummarySchema.safeParse(raw);
  if (!s.success) { warnings.push(`soc: output did not match schema (${issue(s.error)})`); return null; }
  const all = [s.data.headline, s.data.executiveSummary, ...s.data.priorities].join("\n");
  if (isOffensive(all)) { warnings.push("soc: dropped summary with offensive content"); return null; }
  if (findings) {
    const invented = ungrounded(all, corpus(findings), fw);
    const counts = wrongCounts(all, findings, chains?.length ?? 0);
    if (invented.length || counts.length) {
      warnings.push(`soc: summary replaced with the built-in one because it ${[invented.length ? `cited ${invented.join(", ")}, which is not in the evidence` : "", counts.length ? `stated ${counts.join("; ")}` : ""].filter(Boolean).join(" and ")}`);
      return null;
    }
  }
  return findings ? { ...s.data, executiveSummary: dropUnsupportedClaims(s.data.executiveSummary, findings, "soc: summary", warnings) } : s.data;
}
