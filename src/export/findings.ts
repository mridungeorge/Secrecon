import type { Finding } from "../types";

/** Deterministic CSV of findings for import into a tracker, SIEM or spreadsheet. Masked evidence only. */
const esc = (v: unknown): string => {
  const s = v == null ? "" : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
const COLUMNS: [string, (f: Finding) => unknown][] = [
  ["id", (f) => f.id],
  ["checkId", (f) => f.checkId],
  ["assetKind", (f) => f.assetKind],
  ["assetRef", (f) => f.assetRef],
  ["severity", (f) => f.severity],
  ["priority", (f) => f.priority ?? ""],
  ["confidence", (f) => f.confidence],
  ["candidate", (f) => (f.candidate ? "yes" : "")],
  ["title", (f) => f.title],
  ["cves", (f) => (f.cves ?? []).join(" ")],
  ["kev", (f) => (f.intel?.kev?.length ? "yes" : "")],
  ["epss", (f) => (f.intel?.epss ?? "")],
  ["attack", (f) => (f.mapping.attack ?? []).join(" ")],
  ["atlas", (f) => (f.mapping.atlas ?? []).join(" ")],
  ["owaspLlm", (f) => (f.mapping.owaspLlm ?? []).join(" ")],
  ["owaspWeb", (f) => (f.mapping.owaspWeb ?? []).join(" ")],
  ["ism", (f) => (f.mapping.ism ?? []).join(" ")],
  ["evidenceCount", (f) => f.evidence.length],
];

export function findingsCsv(findings: Finding[]): string {
  const rows = [COLUMNS.map(([h]) => h).join(",")];
  for (const f of findings) rows.push(COLUMNS.map(([, get]) => esc(get(f))).join(","));
  return rows.join("\r\n") + "\r\n";
}
