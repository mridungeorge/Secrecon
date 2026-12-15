import type { Finding } from "../src/types";
import type { CoverageRow, DetectionRule } from "./db/types";

/**
 * Coverage runner — the v4 "adversary emulation for validation" result.
 *
 * For each finding, check whether a generated detection rule lists its checkId.
 * This is a mapping check only: it does not run the rule or prove it fires. A
 * finding with no covering rule is a blind spot (unless it's a config issue
 * fixed by hardening).
 */
export function buildCoverage(findings: Finding[], detections: DetectionRule[]): CoverageRow[] {
  return findings.map((f) => {
    const by = detections.filter((d) => d.coversChecks.includes(f.checkId)).map((d) => d.title);
    return { checkId: f.checkId, title: f.title, severity: f.severity, covered: by.length > 0, by };
  });
}

export function coverageSummary(rows: CoverageRow[]): { covered: number; total: number; pct: number } {
  const total = rows.length;
  const covered = rows.filter((r) => r.covered).length;
  return { covered, total, pct: total ? Math.round((covered / total) * 100) : 0 };
}
