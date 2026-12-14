import type { EngagementSnapshot, HistoryPoint } from "./types";

export function historyPoint(s: EngagementSnapshot): HistoryPoint {
  const real = s.findings.filter((f) => !f.candidate);
  return {
    id: s.id,
    startedAt: s.startedAt,
    posture: s.posture,
    total: real.length,
    critical: real.filter((f) => f.severity === "critical").length,
    high: real.filter((f) => f.severity === "high").length,
    added: s.drift?.added.length ?? 0,
    resolved: s.drift?.resolved.length ?? 0,
    coverage: s.coverage.length ? Math.round((s.coverage.filter((r) => r.covered).length / s.coverage.length) * 100) : 0,
    trigger: s.trigger ?? "manual",
  };
}
