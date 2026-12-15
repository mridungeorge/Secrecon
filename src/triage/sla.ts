import type { Finding, Severity } from "../types";

/**
 * Triage state and remediation SLA. Findings do not just appear and vanish:
 * an analyst accepts a risk, marks a false positive, or tracks remediation,
 * and each open finding has a time budget by severity. This is the operational
 * layer a real programme needs on top of raw findings. All pure, so it is fully
 * unit-tested and carries no I/O.
 */
export type TriageState = "open" | "remediating" | "accepted" | "false_positive" | "resolved";
export const TRIAGE_STATES: TriageState[] = ["open", "remediating", "accepted", "false_positive", "resolved"];

export interface TriageRecord {
  findingId: string;
  state: TriageState;
  by: string; // who set it
  at: string; // ISO
  note?: string;
}

/** Days to remediate by severity. SecRecon's own defaults (critical is tightest), not ASD-mandated timeframes. */
export const SLA_DAYS: Record<Severity, number | null> = { critical: 7, high: 30, medium: 90, low: 180, info: null };

/** True when this state still counts against the SLA clock (not closed out). */
const OPEN_STATES = new Set<TriageState>(["open", "remediating"]);

export interface SlaStatus {
  state: TriageState;
  ageDays: number;
  slaDays: number | null;
  dueBy: string | null;
  breached: boolean;
  dueInDays: number | null;
}

/** SLA status for one finding, given when it was first seen and its triage record (if any). */
export function slaStatus(finding: Finding, firstSeenISO: string, now: Date, record?: TriageRecord): SlaStatus {
  const state = record?.state ?? "open";
  const firstSeen = Date.parse(firstSeenISO);
  const ageDays = Math.max(0, Math.floor((now.getTime() - firstSeen) / 86_400_000));
  const slaDays = SLA_DAYS[finding.severity];
  if (slaDays == null) return { state, ageDays, slaDays: null, dueBy: null, breached: false, dueInDays: null };
  const dueBy = new Date(firstSeen + slaDays * 86_400_000);
  const dueInDays = Math.ceil((dueBy.getTime() - now.getTime()) / 86_400_000);
  const breached = OPEN_STATES.has(state) && now.getTime() > dueBy.getTime();
  return { state, ageDays, slaDays, dueBy: dueBy.toISOString(), breached, dueInDays };
}

export interface TriageSummary {
  total: number;
  byState: Record<TriageState, number>;
  breached: number;
  /** Open findings past SLA, worst first — the operator's actual work queue. */
  overdue: { findingId: string; checkId: string; severity: Severity; ageDays: number; overdueByDays: number }[];
}

/** Programme-level view over a set of findings with their first-seen times and triage records. */
export function triageSummary(
  findings: Finding[],
  firstSeen: Record<string, string>,
  records: Record<string, TriageRecord>,
  now: Date,
): TriageSummary {
  const byState: Record<TriageState, number> = { open: 0, remediating: 0, accepted: 0, false_positive: 0, resolved: 0 };
  const overdue: TriageSummary["overdue"] = [];
  let breached = 0;
  for (const f of findings) {
    if (f.candidate) continue;
    const s = slaStatus(f, firstSeen[f.id] ?? now.toISOString(), now, records[f.id]);
    byState[s.state]++;
    if (s.breached) {
      breached++;
      overdue.push({ findingId: f.id, checkId: f.checkId, severity: f.severity, ageDays: s.ageDays, overdueByDays: -(s.dueInDays ?? 0) });
    }
  }
  const sevRank: Severity[] = ["critical", "high", "medium", "low", "info"];
  overdue.sort((a, b) => sevRank.indexOf(a.severity) - sevRank.indexOf(b.severity) || b.overdueByDays - a.overdueByDays);
  return { total: findings.filter((f) => !f.candidate).length, byState, breached, overdue };
}
