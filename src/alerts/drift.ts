import type { Finding, Severity } from "../types";

/**
 * Drift between two engagements of the same scope. A finding's id is a stable
 * hash of (asset, check), so the same exposure keeps the same id across runs.
 */
export interface FindingRef { id: string; checkId: string; title: string; severity: Severity; assetRef: string; candidate?: boolean }
export interface Drift {
  firstRun: boolean;
  added: FindingRef[];
  resolved: FindingRef[];
  /** Same finding as before, but worse: higher severity or a higher count (e.g. more breached accounts). */
  worsened: FindingRef[];
  unchanged: number;
  /** What a notification is sent for: new or worsened high/critical findings, and newly discovered assets. */
  alertable: FindingRef[];
}

const ref = (f: Finding): FindingRef => ({ id: f.id, checkId: f.checkId, title: f.title, severity: f.severity, assetRef: f.assetRef, candidate: f.candidate });

/**
 * Checks that need tier-1 active probing. A scheduled (unattended) run never
 * probes, so it cannot see these; they are left out of its comparison rather
 * than reported as "resolved".
 */
export const isActiveCheck = (checkId: string) =>
  checkId.startsWith("network.") || (checkId.startsWith("ai.") && checkId !== "ai.excessive_agency.tool_scope");

export function diffFindings(previous: Finding[] | null, current: Finding[], opts: { passiveOnly?: boolean } = {}): Drift {
  if (!previous) return { firstRun: true, added: [], resolved: [], worsened: [], unchanged: current.length, alertable: [] };
  const prev = opts.passiveOnly ? previous.filter((f) => !isActiveCheck(f.checkId)) : previous;
  const before = new Set(prev.map((f) => f.id));
  const now = new Set(current.map((f) => f.id));
  const added = current.filter((f) => !before.has(f.id)).map(ref);
  const resolved = prev.filter((f) => !now.has(f.id)).map(ref);
  const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const byId = new Map(prev.map((f) => [f.id, f]));
  const worsened = current.filter((f) => {
    const old = byId.get(f.id);
    if (!old) return false;
    const grew = Object.entries(f.metrics ?? {}).some(([k, v]) => v > (old.metrics?.[k] ?? 0));
    return RANK[f.severity] > RANK[old.severity] || grew;
  }).map(ref);
  const serious = (f: FindingRef) => f.severity === "high" || f.severity === "critical";
  return {
    firstRun: false,
    added,
    resolved,
    worsened,
    unchanged: current.length - added.length - worsened.length,
    alertable: [...added.filter((f) => f.candidate || serious(f)), ...worsened.filter(serious)],
  };
}
