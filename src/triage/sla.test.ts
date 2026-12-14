import { test } from "node:test";
import assert from "node:assert/strict";
import { slaStatus, triageSummary, type TriageRecord } from "./sla";
import type { Finding } from "../types";

const f = (id: string, severity: Finding["severity"], over: Partial<Finding> = {}): Finding =>
  ({ id, checkId: "x." + id, assetKind: "surface", assetRef: "h", title: id, description: "", severity, evidence: [], mapping: {}, confidence: "high", ...over });

const rec = (findingId: string, state: TriageRecord["state"]): TriageRecord => ({ findingId, state, by: "sam", at: "2026-12-01T00:00:00Z" });

test("a high finding open past 30 days is breached; the same finding accepted is not", () => {
  const now = new Date("2026-12-14T00:00:00Z");
  const firstSeen = "2026-11-01T00:00:00Z"; // 43 days old
  assert.equal(slaStatus(f("1", "high"), firstSeen, now).breached, true);
  assert.equal(slaStatus(f("1", "high"), firstSeen, now, rec("1", "accepted")).breached, false);
  assert.equal(slaStatus(f("1", "high"), firstSeen, now, rec("1", "false_positive")).breached, false);
});

test("a critical finding inside its 7-day window is not yet breached and reports days remaining", () => {
  const now = new Date("2026-12-14T00:00:00Z");
  const s = slaStatus(f("2", "critical"), "2026-12-10T00:00:00Z", now); // 4 days old, SLA 7
  assert.equal(s.breached, false);
  assert.equal(s.slaDays, 7);
  assert.equal(s.dueInDays, 3);
});

test("info findings have no SLA", () => {
  const s = slaStatus(f("3", "info"), "2020-01-01T00:00:00Z", new Date("2026-12-14T00:00:00Z"));
  assert.equal(s.slaDays, null);
  assert.equal(s.breached, false);
});

test("triageSummary tallies states, counts breaches and ranks the overdue queue by severity", () => {
  const now = new Date("2026-12-14T00:00:00Z");
  const findings = [f("c", "critical"), f("h", "high"), f("m", "medium"), f("fp", "high"), f("cand", "high", { candidate: true })];
  const firstSeen = { c: "2026-11-01T00:00:00Z", h: "2026-11-01T00:00:00Z", m: "2026-12-13T00:00:00Z", fp: "2026-01-01T00:00:00Z", cand: "2026-01-01T00:00:00Z" };
  const records = { fp: rec("fp", "false_positive") };
  const sum = triageSummary(findings, firstSeen, records, now);
  assert.equal(sum.total, 4); // candidate excluded
  assert.equal(sum.byState.false_positive, 1);
  assert.equal(sum.byState.open, 3);
  assert.equal(sum.breached, 2); // c and h overdue; m within SLA; fp accepted-out; cand excluded
  assert.equal(sum.overdue[0]!.severity, "critical"); // critical ranks first
  assert.ok(sum.overdue.every((o) => o.findingId !== "fp" && o.findingId !== "cand"));
});
