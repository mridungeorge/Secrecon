import { test } from "node:test";
import assert from "node:assert/strict";
import { MemoryStore } from "./memory";
import type { EngagementSnapshot } from "./types";
import type { Finding } from "../../src/types";

const finding = (id: string): Finding =>
  ({ id, checkId: "x." + id, assetKind: "surface", assetRef: "h", title: id, description: "", severity: "high", evidence: [], mapping: {}, confidence: "high" });

const snap = (startedAt: string, ids: string[]): EngagementSnapshot =>
  ({ id: "e" + startedAt, scopeId: "s1", scopeHash: "h", startedAt, finishedAt: startedAt, findings: ids.map(finding), actions: [], detections: [], coverage: [], posture: 50 });

test("memory store persists triage records per tenant and finding", async () => {
  const s = new MemoryStore();
  await s.setTriage("t1", { findingId: "f1", state: "accepted", by: "sam", at: "2026-12-14T00:00:00Z", note: "known risk" });
  await s.setTriage("t1", { findingId: "f2", state: "remediating", by: "sam", at: "2026-12-14T00:00:00Z" });
  await s.setTriage("t2", { findingId: "f1", state: "false_positive", by: "lee", at: "2026-12-14T00:00:00Z" });
  const t1 = await s.getTriage("t1");
  assert.equal(t1.f1!.state, "accepted");
  assert.equal(t1.f2!.state, "remediating");
  assert.equal(Object.keys(t1).length, 2); // t2's record is isolated
  assert.equal((await s.getTriage("t2")).f1!.state, "false_positive");
});

test("firstSeenOf returns the earliest snapshot start that still contains each finding", async () => {
  const s = new MemoryStore();
  await s.setSnapshot("t1", snap("2026-11-01T00:00:00Z", ["old", "both"]));
  await s.setSnapshot("t1", snap("2026-12-01T00:00:00Z", ["both", "new"]));
  const seen = await s.firstSeenOf("t1", "s1");
  assert.equal(seen.old, "2026-11-01T00:00:00Z");
  assert.equal(seen.both, "2026-11-01T00:00:00Z"); // first appearance wins
  assert.equal(seen.new, "2026-12-01T00:00:00Z");
});
