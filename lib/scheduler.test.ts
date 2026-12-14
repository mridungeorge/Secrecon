import { test } from "node:test";
import assert from "node:assert/strict";
import { getStore } from "./store";
import { acquireEngagement } from "./rateLimit";
import { runDueScopes } from "./scheduler";
import type { ScopeManifest } from "../src/authorization/scope.schema";
import type { EngagementSnapshot } from "./db/types";

// Only the decision paths are exercised here; a due scope would start a real engagement.
const manifest = (scopeId: string, cadence: "off" | "daily" | "weekly") =>
  ({ version: 1, scopeId, attestation: {}, policy: { cadence, approvers: ["sam"] }, assets: [] } as unknown as ScopeManifest);
const snapAt = (scopeId: string, startedAt: string): EngagementSnapshot =>
  ({ id: "e-" + scopeId, scopeId, scopeHash: "h", startedAt, finishedAt: startedAt, findings: [], actions: [], detections: [], coverage: [], posture: 100 });

test("scheduler skips a scope that ran within its period, and never lists cadence 'off'", async () => {
  const s = getStore();
  const now = Date.parse("2026-12-14T12:00:00Z");
  await s.saveScope("sched-t1", manifest("sched-recent", "daily"));
  await s.setSnapshot("sched-t1", snapAt("sched-recent", "2026-12-14T06:00:00Z"));
  await s.saveScope("sched-t1", manifest("sched-off", "off"));
  const rs = (await runDueScopes(now)).filter((r) => r.tenantId === "sched-t1");
  assert.deepEqual(rs.map((r) => [r.scopeId, r.ran, r.detail]), [["sched-recent", false, "not due"]]);
});

test("scheduler does not start a second run while the tenant already has one", async () => {
  const s = getStore();
  const now = Date.parse("2026-12-14T12:00:00Z");
  await s.saveScope("sched-t2", manifest("sched-busy", "weekly"));
  const release = acquireEngagement("sched-t2")!;
  try {
    const r = (await runDueScopes(now)).find((x) => x.scopeId === "sched-busy")!;
    assert.equal(r.ran, false);
    assert.equal(r.detail, "an engagement is already running");
  } finally {
    release();
  }
});
