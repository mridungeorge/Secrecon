import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryStore } from "./memory";
import type { EngagementSnapshot } from "./types";

const snap = (id: string): EngagementSnapshot => ({
  id, scopeId: "s1", scopeHash: "h", startedAt: "2026-12-15T00:00:00Z", finishedAt: "2026-12-15T00:01:00Z",
  findings: [], detections: [], coverage: [], posture: 100,
  actions: [{ id: "a1", findingId: "f1", title: "t", tier: "tier2_change", owasp: [], plan: "p", state: "pending" }],
});

test("a store given a file keeps engagements, decisions and triage across a restart, owner-only on disk", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "secrecon-store-")), "store.json");
  const a = new MemoryStore(file);
  await a.setSnapshot("t1", snap("e1"));
  await a.markApplied("t1", "a1", "rehearsed", "ok");
  await a.setTriage("t1", { findingId: "f1", state: "accepted" } as never);

  const b = new MemoryStore(file);
  assert.equal((await b.getSnapshot("t1"))?.actions[0]?.applied, "rehearsed");
  assert.equal((await b.history("t1", "s1")).length, 1);
  assert.equal((await b.getTriage("t1")).f1?.state, "accepted");
  assert.equal(await b.getSnapshot("other"), null);
  assert.equal(statSync(file).mode & 0o777, 0o600);
});

test("a store with no file keeps nothing on disk", async () => {
  const a = new MemoryStore();
  await a.setSnapshot("t1", snap("e1"));
  assert.equal(a.durable, false);
});
