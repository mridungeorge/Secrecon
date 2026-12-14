import { test } from "node:test";
import assert from "node:assert/strict";
import { getStore } from "./store";
import { DEV_TENANT } from "./tenant";
import { acquireEngagement, isEngagementRunning, noteEngagementPhase } from "./rateLimit";
import type { EngagementSnapshot } from "./db/types";
import type { Finding } from "../src/types";
import { POST as triagePost } from "../app/api/triage/route";
import { POST as approvalsPost } from "../app/api/approvals/route";
import { GET as stateGet } from "../app/api/state/route";

// Route handlers run here in dev mode (auth off, in-memory store, one dev tenant).
const tenant = process.env.SECRECON_TENANT || DEV_TENANT;
const finding: Finding = { id: "f-real", checkId: "x.real", assetKind: "surface", assetRef: "h", title: "real", description: "", severity: "high", evidence: [], mapping: {}, confidence: "high" };
const snap: EngagementSnapshot = { id: "e1", scopeId: "s1", scopeHash: "h", startedAt: "2026-12-14T00:00:00Z", finishedAt: "2026-12-14T00:00:00Z", findings: [finding], actions: [], detections: [], coverage: [], posture: 50 };
const post = (body: string) => new Request("http://local/api", { method: "POST", headers: { "content-type": "application/json" }, body });

test("triage refuses a finding id that is not in the latest engagement", async () => {
  await getStore().setSnapshot(tenant, snap);
  const bad = await triagePost(post(JSON.stringify({ findingId: "nope", state: "resolved", by: "George" })));
  assert.equal(bad.status, 404);
  const ok = await triagePost(post(JSON.stringify({ findingId: "f-real", state: "accepted", by: "George" })));
  assert.equal(ok.status, 200);
  assert.equal((await getStore().getTriage(tenant))["nope"], undefined);
});

test("approvals answers malformed JSON with 400, not a server error", async () => {
  const res = await approvalsPost(post("not json"));
  assert.equal(res.status, 400);
});

test("state reports whether an engagement is running for the tenant", async () => {
  await getStore().setSnapshot(tenant, snap);
  assert.equal((await (await stateGet(new Request("http://local/api/state"))).json()).running, false);
  const release = acquireEngagement(tenant)!;
  assert.equal(isEngagementRunning(tenant), true);
  assert.equal((await (await stateGet(new Request("http://local/api/state"))).json()).running, true);
  release();
  assert.equal(isEngagementRunning(tenant), false);
});

test("state reports the running engagement's current phase, and clears it on release", async () => {
  await getStore().setSnapshot(tenant, snap);
  const release = acquireEngagement(tenant)!;
  let body = await (await stateGet(new Request("http://local/api/state"))).json();
  assert.equal(body.progress.phase, null);
  assert.ok(Date.parse(body.progress.startedAt) > 0);
  noteEngagementPhase(tenant, 3, "Correlate");
  body = await (await stateGet(new Request("http://local/api/state"))).json();
  assert.deepEqual({ i: body.progress.i, phase: body.progress.phase }, { i: 3, phase: "Correlate" });
  release();
  body = await (await stateGet(new Request("http://local/api/state"))).json();
  assert.equal(body.progress, null);
  noteEngagementPhase(tenant, 4, "Validate"); // a late event after release must not resurrect progress
  assert.equal((await (await stateGet(new Request("http://local/api/state"))).json()).progress, null);
});

test("state carries the framework versions and posture weights the engine uses, so the console never hardcodes them", async () => {
  const { FRAMEWORK_VERSIONS } = await import("../src/frameworks");
  const { POSTURE_WEIGHTS } = await import("./engine");
  const body = await (await stateGet(new Request("http://local/api/state"))).json();
  assert.deepEqual(body.frameworks, FRAMEWORK_VERSIONS);
  assert.deepEqual(body.postureWeights, POSTURE_WEIGHTS);
});

test("a finding with no evidence is never reported", async () => {
  const { withEvidence } = await import("./engine");
  const f = (id: string, evidence: string[]) => ({ id, checkId: "x.y", assetKind: "surface", assetRef: "a", title: id, description: "", severity: "high", evidence, mapping: {}, confidence: "high" }) as never;
  const notes: string[] = [];
  const kept = withEvidence([f("real", ["header missing"]), f("empty", []), f("blank", ["  "])], notes);
  assert.deepEqual(kept.map((x: { id: string }) => x.id), ["real"]);
  assert.equal(notes.length, 2);
});

test("the example run loads at once, is labelled as a recording, and never counts as history or a baseline", async () => {
  const { POST: samplePost } = await import("../app/api/sample/route");
  const res = await samplePost(new Request("http://local/api/sample", { method: "POST" }));
  assert.equal(res.status, 200);
  const s = await (await stateGet(new Request("http://local/api/state"))).json();
  assert.ok(s.sample?.recordedAt, "marked as a recorded example");
  assert.ok(s.findings.length > 0);
  assert.ok(s.actions.every((a: { state: string; applied?: string }) => a.state === "pending" && !a.applied));
  assert.equal((await getStore().history(tenant, s.scopeId)).some((h) => h.id === s.id), false);
  // No live run of this scope exists in the test store, so the only snapshot is the example: it must not be the baseline.
  assert.equal(await getStore().previousFindings(tenant, s.scopeId), null);
});
