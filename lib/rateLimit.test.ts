import { test } from "node:test";
import assert from "node:assert/strict";
import { acquireEngagement, allow, allowShared } from "./rateLimit";

test("allow: permits up to max hits in the window, then refuses", () => {
  const key = `t:${Math.random()}`;
  assert.equal(allow(key, 2, 60_000), true);
  assert.equal(allow(key, 2, 60_000), true);
  assert.equal(allow(key, 2, 60_000), false);
});

test("allow: keys are independent (one tenant cannot exhaust another's budget)", () => {
  const a = `a:${Math.random()}`, b = `b:${Math.random()}`;
  assert.equal(allow(a, 1, 60_000), true);
  assert.equal(allow(a, 1, 60_000), false);
  assert.equal(allow(b, 1, 60_000), true);
});

test("acquireEngagement: one running engagement per tenant, released afterwards", () => {
  const t = `tenant:${Math.random()}`;
  const release = acquireEngagement(t);
  assert.ok(release);
  assert.equal(acquireEngagement(t), null);
  release();
  assert.ok(acquireEngagement(t));
});

test("allowShared uses the store's shared limiter when present", async () => {
  const calls: unknown[] = [];
  const store = { rateAllow: async (k: string, m: number, w: number) => { calls.push([k, m, w]); return k !== "blocked"; } };
  assert.equal(await allowShared("ok", 5, 1000, store), true);
  assert.equal(await allowShared("blocked", 5, 1000, store), false);
  assert.deepEqual(calls, [["ok", 5, 1000], ["blocked", 5, 1000]]);
});

test("allowShared falls back to the in-memory window when the shared limiter errors or is absent", async () => {
  const flaky = { rateAllow: async () => { throw new Error("db down"); } };
  // Fails over to local allow, which permits the first hit.
  assert.equal(await allowShared("fallback-key", 1, 60_000, flaky), true);
  // No shared limiter at all → local window; second hit over max is denied.
  assert.equal(await allowShared("local-only", 1, 60_000, {}), true);
  assert.equal(await allowShared("local-only", 1, 60_000, {}), false);
});
