import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isPublic, isVisitorTenant, publicLimits, retentionDays, visitorId, visitorTenant } from "./public";
import { noAuthBlocked } from "./auth/config";
import { MemoryStore } from "./db/memory";

const ID = "3f2b8c1e-9a4d-4e2f-8b1c-0d9e8f7a6b5c";

test("public mode is on only when asked for and sign-in is off", () => {
  assert.equal(isPublic({ SECRECON_PUBLIC: "1" }), true);
  assert.equal(isPublic({}), false);
  assert.equal(isPublic({ SECRECON_PUBLIC: "1", NEXT_PUBLIC_SUPABASE_URL: "https://x", NEXT_PUBLIC_SUPABASE_ANON_KEY: "k" }), false);
  assert.equal(noAuthBlocked({ NODE_ENV: "production", SECRECON_PUBLIC: "1" }), false);
});

test("only a well-formed random visitor id is accepted from the cookie", () => {
  assert.equal(visitorId(`a=1; sr_visitor=${ID}; b=2`), ID);
  assert.equal(visitorId("sr_visitor=dev"), null);
  assert.equal(visitorId("sr_visitor=../../etc/passwd"), null);
  assert.equal(visitorId(null), null);
  assert.equal(visitorTenant(ID), `v_${ID}`);
  assert.equal(isVisitorTenant(`v_${ID}`), true);
  assert.equal(isVisitorTenant("dev"), false);
  assert.equal(isVisitorTenant("v_../x"), false);
});

test("limits and retention have safe defaults and bounds", () => {
  assert.deepEqual(publicLimits({}), { runsPerIpPerHour: 3, runsPerDay: 100, concurrentRuns: 3, domainChecksPerIpPerHour: 20 });
  assert.equal(retentionDays({}), 7);
  assert.equal(retentionDays({ SECRECON_PUBLIC_RETENTION_DAYS: "-1" }), 7);
  assert.equal(retentionDays({ SECRECON_PUBLIC_RETENTION_DAYS: "9999" }), 90);
});

test("purging removes only inactive visitor workspaces, never the operator's", async () => {
  const store = new MemoryStore(join(mkdtempSync(join(tmpdir(), "secrecon-purge-")), "s.json"));
  const snap = (id: string) => ({ id, scopeId: "s", scopeHash: "h", startedAt: "", finishedAt: "", findings: [], actions: [], detections: [], coverage: [], posture: 100 });
  await store.setSnapshot(`v_${ID}`, snap("a"));
  await store.setSnapshot("dev", snap("b"));
  assert.deepEqual(await store.purgeInactive(new Date(Date.now() - 60_000), isVisitorTenant), []);
  assert.deepEqual(await store.purgeInactive(new Date(Date.now() + 60_000), isVisitorTenant), [`v_${ID}`]);
  assert.equal(await store.getSnapshot(`v_${ID}`), null);
  assert.ok(await store.getSnapshot("dev"));
});
