import { test } from "node:test";
import assert from "node:assert/strict";
import { can, roleOf, requirePermission, ForbiddenError, ROLES } from "./rbac";

test("least privilege: a viewer may only view; analyst can triage/scan but not approve or remediate", () => {
  assert.equal(can("viewer", "view"), true);
  assert.equal(can("viewer", "triage"), false);
  assert.equal(can("analyst", "triage"), true);
  assert.equal(can("analyst", "scan"), true);
  assert.equal(can("analyst", "approve"), false);
  assert.equal(can("analyst", "remediate"), false);
});

test("approver can approve but not remediate; only admin can remediate and administer", () => {
  assert.equal(can("approver", "approve"), true);
  assert.equal(can("approver", "remediate"), false);
  assert.equal(can("admin", "remediate"), true);
  assert.equal(can("admin", "admin"), true);
});

test("roleOf defaults unknown/empty input to viewer (no privilege from a bad value)", () => {
  assert.equal(roleOf("superuser"), "viewer");
  assert.equal(roleOf(undefined), "viewer");
  assert.equal(roleOf(null), "viewer");
  for (const r of ROLES) assert.equal(roleOf(r), r);
});

test("requirePermission throws ForbiddenError naming the missing permission", () => {
  assert.throws(() => requirePermission("viewer", "remediate"), (e: unknown) => e instanceof ForbiddenError && e.permission === "remediate" && e.role === "viewer");
  assert.doesNotThrow(() => requirePermission("admin", "remediate"));
});

test("roleOf maps the pre-RBAC profile values so existing users are not demoted to viewer", () => {
  assert.equal(roleOf("owner"), "admin");
  assert.equal(roleOf("member"), "analyst");
  assert.equal(roleOf("nonsense"), "viewer");
});
