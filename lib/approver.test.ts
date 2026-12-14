import { test } from "node:test";
import assert from "node:assert/strict";
import { approverFor } from "./approver";
import type { ScopeManifest } from "../src/authorization/scope.schema";

// These tests run with sign-in off (no SUPABASE_* variables), the single-operator dev mode.
const scope = (approvers: string[]) => ({ policy: { approvers } }) as unknown as ScopeManifest;

test("no scope or no approvers means nobody may approve", async () => {
  delete process.env.SECRECON_APPROVER;
  assert.equal(await approverFor(null), null);
  assert.equal(await approverFor(scope([])), null);
});

test("dev mode acts as the scope's first approver when SECRECON_APPROVER is unset", async () => {
  delete process.env.SECRECON_APPROVER;
  assert.equal(await approverFor(scope(["lead@example.com", "b@example.com"])), "lead@example.com");
});

test("SECRECON_APPROVER must be named in the scope, case-insensitively", async () => {
  process.env.SECRECON_APPROVER = "B@Example.com";
  assert.equal(await approverFor(scope(["lead@example.com", "b@example.com"])), "B@Example.com");
  process.env.SECRECON_APPROVER = "intruder@example.com";
  assert.equal(await approverFor(scope(["lead@example.com"])), null);
  delete process.env.SECRECON_APPROVER;
});
