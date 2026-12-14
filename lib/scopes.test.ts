import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { listScopeEntries, resolveScopeEntry } from "./scopes";

const future = new Date(Date.now() + 86400_000 * 30).toISOString();
const past = new Date(Date.now() - 86400_000).toISOString();
const estateYaml = `version: 1
scopeId: test-estate
attestation:
  owner: Test Co
  signatory: Tester
  statement: I own or am authorised to assess every asset listed here.
  signedAt: "${past}"
  expiresAt: "${future}"
policy:
  allowValidation: false
  approvers: [Tester]
assets:
  - { kind: surface, type: domain, value: example.org, labOnly: false }
`;

function withEstate(env: Record<string, string>, fn: () => Promise<void>) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), "secrecon-scopes-"));
    const file = join(dir, "scope.yaml");
    writeFileSync(file, estateYaml);
    const saved = { ...process.env };
    Object.assign(process.env, { SECRECON_SCOPE_FILE: file, ...env });
    try {
      await fn();
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
      Object.assign(process.env, saved);
      rmSync(dir, { recursive: true, force: true });
    }
  };
}

test("estate scope is offered to the tenant that owns it", withEstate({ SECRECON_ESTATE_TENANT: "owner-tenant" }, async () => {
  const keys = (await listScopeEntries("owner-tenant")).map((e) => e.key);
  assert.ok(keys.includes("estate"));
}));

test("estate scope is NOT offered to any other tenant, and cannot be resolved by key", withEstate({ SECRECON_ESTATE_TENANT: "owner-tenant" }, async () => {
  const keys = (await listScopeEntries("someone-else")).map((e) => e.key);
  assert.ok(!keys.includes("estate"));
  assert.equal(await resolveScopeEntry("someone-else", "estate"), null);
}));

test("unknown scope keys resolve to null (never to a default scope)", withEstate({ SECRECON_ESTATE_TENANT: "owner-tenant" }, async () => {
  assert.equal(await resolveScopeEntry("owner-tenant", "../../etc/passwd"), null);
  assert.equal(await resolveScopeEntry("owner-tenant", "no-such-scope"), null);
}));

test("no key means the self-test", withEstate({ SECRECON_ESTATE_TENANT: "owner-tenant" }, async () => {
  assert.equal((await resolveScopeEntry("owner-tenant", null))?.kind, "selftest");
}));
