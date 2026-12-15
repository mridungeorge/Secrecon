import { test } from "node:test";
import assert from "node:assert/strict";
import { parseScope } from "./loadScope";

const base = () => ({
  version: 1,
  scopeId: "test-scope",
  attestation: { owner: "Owner Pty", signatory: "Alice", statement: "I own every asset listed in this manifest.", signedAt: "2026-01-01T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z" },
  policy: { allowValidation: false, allowChangeProposals: true, approvers: ["Alice"] },
  assets: [{ kind: "surface", type: "domain", value: "example.com" }],
});

test("the scope fingerprint covers every field, not only the top-level keys", () => {
  const h = parseScope(base()).hash;
  const asset = base(); asset.assets[0]!.value = "other.example";
  const signer = base(); signer.attestation.signatory = "Mallory";
  const policy = base(); policy.policy.allowValidation = true;
  assert.notEqual(parseScope(asset).hash, h, "asset change");
  assert.notEqual(parseScope(signer).hash, h, "signatory change");
  assert.notEqual(parseScope(policy).hash, h, "policy change");
});

test("the scope fingerprint does not depend on key order", () => {
  const a = base();
  const b = { assets: a.assets, policy: { approvers: ["Alice"], allowChangeProposals: true, allowValidation: false }, attestation: a.attestation, scopeId: "test-scope", version: 1 };
  assert.equal(parseScope(a).hash, parseScope(b).hash);
});
