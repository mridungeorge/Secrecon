import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { FRAMEWORK_VERSIONS } from "./index";

const catalogue = (f: string) => JSON.parse(readFileSync(`data/frameworks/${f}`, "utf8"));

test("the framework versions shown are the versions of the catalogues ids are checked against", () => {
  assert.equal(FRAMEWORK_VERSIONS.attackEnterprise, catalogue("attack.json").version);
  assert.equal(FRAMEWORK_VERSIONS.atlas, catalogue("atlas.json").version);
  assert.equal(FRAMEWORK_VERSIONS.owaspLlm, catalogue("owasp-llm.json").version);
  assert.equal(FRAMEWORK_VERSIONS.d3fend, catalogue("d3fend.json").version);
});

test("the ATT&CK catalogue holds only current techniques, never ids quoted in prose", () => {
  const ids: string[] = catalogue("attack.json").ids;
  for (const retiredOrBogus of ["T5000", "T9000"]) assert.ok(!ids.includes(retiredOrBogus), retiredOrBogus);
  assert.ok(ids.every((i) => /^T\d{4}(\.\d{3})?$/.test(i)));
});
