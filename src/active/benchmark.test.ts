import { test } from "node:test";
import assert from "node:assert/strict";
import { runActiveBenchmark } from "../eval/activeBenchmark";

test("real HTTP lab benchmark detects vulnerable fixtures and rejects hardened controls", async () => {
  const result = await runActiveBenchmark();
  assert.equal(result.rows.length, 42);
  assert.equal(result.passed, true, JSON.stringify(result.rows.filter((row) => !row.passed)));
  assert.equal(result.rows.filter((row) => row.fixture === "vulnerable").reduce((n, row) => n + row.observed, 0), 24);
  assert.equal(result.rows.filter((row) => row.fixture === "hardened").reduce((n, row) => n + row.observed, 0), 0);
});
