import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, type AuditEntry } from "./auditLog";

const tmp = () => mkdtempSync(join(tmpdir(), "secrecon-audit-"));

test("audit log appends one JSON line per entry and never truncates earlier lines", () => {
  const file = join(tmp(), "nested", "dir", "t.scope.jsonl");
  new AuditLog(file, "scope-a", "hash-a").write("engagement_start", { n: 1 });
  new AuditLog(file, "scope-a", "hash-a").write("engagement_end", { n: 2 }); // a second writer on the same file
  const lines = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l) as AuditEntry);
  assert.deepEqual(lines.map((l) => [l.kind, l.scopeId, l.scopeHash]), [
    ["engagement_start", "scope-a", "hash-a"],
    ["engagement_end", "scope-a", "hash-a"],
  ]);
  assert.ok(lines.every((l) => Date.parse(l.at) > 0));
});

test("audit log keeps existing content written before the logger was created", () => {
  const file = join(tmp(), "t.jsonl");
  writeFileSync(file, '{"kind":"earlier"}\n');
  new AuditLog(file, "s", "h").write("finding", {});
  assert.equal(readFileSync(file, "utf8").trim().split("\n").length, 2);
});

test("the mirror receives the same entry, after the file write", () => {
  const file = join(tmp(), "t.jsonl");
  const seen: { entry: AuditEntry; fileLines: number }[] = [];
  const log = new AuditLog(file, "s", "h", (entry) => seen.push({ entry, fileLines: readFileSync(file, "utf8").trim().split("\n").length }));
  log.write("remediation", { actionId: "a1" });
  assert.equal(seen.length, 1);
  assert.equal(seen[0]!.fileLines, 1);
  assert.deepEqual(seen[0]!.entry.data, { actionId: "a1" });
});
