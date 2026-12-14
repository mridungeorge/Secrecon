import { test } from "node:test";
import assert from "node:assert/strict";
import { findingsCsv } from "./findings";
import type { Finding } from "../types";

test("CSV has a header, escapes commas/quotes, flattens mappings and never leaks raw evidence text", () => {
  const f: Finding = {
    id: "1", checkId: "identity.mfa.gaps", assetKind: "cloud", assetRef: "acme", title: 'MFA gap, "urgent"',
    description: "x", severity: "high", evidence: ["c***@acme SECRET-NOT-IN-CSV"], mapping: { attack: ["T1078"], ism: ["ISM-1504"] },
    confidence: "high", cves: ["CVE-2021-1"], intel: { kev: ["CVE-2021-1"], epss: 0.4 }, priority: 12,
  };
  const csv = findingsCsv([f]);
  const [head, row] = csv.trimEnd().split("\r\n");
  assert.ok(head.startsWith("id,checkId,"));
  assert.ok(row.includes('"MFA gap, ""urgent"""')); // comma + quotes escaped
  assert.ok(row.includes("T1078") && row.includes("ISM-1504") && row.includes("CVE-2021-1"));
  assert.ok(row.includes(",yes,")); // kev flagged
  assert.ok(!csv.includes("SECRET-NOT-IN-CSV")); // evidence text is summarised as a count, not dumped
  assert.ok(row.endsWith(",1")); // evidenceCount
});
