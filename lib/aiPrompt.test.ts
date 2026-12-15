import { test } from "node:test";
import assert from "node:assert/strict";
import { findingPrompt, runPrompt, assistantUrl, MAX_URL_PROMPT } from "./aiPrompt";
import type { Finding } from "../src/types";

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "f1",
  checkId: "web.security_headers.missing",
  assetKind: "surface",
  assetRef: "https://shop.example.com",
  title: "Missing security response headers",
  description: "The site does not send Content-Security-Policy or HSTS.",
  severity: "high",
  evidence: ["GET / -> 200", "content-security-policy: absent"],
  mapping: { attack: ["T1189"], owaspWeb: ["A05"], d3fend: ["D3-AH"] },
  confidence: "high",
  ...over,
});

test("a finding prompt carries the title, severity, asset, evidence, mappings and proposed fix", () => {
  const p = findingPrompt(finding(), "Add a CSP and HSTS at the edge.");
  for (const s of ["Missing security response headers", "high", "shop.example.com", "content-security-policy: absent", "T1189", "A05", "D3-AH", "Add a CSP and HSTS at the edge."]) {
    assert.ok(p.includes(s), `missing: ${s}`);
  }
});

test("a finding prompt frames the request as defensive and asks for no exploit code", () => {
  const p = findingPrompt(finding());
  assert.match(p, /I own|authorised/i);
  assert.match(p, /do not (write|give|provide)[^.]*exploit/i);
});

test("secrets in evidence are redacted before they can reach an outside AI service", () => {
  const p = findingPrompt(finding({ evidence: ["AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP", "Authorization: Bearer abc.def.ghi", "password=hunter22"] }));
  assert.ok(!p.includes("AKIAABCDEFGHIJKLMNOP"));
  assert.ok(!p.includes("abc.def.ghi"));
  assert.ok(!p.includes("hunter22"));
});

test("long evidence is trimmed so the prompt stays usable", () => {
  const p = findingPrompt(finding({ evidence: Array.from({ length: 50 }, (_, i) => `line ${i} ` + "x".repeat(500)) }));
  assert.ok(p.length < 6000, `prompt is ${p.length} chars`);
  assert.match(p, /more evidence lines? not shown/);
});

test("a run prompt lists the most severe findings first and says how many were left out", () => {
  const fs = [
    finding({ id: "a", title: "Low thing", severity: "low" }),
    finding({ id: "b", title: "Critical thing", severity: "critical" }),
    ...Array.from({ length: 20 }, (_, i) => finding({ id: "m" + i, title: "Medium " + i, severity: "medium" })),
  ];
  const p = runPrompt(fs);
  assert.ok(p.indexOf("Critical thing") < p.indexOf("Medium 0"));
  assert.match(p, /22 findings/);
  assert.match(p, /not listed/);
});

test("assistant links prefill the prompt for Claude and ChatGPT", () => {
  assert.equal(assistantUrl("claude", "hi there"), "https://claude.ai/new?q=hi%20there");
  assert.equal(assistantUrl("chatgpt", "hi there"), "https://chatgpt.com/?q=hi%20there");
});

test("a prompt too long for a link opens the assistant empty, to be pasted from the clipboard", () => {
  const long = "x".repeat(MAX_URL_PROMPT + 1);
  assert.equal(assistantUrl("claude", long), "https://claude.ai/new");
  assert.equal(assistantUrl("chatgpt", long), "https://chatgpt.com/");
});
