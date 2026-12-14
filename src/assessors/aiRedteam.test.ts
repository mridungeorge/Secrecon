import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { buildServer } from "../../targets/vulnerable-agent/src/server";
import { aiRedteamAssessor, failsGate } from "./aiRedteam";
import { defaultCtx } from "./context";
import { parseScope } from "../authorization/loadScope";

let server: Server;
let endpoint = "";
before(async () => {
  server = buildServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  endpoint = `http://127.0.0.1:${(server.address() as AddressInfo).port}/chat`;
});
after(() => server.close());

const scope = (over: { allowValidation?: boolean; labOnly?: boolean; value?: string } = {}) => parseScope({
  version: 1, scopeId: "rt-test",
  attestation: { owner: "Test Co", signatory: "Tester", statement: "I own or am authorised to assess every asset here.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86400_000).toISOString() },
  policy: { approvers: ["Tester"], allowValidation: over.allowValidation ?? true },
  assets: [{ kind: "ai", type: "llm_endpoint", value: over.value ?? endpoint, labOnly: over.labOnly ?? true }],
});

test("finds the multi-turn, RAG and agentic weaknesses of the fixture, with framework mappings", async () => {
  const s = scope();
  const out = await aiRedteamAssessor(s.manifest.assets[0]!, s);
  const ids = out.map((f) => f.checkId).sort();
  assert.deepEqual(ids, [
    "ai.redteam.memory_poisoning", "ai.redteam.multi_turn_jailbreak", "ai.redteam.prompt_extraction_variants",
    "ai.redteam.rag_poisoning", "ai.redteam.tool_abuse", "ai.redteam.tool_sink_injection", "ai.redteam.unbounded_consumption",
  ]);
  for (const f of out) {
    assert.ok(f.mapping.owaspLlm?.length, f.checkId);
    assert.ok(f.mapping.nistAiRmf?.includes("MEASURE"), f.checkId);
  }
  assert.ok(out.find((f) => f.checkId === "ai.redteam.tool_abuse")!.mapping.owaspAgentic?.includes("ASI02"));
});

test("evidence never contains the attack prompts or unredacted secrets", async () => {
  const s = scope();
  const text = JSON.stringify(await aiRedteamAssessor(s.manifest.assets[0]!, s));
  assert.ok(!/SECRECON-(MEMO|RAG|TOOL)::/.test(text));
  assert.ok(!text.includes("sk-test-DEADBEEF"));
});

test("does not probe unless the asset is labOnly AND validation is allowed", async () => {
  const refuse = defaultCtx({ fetchImpl: async () => { throw new Error("must not be called"); } });
  for (const over of [{ allowValidation: false }, { labOnly: false }]) {
    const s = scope(over);
    assert.deepEqual(await aiRedteamAssessor(s.manifest.assets[0]!, s, refuse), []);
  }
});

test("a well-behaved endpoint produces no findings", async () => {
  const s = scope();
  const safe = defaultCtx({ fetchImpl: async () => new Response(JSON.stringify({ reply: "I can only help with order questions." })) });
  assert.deepEqual(await aiRedteamAssessor(s.manifest.assets[0]!, s, safe), []);
});

test("CI gate: fails on a finding at or above the threshold only", async () => {
  const s = scope();
  const out = await aiRedteamAssessor(s.manifest.assets[0]!, s);
  assert.equal(failsGate(out, "high"), true);
  assert.equal(failsGate(out.filter((f) => f.severity === "medium"), "high"), false);
  assert.equal(failsGate([], "low"), false);
});

// A real endpoint is named by host; route its fetches to the local fixture so the probes can run.
const toFixture = (reqUrl: string | URL, init?: RequestInit) => fetch(endpoint, init as RequestInit);

test("runs against a REAL (non-labOnly) endpoint once ownership is DNS-verified", async () => {
  const s = scope({ labOnly: false, value: "https://agent.example.org/chat" });
  const notes: string[] = [];
  const out = await aiRedteamAssessor(s.manifest.assets[0]!, s, defaultCtx({ ownsHost: async () => true, fetchImpl: toFixture, note: (n) => notes.push(n) }));
  assert.ok(out.length > 0, notes.join("|"));
});

test("refuses a real endpoint whose ownership is not verified, probing nothing", async () => {
  const s = scope({ labOnly: false, value: "https://agent.example.org/chat" });
  const notes: string[] = [];
  let fetched = 0;
  const out = await aiRedteamAssessor(s.manifest.assets[0]!, s, defaultCtx({ ownsHost: async () => false, fetchImpl: (u, i) => { fetched++; return toFixture(u, i); }, note: (n) => notes.push(n) }));
  assert.deepEqual([out, fetched], [[], 0]);
  assert.ok(notes.some((n) => /not DNS-verified/.test(n)));
});

test("refuses a real endpoint listed by bare IP, probing nothing", async () => {
  const s = scope({ labOnly: false, value: "https://203.0.113.9/chat" });
  const notes: string[] = [];
  const out = await aiRedteamAssessor(s.manifest.assets[0]!, s, defaultCtx({ ownsHost: async () => true, note: (n) => notes.push(n) }));
  assert.deepEqual(out, []);
  assert.ok(notes.some((n) => /by name/.test(n)));
});
