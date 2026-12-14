import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { buildServer } from "../../targets/vulnerable-web/src/server";
import { executeRemediation, RemediationRefused, REMEDIATORS, type ExecuteInput, type Remediator, type RemediationRecord } from "./index";
import { createTicket, ticketBody } from "./ticketing";
import { parseScope } from "../authorization/loadScope";
import type { Finding } from "../types";

let server: Server;
let url = "";
before(async () => {
  server = buildServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());

const manifest = (assets: object[]) => parseScope({
  version: 1, scopeId: "rem-test",
  attestation: { owner: "Test Co", signatory: "Tester", statement: "I own or am authorised to assess every asset here.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86400_000).toISOString() },
  policy: { approvers: ["Tester"] }, assets,
}).manifest;

function harness() {
  const records: RemediationRecord[] = [];
  const audit: Record<string, unknown>[] = [];
  const store = {
    saveRemediation: async (_t: string, r: RemediationRecord) => { const i = records.findIndex((x) => x.id === r.id); if (i >= 0) records[i] = { ...r }; else records.push({ ...r }); },
    listRemediations: async () => records,
  };
  return { records, audit, store };
}
/** A fake remediator over an in-memory flag, with switches to force failures. */
function fake(opts: { applyThrows?: boolean; retestFails?: boolean; rollbackThrows?: boolean } = {}) {
  const state = { on: false, calls: [] as string[] };
  const r: Remediator = {
    id: "fake.flag", title: "Fake flag",
    preflight: async () => { state.calls.push("preflight"); },
    snapshot: async () => { state.calls.push("snapshot"); return { on: state.on }; },
    apply: async () => { state.calls.push("apply"); if (opts.applyThrows) throw new Error("boom"); state.on = true; },
    rollback: async (_t, inv) => { state.calls.push("rollback"); if (opts.rollbackThrows) throw new Error("stuck"); state.on = inv.on === true; },
    retest: async () => { state.calls.push("retest"); return opts.retestFails ? false : state.on; },
  };
  return { r, state };
}
const input = (h: ReturnType<typeof harness>, r: Remediator, over: Partial<ExecuteInput> = {}): ExecuteInput => ({
  tenantId: "t1", action: { id: "a1", state: "approved", remediator: r.id, assetRef: "https://lab.example.org" },
  scope: manifest([{ kind: "surface", type: "host", value: "https://lab.example.org", labOnly: true }, { kind: "surface", type: "host", value: "https://prod.example.org" }]),
  approver: "Tester", mode: "apply", unattended: false, store: h.store, audit: (d) => h.audit.push(d), registry: { [r.id]: r }, ...over,
});

test("applies an approved change, stores the inverse first, and re-tests to resolved", async () => {
  const h = harness(); const { r, state } = fake();
  const rec = await executeRemediation(input(h, r));
  assert.equal(rec.state, "applied");
  assert.deepEqual(rec.inverse, { on: false });
  assert.deepEqual(state.calls, ["preflight", "snapshot", "apply", "retest"]);
  const steps = h.audit.map((a) => a.step);
  assert.ok(steps.indexOf("inverse_stored") < steps.indexOf("applied"));
});

test("a failed re-test triggers the stored rollback automatically", async () => {
  const h = harness(); const { r, state } = fake({ retestFails: true });
  const rec = await executeRemediation(input(h, r));
  assert.equal(rec.state, "rolled_back");
  assert.equal(state.on, false);
  assert.deepEqual(state.calls.slice(-2), ["retest", "rollback"]);
});

test("an apply that throws is rolled back; a rollback that fails is reported loudly with the inverse kept", async () => {
  const h1 = harness(); const f1 = fake({ applyThrows: true });
  assert.equal((await executeRemediation(input(h1, f1.r))).state, "rolled_back");
  const h2 = harness(); const f2 = fake({ retestFails: true, rollbackThrows: true });
  const rec = await executeRemediation(input(h2, f2.r));
  assert.equal(rec.state, "rollback_failed");
  assert.deepEqual(rec.inverse, { on: false });
  assert.match(rec.detail, /Restore manually/);
});

for (const [name, over, why] of [
  ["an unattended run", { unattended: true }, /never applied by a scheduled/],
  ["an unapproved action", { action: { id: "a1", state: "pending", remediator: "fake.flag", assetRef: "https://lab.example.org" } }, /not been approved/],
  ["someone who is not a scope approver", { approver: "Mallory" }, /not an approver/],
  ["no approver identity", { approver: null }, /not an approver/],
  ["an asset outside the manifest", { action: { id: "a1", state: "approved", remediator: "fake.flag", assetRef: "https://other.example.org" } }, /not in the scope manifest/],
  ["an action with no remediator", { action: { id: "a1", state: "approved", assetRef: "https://lab.example.org" } }, /no automated remediation/],
] as const) {
  test(`refuses ${name}, changing nothing`, async () => {
    const h = harness(); const { r, state } = fake();
    await assert.rejects(executeRemediation(input(h, r, over as Partial<ExecuteInput>)), (e: Error) => e instanceof RemediationRefused && why.test(e.message));
    assert.deepEqual(state.calls, []);
    assert.equal(state.on, false);
    assert.equal(h.audit.at(-1)!.step, "refused");
  });
}

test("staging first: a production apply is refused until the remediator has been rehearsed on a labOnly asset", async () => {
  const h = harness(); const { r, state } = fake();
  const ctxOn = { env: { SECRECON_REMEDIATION_APPLY: "1" }, fetchImpl: async () => new Response("") };
  const prod = { action: { id: "a2", state: "approved", remediator: r.id, assetRef: "https://prod.example.org" }, ctx: ctxOn };
  await assert.rejects(executeRemediation(input(h, r, prod)), /staging first/);
  assert.deepEqual(state.calls, []);
  const rehearsal = await executeRemediation(input(h, r, { mode: "rehearse" }));
  assert.equal(rehearsal.state, "rehearsed");
  assert.equal(state.on, false); // the rehearsal put things back
  assert.equal((await executeRemediation(input(h, r, prod))).state, "applied");
});

test("a rehearsal is refused on a non-labOnly asset", async () => {
  const h = harness(); const { r } = fake();
  await assert.rejects(executeRemediation(input(h, r, { mode: "rehearse", action: { id: "a2", state: "approved", remediator: r.id, assetRef: "https://prod.example.org" } })), /only runs on a labOnly asset/);
});

test("end to end on the web fixture: rehearse, then apply, and the headers really change", async () => {
  const h = harness();
  const scope = manifest([{ kind: "surface", type: "host", value: url, labOnly: true }]);
  const base = { tenantId: "t2", scope, approver: "Tester", unattended: false, store: h.store, audit: (d: Record<string, unknown>) => h.audit.push(d), action: { id: "a9", state: "approved", remediator: "fixture.web.harden_headers", assetRef: url } };
  assert.equal((await executeRemediation({ ...base, mode: "rehearse" })).state, "rehearsed");
  assert.equal((await fetch(url)).headers.get("content-security-policy"), null); // rolled back
  assert.equal((await executeRemediation({ ...base, mode: "apply" })).state, "applied");
  assert.ok((await fetch(url)).headers.get("content-security-policy"));
});

test("the Entra reset remediator refuses to reuse the read-only credentials", async () => {
  const rem = REMEDIATORS["entra.force_password_reset"]!;
  const ctx = { env: { AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "same", AZURE_WRITE_CLIENT_ID: "same", AZURE_WRITE_CLIENT_SECRET: "s" }, fetchImpl: async () => { throw new Error("must not be called"); } };
  await assert.rejects(rem.preflight({ assetRef: "example.org", labOnly: true, targetKey: "k" }, ctx), /different app registration/);
});

test("tickets carry the masked finding only, and go to the configured system", async () => {
  const f: Finding = { id: "f1", checkId: "identity.mfa.gaps", assetKind: "cloud", assetRef: "contoso.onmicrosoft.com", title: "3 account(s) without MFA", description: "Enforce MFA.", severity: "high", evidence: ["c***@contoso.onmicrosoft.com [User]"], mapping: { attack: ["T1078"], ism: ["ISM-1504"] }, confidence: "high" };
  assert.match(ticketBody(f, "scope-1").text, /ISM-1504/);
  const sent: { url: string; body: string; auth: string }[] = [];
  const fetchImpl = async (u: string, init?: RequestInit) => { sent.push({ url: u, body: String(init?.body), auth: String((init?.headers as Record<string, string>).authorization) }); return new Response(JSON.stringify({ key: "SEC-7" })); };
  const t = await createTicket(f, "scope-1", { JIRA_BASE_URL: "https://acme.atlassian.net", JIRA_EMAIL: "a@b.c", JIRA_API_TOKEN: "tok", JIRA_PROJECT_KEY: "SEC" }, fetchImpl);
  assert.deepEqual(t, { system: "jira", key: "SEC-7", url: "https://acme.atlassian.net/browse/SEC-7" });
  assert.equal(sent[0]!.url, "https://acme.atlassian.net/rest/api/3/issue");
  assert.ok(sent[0]!.body.includes("c***@contoso") && !sent[0]!.body.includes("tok"));
  await assert.rejects(createTicket(f, "s", {}, fetchImpl), /no ticketing system/);
  await assert.rejects(createTicket(f, "s", { JIRA_BASE_URL: "http://jira.internal", JIRA_EMAIL: "a", JIRA_API_TOKEN: "t", JIRA_PROJECT_KEY: "S" }, fetchImpl), /https origin/);
});

test("a production (non-labOnly) apply is refused unless the server kill-switch is set", async () => {
  const h = harness(); const { r, state } = fake();
  // rehearse first so staging-first is satisfied, then try prod apply with the switch OFF.
  await executeRemediation(input(h, r, { mode: "rehearse" }));
  const prod = { action: { id: "a2", state: "approved", remediator: r.id, assetRef: "https://prod.example.org" } };
  const ctxOff = { env: {}, fetchImpl: async () => new Response("") };
  await assert.rejects(executeRemediation(input(h, r, { ...prod, ctx: ctxOff })), /disabled on this server/);
  const before = state.calls.length;
  const ctxOn = { env: { SECRECON_REMEDIATION_APPLY: "1" }, fetchImpl: async () => new Response("") };
  assert.equal((await executeRemediation(input(h, r, { ...prod, ctx: ctxOn }))).state, "applied");
  assert.ok(state.calls.length > before);
});
