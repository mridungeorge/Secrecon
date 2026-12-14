import { test } from "node:test";
import assert from "node:assert/strict";
import { diffFindings } from "./drift";
import { sendAlerts } from "./notify";
import type { Finding } from "../types";

const f = (id: string, severity: Finding["severity"], extra: Partial<Finding> = {}): Finding => ({ id, checkId: "web.x", assetKind: "surface", assetRef: "example.org", title: `finding ${id}`, description: "", severity, evidence: ["SECRET-EVIDENCE c***@example.org"], mapping: {}, confidence: "high", ...extra });

test("first run is a baseline: nothing is new, nothing alerts", () => {
  const d = diffFindings(null, [f("a", "critical")]);
  assert.deepEqual([d.firstRun, d.added.length, d.alertable.length], [true, 0, 0]);
});

test("new, resolved and unchanged are separated; only new high+ and new assets alert", () => {
  const d = diffFindings([f("a", "high"), f("gone", "medium")], [f("a", "high"), f("b", "critical"), f("c", "low"), f("d", "info", { candidate: true, title: "Unlisted asset: vpn.example.org" })]);
  assert.deepEqual(d.added.map((x) => x.id), ["b", "c", "d"]);
  assert.deepEqual(d.resolved.map((x) => x.id), ["gone"]);
  assert.equal(d.unchanged, 1);
  assert.deepEqual(d.alertable.map((x) => x.id), ["b", "d"]);
});

test("a passive (scheduled) run does not report active-probe findings as resolved", () => {
  const prev = [f("probe", "critical", { checkId: "ai.prompt_injection.indirect" }), f("scan", "high", { checkId: "network.exposed_service" }), f("hdr", "medium")];
  assert.deepEqual(diffFindings(prev, [f("hdr", "medium")], { passiveOnly: true }).resolved, []);
  assert.equal(diffFindings(prev, [f("hdr", "medium")]).resolved.length, 2);
});

test("alerts go to the webhook and email, carry no evidence, and are not sent when nothing is alertable", async () => {
  const sent: { url: string; body: string }[] = [];
  const fetchImpl = async (url: string, init?: RequestInit) => { sent.push({ url, body: String(init?.body) }); return new Response("ok"); };
  const env = { ALERT_WEBHOOK: "https://hooks.example.org/x", RESEND_API_KEY: "k", ALERT_EMAIL_TO: "soc@example.org", ALERT_EMAIL_FROM: "secrecon@example.org" };
  const d = diffFindings([], [f("b", "critical")]);
  const res = await sendAlerts("scope-1", d, env, fetchImpl);
  assert.deepEqual(res.map((r) => [r.channel, r.ok]), [["webhook", true], ["email", true]]);
  assert.ok(sent.every((s) => s.body.includes("finding b") && !s.body.includes("SECRET-EVIDENCE")));
  assert.ok(sent[0]!.body.includes("No action was taken automatically"));
  assert.deepEqual(await sendAlerts("scope-1", diffFindings([], [f("c", "low")]), env, fetchImpl), []);
  assert.equal(sent.length, 2);
});

test("a finding that got worse (more breached accounts) alerts even though it is not new", () => {
  const before = [f("cred", "high", { checkId: "identity.credential_exposure", metrics: { exposedAccounts: 2 } })];
  const d = diffFindings(before, [f("cred", "high", { checkId: "identity.credential_exposure", metrics: { exposedAccounts: 3 } })]);
  assert.deepEqual([d.added.length, d.worsened.map((x) => x.id), d.alertable.map((x) => x.id)], [0, ["cred"], ["cred"]]);
  assert.deepEqual(diffFindings(before, before).alertable, []);
});

test("a non-https webhook is refused", async () => {
  const res = await sendAlerts("s", diffFindings([], [f("b", "high")]), { ALERT_WEBHOOK: "http://internal/x" }, async () => { throw new Error("must not be called"); });
  assert.deepEqual(res.map((r) => r.ok), [false]);
});
