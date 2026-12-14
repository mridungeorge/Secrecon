import { test } from "node:test";
import assert from "node:assert/strict";
import { credExposureAssessor } from "./credExposure";
import { defaultCtx } from "./context";
import { parseScope } from "../authorization/loadScope";

const scopeWith = (labOnly: boolean, value: string) =>
  parseScope({
    version: 1, scopeId: "t-cred",
    attestation: { owner: "Acme", signatory: "Jo", statement: "Test manifest for the credential exposure assessor.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86_400_000).toISOString() },
    assets: [{ kind: "surface", type: "domain", value, labOnly }],
    policy: { approvers: ["Jo"] },
  });

test("real domain without HIBP_API_KEY: skipped with a note, no fixture data, no network", async () => {
  const scope = scopeWith(false, "acme.test"); // same name as the fixture, but NOT labOnly
  const notes: string[] = [];
  const out = await credExposureAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: {}, note: (n) => notes.push(n), fetchImpl: async () => { throw new Error("network used"); } }));
  assert.deepEqual(out, []);
  assert.match(notes[0]!, /HIBP_API_KEY is not set/);
});

test("real domain with a key: HIBP accounts are reported masked", async () => {
  const scope = scopeWith(false, "example.org");
  let url = "";
  const out = await credExposureAssessor(scope.manifest.assets[0]!, scope, defaultCtx({
    env: { HIBP_API_KEY: "k" },
    fetchImpl: async (u) => {
      if (u.endsWith("/breaches")) return new Response(JSON.stringify([{ Name: "Adobe", BreachDate: "2013-10-04", DataClasses: ["Email addresses", "Passwords"] }]), { status: 200 });
      url = u;
      return new Response(JSON.stringify({ jane: ["Adobe", "LinkedIn"], bob: ["Dropbox"] }), { status: 200 });
    },
  }));
  assert.equal(out[0]!.severity, "high"); // Adobe exposed passwords, per the catalogue
  assert.ok(out[0]!.evidence.some((e) => e.includes("Adobe (2013-10-04)")));
  assert.match(url, /breacheddomain\/example\.org$/);
  assert.equal(out.length, 1);
  assert.match(out[0]!.title, /^2 account/);
  assert.ok(out[0]!.evidence.every((e) => /^\w\*\*\*@example\.org/.test(e)));
  assert.ok(!JSON.stringify(out).includes("jane"));
});

test("HIBP 403 (domain not verified with HIBP) yields a note, not findings", async () => {
  const scope = scopeWith(false, "example.org");
  const notes: string[] = [];
  const out = await credExposureAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: { HIBP_API_KEY: "k" }, note: (n) => notes.push(n), fetchImpl: async () => new Response("", { status: 403 }) }));
  assert.deepEqual(out, []);
  assert.match(notes[0]!, /verify the domain in the HIBP dashboard/);
});

test("labOnly fixture domain reads the bundled dataset and never calls HIBP", async () => {
  const scope = scopeWith(true, "acme.test");
  const out = await credExposureAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: { HIBP_API_KEY: "k" }, fetchImpl: async () => { throw new Error("network used"); } }));
  assert.equal(out.length, 1);
  assert.match(out[0]!.description, /bundled fixture/);
});
