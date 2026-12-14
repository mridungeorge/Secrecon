import { test } from "node:test";
import assert from "node:assert/strict";
import { cloudAssessor } from "./cloud";
import { defaultCtx } from "./context";
import { parseScope } from "../authorization/loadScope";

const scopeWith = (value: string, labOnly = false) =>
  parseScope({
    version: 1, scopeId: "t-cloud",
    attestation: { owner: "Acme", signatory: "Jo", statement: "Test manifest for the cloud identity assessor.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86_400_000).toISOString() },
    assets: [{ kind: "cloud", type: "m365_tenant", value, labOnly }],
    policy: { approvers: ["Jo"] },
  });
const ENV = { AZURE_TENANT_ID: "11111111-2222-3333-4444-555555555555", AZURE_CLIENT_ID: "cid", AZURE_CLIENT_SECRET: "s3cret-value" };
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });
const old = new Date(Date.now() - 400 * 86_400_000).toISOString();

/** A fake Graph for contoso.example: 3 global admins, one admin + one user without MFA, a dormant guest, no legacy-auth block. */
function fakeGraph(calls: { method: string; url: string }[], over: Record<string, () => Response> = {}) {
  return async (url: string, init?: RequestInit) => {
    calls.push({ method: init?.method ?? "GET", url });
    for (const [frag, f] of Object.entries(over)) if (url.includes(frag)) return f();
    if (url.includes("/oauth2/v2.0/token")) return json({ access_token: "tok" });
    if (url.includes("/organization")) return json({ value: [{ id: ENV.AZURE_TENANT_ID, verifiedDomains: [{ name: "contoso.example" }] }] });
    if (url.includes("userRegistrationDetails") && !url.includes("page=2")) return json({ value: [
      { userPrincipalName: "alice@contoso.example", isMfaRegistered: true, userType: "member" },
      { userPrincipalName: "bob@contoso.example", isMfaRegistered: false, userType: "member" },
    ], "@odata.nextLink": "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?page=2" });
    if (url.includes("userRegistrationDetails")) return json({ value: [
      { userPrincipalName: "carol@contoso.example", isMfaRegistered: false, userType: "member" },
      { userPrincipalName: "dave@contoso.example", isMfaRegistered: true, userType: "member" },
    ] });
    if (url.includes("/directoryRoles/r-ga/members")) return json({ value: [{ userPrincipalName: "alice@contoso.example" }, { userPrincipalName: "bob@contoso.example" }, { userPrincipalName: "dave@contoso.example" }] });
    if (url.includes("/directoryRoles")) return json({ value: [{ id: "r-ga", displayName: "Global Administrator" }, { id: "r-x", displayName: "Directory Readers" }] });
    if (url.includes("/users?")) return json({ value: [{ userPrincipalName: "ext_partner#EXT#@contoso.example", signInActivity: { lastSignInDateTime: old } }] });
    if (url.includes("identitySecurityDefaultsEnforcementPolicy")) return json({ isEnabled: false });
    if (url.includes("conditionalAccess/policies")) return json({ value: [{ state: "enabled", conditions: { clientAppTypes: ["browser"], users: { includeUsers: ["All"] } }, grantControls: { builtInControls: ["mfa"] } }] });
    return json({}, 404);
  };
}

test("live tenant: Graph data maps to the four identity findings, read-only, masked", async () => {
  const scope = scopeWith("contoso.example");
  const calls: { method: string; url: string }[] = [];
  const out = await cloudAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: ENV, fetchImpl: fakeGraph(calls) }));
  const by = Object.fromEntries(out.map((f) => [f.checkId, f]));

  assert.match(by["identity.mfa.gaps"]!.title, /^2 account/); // bob + carol, across two pages
  assert.equal(by["identity.mfa.gaps"]!.severity, "high"); // bob is a Global Administrator
  assert.match(by["identity.privileged_sprawl"]!.title, /^3 Global/);
  assert.ok(by["identity.legacy_auth"]);
  assert.match(by["identity.dormant_guests"]!.title, /^1 dormant/);

  const blob = JSON.stringify(out);
  for (const leak of ["alice@", "bob@", "carol@", "ext_partner", ENV.AZURE_CLIENT_SECRET, "tok"]) assert.ok(!blob.includes(leak), leak);
  // read-only: the only non-GET is the token request
  assert.deepEqual(calls.filter((c) => c.method !== "GET").map((c) => new URL(c.url).hostname), ["login.microsoftonline.com"]);
});

test("security defaults on → no legacy-auth finding", async () => {
  const scope = scopeWith("contoso.example");
  const out = await cloudAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: ENV, fetchImpl: fakeGraph([], { identitySecurityDefaultsEnforcementPolicy: () => json({ isEnabled: true }) }) }));
  assert.ok(!out.some((f) => f.checkId === "identity.legacy_auth"));
});

test("credentials for a different tenant are refused before any data is read", async () => {
  const scope = scopeWith("someone-else.example");
  const calls: { method: string; url: string }[] = [];
  const notes: string[] = [];
  const out = await cloudAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: ENV, note: (n) => notes.push(n), fetchImpl: fakeGraph(calls) }));
  assert.deepEqual(out, []);
  assert.match(notes[0]!, /different tenant/);
  assert.ok(!calls.some((c) => c.url.includes("/users") || c.url.includes("userRegistrationDetails")));
});

test("no credentials: skipped with a note, no fixture data for a real tenant, no network", async () => {
  const scope = scopeWith("acmecorp.onmicrosoft.com"); // fixture's name, but NOT labOnly
  const notes: string[] = [];
  const out = await cloudAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: {}, note: (n) => notes.push(n), fetchImpl: async () => { throw new Error("network used"); } }));
  assert.deepEqual(out, []);
  assert.match(notes[0]!, /AZURE_TENANT_ID/);
});

test("a missing permission degrades that section only, with a note", async () => {
  const scope = scopeWith("contoso.example");
  const notes: string[] = [];
  const out = await cloudAssessor(scope.manifest.assets[0]!, scope, defaultCtx({ env: ENV, note: (n) => notes.push(n), fetchImpl: fakeGraph([], { "/users?": () => json({}, 403) }) }));
  assert.ok(out.some((f) => f.checkId === "identity.mfa.gaps"));
  assert.ok(!out.some((f) => f.checkId === "identity.dormant_guests"));
  assert.ok(notes.some((n) => /guest sign-in activity unavailable.*403/.test(n)));
});
