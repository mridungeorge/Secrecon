import { parseScope } from "../authorization/loadScope";
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildE8Report, renderE8Markdown, type IsmCatalogue, type E8Strategy } from "./essential8";
import type { Finding } from "../types";
import type { ScopeManifest } from "../authorization/scope.schema";

const cat: IsmCatalogue = { version: "test", controls: {
  "ISM-1504": { topic: "MFA", statement: "MFA for online services.", level: 1 },
  "ISM-1173": { topic: "MFA", statement: "MFA for privileged users.", level: 2 },
  "ISM-0974": { topic: "MFA", statement: "MFA for unprivileged users.", level: 2 },
  "ISM-1883": { topic: "Priv", statement: "Privileged accounts limited.", level: 1 },
  "ISM-1508": { topic: "Priv", statement: "Privileged access limited to duties.", level: 3 },
  "ISM-1690": { topic: "Patch", statement: "Patch online services in two weeks.", level: 1 },
} };
const m = { scopeId: "t", assets: [] } as unknown as ScopeManifest;
const none = { patch_applications: null, patch_os: null, mfa: null, restrict_admin: null, application_control: null, office_macros: null, user_app_hardening: null, backups: null } as Record<E8Strategy, string | null>;
const f = (checkId: string, extra: Partial<Finding> = {}): Finding => ({ id: checkId, checkId, assetKind: "cloud", assetRef: "x", title: checkId, description: "", severity: "high", evidence: [], mapping: {}, confidence: "high", ...extra });
const row = (r: ReturnType<typeof buildE8Report>, s: E8Strategy) => r.rows.find((x) => x.strategy === s)!;

test("strategies without a data source are 'Not assessed', never compliant", () => {
  const r = buildE8Report([], m, { catalogue: cat, coverage: none });
  assert.equal(r.rows.length, 8);
  assert.ok(r.rows.every((x) => !x.assessed && x.indication === "Not assessed" && x.ceiling === null));
});

test("an MFA gap fails an ML1 control: indicative ML0, with ISM ids from the catalogue", () => {
  const r = buildE8Report([f("identity.mfa.gaps")], m, { catalogue: cat, coverage: { ...none, mfa: "Microsoft Graph (read-only)" } });
  const mfa = row(r, "mfa");
  assert.equal(mfa.ceiling, 0);
  assert.match(mfa.indication, /Level 1 is not met/);
  assert.deepEqual(mfa.controls.filter((c) => c.failed).map((c) => c.id).sort(), ["ISM-0974", "ISM-1173", "ISM-1504"]);
  assert.equal(mfa.evidence.length, 1);
});

test("assessed with no gap never claims a maturity level", () => {
  const r = buildE8Report([], m, { catalogue: cat, coverage: { ...none, mfa: "Microsoft Graph (read-only)" } });
  const mfa = row(r, "mfa");
  assert.equal(mfa.assessed, true);
  assert.equal(mfa.ceiling, null);
  assert.match(mfa.indication, /does not establish a maturity level/);
});

test("controls missing from the official catalogue are never cited", () => {
  const r = buildE8Report([f("repo.vulnerable_dependency")], m, { catalogue: cat, coverage: none });
  assert.deepEqual(row(r, "patch_applications").controls.map((c) => c.id), ["ISM-1690"]); // ISM-1876 is not in this test catalogue
});

test("discovered candidate assets are not evidence of a gap", () => {
  const r = buildE8Report([f("identity.mfa.gaps", { candidate: true })], m, { catalogue: cat, coverage: none });
  assert.equal(row(r, "mfa").assessed, false);
});

test("markdown states the date, sources, ISM version and the not-a-certification disclaimer", () => {
  const md = renderE8Markdown(buildE8Report([f("identity.privileged_sprawl")], m, { catalogue: cat, coverage: { ...none, restrict_admin: "Microsoft Graph (read-only)" }, assessedAt: "2026-12-14T00:00:00Z" }));
  assert.match(md, /2026-12-14/);
  assert.match(md, /Microsoft Graph/);
  assert.match(md, /not an ASD-endorsed/);
  assert.match(md, /ISM-1883/);
  assert.match(md, /## Not assessed/);
});

test("operator-attested E8 evidence marks a blind strategy assessed-by-attestation, clearly labelled, not a maturity reading", () => {
  const m = parseScope({
    version: 1, scopeId: "e8-att",
    attestation: { owner: "Acme Co", signatory: "Sam Tester", statement: "I own or am authorised to assess every asset listed here.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86400000).toISOString() },
    policy: { approvers: ["Sam Tester"], e8Evidence: { backups: "Veeam job report, restore test 2026-11" } },
    assets: [{ kind: "cloud", type: "m365_tenant", value: "x.onmicrosoft.com", labOnly: true }],
  }).manifest;
  const r = buildE8Report([], m);
  const backups = r.rows.find((x) => x.strategy === "backups")!;
  assert.equal(backups.assessed, true);
  assert.match(backups.indication, /Operator-attested only/);
  assert.match(backups.gap, /Veeam/);
  assert.equal(backups.ceiling, null); // never implies a maturity level from attestation alone
  assert.equal(r.rows.find((x) => x.strategy === "office_macros")!.assessed, false); // no evidence → still Not assessed
});

test("structured E8 evidence (source + date + reference) is rendered and labelled operator-attested", () => {
  const m = parseScope({
    version: 1, scopeId: "e8-struct",
    attestation: { owner: "Acme Co", signatory: "Sam Tester", statement: "I own or am authorised to assess every asset listed here.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86400000).toISOString() },
    policy: { approvers: ["Sam Tester"], e8Evidence: { application_control: { source: "Intune WDAC policy", collectedAt: "2026-11-30T00:00:00Z", reference: "TICKET-42" } } },
    assets: [{ kind: "cloud", type: "m365_tenant", value: "x.onmicrosoft.com", labOnly: true }],
  }).manifest;
  const row = buildE8Report([], m).rows.find((x) => x.strategy === "application_control")!;
  assert.equal(row.assessed, true);
  assert.match(row.indication, /Operator-attested only/);
  assert.match(row.gap, /Intune WDAC policy/);
  assert.match(row.gap, /collected 2026-11-30/);
  assert.match(row.gap, /ref TICKET-42/);
});

test("the report never says a control passed when it was only not seen to fail", () => {
  // ISM-1508 maps to a check (privileged sprawl) that did not fire: SecRecon may not even have had its data.
  const r = buildE8Report([f("identity.mfa.gaps")], m, { catalogue: cat, coverage: { ...none, mfa: "Microsoft Graph (read-only)", restrict_admin: "Microsoft Graph (read-only)" } });
  const md = renderE8Markdown(r);
  assert.doesNotMatch(md, /\*\*ISM-\d+\*\*[^\n]*no gap found/i);
  assert.doesNotMatch(md, /controls examined/);
  assert.match(md, /\*\*ISM-1508\*\*[^\n]*not shown to fail/);
  assert.doesNotMatch(row(r, "restrict_admin").indication + row(r, "restrict_admin").gap, /controls examined|are examined/);
});
