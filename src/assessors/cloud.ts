import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Severity } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { defaultCtx, maskIdentity, type AssessCtx } from "./context";
import { loadTenantFromGraph, type TenantConfig } from "./graph";
import { assessAws, assessAzure, assessGcp } from "./cspm";

/** Cap evidence lists so a large tenant doesn't produce thousand-line findings. */
const capped = (items: string[], max = 25) => (items.length > max ? [...items.slice(0, max), `…and ${items.length - max} more`] : items);

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

function mk(ref: string, checkId: string, title: string, sev: Severity, desc: string, ev: string[], mapping: Finding["mapping"]): Finding {
  return { id: hash(ref + checkId), checkId, assetKind: "cloud", assetRef: ref, title, description: desc, severity: sev, evidence: ev, mapping, confidence: "high" };
}

const withMetrics = (metrics: Record<string, number>, f: Finding): Finding => ({ ...f, metrics });

const PRIV_ROLES = ["Global Administrator", "Privileged Role Administrator", "Owner"];

/**
 * Cloud / identity assessor (IAM, privilege escalation). Read-only posture
 * review: MFA gaps, privileged-role sprawl, legacy auth and dormant guests,
 * the common identity → privilege-escalation paths. Never changes a setting.
 *   - labOnly fixture tenant → the bundled tenant fixture (self-test only).
 *   - a real M365 / Entra tenant → Microsoft Graph (see ./graph), and only if
 *     the credentials belong to that tenant. Account names are masked.
 */
export async function cloudAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "cloud") return [];
  scope.assertInScope(asset.value);

  // Resource posture + entitlements (CSPM / CIEM), real accounts only: see ./cspm.
  const posture: Finding[] = [];
  if (!asset.labOnly) {
    if (asset.type === "aws_account") return assessAws(asset.value, ctx);
    if (asset.type === "gcp_project") return assessGcp(asset.value, ctx);
    if (asset.type === "azure_tenant") posture.push(...(await assessAzure(asset.value, ctx)));
  }

  let cfg: TenantConfig | null;
  if (asset.labOnly) {
    try {
      cfg = JSON.parse(readFileSync(join(process.cwd(), "targets/cloud-fixture/tenant.json"), "utf8"));
    } catch {
      return [];
    }
  } else if (asset.type === "m365_tenant" || asset.type === "azure_tenant") {
    cfg = await loadTenantFromGraph(asset.value, ctx);
  } else {
    ctx.note(`cloud assessment of ${asset.value} skipped: ${asset.type} has no live collector yet`);
    cfg = null;
  }
  if (!cfg) return posture;

  const findings: Finding[] = [...posture];

  const noMfa = cfg.users.filter((u) => !u.mfa);
  if (noMfa.length) {
    findings.push(withMetrics({ noMfa: noMfa.length, adminsNoMfa: noMfa.filter((u) => u.roles.some((r) => PRIV_ROLES.includes(r))).length }, mk(asset.value, "identity.mfa.gaps", `${noMfa.length} account(s) without MFA`, noMfa.some((u) => u.roles.some((r) => PRIV_ROLES.includes(r))) ? "high" : "medium",
      "Accounts lack multi-factor authentication, including privileged ones — a single phished password is full account takeover. Defend: enforce MFA via Conditional Access for all users, privileged roles first.",
      capped(noMfa.map((u) => `${maskIdentity(u.upn)} [${u.roles.join(", ")}]`)), { attack: ["T1078"], owaspWeb: ["A07"], ism: ["ISM-1504", "ISM-1173", "ISM-0974"] })));
  }

  const admins = cfg.users.filter((u) => u.roles.includes("Global Administrator"));
  if (admins.length > 2) {
    findings.push(withMetrics({ admins: admins.length }, mk(asset.value, "identity.privileged_sprawl", `${admins.length} Global Administrators`, "high",
      "More standing Global Admins than needed widens the privilege-escalation blast radius. Defend: reduce to the minimum, move the rest to just-in-time (PIM) elevation, and separate break-glass accounts.",
      capped(admins.map((u) => maskIdentity(u.upn))), { attack: ["T1098", "T1078"], owaspWeb: ["A01"], ism: ["ISM-1883", "ISM-1508"] })));
  }

  // Non-human identities: app credentials that never rotate, or have lapsed.
  const now = Date.now();
  const longLived: string[] = [], lapsed: string[] = [];
  for (const app of cfg.apps ?? []) {
    for (const end of app.credentialEnds) {
      const days = Math.round((Date.parse(end) - now) / 86_400_000);
      if (days > 365) longLived.push(`${app.name}: credential valid for another ${Math.round(days / 30)} months`);
      else if (days < 0) lapsed.push(`${app.name}: credential expired ${-days} days ago (remove it)`);
    }
  }
  if (longLived.length || lapsed.length) {
    findings.push(withMetrics({ longLivedAppCredentials: longLived.length }, mk(asset.value, "identity.nhi.app_credentials", `${longLived.length + lapsed.length} app registration credential(s) need rotation or clean-up`, longLived.length ? "medium" : "low",
      "Service and app credentials are not covered by MFA and are rarely rotated, so a leaked one works for years. Defend: cap secret lifetime (12 months or less), prefer certificates or managed identities, and remove expired credentials.",
      capped([...longLived, ...lapsed]), { attack: ["T1098.001", "T1078.004"], owaspWeb: ["A07"], ism: ["ISM-1685"] })));
  }

  if (cfg.settings.legacyAuthEnabled) {
    findings.push(withMetrics({ legacyAuth: 1 }, mk(asset.value, "identity.legacy_auth", "Legacy authentication is enabled", "high",
      "Legacy auth protocols bypass MFA and are the top vector for password-spray takeover. Defend: block legacy authentication in Conditional Access.",
      ["legacyAuthEnabled: true", `securityDefaults: ${cfg.settings.securityDefaults}`], { attack: ["T1110", "T1078"], owaspWeb: ["A07"], ism: ["ISM-1504"] })));
  }

  const dormantGuests = cfg.users.filter((u) => u.roles.includes("Guest") && u.lastSignIn && Date.parse(u.lastSignIn) < Date.now() - 1000 * 60 * 60 * 24 * 180);
  if (dormantGuests.length) {
    findings.push(mk(asset.value, "identity.dormant_guests", `${dormantGuests.length} dormant guest account(s)`, "low",
      "Guest accounts inactive for 180+ days remain valid entry points. Defend: review and remove stale external access on a schedule (access reviews).",
      capped(dormantGuests.map((u) => `${maskIdentity(u.upn)} (last ${u.lastSignIn})`)), { attack: ["T1078"], owaspWeb: ["A01"] }));
  }

  return findings;
}
