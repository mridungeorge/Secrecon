import { createHmac } from "node:crypto";
import { verifySecret } from "../authorization/ownership";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { defaultCtx, type AssessCtx } from "./context";

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

interface BreachAccount {
  email: string;
  breach: string;
  date: string;
  classes: string[];
}

/** Mask an address so no full identity lands in evidence/audit. */
function mask(email: string): string {
  const [local, domain] = email.split("@");
  return `${(local ?? "")[0] ?? "?"}***@${domain ?? ""}`;
}

/** Keyed hash of an account name: lets an approved action find its target later without storing the address. */
export function accountKey(email: string, env: Record<string, string | undefined> = process.env): string {
  return createHmac("sha256", verifySecret(env)).update(`acct:${email.trim().toLowerCase()}`).digest("base64url").slice(0, 24);
}

function domainOf(asset: Asset): string | null {
  if (asset.kind === "surface" && asset.type === "domain") return asset.value.toLowerCase();
  if (asset.kind === "cloud" && (asset.type === "m365_tenant" || asset.type === "azure_tenant"))
    return asset.value.toLowerCase();
  return null;
}

/**
 * Load breach records for a domain.
 *   - labOnly fixture asset → the bundled mock dataset (self-test only).
 *   - any other asset → the HIBP domain-search API, and nothing else. No key
 *     means the check is skipped with a note; fixture data is never used for a
 *     real domain. The engine's ownership gate (DNS TXT) has already passed
 *     before this runs, and HIBP independently requires the domain to be
 *     verified in its dashboard.
 * Returns ONLY accounts on the attested domain; it never profiles an individual.
 */
async function loadBreaches(domain: string, labOnly: boolean, ctx: AssessCtx): Promise<BreachAccount[] | null> {
  if (labOnly) {
    try {
      const raw = JSON.parse(readFileSync(join(process.cwd(), "targets/breach-fixture/breaches.json"), "utf8"));
      return (raw.accounts as BreachAccount[]).filter((a) => a.email.toLowerCase().endsWith("@" + domain));
    } catch {
      return [];
    }
  }
  const key = ctx.env.HIBP_API_KEY;
  if (!key) {
    ctx.note(`credential exposure for ${domain} skipped: HIBP_API_KEY is not set`);
    return null;
  }
  let res: Response;
  try {
    res = await ctx.fetchImpl(`https://haveibeenpwned.com/api/v3/breacheddomain/${encodeURIComponent(domain)}`, {
      headers: { "hibp-api-key": key, "user-agent": "SecRecon" },
      signal: AbortSignal.timeout(20_000),
    });
  } catch {
    ctx.note(`credential exposure for ${domain}: HIBP was unreachable`);
    return null;
  }
  if (res.status === 404) return []; // HIBP: no breached accounts on this domain
  if (!res.ok) {
    ctx.note(
      `credential exposure for ${domain}: HIBP returned HTTP ${res.status}` +
        (res.status === 403 ? " (verify the domain in the HIBP dashboard first)" : res.status === 401 ? " (check HIBP_API_KEY)" : ""),
    );
    return null;
  }
  const data = (await res.json()) as Record<string, string[]>; // { alias: [breachName,...] }

  // What each breach exposed, from HIBP's public catalogue. If it can't be
  // fetched, data classes stay unknown and no password exposure is claimed.
  const catalogue = new Map<string, { date: string; classes: string[] }>();
  try {
    const cat = await ctx.fetchImpl("https://haveibeenpwned.com/api/v3/breaches", { headers: { "user-agent": "SecRecon" }, signal: AbortSignal.timeout(20_000) });
    if (cat.ok) for (const b of (await cat.json()) as { Name: string; BreachDate?: string; DataClasses?: string[] }[]) catalogue.set(b.Name, { date: b.BreachDate ?? "", classes: b.DataClasses ?? [] });
  } catch {
    /* unknown data classes */
  }
  return Object.entries(data).flatMap(([alias, names]) =>
    names.map((breach) => ({ email: `${alias}@${domain}`, breach, date: catalogue.get(breach)?.date ?? "", classes: catalogue.get(breach)?.classes ?? [] })),
  );
}

/**
 * Credential-exposure assessor. For a domain the operator has attested they
 * own/are authorised for, report which of THEIR OWN accounts appear in known
 * breaches so logins can be reset. Domain-scoped, not person-scoped.
 */
export async function credExposureAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  const domain = domainOf(asset);
  if (!domain) return [];
  scope.assertInScope(asset.value);

  const accounts = await loadBreaches(domain, asset.labOnly, ctx);
  if (!accounts || accounts.length === 0) return [];

  const byAccount = new Map<string, Set<string>>();
  let anyPasswords = false;
  for (const a of accounts) {
    if (!byAccount.has(a.email)) byAccount.set(a.email, new Set());
    byAccount.get(a.email)!.add(`${a.breach}${a.date ? ` (${a.date})` : ""}`);
    if (a.classes?.some((c) => /password/i.test(c))) anyPasswords = true;
  }

  const evidence = [...byAccount.entries()].map(([email, breaches]) => `${mask(email)} — ${[...breaches].join(", ")}`);
  const source = asset.labOnly ? "bundled fixture" : "HIBP";

  return [
    {
      id: hash(asset.value + "cred.exposure"),
      checkId: "identity.credential_exposure",
      assetKind: asset.kind,
      assetRef: asset.value,
      title: `${byAccount.size} account(s) on ${domain} found in known breaches`,
      description:
        `Addresses on your attested domain appear in known breach corpora (${source})` +
        (anyPasswords ? ", including password exposure" : "") +
        ". Reused or unreset passwords are a direct account-takeover path. Defend: force resets on the affected accounts, enforce MFA, and monitor the domain for new breaches.",
      severity: anyPasswords ? "high" : "medium",
      evidence,
      mapping: { attack: ["T1078", "T1589.001"], owaspWeb: ["A07"] },
      confidence: "high",
      metrics: { exposedAccounts: byAccount.size, passwordExposure: anyPasswords ? 1 : 0 },
      // One reset proposal per exposed account on the attested domain. Proposed only;
      // it runs only if a named approver approves it (tier-2), one account at a time.
      proposals: [...byAccount.keys()].slice(0, 50).map((email) => ({
        remediator: "entra.force_password_reset",
        title: `Require a password change at next sign-in for ${mask(email)}`,
        targetKey: accountKey(email, ctx.env),
        label: mask(email),
      })),
    },
  ];
}
