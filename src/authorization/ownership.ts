import { createHmac } from "node:crypto";
import { promises as dns } from "node:dns";
import { isIP } from "node:net";
import type { ScopeManifest } from "./scope.schema";
import { ScopeError } from "./loadScope";

/**
 * Domain ownership verification: the gate in front of "type your domain and
 * scan it". Nobody scans a domain they haven't proved they control.
 *
 *  1. challenge: the owner publishes   _secrecon-challenge.<domain>  TXT  "secrecon-verify=<token>"
 *     token = HMAC(server secret, tenant + domain): stateless, and one tenant's
 *     token can't verify a domain for another tenant.
 *  2. verify: TXT present + domain resolves only to public addresses + typed
 *     attestation → a scope manifest is generated (read-only, allowValidation false).
 *  3. before EVERY scan, `revalidateDomainScope` repeats both checks, so
 *     removing the record, or repointing DNS at an internal address, stops scans.
 *
 * Known limit: DNS can change between this check and the assessor's fetch
 * (rebinding). The window is seconds, the surface assessor sends plain GETs
 * without following redirects, and the check is repeated each scan.
 */

export const CHALLENGE_PREFIX = "_secrecon-challenge";
const VALUE_PREFIX = "secrecon-verify=";
const ATTESTATION_DAYS = 30;

export class OwnershipError extends ScopeError {}

/** Reserved / internal names that can never be a real, owned public domain. */
const RESERVED_TLDS = new Set(["localhost", "local", "internal", "test", "invalid", "example", "lan", "home", "corp", "arpa", "onion"]);

/** "https://WWW.Example.com/path" → "www.example.com". Throws on anything else. */
export function normalizeDomain(input: string): string {
  let host = input.trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(host)) {
    try { host = new URL(host).hostname; } catch { throw new OwnershipError("not a valid domain"); }
  }
  host = host.split("/")[0]!.replace(/\.$/, "");
  if (isIP(host) || host.startsWith("[")) throw new OwnershipError("enter a domain name, not an IP address");
  if (host.length > 253 || !/^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/.test(host)) {
    throw new OwnershipError("not a valid domain name");
  }
  const tld = host.split(".").pop()!;
  if (RESERVED_TLDS.has(tld) || /^\d+$/.test(tld)) throw new OwnershipError(`.${tld} is a reserved/internal name, not a public domain`);
  return host;
}

export function verifySecret(env: Record<string, string | undefined> = process.env): string {
  const s = env.SECRECON_VERIFY_SECRET?.trim();
  if (s && s.length >= 32) return s;
  if (env.NODE_ENV === "production") throw new OwnershipError("SECRECON_VERIFY_SECRET (32+ chars) must be set in production");
  return "secrecon-dev-only-verify-secret-not-for-production";
}

export function challengeFor(tenantId: string, domain: string, secret = verifySecret()) {
  const token = createHmac("sha256", secret).update(`v1:${tenantId}:${domain}`).digest("base64url").slice(0, 32);
  return { recordName: `${CHALLENGE_PREFIX}.${domain}`, recordType: "TXT" as const, value: `${VALUE_PREFIX}${token}` };
}

export type TxtResolver = (name: string) => Promise<string[][]>;
export type AddrLookup = (host: string) => Promise<{ address: string }[]>;

const defaultTxt: TxtResolver = (name) => dns.resolveTxt(name);
const defaultLookup: AddrLookup = (host) => dns.lookup(host, { all: true, verbatim: true });

export async function hasChallengeRecord(tenantId: string, domain: string, resolveTxt: TxtResolver = defaultTxt, secret?: string): Promise<boolean> {
  const expected = challengeFor(tenantId, domain, secret).value;
  try {
    const records = await resolveTxt(`${CHALLENGE_PREFIX}.${domain}`);
    return records.some((chunks) => chunks.join("").trim() === expected);
  } catch {
    return false; // NXDOMAIN / no TXT
  }
}

// ---------- public-address guard (SSRF) ----------

const v4ToInt = (ip: string) => ip.split(".").reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
const V4_BLOCKED: [string, number][] = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
function v4Public(ip: string): boolean {
  const n = v4ToInt(ip);
  return !V4_BLOCKED.some(([base, bits]) => ((n ^ v4ToInt(base)) >>> (32 - bits)) === 0);
}

/** True only for globally routable unicast addresses. */
export function isPublicIp(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 4) return v4Public(ip);
  if (kind !== 6) return false;
  const a = ip.toLowerCase();
  const mapped = a.match(/^(?:::ffff:|64:ff9b::)(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return v4Public(mapped[1]!);
  if (a === "::" || a === "::1") return false;
  if (/^f[cd]/.test(a)) return false; // fc00::/7 unique-local
  if (/^fe[89ab]/.test(a)) return false; // fe80::/10 link-local
  if (a.startsWith("ff")) return false; // multicast
  if (a.startsWith("2001:db8") || a.startsWith("100::") || a.startsWith("::ffff:")) return false;
  return true;
}

export async function assertPublicDomain(domain: string, lookup: AddrLookup = defaultLookup): Promise<string[]> {
  let addrs: { address: string }[];
  try {
    addrs = await lookup(domain);
  } catch {
    throw new OwnershipError(`${domain} does not resolve`);
  }
  if (!addrs.length) throw new OwnershipError(`${domain} does not resolve`);
  const internal = addrs.filter((a) => !isPublicIp(a.address));
  if (internal.length) throw new OwnershipError(`${domain} resolves to a non-public address (${internal[0]!.address}); refusing to scan`);
  return addrs.map((a) => a.address);
}

// ---------- manifest ----------

export interface DomainAttestation {
  owner: string;
  signatory: string;
  accepted: boolean;
}

export const scopeIdFor = (tenantId: string, domain: string) =>
  `dom-${createHmac("sha256", "scope-id").update(tenantId).digest("hex").slice(0, 8)}-${domain}`;

/**
 * The manifest for a verified domain. Read-only by construction:
 * allowValidation false and nothing labOnly, so tier-1 probes never run.
 */
export function buildDomainManifest(tenantId: string, domain: string, att: DomainAttestation, now = new Date()): ScopeManifest {
  if (!att.accepted) throw new OwnershipError("the attestation must be accepted");
  const owner = att.owner.trim();
  const signatory = att.signatory.trim();
  if (owner.length < 2 || signatory.length < 2) throw new OwnershipError("owner and signatory are required");
  return {
    version: 1,
    scopeId: scopeIdFor(tenantId, domain),
    attestation: {
      owner,
      signatory,
      statement:
        `I, ${signatory}, confirm that ${owner} owns or is authorised to assess ${domain}, and that this ` +
        `assessment is defensive and read-only. Ownership was proved by DNS TXT record ${CHALLENGE_PREFIX}.${domain}.`,
      signedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + ATTESTATION_DAYS * 86_400_000).toISOString(),
    },
    assets: [
      { kind: "surface", type: "host", value: `https://${domain}`, labOnly: false, owned: false },
      { kind: "surface", type: "domain", value: domain, labOnly: false, owned: false },
    ],
    // inference "local": a verified domain may be client-owned, so findings stay on this machine.
    policy: { allowValidation: false, allowChangeProposals: true, inference: "local", allowPortScan: false, portScanExclude: [], cadence: "off", approvers: [signatory] },
  };
}

/** The verified domain a generated manifest covers, or null for hand-written manifests. */
export function domainOfManifest(m: ScopeManifest): string | null {
  return m.scopeId.startsWith("dom-") ? (m.assets.find((a) => a.kind === "surface" && a.type === "domain")?.value ?? null) : null;
}

/** Repeat ownership + public-address checks right before a scan. */
export async function revalidateDomainScope(
  tenantId: string,
  m: ScopeManifest,
  deps: { resolveTxt?: TxtResolver; lookup?: AddrLookup; secret?: string } = {},
): Promise<void> {
  const domain = domainOfManifest(m);
  if (!domain) return;
  if (m.policy.allowValidation || m.assets.some((a) => a.labOnly)) throw new OwnershipError("domain scopes must be read-only");
  if (!(await hasChallengeRecord(tenantId, domain, deps.resolveTxt, deps.secret))) {
    throw new OwnershipError(`ownership record for ${domain} is missing; re-verify before scanning`);
  }
  await assertPublicDomain(domain, deps.lookup);
}

// ---------- gate for every manifest (hand-written scope.yaml included) ----------

const isLoopbackHost = (h: string) => h === "localhost" || h === "::1" || h === "[::1]" || /^127(\.\d{1,3}){3}$/.test(h);
const hostnameOf = (value: string) => {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`).hostname.toLowerCase(); } catch { return value.toLowerCase(); }
};

/** The challenge record may sit on the host itself or any parent domain (2+ labels). */
/** True when the tenant's DNS TXT challenge is published on the host or a parent domain. */
export async function ownsHost(tenantId: string, host: string, resolveTxt?: TxtResolver, secret?: string): Promise<boolean> {
  const labels = host.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    if (await hasChallengeRecord(tenantId, labels.slice(i).join("."), resolveTxt, secret)) return true;
  }
  return false;
}

/**
 * Ownership gate, run by the engine before ANY assessor touches the network.
 * Every surface / AI asset must be one of:
 *   - loopback (your own machine: the bundled fixtures, a local dev app), or
 *   - a labOnly reserved name (.test etc., fixture data only, never resolved), or
 *   - a public host whose DNS carries this tenant's challenge record, and which
 *     resolves only to public addresses.
 * labOnly does NOT waive this: tier-1 probes need labOnly AND verified ownership.
 * Cloud and repo assets are verified by their own credentials (see those assessors).
 */
export async function assertAssetsVerified(
  tenantId: string,
  m: ScopeManifest,
  deps: { resolveTxt?: TxtResolver; lookup?: AddrLookup; secret?: string } = {},
): Promise<void> {
  await revalidateDomainScope(tenantId, m, deps);
  for (const a of m.assets) {
    if (a.kind !== "surface" && a.kind !== "ai") continue;
    if (a.kind === "surface" && a.type === "cidr") {
      throw new OwnershipError(`${a.value}: CIDR assets can't be ownership-verified yet; remove it or list hosts by name`);
    }
    const host = hostnameOf(a.value);
    if (isLoopbackHost(host)) continue;
    const tld = host.split(".").pop() ?? "";
    if (RESERVED_TLDS.has(tld)) {
      if (a.labOnly) continue;
      throw new OwnershipError(`${host} is a reserved/internal name; only labOnly fixtures may use it`);
    }
    if (isIP(host)) throw new OwnershipError(`${host}: list assets by domain name so ownership can be verified`);
    if (!(await ownsHost(tenantId, host, deps.resolveTxt, deps.secret))) {
      const c = challengeFor(tenantId, host, deps.secret);
      throw new OwnershipError(`ownership of ${host} is not verified. Publish TXT ${c.recordName} = "${c.value}" (or on a parent domain) and retry`);
    }
    // A bare domain asset (credential exposure) may have no A record; hosts and AI endpoints must resolve publicly.
    if (a.kind === "ai" || a.type === "host") await assertPublicDomain(host, deps.lookup);
  }
}
