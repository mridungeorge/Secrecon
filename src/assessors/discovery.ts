import { createHash } from "node:crypto";
import type { Finding } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { defaultCtx, type AssessCtx } from "./context";

/**
 * Passive asset discovery (tier-0). For a root domain that is IN SCOPE and
 * ownership-verified, list hostnames under it that the manifest doesn't know
 * about, using public sources only:
 *   - certificate transparency (crt.sh),
 *   - DNS lookups of a small common-name list,
 *   - passive DNS from Shodan, if SHODAN_API_KEY is set.
 *
 * It asks public indexes and DNS resolvers ABOUT names. It never connects to a
 * discovered host. Each result is an informational `candidate` finding: no
 * assessor touches it until the operator adds it to the manifest and attests.
 * Nothing here adds an asset to scope.
 */
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);
const COMMON = ["www", "api", "app", "mail", "webmail", "smtp", "dev", "staging", "stage", "test", "uat", "vpn", "remote", "admin", "portal", "sso", "auth", "login", "cdn", "static", "assets", "blog", "shop", "docs", "status", "git", "ci", "grafana", "db", "ftp", "beta", "demo", "support", "m"];
const RESERVED = new Set(["localhost", "local", "internal", "test", "invalid", "example", "lan", "home", "corp", "arpa", "onion"]);
const HOSTNAME = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/;
const MAX_CANDIDATES = 300;
const MAX_FINDINGS = 100;

/** crt.sh asks to be queried gently: one request per root per hour, per process. */
const crtCache = new Map<string, { at: number; names: string[] }>();

function under(root: string, name: string): string | null {
  const n = name.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  return n !== root && n.endsWith(`.${root}`) && HOSTNAME.test(n) ? n : null;
}

async function fromCrtSh(root: string, ctx: AssessCtx): Promise<string[]> {
  const hit = crtCache.get(root);
  if (hit && Date.now() - hit.at < 3_600_000) return hit.names;
  try {
    const res = await ctx.fetchImpl(`https://crt.sh/?q=${encodeURIComponent(`%.${root}`)}&output=json`, { signal: AbortSignal.timeout(45_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rows = (await res.json()) as { name_value?: string }[];
    const names = [...new Set(rows.flatMap((r) => (r.name_value ?? "").split("\n")).map((n) => under(root, n)).filter((n): n is string => !!n))];
    crtCache.set(root, { at: Date.now(), names });
    return names;
  } catch (e) {
    ctx.note(`${root}: certificate-transparency lookup unavailable (${(e as Error).message}); discovery used DNS only`);
    return [];
  }
}

async function fromShodan(root: string, ctx: AssessCtx): Promise<string[]> {
  const key = ctx.env.SHODAN_API_KEY;
  if (!key) return [];
  try {
    const res = await ctx.fetchImpl(`https://api.shodan.io/dns/domain/${encodeURIComponent(root)}?key=${encodeURIComponent(key)}`, { signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = (await res.json()) as { subdomains?: string[] };
    return (body.subdomains ?? []).map((s) => under(root, `${s}.${root}`)).filter((n): n is string => !!n);
  } catch (e) {
    ctx.note(`${root}: Shodan passive DNS unavailable (${(e as Error).message})`);
    return [];
  }
}

async function resolves(name: string, ctx: AssessCtx): Promise<string | null> {
  for (const rr of ["CNAME", "A", "AAAA"] as const) {
    try {
      const out = await ctx.resolve(name, rr);
      if (out.length) return `${rr} ${out.slice(0, 2).join(", ")}`;
    } catch {
      /* no record of this type */
    }
  }
  return null;
}

function hostOf(value: string): string {
  try {
    return new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase();
  } catch {
    return value.toLowerCase();
  }
}

export async function discoveryAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "surface" || asset.type !== "domain" || asset.labOnly) return [];
  scope.assertInScope(asset.value);
  const root = asset.value.toLowerCase();
  if (RESERVED.has(root.split(".").pop() ?? "")) return [];

  const known = new Set(scope.manifest.assets.map((a) => hostOf(a.value)));
  const sources = new Map<string, Set<string>>();
  const add = (name: string, via: string) => {
    if (!sources.has(name)) sources.set(name, new Set());
    sources.get(name)!.add(via);
  };
  for (const n of await fromCrtSh(root, ctx)) add(n, "certificate transparency");
  for (const n of await fromShodan(root, ctx)) add(n, "passive DNS");

  // A wildcard record makes every guessed name "resolve"; guessing then proves nothing.
  const wildcard = await resolves(`secrecon-${hash(root + Date.now())}.${root}`.toLowerCase(), ctx);
  if (wildcard) ctx.note(`${root}: wildcard DNS record present; common-name guessing skipped`);
  else for (const w of COMMON) add(`${w}.${root}`, "common name");

  const candidates = [...sources.keys()].filter((n) => !known.has(n)).slice(0, MAX_CANDIDATES);
  if (sources.size > MAX_CANDIDATES) ctx.note(`${root}: more than ${MAX_CANDIDATES} names found; checked the first ${MAX_CANDIDATES}`);

  const findings: Finding[] = [];
  for (let i = 0; i < candidates.length; i += 20) {
    const batch = candidates.slice(i, i + 20);
    const dnsOut = await Promise.all(batch.map((n) => resolves(n, ctx)));
    batch.forEach((name, j) => {
      const via = [...sources.get(name)!];
      const live = dnsOut[j];
      // A guessed name that doesn't resolve is nothing; a name from a certificate log is worth showing either way.
      if (!live && via.length === 1 && via[0] === "common name") return;
      findings.push({
        id: hash(root + "discovery" + name),
        checkId: "discovery.new_asset",
        assetKind: "surface",
        assetRef: root,
        title: `Unlisted asset: ${name}`,
        description:
          `${name} exists under ${root} but is not in the scope manifest, so SecRecon has not assessed it. ` +
          "If it is yours, add it to the manifest and attest; if you don't recognise it, find out who runs it (forgotten or shadow services are a common way in).",
        severity: "info",
        evidence: [`found via ${via.join(" + ")}`, live ? `resolves: ${live}` : "does not currently resolve (historic certificate)", "not scanned: outside the attested scope"],
        mapping: { attack: ["T1590", "T1596"], ism: ["ISM-1807"] },
        confidence: live ? "high" : "low",
        candidate: true,
      });
    });
  }
  findings.sort((a, b) => (a.confidence === b.confidence ? a.title.localeCompare(b.title) : a.confidence === "high" ? -1 : 1));
  if (findings.length > MAX_FINDINGS) ctx.note(`${root}: ${findings.length} unlisted names found; showing ${MAX_FINDINGS}`);
  return findings.slice(0, MAX_FINDINGS);
}
