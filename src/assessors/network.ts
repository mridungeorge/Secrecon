import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { Finding, Severity } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { isPublicIp } from "../authorization/ownership";
import { defaultCtx, type AssessCtx } from "./context";
import { SENSITIVE_PORTS } from "./cspm";

/**
 * Network exposure: a TCP connect scan of a short list of common ports, and
 * version → CVE correlation for services that announce a version. ACTIVE, so
 * it is tier-1 and every one of these must hold or nothing is sent:
 *   - the asset is a `host` marked `owned: true`,
 *   - policy.allowValidation AND policy.allowPortScan are true,
 *   - the host is not in policy.portScanExclude,
 *   - the host is labOnly, OR its ownership is DNS-verified. The engine gate
 *     verifies every real asset before any assessor runs; a real host is
 *     checked AGAIN here, immediately before the first connection.
 * Like the AI red-team probes and the SSH host audit, it may run on a real
 * (non-labOnly) host only because that host's ownership is proven by DNS. The
 * opt-in active-testing layer stays labOnly loopback. An unattended (scheduled) run has
 * allowPortScan switched off, so this never runs without a person starting it.
 * A discovered-but-unlisted host can never reach this code: assessors only
 * ever receive manifest assets.
 *
 * It opens a TCP connection and reads a greeting if the service sends one. It
 * sends no payload, no raw packets, and attempts no login or exploit.
 */
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);
export const SCAN_PORTS = [21, 22, 23, 25, 80, 110, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017];
const NAMES: Record<number, string> = { ...SENSITIVE_PORTS, 21: "FTP", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 8080: "HTTP-alt", 8443: "HTTPS-alt" };
const EXPECTED = new Set([80, 443]);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Products we can identify from a greeting banner → NVD CPE vendor:product. */
const PRODUCTS: { re: RegExp; cpe: string; name: string }[] = [
  { re: /SSH-[\d.]+-OpenSSH_(\d+\.\d+)/i, cpe: "openbsd:openssh", name: "OpenSSH" },
  { re: /vsFTPd (\d+\.\d+\.\d+)/i, cpe: "vsftpd_project:vsftpd", name: "vsftpd" },
  { re: /ProFTPD (\d+\.\d+\.\d+)/i, cpe: "proftpd:proftpd", name: "ProFTPD" },
  { re: /Exim (\d+\.\d+(?:\.\d+)?)/i, cpe: "exim:exim", name: "Exim" },
];

function hostOf(value: string): string {
  try {
    return new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase();
  } catch {
    return "";
  }
}

async function cvesFor(cpe: string, version: string, ctx: AssessCtx): Promise<{ id: string; score: number }[] | null> {
  try {
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=${encodeURIComponent(`cpe:2.3:a:${cpe}:${version}`)}&resultsPerPage=200`;
    const res = await ctx.fetchImpl(url, { headers: ctx.env.NVD_API_KEY ? { apiKey: ctx.env.NVD_API_KEY } : {}, signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = (await res.json()) as { vulnerabilities?: { cve: { id: string; metrics?: Record<string, { cvssData?: { baseScore?: number } }[]> } }[] };
    return (body.vulnerabilities ?? []).map(({ cve }) => ({
      id: cve.id,
      score: Math.max(0, ...Object.values(cve.metrics ?? {}).flat().map((m) => m.cvssData?.baseScore ?? 0)),
    })).sort((a, b) => b.score - a.score);
  } catch (e) {
    ctx.note(`CVE lookup for ${cpe} ${version} failed (${(e as Error).message})`);
    return null;
  }
}
const sevOf = (score: number): Severity => (score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low");

export async function networkAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "surface" || asset.type !== "host") return [];
  const p = scope.manifest.policy;
  if (!p.allowPortScan) return []; // off by default: say nothing
  scope.assertInScope(asset.value);
  const host = hostOf(asset.value);
  const refuse = (why: string) => { ctx.note(`port scan of ${host || asset.value} refused: ${why}`); return [] as Finding[]; };
  if (!host) return refuse("not a valid host");
  if (!asset.owned) return refuse("the asset is not attested as owned (set owned: true only for hosts you own)");
  if (!p.allowValidation) return refuse("active probing needs policy.allowValidation");
  if (p.portScanExclude.map((h) => h.toLowerCase()).includes(host)) return refuse("the host is on the scope's exclude list");

  if (!asset.labOnly) {
    if (isIP(host)) return refuse("a real host must be listed by name so its ownership can be verified");
    let owns = false;
    try { owns = await ctx.ownsHost(host); } catch { owns = false; }
    if (!owns) return refuse("ownership of this host is not DNS-verified right now");
  }

  // Resolve once and scan that address, so the target can't change mid-scan.
  let ip = host;
  if (!isIP(host) && host !== "localhost") {
    try {
      ip = (await ctx.resolve(host, "A"))[0] ?? "";
    } catch {
      return refuse("the host does not resolve");
    }
    if (!ip || !isPublicIp(ip)) return refuse("the host resolves to a private or reserved address");
  }

  const open: { port: number; banner?: string }[] = [];
  for (let i = 0; i < SCAN_PORTS.length; i += 4) { // 4 connections at a time, then a pause
    const batch = SCAN_PORTS.slice(i, i + 4);
    const res = await Promise.all(batch.map((port) => ctx.tcpProbe(ip, port, 2500)));
    res.forEach((r, j) => { if (r.open) open.push({ port: batch[j]!, banner: r.banner }); });
    await sleep(Number(ctx.env.SECRECON_SCAN_DELAY_MS ?? 250));
  }

  const findings: Finding[] = [];
  const unexpected = open.filter((o) => !EXPECTED.has(o.port));
  if (unexpected.length) {
    const risky = unexpected.filter((o) => o.port in SENSITIVE_PORTS && o.port !== 22);
    findings.push({
      id: hash(asset.value + "network.exposed"),
      checkId: "network.exposed_service",
      assetKind: "surface",
      assetRef: asset.value,
      title: `${unexpected.length} service(s) besides web are reachable from the internet`,
      description:
        "Each reachable service is something an attacker can try passwords and known exploits against. Databases, file sharing and remote-desktop should not be internet-facing at all. " +
        "Defend: close what isn't needed, put administration behind a VPN or bastion, and restrict the rest by source address.",
      severity: risky.length ? "high" : unexpected.some((o) => o.port === 22) ? "medium" : "low",
      evidence: unexpected.map((o) => `${o.port}/tcp ${NAMES[o.port] ?? ""} open${o.banner ? ` — ${o.banner.replace(/[^\x20-\x7e]/g, " ").trim().slice(0, 80)}` : ""}`),
      mapping: { attack: ["T1046", "T1133", "T1190"], owaspWeb: ["A05"] },
      confidence: "high",
    });
  }

  for (const o of open) {
    const product = PRODUCTS.find((x) => o.banner && x.re.test(o.banner));
    if (!product) continue;
    const version = product.re.exec(o.banner!)![1]!;
    const cves = await cvesFor(product.cpe, version, ctx);
    if (!cves?.length) continue;
    findings.push({
      id: hash(asset.value + "network.cve" + o.port),
      checkId: "network.service_cve",
      assetKind: "surface",
      assetRef: asset.value,
      title: `${product.name} ${version} on port ${o.port} has ${cves.length} published CVE(s)`,
      description:
        `The service announces ${product.name} ${version}, a version with published vulnerabilities. This is matched on the version string alone: Linux distributions often back-port fixes without changing it, so confirm the package's patch level before treating every CVE as present. ` +
        "Defend: update the package, and stop announcing the version where the service allows it.",
      severity: sevOf(cves[0]!.score),
      evidence: cves.slice(0, 15).map((c) => `${c.id} (CVSS ${c.score || "n/a"})`),
      mapping: { attack: ["T1190"], owaspWeb: ["A06"], ism: ["ISM-1690", "ISM-1876"] },
      confidence: "low",
      cves: cves.map((c) => c.id),
    });
  }
  return findings;
}
