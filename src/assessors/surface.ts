import { createHash } from "node:crypto";
import type { Finding, Severity } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { connect as tlsConnect } from "node:tls";
import { defaultCtx, type AssessCtx } from "./context";
import { emailSecurityFindings } from "./emailSecurity";

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

function urlFor(value: string): string {
  if (/^https?:\/\//i.test(value)) return value;
  return "https://" + value;
}
function hostOf(value: string): string {
  try {
    return new URL(urlFor(value)).hostname;
  } catch {
    return value;
  }
}

async function fetchHead(ctx: AssessCtx, url: string, headers: Record<string, string> = {}, timeoutMs = 4000): Promise<Response | null> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await ctx.fetchImpl(url, { redirect: "manual", signal: ac.signal, headers });
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

/**
 * Resolve the authenticated-scan header for an owned/labOnly host, if the scope
 * attests one and the gate is met. Read-only: a credential the operator set on
 * the server is sent to the operator's own host so checks can run behind login.
 * Fails closed — a missing gate or env value means an anonymous scan, with a note.
 */
async function authHeader(asset: Asset, scope: LoadedScope, ctx: AssessCtx, host: string): Promise<Record<string, string>> {
  if (asset.kind !== "surface" || !asset.auth) return {};
  if (!scope.manifest.policy.allowValidation) { ctx.note(`${host}: authenticated scan needs policy.allowValidation; scanning anonymously`); return {}; }
  const local = host === "localhost" || host.startsWith("127.");
  if (!asset.labOnly && !local) {
    let owns = false;
    try { owns = await ctx.ownsHost(host); } catch { owns = false; }
    if (!owns) { ctx.note(`${host}: ownership not DNS-verified; authenticated scan skipped, scanning anonymously`); return {}; }
  }
  const value = ctx.env[asset.auth.valueEnv];
  if (!value) { ctx.note(`${host}: ${asset.auth.valueEnv} is not set; scanning anonymously`); return {}; }
  return { [asset.auth.header]: value };
}

function mk(assetRef: string, checkId: string, title: string, sev: Severity, desc: string, ev: string[], mapping: Finding["mapping"]): Finding {
  return { id: hash(assetRef + checkId), checkId, assetKind: "surface", assetRef, title, description: desc, severity: sev, evidence: ev, mapping, confidence: "high" };
}

/** Days until the TLS certificate on host:443 expires (null if it can't be read). */
function certDaysLeft(host: string, timeoutMs = 5000): Promise<{ days: number; validTo: string; protocol: string } | null> {
  return new Promise((resolve) => {
    const sock = tlsConnect({ host, port: 443, servername: host, timeout: timeoutMs }, () => {
      const cert = sock.getPeerCertificate();
      const protocol = sock.getProtocol() ?? "unknown";
      sock.end();
      if (!cert?.valid_to) return resolve(null);
      resolve({ days: Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86_400_000), validTo: cert.valid_to, protocol });
    });
    sock.on("error", () => resolve(null));
    sock.on("timeout", () => { sock.destroy(); resolve(null); });
  });
}

/** Same-origin, http(s), non-logout links from an HTML body (bounded). Read-only crawl seeds only. */
export function sameOriginLinks(baseUrl: string, html: string, max = 6): string[] {
  let origin: string;
  try { origin = new URL(baseUrl).origin; } catch { return []; }
  const out = new Set<string>();
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/gi)) {
    if (out.size >= max) break;
    let abs: URL;
    try { abs = new URL(m[1]!, baseUrl); } catch { continue; }
    if (abs.origin !== origin || !/^https?:$/.test(abs.protocol)) continue;
    if (/logout|signout|sign-out|logoff/i.test(abs.pathname)) continue; // never follow a logout link
    abs.hash = "";
    if (abs.href !== baseUrl) out.add(abs.href);
  }
  return [...out];
}

/**
 * Access-control differential (read-only, OWASP A01). For a URL reachable with
 * the operator's credentials, fetch it again WITHOUT them. If the anonymous
 * request returns the same substantive page (200, body within 10% of the
 * authenticated size and non-trivial), the content appears to be served without
 * authentication — a candidate missing-auth finding to confirm. It only ever
 * requests the operator's own in-scope URLs; it enumerates nothing and sends no
 * payload. Conservative on purpose, to avoid flagging login pages that 200.
 */
async function accessControlDiff(url: string, auth: Record<string, string>, ctx: AssessCtx): Promise<string | null> {
  const [authed, anon] = await Promise.all([fetchBody(ctx, url, auth), fetchBody(ctx, url, {})]);
  if (!authed || !anon || authed.status !== 200 || anon.status !== 200) return null;
  if (authed.body.length < 512) return null;
  const ratio = Math.abs(authed.body.length - anon.body.length) / authed.body.length;
  if (ratio > 0.1) return null; // anonymous got something materially different (likely a login page) → auth is enforced
  return `GET ${url} → 200 authenticated and 200 anonymous (bodies within ${Math.round(ratio * 100)}%)`;
}

async function fetchBody(ctx: AssessCtx, url: string, headers: Record<string, string>, timeoutMs = 5000): Promise<{ status: number; body: string } | null> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await ctx.fetchImpl(url, { redirect: "manual", signal: ac.signal, headers });
    return { status: res.status, body: await res.text() };
  } catch { return null; } finally { clearTimeout(t); }
}

const mkLow = (assetRef: string, checkId: string, title: string, sev: Severity, desc: string, ev: string[], mapping: Finding["mapping"]): Finding =>
  ({ id: hash(assetRef + checkId), checkId, assetKind: "surface", assetRef, title, description: desc, severity: sev, evidence: ev, mapping, confidence: "low" });

/**
 * Surface / web assessor (OWASP Web Top 10). Read-only: ordinary GETs, a TLS
 * handshake and public DNS lookups; it inspects response metadata only.
 * No fuzzing, no auth bypass, no payloads.
 *   - `host` assets: security headers, cookie flags, HTTP→HTTPS, certificate
 *     expiry, tech/version disclosure.
 *   - `domain` assets: DNS email security (SPF / DKIM / DMARC).
 * Reserved `.test` names are skipped (fixture-only, they never resolve).
 */
export async function surfaceAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "surface" || asset.type === "cidr") return [];
  const host = hostOf(asset.value);
  if (host.endsWith(".test") || host.endsWith(".invalid")) return [];
  scope.assertInScope(asset.value);

  if (asset.type === "domain") return emailSecurityFindings(host, ctx);

  const url = urlFor(asset.value);
  const auth = await authHeader(asset, scope, ctx, host);
  const authed = Object.keys(auth).length > 0;
  const res = await fetchHead(ctx, url, auth);
  if (!res) {
    ctx.note(`${url} was unreachable; web checks skipped`);
    return [];
  }
  if (authed) ctx.note(`${host}: scanned authenticated (behind ${asset.kind === "surface" && asset.auth ? asset.auth.header : "login"})`);

  const findings: Finding[] = [];
  const local = host === "localhost" || host.startsWith("127.");

  // A02 — plain HTTP served without a redirect to HTTPS.
  if (url.toLowerCase().startsWith("https://") && !local) {
    const plain = await fetchHead(ctx, `http://${host}/`);
    const loc = plain?.headers.get("location") ?? "";
    const redirectsToHttps = !!plain && plain.status >= 300 && plain.status < 400 && /^https:\/\//i.test(loc);
    if (plain && !redirectsToHttps) {
      findings.push(mk(asset.value, "web.http_not_redirected", "HTTP is not redirected to HTTPS", "medium",
        "The site answers over plain HTTP without redirecting to HTTPS, so a first visit can be intercepted or downgraded. Defend: 301-redirect all HTTP to HTTPS and enable HSTS (with preload once stable).",
        [`GET http://${host}/ → ${plain.status}${loc ? ` location: ${loc}` : ""}`], { owaspWeb: ["A02"], attack: ["T1557", "T1040"] }));
    }
    const cert = await certDaysLeft(host);
    if (cert && cert.days < 21) {
      findings.push(mk(asset.value, "web.tls.cert_expiring", cert.days < 0 ? "TLS certificate has expired" : `TLS certificate expires in ${cert.days} day(s)`, cert.days < 7 ? "high" : "medium",
        "An expired certificate breaks the site for users and trains them to click through warnings. Defend: automate renewal (ACME) and alert at 30 days.",
        [`valid to: ${cert.validTo}`, `negotiated: ${cert.protocol}`], { owaspWeb: ["A02"] }));
    }
  }

  const h = (name: string) => res.headers.get(name);
  const isHttps = url.toLowerCase().startsWith("https://");

  // A05 — security misconfiguration: missing hardening headers.
  const missing = (
    [
      ["content-security-policy", "Content-Security-Policy"],
      ["x-content-type-options", "X-Content-Type-Options"],
      ["x-frame-options", "X-Frame-Options"],
      ["referrer-policy", "Referrer-Policy"],
      ...(isHttps ? [["strict-transport-security", "Strict-Transport-Security"]] : []),
    ] as [string, string][]
  ).filter(([k]) => !h(k)).map(([, label]) => label);
  // X-Frame-Options can be satisfied by CSP frame-ancestors.
  const xfoOk = h("content-security-policy")?.toLowerCase().includes("frame-ancestors");
  const missingFinal = missing.filter((m) => !(m === "X-Frame-Options" && xfoOk));
  if (missingFinal.length) {
    findings.push(mk(asset.value, "web.security_headers.missing", "Missing security response headers", missingFinal.length >= 3 ? "high" : "medium",
      "The response omits standard hardening headers, leaving the app open to clickjacking, MIME sniffing and injected-content classes. Defend: set CSP, X-Content-Type-Options: nosniff, a frame policy, Referrer-Policy, and HSTS on HTTPS.",
      missingFinal.map((m) => `missing: ${m}`), { owaspWeb: ["A05"] }));
  }

  // A07 (session) — insecure cookie attributes.
  const setCookie = res.headers.get("set-cookie");
  if (setCookie) {
    const lc = setCookie.toLowerCase();
    const flags = ["secure", "httponly", "samesite"].filter((f) => !lc.includes(f));
    if (flags.length) {
      findings.push(mk(asset.value, "web.cookie.insecure", "Session cookie set without secure attributes", "medium",
        `A Set-Cookie is missing: ${flags.join(", ")}. Cookies without these are exposed to theft and CSRF. Defend: set Secure, HttpOnly and SameSite on session cookies.`,
        [`missing flags: ${flags.join(", ")}`], { owaspWeb: ["A07", "A05"], attack: ["T1539"] }));
    }
  }

  // A04 — an authenticated page cacheable by shared proxies (only checkable behind login).
  if (authed) {
    const cc = (h("cache-control") ?? "").toLowerCase();
    if (!/no-store|private/.test(cc)) {
      findings.push(mk(asset.value, "web.auth.cacheable", "Authenticated response is cacheable by shared caches", "medium",
        "A page served behind login returned without Cache-Control: no-store (or private), so a shared proxy or the browser back button can serve one user's content to another. Defend: set Cache-Control: no-store (or private) on all authenticated responses.",
        [`cache-control: ${h("cache-control") ?? "(absent)"}`], { owaspWeb: ["A04", "A05"], attack: ["T1539"] }));
    }
  }

  // A05 — tech/version disclosure.
  const disclosers = (["server", "x-powered-by"] as const)
    .map((k) => [k, h(k)] as const)
    .filter(([, v]) => v && /\d/.test(v));
  if (disclosers.length) {
    findings.push(mk(asset.value, "web.tech_disclosure", "Server/technology version disclosed", "low",
      "Response headers reveal the server stack and version, letting an attacker target known CVEs directly. Defend: suppress or generalise Server and X-Powered-By.",
      disclosers.map(([k, v]) => `${k}: ${v}`), { owaspWeb: ["A05"], attack: ["T1592.002"] }));
  }

  // A02 — not served over HTTPS at all.
  if (!isHttps && !host.startsWith("localhost") && host !== "127.0.0.1") {
    findings.push(mk(asset.value, "web.no_tls", "Asset not served over HTTPS", "high",
      "Traffic is in cleartext, exposing it to interception and tampering. Defend: enforce HTTPS and redirect HTTP → HTTPS with HSTS.",
      [`scheme: http`], { owaspWeb: ["A02"], attack: ["T1040"] }));
  }

  // Authenticated depth (A01): a bounded same-origin crawl of the operator's own
  // app, checking each page for missing server-side authentication. Read-only GETs.
  if (authed) {
    const body = await fetchBody(ctx, url, auth);
    const urls = [url, ...(body ? sameOriginLinks(url, body.body) : [])].slice(0, 7);
    const hits: string[] = [];
    for (const u of urls) {
      const line = await accessControlDiff(u, auth, ctx);
      if (line) hits.push(line);
    }
    if (hits.length) {
      findings.push(mkLow(asset.value, "web.access_control.unauthenticated",
        hits.length === 1 ? "A page reachable with credentials is also served without them" : `${hits.length} pages reachable with and without credentials`,
        "high",
        "Requested with the operator's session and again with none, these URLs returned the same substantive content both times, so they appear to enforce no authentication. Defend: require authentication server-side on every non-public route (do not rely on the UI hiding it), and confirm these are not intentionally public.",
        hits.slice(0, 15), { owaspWeb: ["A01"], attack: ["T1190"] }));
    }
  }

  return findings;
}
