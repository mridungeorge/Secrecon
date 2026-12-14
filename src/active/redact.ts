import { createHash } from "node:crypto";

/**
 * Redaction for active-test evidence, audit entries and reports.
 *
 * Active checks see credentials, cookies and raw response bodies. None of that
 * belongs in a finding. Evidence records what was observed (a marker matched,
 * a status code, a body length/hash), never the secret or the body itself.
 */

const SECRET_KEY =
  /(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|token|secret|password|passwd|pwd|session|sid|csrf|xsrf)/i;

export function redact(input: string): string {
  let s = String(input);
  s = s.replace(/(authorization|proxy-authorization)\s*:\s*[^\r\n]+/gi, "$1: ***");
  s = s.replace(/((?:set-)?cookie)\s*:\s*[^\r\n]+/gi, "$1: ***");
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer ***");
  s = s.replace(/\bBasic\s+[A-Za-z0-9+/=]+/gi, "Basic ***");
  s = s.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "jwt.***");
  s = s.replace(/\bsk-[A-Za-z0-9_-]+/gi, "sk-***");
  s = s.replace(/\bAKIA[0-9A-Z]{16}\b/g, "AKIA***");
  s = s.replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "gh***");
  s = s.replace(/postgres(?:ql)?:\/\/[^\s"']+/gi, "postgres://***");
  s = s.replace(/mysql:\/\/[^\s"']+/gi, "mysql://***");
  s = s.replace(/mongodb(?:\+srv)?:\/\/[^\s"']+/gi, "mongodb://***");
  s = s.replace(
    /(password|passwd|pwd|secret|token|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;&]+)/gi,
    "$1=***",
  );
  s = s.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "-----PRIVATE KEY REDACTED-----");
  return s;
}

/** Mask a credential value outright. */
export function redactValue(_value: string | undefined | null): string {
  return "***";
}

/** Mask an identity (UPN / email) so no full address lands in evidence or audit. */
export function maskIdentity(id: string): string {
  const [local, domain] = id.split("@");
  return domain ? `${(local ?? "")[0] ?? "?"}***@${domain}` : `${id.slice(0, 1)}***`;
}

/** Redact headers: secret-shaped keys are replaced wholesale. */
export function redactHeaders(headers: Record<string, string | undefined> | Headers): Record<string, string> {
  const entries: [string, string][] =
    headers instanceof Headers ? [...headers.entries()] : Object.entries(headers).filter((e): e is [string, string] => typeof e[1] === "string");
  const out: Record<string, string> = {};
  for (const [k, v] of entries) out[k] = SECRET_KEY.test(k) ? "***" : redact(v);
  return out;
}

/**
 * Keep the endpoint (origin + path) but drop the query string, which may carry
 * credentials or an injected payload. Evidence points at the endpoint, not the
 * attack string.
 */
export function redactUrl(input: string): string {
  try {
    const u = new URL(input);
    u.username = "";
    u.password = "";
    return `${u.origin}${u.pathname}${u.search ? "?…" : ""}`;
  } catch {
    return redact(input);
  }
}

/** A body is never stored; a short fingerprint is enough to correlate runs. */
export function bodyFingerprint(body: string): { bytes: number; sha256: string } {
  return { bytes: Buffer.byteLength(body, "utf8"), sha256: createHash("sha256").update(body).digest("hex").slice(0, 12) };
}

/** True if a marker is present. Markers are synthetic fixture-owned strings. */
export function containsMarker(body: string, marker: string): boolean {
  return marker.length > 0 && body.includes(marker);
}

/** Mask a JSON value recursively for any accidental logging path. */
export function redactDeep(value: unknown): unknown {
  if (typeof value === "string") return redact(value);
  if (Array.isArray(value)) return value.map(redactDeep);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SECRET_KEY.test(k) ? "***" : redactDeep(v);
    }
    return out;
  }
  return value;
}
