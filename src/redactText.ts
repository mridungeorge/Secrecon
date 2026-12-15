/**
 * Text redaction with no Node dependencies, so the browser can use it too
 * (the AI prompt builder runs it before a finding leaves the page).
 * Re-exported by src/active/redact.ts, where the rest of redaction lives.
 */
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
