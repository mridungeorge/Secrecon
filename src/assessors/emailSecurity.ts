import { createHash } from "node:crypto";
import type { Finding, Severity } from "../types";
import type { AssessCtx } from "./context";

/**
 * DNS email-security posture for a domain: SPF, DMARC, DKIM. Public DNS
 * lookups only (read-only). Weak or missing records let anyone send mail as
 * the domain: the spoofing half of phishing and business email compromise.
 */

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);
const MAPPING = { attack: ["T1566", "T1656"], owaspWeb: ["A05"] };

/** DKIM selectors can't be enumerated; these are the ones the big providers use. */
const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2", "mail", "dkim", "protonmail", "fm1", "mxvault", "zoho", "amazonses"];

async function txt(ctx: AssessCtx, name: string): Promise<string[]> {
  try {
    return (await ctx.dns.resolveTxt(name)).map((chunks) => chunks.join(""));
  } catch {
    return [];
  }
}

export async function emailSecurityFindings(domain: string, ctx: AssessCtx): Promise<Finding[]> {
  const mk = (checkId: string, title: string, severity: Severity, description: string, evidence: string[]): Finding => ({
    id: hash(domain + checkId), checkId, assetKind: "surface", assetRef: domain, title, description, severity, evidence, mapping: MAPPING, confidence: "high",
  });
  const findings: Finding[] = [];

  let sendsMail = true;
  try { sendsMail = (await ctx.dns.resolveMx(domain)).length > 0; } catch { sendsMail = false; }
  // A domain with no mail can still be spoofed, but it's a lower-priority fix.
  const missingSev: Severity = sendsMail ? "medium" : "low";

  // SPF
  const spf = (await txt(ctx, domain)).filter((r) => /^v=spf1(\s|$)/i.test(r));
  if (spf.length === 0) {
    findings.push(mk("dns.spf.missing", "No SPF record", missingSev,
      "The domain publishes no SPF record, so receivers can't tell which servers may send its mail. Defend: publish SPF listing your real senders and ending in -all" +
        (sendsMail ? "." : ' (for a domain that sends no mail: "v=spf1 -all").'),
      [`TXT ${domain}: no v=spf1 record`, `MX present: ${sendsMail}`]));
  } else {
    const rec = spf[0]!;
    const all = rec.match(/([+?~-]?)all\b/i);
    if (spf.length > 1) {
      findings.push(mk("dns.spf.multiple", "Multiple SPF records", "medium",
        "More than one SPF record makes SPF evaluation fail (permerror), which many receivers treat as no SPF. Defend: merge into a single record.", spf.map((r) => `TXT: ${r}`)));
    }
    if (all && (all[1] === "+" || all[1] === "")) {
      findings.push(mk("dns.spf.permissive", "SPF allows any server to send (+all)", "high",
        "The SPF record ends in +all, which authorises every server on the internet to send as this domain. Defend: change it to -all after listing your real senders.", [`TXT: ${rec}`]));
    } else if (!all || all[1] === "?") {
      findings.push(mk("dns.spf.weak", "SPF has no enforcing 'all' mechanism", "low",
        "The SPF record is neutral (?all) or has no all mechanism, so unauthorised senders aren't rejected. Defend: end the record with -all (or ~all while testing).", [`TXT: ${rec}`]));
    }
  }

  // DMARC
  const dmarc = (await txt(ctx, `_dmarc.${domain}`)).find((r) => /^v=DMARC1/i.test(r));
  if (!dmarc) {
    findings.push(mk("dns.dmarc.missing", "No DMARC record", missingSev,
      "Without DMARC, receivers have no policy for mail that fails SPF/DKIM, and you get no reports of spoofing. Defend: publish _dmarc with p=quarantine or p=reject and a rua reporting address.",
      [`TXT _dmarc.${domain}: none`]));
  } else if (/\bp\s*=\s*none\b/i.test(dmarc)) {
    findings.push(mk("dns.dmarc.monitor_only", "DMARC is monitor-only (p=none)", "low",
      "DMARC p=none reports spoofed mail but still delivers it. Defend: after reviewing reports, move to p=quarantine and then p=reject.", [`TXT: ${dmarc}`]));
  }

  // DKIM: only meaningful for a domain that sends mail.
  if (sendsMail) {
    const found = (await Promise.all(DKIM_SELECTORS.map(async (s) => ((await txt(ctx, `${s}._domainkey.${domain}`)).some((r) => /v=DKIM1|p=/i.test(r)) ? s : null)))).filter(Boolean);
    if (found.length === 0) {
      findings.push({
        ...mk("dns.dkim.not_found", "No DKIM key found at common selectors", "low",
          "No DKIM public key was found at the selectors the major mail providers use. Selectors can't be enumerated, so a custom selector may exist; if you don't sign mail with DKIM, DMARC relies on SPF alone. Defend: enable DKIM signing at your mail provider.",
          [`checked ${DKIM_SELECTORS.length} common selectors under _domainkey.${domain}`]),
        confidence: "low",
      });
    }
  }
  return findings;
}
