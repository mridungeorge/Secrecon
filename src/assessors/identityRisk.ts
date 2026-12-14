import type { Finding } from "../types";

/**
 * Identity risk score for the ORGANISATION's accounts in scope: one number per
 * engagement, built only from aggregate counts on the findings. It is a
 * security metric about a set of accounts on an attested domain or tenant. It
 * does not score, rank or describe any individual.
 */
export interface IdentityRisk {
  score: number; // 0 (no observed identity risk) .. 100
  band: "low" | "moderate" | "high" | "severe";
  factors: { label: string; points: number }[];
  /** False when no identity data source produced anything: the score is then "unknown", not zero. */
  assessed: boolean;
}

export function identityRisk(findings: Finding[], identityAssessed: boolean): IdentityRisk {
  const sum = (key: string) => findings.reduce((n, f) => n + (f.metrics?.[key] ?? 0), 0);
  const factors: { label: string; points: number }[] = [];
  const add = (label: string, points: number) => { if (points > 0) factors.push({ label, points: Math.round(points) }); };
  const exposed = sum("exposedAccounts");
  add(`${exposed} account(s) in known breaches`, Math.min(30, exposed * 4));
  add("breaches included passwords", sum("passwordExposure") ? 10 : 0);
  add(`${sum("noMfa")} account(s) without MFA`, Math.min(25, sum("noMfa") * 3));
  add(`${sum("adminsNoMfa")} privileged account(s) without MFA`, Math.min(30, sum("adminsNoMfa") * 15));
  add("legacy authentication enabled", sum("legacyAuth") ? 15 : 0);
  add(`${sum("admins")} standing Global Administrators`, Math.min(10, Math.max(0, sum("admins") - 2) * 3));
  add(`${sum("longLivedAppCredentials")} long-lived app credential(s)`, Math.min(10, sum("longLivedAppCredentials") * 2));
  const score = Math.min(100, factors.reduce((n, f) => n + f.points, 0));
  const band = score >= 70 ? "severe" : score >= 45 ? "high" : score >= 20 ? "moderate" : "low";
  return { score, band, factors, assessed: identityAssessed || factors.length > 0 };
}
