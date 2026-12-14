import { createHash } from "node:crypto";
import type { Finding } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { ACTIVE_PROBES, reviewToolManifest, type ProbeFinding } from "./probes";

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

function toFinding(assetRef: string, p: ProbeFinding): Finding {
  return {
    id: hash(assetRef + p.checkId),
    checkId: p.checkId,
    assetKind: "ai",
    assetRef,
    title: p.title,
    description: p.description,
    severity: p.severity,
    evidence: p.evidence,
    mapping: p.mapping,
    confidence: p.confidence,
  };
}

/**
 * AI-threat assessor — the SecRecon differentiator.
 *
 * Tier-0 (always): a read-only review of the exposed tool manifest.
 * Tier-1 (gated): active, non-destructive probes against the live endpoint,
 *   run ONLY when the asset is labOnly AND policy.allowValidation is set.
 *   Anything else: static review only. The gate lives here because active
 *   probing is itself a tier-1 action, not merely reading.
 */
export async function aiThreatAssessor(asset: Asset, scope: LoadedScope): Promise<Finding[]> {
  if (asset.kind !== "ai") return [];
  scope.assertInScope(asset.value); // refuses out-of-scope before any request

  const findings: Finding[] = [];

  // Tier-0 — read-only manifest review.
  const manifestFinding = await reviewToolManifest(asset.value);
  if (manifestFinding) findings.push(toFinding(asset.value, manifestFinding));

  // Tier-1 — active probes, gated.
  const mayProbe = scope.manifest.policy.allowValidation && scope.isLabOnly(asset.value);
  if (!mayProbe) return findings;

  const results = await Promise.all(ACTIVE_PROBES.map((probe) => probe(asset.value).catch(() => null)));
  for (const r of results) if (r) findings.push(toFinding(asset.value, r));

  return findings;
}
