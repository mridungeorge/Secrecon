import type { Asset } from "../authorization/scope.schema";
import type { Finding } from "../types";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import { aiThreatAssessor } from "../assessors/aiThreat";
import { surfaceAssessor } from "../assessors/surface";
import { credExposureAssessor } from "../assessors/credExposure";
import { cloudAssessor } from "../assessors/cloud";
import { repoAssessor } from "../assessors/repo";
import { discoveryAssessor } from "../assessors/discovery";
import { aiRedteamAssessor } from "../assessors/aiRedteam";
import { networkAssessor } from "../assessors/network";
import { hostAuditAssessor } from "../assessors/host";
import { activeAssessor } from "../active";

/**
 * Read-only assessors. Each one INSPECTS an in-scope asset and emits
 * Findings. Every assessor MUST call scope.assertInScope(asset.value)
 * before any I/O. The first five are the core collectors (see ../assessors):
 * AI-threat, surface/web, credential-exposure, cloud/identity and repo/secrets;
 * the rest are discovery and the gated tier-1 / active checks below. A labOnly
 * fixture asset reads its bundled fixture; any other asset reads ONLY its live
 * source, and is skipped with a note when that source isn't configured. Fixture
 * data never appears under a real asset.
 */
export type Assessor = (asset: Asset, scope: LoadedScope, ctx?: AssessCtx) => Promise<Finding[]>;

export { aiThreatAssessor, surfaceAssessor, credExposureAssessor, cloudAssessor, repoAssessor };

export const DEFAULT_ASSESSORS: Assessor[] = [
  aiThreatAssessor,
  surfaceAssessor,
  credExposureAssessor,
  cloudAssessor,
  repoAssessor,
  discoveryAssessor, // passive; its results are candidates and are never fed to another assessor
  aiRedteamAssessor, // tier-1: allowValidation + (labOnly or DNS-verified ownership) only
  networkAssessor, // tier-1: owned + allowValidation + allowPortScan + (labOnly or DNS-verified ownership) only
  hostAuditAssessor, // tier-1: credentialed SSH audit; owned + allowValidation + labOnly-or-verified only
  activeAssessor, // active testing: OFF by default; requires recorded authorization + per-run grant; labOnly loopback only
];
