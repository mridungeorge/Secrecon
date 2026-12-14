import { NextResponse } from "next/server";
import { getStore } from "@/lib/store";
import { resolveTenantId } from "@/lib/tenant";
import { engagementProgress } from "@/lib/rateLimit";
import { POSTURE_WEIGHTS } from "@/lib/engine";
import { FRAMEWORK_VERSIONS } from "@/src/frameworks";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/state — the latest engagement snapshot for the caller's tenant, plus whether a run is in progress. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const snap = await getStore().getSnapshot(tenantId);
  const progress = engagementProgress(tenantId);
  return NextResponse.json({
    ...(snap ?? { findings: [], actions: [], detections: [], coverage: [], posture: null }),
    frameworks: FRAMEWORK_VERSIONS,
    postureWeights: POSTURE_WEIGHTS,
    running: progress !== null,
    progress,
  });
}
