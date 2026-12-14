import { NextResponse } from "next/server";
import { getStore } from "@/lib/store";
import { resolveScopeEntry } from "@/lib/scopes";
import { resolveTenantId } from "@/lib/tenant";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/trend?scope=<key> — posture and finding counts over past engagements of one scope. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const entry = await resolveScopeEntry(tenantId, new URL(req.url).searchParams.get("scope"));
  if (!entry) return NextResponse.json({ error: "unknown scope for this workspace" }, { status: 404 });
  return NextResponse.json({ scopeId: entry.manifest.scopeId, cadence: entry.manifest.policy.cadence, points: await getStore().history(tenantId, entry.manifest.scopeId, 60) });
}
