import { NextResponse } from "next/server";
import { getStore } from "@/lib/store";
import { resolveTenantId } from "@/lib/tenant";
import { findingsCsv } from "@/src/export/findings";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/findings[?format=csv] — the latest engagement's findings, as JSON (default) or CSV. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const snap = await getStore().getSnapshot(tenantId);
  const findings = snap?.findings ?? [];
  if (new URL(req.url).searchParams.get("format") === "csv") {
    return new Response(findingsCsv(findings), {
      headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="secrecon-findings-${(snap?.scopeId ?? "none")}.csv"` },
    });
  }
  return NextResponse.json({ scopeId: snap?.scopeId ?? null, count: findings.length, findings });
}
