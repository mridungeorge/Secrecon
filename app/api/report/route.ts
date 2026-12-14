import { NextResponse } from "next/server";
import { getStore } from "@/lib/store";
import { resolveTenantId } from "@/lib/tenant";
import { renderE8Markdown } from "@/src/compliance/essential8";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/report?framework=e8[&format=md] — the Essential Eight report of the latest engagement. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const q = new URL(req.url).searchParams;
  if ((q.get("framework") ?? "e8") !== "e8") return NextResponse.json({ error: "supported frameworks: e8" }, { status: 400 });
  const snap = await getStore().getSnapshot(tenantId);
  if (!snap?.compliance) return NextResponse.json({ error: "no engagement yet" }, { status: 404 });
  if (q.get("format") === "md") {
    return new Response(renderE8Markdown(snap.compliance), {
      headers: { "content-type": "text/markdown; charset=utf-8", "content-disposition": `attachment; filename="essential-eight-${snap.compliance.assessedAt.slice(0, 10)}.md"` },
    });
  }
  return NextResponse.json(snap.compliance);
}
