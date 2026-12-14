import { NextResponse } from "next/server";
import { z } from "zod";
import { getStore } from "@/lib/store";
import { resolveTenantId } from "@/lib/tenant";
import { approverFor } from "@/lib/approver";
import { allowShared } from "@/lib/rateLimit";
import { AuditLog } from "@/src/audit/auditLog";
import { createTicket, ticketingConfigured } from "@/src/remediation/ticketing";
import { isPublic } from "@/lib/public";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/tickets — which ticketing system is configured, if any. */
export function GET() {
  return NextResponse.json({ system: isPublic() ? null : ticketingConfigured() });
}

/**
 * POST /api/tickets { findingId } — raise one finding in Jira / Freshdesk.
 * Outbound, so only a scope approver may do it, one finding per request, and
 * the audit log records what was sent and where.
 */
export async function POST(req: Request) {
  // The operator's ticketing system is never reachable from the public demo.
  if (isPublic()) return NextResponse.json({ error: "tickets are not available in the public demo" }, { status: 403 });
  const tenantId = await resolveTenantId(req);
  const parsed = z.object({ findingId: z.string().min(1).max(100) }).safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "findingId is required" }, { status: 422 });
  if (!(await allowShared(`tix:${tenantId}`, 30, 60 * 60_000))) return NextResponse.json({ error: "too many tickets; try again later" }, { status: 429 });
  const store = getStore();
  const snap = await store.getSnapshot(tenantId);
  const finding = snap?.findings.find((f) => f.id === parsed.data.findingId && !f.candidate);
  if (!snap || !finding) return NextResponse.json({ error: "no such finding in the latest engagement" }, { status: 404 });
  const scope = await store.getScope(tenantId, snap.scopeId);
  const approver = await approverFor(scope);
  if (!approver) return NextResponse.json({ error: "only a scope approver can send a finding to the ticketing system" }, { status: 403 });
  try {
    const ticket = await createTicket(finding, snap.scopeId);
    new AuditLog(`./audit/${tenantId}.${snap.scopeId}.jsonl`, snap.scopeId, snap.scopeHash, (entry) => {
      store.appendAudit(tenantId, entry).catch((err) => console.error("audit mirror failed:", (err as Error).message));
    }).write("ticket_created", { ...ticket, findingId: finding.id, title: finding.title, approver });
    return NextResponse.json(ticket);
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 502 });
  }
}
