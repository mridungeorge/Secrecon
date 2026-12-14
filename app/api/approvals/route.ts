import { NextResponse } from "next/server";
import { getStore, type Decision } from "@/lib/store";
import { resolveActor, resolveTenantId } from "@/lib/tenant";
import { isAuthEnabled } from "@/lib/auth/config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/approvals — the caller tenant's current action queue. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const snap = await getStore().getSnapshot(tenantId);
  return NextResponse.json(snap?.actions ?? []);
}

/**
 * POST /api/approvals — record a decision on a tier-2 hardening action.
 * Proposal-only: records authorised intent and logs it; never applies.
 * The approver is the signed-in user and must be listed in the scope's
 * `policy.approvers`. With auth off (single-user local dev) the operator acts
 * as SECRECON_APPROVER, or as the scope's first approver.
 */
export async function POST(req: Request) {
  const tenantId = await resolveTenantId(req);
  let body: { actionId?: string; decision?: Decision };
  try { body = await req.json(); } catch { return NextResponse.json({ error: "invalid JSON" }, { status: 400 }); }
  const { actionId, decision } = body ?? {};
  if (decision !== "approved" && decision !== "declined") {
    return NextResponse.json({ error: "decision must be 'approved' or 'declined'" }, { status: 400 });
  }
  if (!actionId) return NextResponse.json({ error: "actionId required" }, { status: 400 });
  const store = getStore();
  const snap = await store.getSnapshot(tenantId);
  if (!snap) return NextResponse.json({ error: "no engagement yet" }, { status: 404 });
  const scope = await store.getScope(tenantId, snap.scopeId);
  const approvers = scope?.policy.approvers ?? [];
  const approver = (await resolveActor()) ?? (isAuthEnabled() ? null : (approvers[0] ?? null));
  if (!approver || !approvers.map((a) => a.toLowerCase()).includes(approver.toLowerCase())) {
    return NextResponse.json({ error: "you are not an approver for this scope" }, { status: 403 });
  }
  const action = await store.recordDecision(tenantId, actionId, decision, approver);
  if (!action) return NextResponse.json({ error: "no such action, or no engagement yet" }, { status: 404 });
  return NextResponse.json(action);
}
