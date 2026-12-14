import { NextResponse } from "next/server";
import { getStore } from "@/lib/store";
import { resolveTenantId, resolveRole } from "@/lib/tenant";
import { can } from "@/lib/auth/rbac";
import { allowShared } from "@/lib/rateLimit";
import { slaStatus, triageSummary, TRIAGE_STATES, type TriageState } from "@/src/triage/sla";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET  /api/triage  → the latest snapshot's findings with SLA status + a programme summary.
 * POST /api/triage  → set a finding's triage state: { findingId, state, by, note? }.
 * Triage state is persisted (store.setTriage); SLA age uses accurate first-seen when the
 * store provides it (memory/dev), otherwise the current engagement's start.
 */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const store = getStore();
  const snap = await store.getSnapshot(tenantId);
  if (!snap) return NextResponse.json({ scopeId: null, summary: null, findings: [] });
  const records = await store.getTriage(tenantId);
  const firstSeen = (await store.firstSeenOf?.(tenantId, snap.scopeId)) ?? {};
  const now = new Date();
  const seen = (id: string) => firstSeen[id] ?? snap.startedAt;
  const findings = snap.findings.map((f) => ({
    id: f.id, checkId: f.checkId, severity: f.severity, title: f.title, assetRef: f.assetRef, candidate: f.candidate ?? false,
    triage: records[f.id]?.state ?? "open",
    sla: slaStatus(f, seen(f.id), now, records[f.id]),
  }));
  return NextResponse.json({
    scopeId: snap.scopeId,
    summary: triageSummary(snap.findings, Object.fromEntries(snap.findings.map((f) => [f.id, seen(f.id)])), records, now),
    findings,
  });
}

export async function POST(req: Request) {
  const tenantId = await resolveTenantId(req);
  if (!can(await resolveRole(), "triage")) return NextResponse.json({ error: "your role may not change triage (needs the triage permission)" }, { status: 403 });
  if (!(await allowShared(`triage:${tenantId}`, 120, 60 * 60_000))) return NextResponse.json({ error: "too many triage updates; try again later" }, { status: 429 });
  let body: { findingId?: unknown; state?: unknown; by?: unknown; note?: unknown };
  try { body = await req.json(); } catch { return NextResponse.json({ error: "invalid JSON" }, { status: 400 }); }
  const findingId = typeof body.findingId === "string" ? body.findingId : "";
  const state = body.state as TriageState;
  const by = typeof body.by === "string" && body.by.trim().length >= 2 ? body.by.trim() : "";
  if (!findingId || !TRIAGE_STATES.includes(state) || !by) {
    return NextResponse.json({ error: `findingId, by (≥2 chars) and state (one of ${TRIAGE_STATES.join(", ")}) are required` }, { status: 422 });
  }
  const snap = await getStore().getSnapshot(tenantId);
  if (!snap?.findings.some((f) => f.id === findingId)) return NextResponse.json({ error: "no such finding in the latest engagement" }, { status: 404 });
  const note = typeof body.note === "string" ? body.note.slice(0, 500) : undefined;
  const rec = { findingId, state, by, at: new Date().toISOString(), note };
  await getStore().setTriage(tenantId, rec);
  await getStore().appendAudit(tenantId, { scopeId: "", scopeHash: "", kind: "triage_set", data: { findingId, state, by } });
  return NextResponse.json({ ok: true, triage: rec });
}
