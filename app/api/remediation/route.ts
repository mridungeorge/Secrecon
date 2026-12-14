import { NextResponse } from "next/server";
import { z } from "zod";
import { getStore } from "@/lib/store";
import { resolveTenantId, resolveRole } from "@/lib/tenant";
import { can } from "@/lib/auth/rbac";
import { approverFor } from "@/lib/approver";
import { allowShared } from "@/lib/rateLimit";
import { AuditLog } from "@/src/audit/auditLog";
import { ensureFixtures } from "@/lib/target";
import { isPublic } from "@/lib/public";
import { executeRemediation, RemediationRefused, REMEDIATORS } from "@/src/remediation";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const Body = z.object({ actionId: z.string().min(1).max(100), mode: z.enum(["apply", "rehearse"]) });

/** GET /api/remediation — this tenant's remediation history, and which remediators exist. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const records = await getStore().listRemediations(tenantId);
  return NextResponse.json({
    remediators: Object.values(REMEDIATORS).map((r) => ({ id: r.id, title: r.title })),
    records: records.map(({ inverse: _inverse, ...r }) => r), // the stored inverse stays server-side
  });
}

/**
 * POST /api/remediation { actionId, mode: "apply" | "rehearse" }
 * Applies ONE approved tier-2 action, on request of a scope approver. Never
 * called by the scheduler. All gating lives in executeRemediation.
 */
export async function POST(req: Request) {
  if (isPublic()) return NextResponse.json({ error: "changes are never applied from the public demo" }, { status: 403 });
  const tenantId = await resolveTenantId(req);
  if (!can(await resolveRole(), "remediate")) return NextResponse.json({ error: "your role may not apply remediations (needs the remediate permission)" }, { status: 403 });
  const parsed = Body.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "actionId and mode ('apply' or 'rehearse') are required" }, { status: 422 });
  if (!(await allowShared(`rem:${tenantId}`, 20, 60 * 60_000))) return NextResponse.json({ error: "too many remediation requests; try again later" }, { status: 429 });
  const store = getStore();
  const snap = await store.getSnapshot(tenantId);
  const action = snap?.actions.find((a) => a.id === parsed.data.actionId);
  if (!snap || !action) return NextResponse.json({ error: "no such action in the latest engagement" }, { status: 404 });
  const scope = await store.getScope(tenantId, snap.scopeId);
  if (!scope) return NextResponse.json({ error: "the scope for this engagement is no longer stored" }, { status: 409 });
  // A saved engagement outlives the process that ran it; the bundled lab target does not. Start it again
  // (labOnly loopback assets only; a no-op for any other scope) so a fix can be rehearsed after a restart.
  try { await ensureFixtures(scope); } catch (e) { return NextResponse.json({ error: (e as Error).message }, { status: 409 }); }
  const audit = new AuditLog(`./audit/${tenantId}.${snap.scopeId}.jsonl`, snap.scopeId, snap.scopeHash, (entry) => {
    store.appendAudit(tenantId, entry).catch((err) => console.error("audit mirror failed:", (err as Error).message));
  });
  try {
    const rec = await executeRemediation({
      tenantId, action, scope, approver: await approverFor(scope), mode: parsed.data.mode, unattended: false, store,
      audit: (data) => audit.write("remediation", data),
    });
    await store.markApplied(tenantId, action.id, rec.state, rec.detail);
    const { inverse: _inverse, ...safe } = rec;
    return NextResponse.json(safe);
  } catch (e) {
    if (e instanceof RemediationRefused) return NextResponse.json({ error: e.message }, { status: 403 });
    console.error("remediation failed:", (e as Error).message);
    return NextResponse.json({ error: "the remediation could not be completed; see the audit log" }, { status: 500 });
  }
}
