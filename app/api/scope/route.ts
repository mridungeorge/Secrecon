import { NextResponse } from "next/server";
import { z } from "zod";
import { listScopeEntries, resolveScopeEntry } from "@/lib/scopes";
import { approverFor } from "@/lib/approver";
import { getStore } from "@/lib/store";
import { resolveTenantId } from "@/lib/tenant";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/scope — the scopes this tenant can run, with their real attestation, policy and assets. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const entries = await listScopeEntries(tenantId);
  return NextResponse.json(
    entries.map(({ key, kind, label, manifest: m }) => ({
      key, kind, label, scopeId: m.scopeId,
      owner: m.attestation.owner, signatory: m.attestation.signatory, expiresAt: m.attestation.expiresAt,
      allowValidation: m.policy.allowValidation, inference: m.policy.inference, approvers: m.policy.approvers,
      cadence: m.policy.cadence, allowPortScan: m.policy.allowPortScan,
      assets: m.assets.map((a) => ({ kind: a.kind, type: a.type, value: a.value, labOnly: a.labOnly })),
    })),
  );
}

/**
 * POST /api/scope { key, cadence } — set how often a verified-domain scope is
 * re-assessed unattended. Only a scope approver may change it. Hand-written
 * manifests (estate, self-test) set `policy.cadence` in their YAML instead.
 */
export async function POST(req: Request) {
  const tenantId = await resolveTenantId(req);
  const parsed = z.object({ key: z.string().min(1).max(200), cadence: z.enum(["off", "daily", "weekly"]) }).safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "key and cadence (off, daily or weekly) are required" }, { status: 422 });
  const entry = await resolveScopeEntry(tenantId, parsed.data.key);
  if (!entry) return NextResponse.json({ error: "unknown scope for this workspace" }, { status: 404 });
  if (entry.kind !== "domain") return NextResponse.json({ error: "set policy.cadence in the manifest file for this scope" }, { status: 409 });
  if (!(await approverFor(entry.manifest))) return NextResponse.json({ error: "only a scope approver can change the schedule" }, { status: 403 });
  await getStore().saveScope(tenantId, { ...entry.manifest, policy: { ...entry.manifest.policy, cadence: parsed.data.cadence } });
  return NextResponse.json({ key: entry.key, cadence: parsed.data.cadence });
}
