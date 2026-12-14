import { NextResponse } from "next/server";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getStore, type EngagementSnapshot } from "@/lib/store";
import { resolveTenantId } from "@/lib/tenant";
import { resolveScopeEntry } from "@/lib/scopes";
import { allowShared, isEngagementRunning } from "@/lib/rateLimit";
import { isPublic } from "@/lib/public";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * POST /api/sample — load the recorded example run into this workspace, so a first-time visitor sees real
 * results at once instead of waiting for a live run. The example is a real self-test run on the bundled lab
 * targets (data/demo/sample-run.json), served unchanged except that every proposed fix is back to pending.
 * It is marked `sample` everywhere: the console labels it as a recording with its date, and it never
 * counts in history or as the baseline a live run is compared with.
 */
export async function POST(req: Request) {
  const tenantId = await resolveTenantId(req);
  const store = getStore();
  if (store.backend !== "memory") return NextResponse.json({ error: "the example run is available only on a single-box install" }, { status: 409 });
  if (isEngagementRunning(tenantId)) return NextResponse.json({ error: "an engagement is running in this workspace; wait for it to finish" }, { status: 409 });
  if (!(await allowShared(`sample:${tenantId}`, 20, 60 * 60_000))) return NextResponse.json({ error: "too many requests; try again later" }, { status: 429 });

  const entry = await resolveScopeEntry(tenantId, "selftest");
  let recorded: EngagementSnapshot;
  try {
    recorded = JSON.parse(readFileSync(join(process.cwd(), "data", "demo", "sample-run.json"), "utf8")) as EngagementSnapshot;
  } catch {
    return NextResponse.json({ error: "no example run is bundled with this install" }, { status: 404 });
  }
  if (!entry || entry.manifest.scopeId !== recorded.scopeId) return NextResponse.json({ error: "the example run does not match this install's self-test scope" }, { status: 409 });

  // Decisions on the example are the visitor's own (public) or the operator's (local), like a live self-test.
  const manifest = isPublic() ? { ...entry.manifest, policy: { ...entry.manifest.policy, approvers: ["Visitor"] } } : entry.manifest;
  await store.saveScope(tenantId, manifest);
  const snap: EngagementSnapshot = {
    ...recorded,
    id: `sample-${crypto.randomUUID()}`,
    actions: recorded.actions.map((a) => ({ ...a, state: "pending" as const, applied: undefined, appliedDetail: undefined })),
    sample: { recordedAt: recorded.finishedAt },
  };
  await store.setSnapshot(tenantId, snap);
  return NextResponse.json({ ok: true, recordedAt: recorded.finishedAt, findings: snap.findings.length });
}
