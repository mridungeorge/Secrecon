import { runEngagementStream } from "@/lib/engine";
import { resolveActor, resolveTenantId } from "@/lib/tenant";
import { resolveScopeEntry } from "@/lib/scopes";
import { acquireEngagement, allowShared, noteEngagementPhase, runningCount } from "@/lib/rateLimit";
import { clientIp, isPublic, publicLimits } from "@/lib/public";
import { purgeExpiredVisitors } from "@/lib/retention";
import { grantForScope, grantFromPhrase } from "@/src/active/gate";
import type { ScopeManifest } from "@/src/authorization/scope.schema";
import type { ActiveGrant } from "@/src/active/types";

/**
 * Build a per-run active-testing grant only when BOTH the server has opted in
 * (SECRECON_ACTIVE_TESTING=1) and the caller supplied an explicit confirmation
 * header. The header may be the authorisation id from the scope or the exact
 * confirmation phrase. The operator must be a scope approver; the gate re-checks
 * everything again before any request.
 */
function activeGrantFromRequest(req: Request, manifest: ScopeManifest): ActiveGrant | undefined {
  if (process.env.SECRECON_ACTIVE_TESTING !== "1" || isPublic()) return undefined;
  const header = req.headers.get("x-secrecon-confirm-active")?.trim();
  if (!header) return undefined;
  const authId = manifest.policy.activeTesting?.authorization?.id;
  if (!authId) return undefined;
  const operator = (process.env.SECRECON_ACTIVE_OPERATOR ?? "").trim();
  if (!operator) return undefined;
  return header === authId
    ? grantForScope(manifest, operator, authId) ?? undefined
    : grantFromPhrase(manifest, operator, header) ?? undefined;
}

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/engagement[?scope=<key>] — runs an engagement and streams trace
 * events as SSE. `scope` is "selftest" (default), "estate", or a verified
 * domain's scopeId; anything this tenant may not run is refused. The engine
 * re-checks ownership of every asset before any assessor runs.
 */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const key = new URL(req.url).searchParams.get("scope");
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      // A client that disconnects must not abort the run: the engine keeps going so the
      // snapshot is saved and the workspace lock is released when it finishes.
      let open = true;
      const send = (ev: unknown) => {
        if (!open) return;
        try { controller.enqueue(encoder.encode(`data: ${JSON.stringify(ev)}\n\n`)); } catch { open = false; }
      };
      let release: (() => void) | null = null;
      try {
        const entry = await resolveScopeEntry(tenantId, key);
        if (!entry) throw new Error("unknown scope for this workspace");
        if (!(await allowShared(`eng:${tenantId}`, 12, 60 * 60_000))) throw new Error("engagement limit reached (12 per hour); try again later");
        if (isPublic()) {
          const lim = publicLimits();
          await purgeExpiredVisitors();
          if (runningCount() >= lim.concurrentRuns) throw new Error("the public demo is busy right now; try again in a few minutes");
          if (!(await allowShared(`pub-ip:${clientIp(req)}`, lim.runsPerIpPerHour, 60 * 60_000))) throw new Error(`the public demo allows ${lim.runsPerIpPerHour} run${lim.runsPerIpPerHour === 1 ? "" : "s"} per hour from one address; try again later`);
          if (!(await allowShared("pub-day", lim.runsPerDay, 24 * 60 * 60_000))) throw new Error("the public demo has reached today's run limit; try again tomorrow");
        }
        release = acquireEngagement(tenantId);
        if (!release) throw new Error("an engagement is already running for this workspace");
        let manifest = entry.manifest;
        if (entry.kind === "selftest" && isPublic()) {
          // A visitor's self-test is theirs: decisions on it are recorded as "Visitor", never under the operator's name.
          manifest = { ...manifest, policy: { ...manifest.policy, approvers: ["Visitor"] } };
        } else if (entry.kind === "selftest") {
          // The bundled fixture belongs to nobody: whoever runs the self-test may decide its (proposal-only) actions.
          const actor = await resolveActor();
          if (actor && !manifest.policy.approvers.includes(actor)) {
            manifest = { ...manifest, policy: { ...manifest.policy, approvers: [...manifest.policy.approvers, actor] } };
          }
        }
        const activeGrant = activeGrantFromRequest(req, manifest);
        for await (const ev of runEngagementStream(manifest, tenantId, { activeGrant })) {
          if (ev.t === "phase" && ev.state === "run") noteEngagementPhase(tenantId, ev.i, ev.name);
          send(ev);
        }
      } catch (e) {
        send({ t: "error", message: (e as Error).message });
      } finally {
        release?.();
        try { controller.close(); } catch { /* client already gone */ }
      }
    },
  });
  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
