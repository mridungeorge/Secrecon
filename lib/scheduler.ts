import { runEngagementStream } from "./engine";
import { acquireEngagement } from "./rateLimit";
import { estateForScheduler } from "./scopes";
import { getStore } from "./store";
import type { ScopeManifest } from "../src/authorization/scope.schema";

/**
 * Continuous scanning. Off unless SECRECON_SCHEDULER=1 (see instrumentation.ts).
 * Every scope whose policy.cadence is "daily" or "weekly" is re-assessed when
 * due. A scheduled run is read-only by construction: the engine switches active
 * probing off, proposes actions as "pending", and sends alerts. It never
 * approves, never applies, and the remediation executor refuses unattended
 * callers outright.
 */
const PERIOD: Record<string, number> = { daily: 24 * 3_600_000, weekly: 7 * 24 * 3_600_000 };
export interface ScheduledResult { tenantId: string; scopeId: string; ran: boolean; detail: string }

export async function runDueScopes(now = Date.now()): Promise<ScheduledResult[]> {
  const store = getStore();
  const entries: { tenantId: string; manifest: ScopeManifest }[] = await store.listScheduled();
  const estate = estateForScheduler();
  if (estate && estate.manifest.policy.cadence !== "off" && !entries.some((e) => e.tenantId === estate.tenantId && e.manifest.scopeId === estate.manifest.scopeId)) entries.push(estate);

  const out: ScheduledResult[] = [];
  for (const { tenantId, manifest } of entries) {
    const res: ScheduledResult = { tenantId, scopeId: manifest.scopeId, ran: false, detail: "" };
    out.push(res);
    const period = PERIOD[manifest.policy.cadence];
    if (!period) { res.detail = "no cadence"; continue; }
    const last = (await store.history(tenantId, manifest.scopeId, 1)).at(-1);
    if (last && now - Date.parse(last.startedAt) < period - 5 * 60_000) { res.detail = "not due"; continue; }
    const release = acquireEngagement(tenantId);
    if (!release) { res.detail = "an engagement is already running"; continue; }
    try {
      let error = "";
      for await (const ev of runEngagementStream(manifest, tenantId, { trigger: "scheduled" })) if (ev.t === "error") error = ev.message;
      res.ran = !error;
      res.detail = error || "completed";
    } catch (e) {
      res.detail = (e as Error).message;
    } finally {
      release();
    }
  }
  return out;
}

const g = globalThis as { __secreconScheduler?: NodeJS.Timeout };
/** Check every 15 minutes for scopes that are due. Idempotent. */
export function startScheduler(): void {
  if (g.__secreconScheduler) return;
  const tick = () => runDueScopes().then(
    (rs) => rs.filter((r) => r.ran || (r.detail !== "not due" && r.detail !== "no cadence")).forEach((r) => console.log(`[scheduler] ${r.scopeId}: ${r.detail}`)),
    (e) => console.error("[scheduler]", (e as Error).message),
  );
  g.__secreconScheduler = setInterval(tick, 15 * 60_000);
  g.__secreconScheduler.unref();
  setTimeout(tick, 30_000).unref();
  console.log("[scheduler] continuous scanning enabled");
}
