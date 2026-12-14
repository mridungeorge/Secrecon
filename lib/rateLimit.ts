/**
 * Small in-memory limits. SecRecon runs as ONE Node process (systemd unit), so
 * process-local state is accurate; move these to a shared store before running
 * more than one instance.
 */
import { getStore } from "./store";

const windows = new Map<string, number[]>();

/** Sliding window: true if `key` may act now (and records the hit). */
export function allow(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const hits = (windows.get(key) ?? []).filter((t) => now - t < windowMs);
  if (hits.length >= max) {
    windows.set(key, hits);
    return false;
  }
  hits.push(now);
  windows.set(key, hits);
  return true;
}

/**
 * Rate limit that is correct across more than one process. When a shared store
 * (Supabase) is configured it enforces the window in the database atomically;
 * otherwise it falls back to the in-memory window above (correct for the
 * single-process systemd deployment). Prefer this in request handlers.
 */
export async function allowShared(key: string, max: number, windowMs: number, store: { rateAllow?: (k: string, m: number, w: number) => Promise<boolean> } = getStore()): Promise<boolean> {
  if (store.rateAllow) {
    try { return await store.rateAllow(key, max, windowMs); }
    catch (e) { console.error("shared rate limiter unavailable, falling back to in-memory:", (e as Error).message); }
  }
  return allow(key, max, windowMs);
}

export interface EngagementProgress { startedAt: string; i: number | null; phase: string | null }
const running = new Map<string, EngagementProgress>();
/** One engagement per tenant at a time. Returns a release function, or null if one is already running. */
export function acquireEngagement(tenantId: string): (() => void) | null {
  if (running.has(tenantId)) return null;
  running.set(tenantId, { startedAt: new Date().toISOString(), i: null, phase: null });
  return () => running.delete(tenantId);
}

/** How many engagements are running across all workspaces (public mode caps this). */
export function runningCount(): number {
  return running.size;
}

/** Record the phase a running engagement has reached (ignored once the run is released). */
export function noteEngagementPhase(tenantId: string, i: number, phase: string): void {
  const p = running.get(tenantId);
  if (p) running.set(tenantId, { ...p, i, phase });
}

/** The running engagement's start time and current phase, or null when none is running. */
export function engagementProgress(tenantId: string): EngagementProgress | null {
  return running.get(tenantId) ?? null;
}

/** True while an engagement holds the tenant's lock (it keeps running if the browser disconnects). */
export function isEngagementRunning(tenantId: string): boolean {
  return running.has(tenantId);
}
