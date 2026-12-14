import { readdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { getStore } from "./store";
import { isVisitorTenant, retentionDays } from "./public";

const AUDIT_DIR = resolve("audit");
let lastRun = 0;

/**
 * Public mode retention: delete visitor workspaces with no activity for the retention period, with their
 * audit files. Only `v_<uuid>` workspaces are touched; the operator's own data is never deleted here.
 * Runs at most once an hour.
 */
export async function purgeExpiredVisitors(now = Date.now(), force = false): Promise<string[]> {
  if (!force && now - lastRun < 60 * 60_000) return [];
  lastRun = now;
  const store = getStore();
  if (!store.purgeInactive) return [];
  const gone = await store.purgeInactive(new Date(now - retentionDays() * 86_400_000), isVisitorTenant);
  for (const tenant of gone) {
    if (!isVisitorTenant(tenant)) continue; // belt and braces: never build a path from anything else
    let files: string[] = [];
    try { files = readdirSync(AUDIT_DIR); } catch { break; }
    for (const f of files) if (f.startsWith(`${tenant}.`) && f.endsWith(".jsonl")) rmSync(join(AUDIT_DIR, f), { force: true });
  }
  if (gone.length) console.log(`retention: deleted ${gone.length} inactive visitor workspace(s)`);
  return gone;
}
