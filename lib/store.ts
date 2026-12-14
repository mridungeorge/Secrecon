import { MemoryStore } from "./db/memory";
import { SupabaseStore } from "./db/supabase";
import type { SecStore } from "./db/types";

export * from "./db/types";

/**
 * Pick the store by environment. Set SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY
 * to persist to Supabase (multi-tenant, RLS-enforced). Otherwise the in-memory
 * store runs; with SECRECON_STORE_FILE set it is also saved to that file, so a
 * single-box install keeps its data across restarts.
 */
let store: SecStore | null = null;
export function getStore(): SecStore {
  if (store) return store;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  store = url && key ? new SupabaseStore(url, key) : new MemoryStore(process.env.SECRECON_STORE_FILE?.trim() || undefined);
  return store;
}
