import { createClient } from "@supabase/supabase-js";
import { SUPABASE_SERVICE_ROLE_KEY, SUPABASE_URL } from "./config";

/**
 * Service-role client — bypasses RLS. Server-only, used strictly for
 * bootstrapping a new user's tenant + profile row on first sign-in. Never
 * import this into a client component.
 */
export function supabaseService() {
  return createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
}
