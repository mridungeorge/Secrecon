import { cookies } from "next/headers";
import { createServerClient } from "@supabase/ssr";
import { SUPABASE_ANON_KEY, SUPABASE_URL } from "./config";

/**
 * Supabase client bound to the request's cookies (App Router). Use in route
 * handlers and server components to read the signed-in user and run queries
 * under that user's JWT, so RLS applies. Only call when isAuthEnabled().
 */
export async function supabaseServer() {
  const store = await cookies(); // async since Next 15
  return createServerClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    cookies: {
      getAll: () => store.getAll(),
      setAll: (list) => {
        try {
          list.forEach(({ name, value, options }) => store.set(name, value, options));
        } catch {
          // read-only context (server component render) — ignore; middleware refreshes.
        }
      },
    },
  });
}
