/**
 * Auth configuration. Sign-in is off or on (public mode, lib/public.ts, is a variant of off):
 *   - dev (default): no Supabase env → auth is OFF, everything runs under the
 *     single DEV_TENANT. Nothing here forces a login for local work.
 *   - community/production: SUPABASE_URL + the keys below → auth is ON, each
 *     user belongs to a tenant, and RLS isolates tenants in Postgres.
 *
 * The anon key is browser-safe; the service-role key is server-only and is
 * never imported into a client component.
 */
export const SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL ?? process.env.SUPABASE_URL ?? "";
export const SUPABASE_ANON_KEY = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "";
export const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY ?? "";

/** Sign-in is enabled only when the public Supabase client env is present (persistence is chosen separately, in lib/store.ts). */
export function isAuthEnabled(): boolean {
  return Boolean(SUPABASE_URL && SUPABASE_ANON_KEY);
}

/**
 * A production server with sign-in off would hand the console to anyone who can reach it. It refuses to
 * serve unless the operator states it is a loopback-only box (SECRECON_ALLOW_NO_AUTH=1), or chooses
 * public mode (SECRECON_PUBLIC=1), where every browser gets its own isolated workspace (lib/public.ts).
 */
export function noAuthBlocked(env: Record<string, string | undefined> = process.env): boolean {
  const authOn = Boolean((env.NEXT_PUBLIC_SUPABASE_URL ?? env.SUPABASE_URL) && env.NEXT_PUBLIC_SUPABASE_ANON_KEY);
  return env.NODE_ENV === "production" && !authOn && env.SECRECON_ALLOW_NO_AUTH !== "1" && env.SECRECON_PUBLIC !== "1";
}
