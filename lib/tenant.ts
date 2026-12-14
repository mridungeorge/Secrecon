import { isAuthEnabled } from "./auth/config";

/**
 * Tenant resolution — the isolation unit (RLS enforces it in Postgres).
 *   - dev (auth off): a single DEV_TENANT, no login required.
 *   - community/production (auth on): the tenant of the signed-in user, read
 *     from their profile row under their own JWT.
 */
export const DEV_TENANT = "dev";

/**
 * Who is acting, for approvals and attestations.
 *   - auth on: the signed-in user's email.
 *   - auth off (single-user local dev): SECRECON_APPROVER, or null, in which
 *     case the caller falls back to the scope's own first approver.
 */
export async function resolveActor(): Promise<string | null> {
  if (!isAuthEnabled()) return process.env.SECRECON_APPROVER?.trim() || null;
  const { supabaseServer } = await import("./auth/server");
  const db = await supabaseServer();
  const {
    data: { user },
  } = await db.auth.getUser();
  return user?.email ?? null;
}

/**
 * The signed-in user's RBAC role within their tenant (see lib/auth/rbac.ts).
 *   - auth off (single-user local dev): "admin" — one trusted operator.
 *   - auth on: the role column on their profile row, defaulting to viewer.
 */
export async function resolveRole(): Promise<import("./auth/rbac").Role> {
  const { roleOf } = await import("./auth/rbac");
  if (!isAuthEnabled()) return "admin";
  const { supabaseServer } = await import("./auth/server");
  const db = await supabaseServer();
  const { data: { user } } = await db.auth.getUser();
  if (!user) throw new Error("not authenticated");
  const { data } = await db.from("profiles").select("role").eq("user_id", user.id).maybeSingle();
  return roleOf(data?.role as string | undefined);
}

export async function resolveTenantId(_req?: Request): Promise<string> {
  if (!isAuthEnabled()) return process.env.SECRECON_TENANT || DEV_TENANT;
  const { supabaseServer } = await import("./auth/server");
  const db = await supabaseServer();
  const {
    data: { user },
  } = await db.auth.getUser();
  if (!user) throw new Error("not authenticated");
  const { data } = await db.from("profiles").select("tenant_id").eq("user_id", user.id).maybeSingle();
  if (!data) throw new Error("no tenant provisioned for this user");
  return data.tenant_id as string;
}
