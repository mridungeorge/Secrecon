import { NextResponse } from "next/server";
import { isAuthEnabled } from "@/lib/auth/config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * POST /api/auth/provision — ensure the signed-in user has a tenant + profile.
 * Called once right after sign-in. Idempotent. Uses the service role only to
 * create the tenant/profile rows (RLS would otherwise prevent bootstrapping a
 * user who has no tenant yet).
 */
export async function POST() {
  if (!isAuthEnabled()) return NextResponse.json({ tenantId: "dev", mode: "dev" });

  const { supabaseServer } = await import("@/lib/auth/server");
  const { supabaseService } = await import("@/lib/auth/service");
  const session = await supabaseServer();
  const {
    data: { user },
  } = await session.auth.getUser();
  if (!user) return NextResponse.json({ error: "not authenticated" }, { status: 401 });

  const admin = supabaseService();
  const existing = await admin.from("profiles").select("tenant_id").eq("user_id", user.id).maybeSingle();
  if (existing.data?.tenant_id) return NextResponse.json({ tenantId: existing.data.tenant_id });

  const name = (user.email?.split("@")[1] ?? "tenant") + " workspace";
  const t = await admin.from("tenants").insert({ name }).select("id").single();
  if (t.error || !t.data) return NextResponse.json({ error: t.error?.message ?? "tenant create failed" }, { status: 500 });

  const prof = await admin
    .from("profiles")
    .insert({ user_id: user.id, tenant_id: t.data.id, email: user.email, role: "admin" });
  if (prof.error) return NextResponse.json({ error: prof.error.message }, { status: 500 });

  return NextResponse.json({ tenantId: t.data.id });
}
