/**
 * Cross-tenant isolation check for a real Supabase project.
 *
 * Creates two throwaway tenants + users, signs in as each with the ANON key
 * (so RLS applies), and proves that tenant A cannot read or write tenant B's
 * rows and that the audit log cannot be changed or deleted. Removes everything
 * it created afterwards. Run after applying supabase/migrations/*.sql:
 *
 *   node --env-file=.env.local scripts/verify-rls.mjs
 *
 * Needs NEXT_PUBLIC_SUPABASE_URL (or SUPABASE_URL), NEXT_PUBLIC_SUPABASE_ANON_KEY
 * and SUPABASE_SERVICE_ROLE_KEY. Exits non-zero if any check fails.
 */
import { createClient } from "@supabase/supabase-js";
import { randomBytes, randomUUID } from "node:crypto";

const url = process.env.NEXT_PUBLIC_SUPABASE_URL ?? process.env.SUPABASE_URL;
const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
const service = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!url || !anon || !service) {
  console.error("Set NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY first.");
  process.exit(2);
}
const admin = createClient(url, service, { auth: { persistSession: false } });
const run = randomBytes(4).toString("hex");
let failed = 0;
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : `  (${detail})`}`);
  if (!ok) failed++;
};
const must = (what, res) => {
  if (res.error) throw new Error(`${what}: ${res.error.message}`);
  return res.data;
};

async function makeTenant(label) {
  const email = `rls-${run}-${label}@secrecon.invalid`;
  const password = randomBytes(18).toString("base64url");
  const user = must("create user", await admin.auth.admin.createUser({ email, password, email_confirm: true })).user;
  const tenant = must("create tenant", await admin.from("tenants").insert({ name: `rls-check ${run} ${label}` }).select("id").single());
  must("create profile", await admin.from("profiles").insert({ user_id: user.id, tenant_id: tenant.id, email, role: "admin" }));
  const scopeId = `${tenant.id}/rls-check`;
  must("seed scope", await admin.from("scopes").insert({ id: scopeId, tenant_id: tenant.id, attestation: {}, policy: {}, hash: "rls-check" }));
  const eng = must("seed engagement", await admin.from("engagements").insert({ tenant_id: tenant.id, scope_id: scopeId }).select("id").single());
  must("seed finding", await admin.from("findings").insert({
    id: "f1", tenant_id: tenant.id, engagement_id: eng.id, check_id: "rls.check", asset_ref: "x", title: "t", description: "d", severity: "low", confidence: "high",
  }));
  must("seed audit", await admin.from("audit_log").insert({ tenant_id: tenant.id, kind: "rls_check", data: {} }));
  const client = createClient(url, anon, { auth: { persistSession: false } });
  must("sign in", await client.auth.signInWithPassword({ email, password }));
  return { userId: user.id, tenantId: tenant.id, scopeId, engagementId: eng.id, client };
}

const made = [];
try {
  const a = await makeTenant("a"); made.push(a);
  const b = await makeTenant("b"); made.push(b);

  for (const table of ["tenants", "scopes", "engagements", "findings", "audit_log"]) {
    const col = table === "tenants" ? "id" : "tenant_id";
    const own = await a.client.from(table).select(col);
    check(`A reads its own ${table}`, !own.error && own.data.some((r) => r[col] === a.tenantId), own.error?.message);
    check(`A sees no ${table} rows of B`, !own.error && !own.data.some((r) => r[col] === b.tenantId));
    const direct = await a.client.from(table).select(col).eq(col, b.tenantId);
    check(`A filtering for B's ${table} gets nothing`, !direct.error && direct.data.length === 0, direct.error?.message);
  }
  const prof = await a.client.from("profiles").select("user_id");
  check("A sees only its own profile", !prof.error && prof.data.length === 1 && prof.data[0].user_id === a.userId);

  const ins = await a.client.from("findings").insert({
    id: "evil", tenant_id: b.tenantId, engagement_id: b.engagementId, check_id: "x", asset_ref: "x", title: "t", description: "d", severity: "low", confidence: "high",
  });
  check("A cannot insert a finding into B", Boolean(ins.error));
  const upd = await a.client.from("findings").update({ title: "tampered" }).eq("tenant_id", b.tenantId).select();
  check("A cannot update B's findings", Boolean(upd.error) || upd.data.length === 0);
  const del = await a.client.from("scopes").delete().eq("tenant_id", b.tenantId).select();
  check("A cannot delete B's scopes", Boolean(del.error) || del.data.length === 0);
  const fake = await a.client.from("audit_log").insert({ tenant_id: b.tenantId, kind: "forged", data: {} });
  check("A cannot write audit entries for B", Boolean(fake.error));

  const aUpd = await a.client.from("audit_log").update({ kind: "tampered" }).eq("tenant_id", a.tenantId).select();
  check("audit log: A cannot update even its own entries", Boolean(aUpd.error) || aUpd.data.length === 0);
  const aDel = await a.client.from("audit_log").delete().eq("tenant_id", a.tenantId).select();
  check("audit log: A cannot delete even its own entries", Boolean(aDel.error) || aDel.data.length === 0);
  const still = must("recount audit", await admin.from("audit_log").select("kind").eq("tenant_id", a.tenantId));
  check("audit log: entry is unchanged", still.length === 1 && still[0].kind === "rls_check");

  const anonOnly = createClient(url, anon, { auth: { persistSession: false } });
  const anonRead = await anonOnly.from("findings").select("id");
  check("signed-out client reads nothing", Boolean(anonRead.error) || anonRead.data.length === 0);
} catch (e) {
  console.error("ERROR", e.message);
  failed++;
} finally {
  // Remove only what this run created (tenant delete cascades to its rows).
  for (const t of made) {
    await admin.from("tenants").delete().eq("id", t.tenantId);
    await admin.auth.admin.deleteUser(t.userId);
  }
}
console.log(failed ? `\n${failed} check(s) FAILED` : "\nAll RLS checks passed");
process.exit(failed ? 1 : 0);
