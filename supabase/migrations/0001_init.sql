-- SecRecon v3 — multi-tenant schema with per-tenant RLS.
--
-- Security model (matches the build spec §9, §11):
--   * Every row carries tenant_id. RLS denies by default and allows a row
--     only to members of its tenant.
--   * audit_log is append-only: no UPDATE, no DELETE for anyone (incl. owners).
--   * The service_role key bypasses RLS and lives server-side only; it is
--     never shipped to the browser. Browser/API calls use the user's JWT.
--
-- Apply with: supabase db push  (or psql -f this file).

create extension if not exists "pgcrypto";

-- ---------- tenants & membership ----------
create table if not exists tenants (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  created_at  timestamptz not null default now()
);

-- One row per auth user, binding them to a tenant. (auth.users is Supabase's.)
create table if not exists profiles (
  user_id     uuid primary key references auth.users (id) on delete cascade,
  tenant_id   uuid not null references tenants (id) on delete cascade,
  email       text,
  role        text not null default 'member' check (role in ('owner','member')),
  created_at  timestamptz not null default now()
);
create index if not exists profiles_tenant_idx on profiles (tenant_id);

-- Helper: the calling user's tenant. SECURITY DEFINER so policies can call it
-- without recursing through profiles' own RLS.
create or replace function current_tenant_id()
returns uuid
language sql
stable
security definer
set search_path = public
as $$
  select tenant_id from profiles where user_id = auth.uid()
$$;

-- ---------- scopes & assets ----------
create table if not exists scopes (
  id            text primary key,            -- scopeId, e.g. 'secrecon-selftest'
  tenant_id     uuid not null references tenants (id) on delete cascade,
  attestation   jsonb not null,
  policy        jsonb not null,
  hash          text not null,
  expires_at    timestamptz,
  created_at    timestamptz not null default now()
);
create index if not exists scopes_tenant_idx on scopes (tenant_id);

create table if not exists assets (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenants (id) on delete cascade,
  scope_id    text not null references scopes (id) on delete cascade,
  kind        text not null,
  type        text not null,
  value       text not null,
  descriptor  text,
  lab_only    boolean not null default false
);
create index if not exists assets_tenant_idx on assets (tenant_id);

-- ---------- engagements, findings, actions ----------
create table if not exists engagements (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenants (id) on delete cascade,
  scope_id     text not null references scopes (id) on delete cascade,
  scope_hash   text,
  posture      int,
  started_at   timestamptz not null default now(),
  finished_at  timestamptz
);
create index if not exists engagements_tenant_idx on engagements (tenant_id);

create table if not exists findings (
  id             text not null,
  tenant_id      uuid not null references tenants (id) on delete cascade,
  engagement_id  uuid not null references engagements (id) on delete cascade,
  check_id       text not null,
  asset_ref      text not null,
  title          text not null,
  description    text not null,
  severity       text not null,
  evidence       jsonb not null default '[]',
  mapping        jsonb not null default '{}',
  confidence     text not null,
  primary key (engagement_id, id)
);
create index if not exists findings_tenant_idx on findings (tenant_id);

create table if not exists actions (
  id             text not null,
  tenant_id      uuid not null references tenants (id) on delete cascade,
  engagement_id  uuid not null references engagements (id) on delete cascade,
  finding_id     text not null,
  title          text not null,
  tier           text not null,
  owasp          jsonb not null default '[]',
  plan           text not null,
  state          text not null default 'pending' check (state in ('pending','approved','declined')),
  decided_by     text,
  decided_at     timestamptz,
  primary key (engagement_id, id)
);
create index if not exists actions_tenant_idx on actions (tenant_id);

create table if not exists detections (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenants (id) on delete cascade,
  engagement_id  uuid references engagements (id) on delete cascade,
  format         text not null,        -- 'sigma' | 'kql' | 'input-filter'
  title          text not null,
  body           text not null,
  covers_checks  jsonb not null default '[]'
);
create index if not exists detections_tenant_idx on detections (tenant_id);

-- ---------- append-only audit log ----------
create table if not exists audit_log (
  id          bigint generated always as identity primary key,
  tenant_id   uuid not null references tenants (id) on delete cascade,
  at          timestamptz not null default now(),
  scope_id    text,
  scope_hash  text,
  kind        text not null,
  data        jsonb not null default '{}'
);
create index if not exists audit_tenant_idx on audit_log (tenant_id, at);

-- ======================================================================
-- Row-Level Security — deny by default, tenant-scoped allow.
-- ======================================================================
alter table tenants      enable row level security;
alter table profiles     enable row level security;
alter table scopes       enable row level security;
alter table assets       enable row level security;
alter table engagements  enable row level security;
alter table findings     enable row level security;
alter table actions      enable row level security;
alter table detections   enable row level security;
alter table audit_log    enable row level security;

-- A user sees their own profile row.
create policy profiles_self on profiles
  for select using (user_id = auth.uid());

-- A user sees their own tenant.
create policy tenants_member on tenants
  for select using (id = current_tenant_id());

-- Generic tenant-scoped read/write for the data tables.
-- (Repeated per table because policies can't be parameterised.)
do $$
declare t text;
begin
  foreach t in array array['scopes','assets','engagements','findings','actions','detections']
  loop
    execute format($f$
      create policy %1$s_rw on %1$I
        using (tenant_id = current_tenant_id())
        with check (tenant_id = current_tenant_id());
    $f$, t);
  end loop;
end $$;

-- audit_log: tenant members may INSERT and SELECT, never UPDATE or DELETE.
create policy audit_insert on audit_log
  for insert with check (tenant_id = current_tenant_id());
create policy audit_select on audit_log
  for select using (tenant_id = current_tenant_id());
-- (no UPDATE or DELETE policy exists, so RLS denies both to everyone using
--  the anon/authenticated roles; the append-only guarantee holds.)

-- Explicitly revoke mutating grants on the audit log from client roles.
revoke update, delete on audit_log from anon, authenticated;
