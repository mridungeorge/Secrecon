-- SecRecon 0004: continuous scanning, enrichment and the remediation loop.
-- Existing RLS policies cover the new columns. The new table gets its own.
alter table engagements add column if not exists summary jsonb not null default '{}'; -- trigger, drift, compliance, identity risk
alter table findings    add column if not exists extra   jsonb not null default '{}'; -- cves, intel, priority, candidate, metrics, proposals
alter table actions     add column if not exists extra   jsonb not null default '{}'; -- assetRef, remediator, targetKey, applied

create table if not exists remediations (
  id          uuid primary key,
  tenant_id   uuid not null references tenants (id) on delete cascade,
  action_id   text not null,
  remediator  text not null,
  asset_ref   text not null,
  lab_only    boolean not null,
  mode        text not null check (mode in ('apply','rehearse')),
  state       text not null,
  inverse     jsonb,                 -- how to undo; stored BEFORE the change is made
  approver    text not null,
  detail      text not null default '',
  at          timestamptz not null default now()
);
create index if not exists remediations_tenant_idx on remediations (tenant_id, at);
alter table remediations enable row level security;
create policy remediations_rw on remediations
  using (tenant_id = current_tenant_id())
  with check (tenant_id = current_tenant_id());

-- Cross-instance rate limiting (lib/rateLimit.ts allowShared). Service role only.
create table if not exists rate_limits (
  key text not null,
  at  timestamptz not null default now()
);
create index if not exists rate_limits_key_idx on rate_limits (key, at);
alter table rate_limits enable row level security;   -- no policy: only the service role (which bypasses RLS) touches it

create or replace function secrecon_rate_allow(p_key text, p_max int, p_window_ms bigint)
returns boolean language plpgsql as $$
declare cnt int;
begin
  delete from rate_limits where key = p_key and at < now() - make_interval(secs => p_window_ms / 1000.0);
  select count(*) into cnt from rate_limits where key = p_key;
  if cnt >= p_max then return false; end if;
  insert into rate_limits(key) values (p_key);
  return true;
end;
$$;

-- Analyst triage decisions on findings (operational layer: accept / false-positive / remediating / resolved).
create table if not exists triage (
  tenant_id  text not null,
  finding_id text not null,
  state      text not null check (state in ('open','remediating','accepted','false_positive','resolved')),
  set_by     text not null,
  at         timestamptz not null default now(),
  note       text,
  primary key (tenant_id, finding_id)
);
alter table triage enable row level security;
-- Tenant isolation, consistent with the other tables in 0001_init.sql.
drop policy if exists triage_tenant_isolation on triage;
create policy triage_tenant_isolation on triage
  using (tenant_id = current_setting('request.jwt.claim.tenant_id', true))
  with check (tenant_id = current_setting('request.jwt.claim.tenant_id', true));
