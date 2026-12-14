-- RBAC: a role per user within their tenant (tenant isolation stays in RLS; this gates actions).
-- Roles: viewer | analyst | approver | admin. New users default to the least-privileged viewer.
alter table profiles add column if not exists role text not null default 'viewer'
  check (role in ('viewer','analyst','approver','admin'));

-- A user may read their own role (profiles_self in 0001 already allows selecting their row);
-- only the service role (server-side provisioning) changes a role. No self-escalation policy is added,
-- so with RLS on, a user cannot update their own role from the client.
