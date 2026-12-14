-- RBAC roles on the existing column. 0001 created profiles.role as owner | member, so 0005's
-- "add column if not exists" was a no-op on any database that already had 0001. This converts
-- the old values and replaces the constraint. Safe to run more than once.
alter table profiles drop constraint if exists profiles_role_check;
update profiles set role = 'admin'   where role = 'owner';
update profiles set role = 'analyst' where role = 'member';
alter table profiles alter column role set default 'viewer';
alter table profiles add constraint profiles_role_check
  check (role in ('viewer','analyst','approver','admin'));
