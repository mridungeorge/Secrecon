-- SecRecon 0003: findings carry their asset kind (ai / surface / cloud / repo).
-- Previously every finding read back as "ai". Covered by the existing RLS policies.
alter table findings add column if not exists asset_kind text not null default 'ai'
  check (asset_kind in ('ai','surface','cloud','repo'));
