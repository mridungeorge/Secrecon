-- SecRecon 0002: store the AI agent team's advisory output per engagement.
-- Covered by the existing engagements RLS policies (tenant-scoped); no new grants.
alter table engagements add column if not exists analysis jsonb;
