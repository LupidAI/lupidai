-- migrations/152_pg_trgm_search.sql
-- D1: Postgres pg_trgm extension + GIN trigram indexes on every column the
-- /search endpoint (WS-12) reads. Replaces the prefix-LIKE matching from
-- migration 131_search_indexes.sql with substring + similarity ranking so
-- operators searching "prod" find "my-prod-workspace" (the day-one usability
-- bug per spec §2.4).
--
-- Net-new: devices.machine_hostname + alert_rules.name (added to the kind
-- mask in Task D2). Existing B-tree LOWER() indexes from 131_*.sql are
-- left in place; pg_trgm GIN coexists fine and the planner picks based on
-- the operator (LIKE vs %).

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS idx_workspaces_name_trgm
    ON workspaces USING GIN (LOWER(name) gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_workspaces_slug_trgm
    ON workspaces USING GIN (LOWER(slug) gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_projects_name_trgm
    ON projects USING GIN (LOWER(name) gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_projects_slug_trgm
    ON projects USING GIN (LOWER(slug) gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_agents_name_trgm
    ON agents USING GIN (LOWER(name) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_agent_users_canonical_trgm
    ON agent_users USING GIN (LOWER(canonical_user_id) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_devices_machine_hostname_trgm
    ON devices USING GIN (LOWER(machine_hostname) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_alert_rules_name_trgm
    ON alert_rules USING GIN (LOWER(name) gin_trgm_ops);
