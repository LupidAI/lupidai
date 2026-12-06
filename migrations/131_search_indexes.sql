-- WS-12 — partial LOWER() indexes for case-insensitive prefix search.
-- Used by GET /api/v1/search across workspaces, projects, agents, agent_users.
--
-- Forward-only per .claude/rules/migrations.md. Idempotent (IF NOT EXISTS) so
-- a partially-applied run does not wedge `make migrate`.

CREATE INDEX IF NOT EXISTS idx_workspaces_name_lower
    ON workspaces (LOWER(name))
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_workspaces_slug_lower
    ON workspaces (LOWER(slug))
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_projects_name_lower
    ON projects (LOWER(name))
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_projects_slug_lower
    ON projects (LOWER(slug))
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_agents_name_lower
    ON agents (LOWER(name));

CREATE INDEX IF NOT EXISTS idx_agent_users_canonical_lower
    ON agent_users (LOWER(canonical_user_id));
