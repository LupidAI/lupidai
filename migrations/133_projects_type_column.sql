-- PRE-S2-09 — Project type column.
-- WEB_AGENT_ONBOARDING_ARCHITECTURE.md §2 — three project types.
-- `web-based` is the only MVP-1 active type; `endpoint` + `cluster` are
-- reserved at the schema layer so they can ship without a future column
-- migration. The create handler (`crates/agentum-api/src/routes/projects.rs`)
-- refuses the non-`web-based` types with HTTP 501 until those planes ship.
--
-- DEFAULT 'web-based' backfills every existing row. No down
-- migration — sqlx is forward-only.

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS type TEXT NOT NULL DEFAULT 'web-based'
    CHECK (type IN ('web-based', 'endpoint', 'cluster'));

CREATE INDEX IF NOT EXISTS projects_type_idx
    ON projects (type)
    WHERE deleted_at IS NULL;
