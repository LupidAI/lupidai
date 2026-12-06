-- Migration 128 (WS-14a/F-fix): Postgres audit_events.workspace_id + project_id
--
-- WS-14 added these columns to the ClickHouse audit_events table via
-- ensure_schema() at runtime (the ClickHouse store is the canonical
-- audit sink). The Postgres audit_events table — used by the timeline
-- analytics route (routes/audit.rs::timeline_audit) and by some
-- legacy analytics paths — was never updated, so any project-scoped
-- operator hitting that route under WS-14a/B's `AND project_id IN
-- (...)` push-down would 500 with `column "project_id" does not exist`.
--
-- This migration adds the two columns to Postgres so the WS-14a route
-- gating works against both backends. Backfill is intentionally
-- skipped (master design §18 risk: ClickHouse historical-query NULL
-- semantics). New rows in Postgres get their scope columns populated
-- by the WS-21 AgentResolver via FlightRecorder's emit path, same as
-- the ClickHouse writer.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS workspace_id TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS project_id    TEXT;

-- Partial indexes — the WS-14a route filters always pass non-NULL
-- values; NULL-row inclusion is documented as part of the strict-NULL
-- policy in `apply_scope_filter`.
CREATE INDEX IF NOT EXISTS ix_audit_events_project ON audit_events(project_id)
    WHERE project_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_audit_events_workspace ON audit_events(workspace_id)
    WHERE workspace_id IS NOT NULL;
