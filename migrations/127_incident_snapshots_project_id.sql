-- Migration 127 (WS-14a/C): incident_snapshots.project_id for WS-06 scope gating.
--
-- WS-14 retrofitted `workspace_id` / `project_id` onto `audit_events` so the
-- audit list/timeline/trace handlers can per-row scope-filter for project-
-- bound operators. `incident_snapshots` (migration 082) stores audit-window
-- pointer rows; the read paths re-query `audit_events` inside the window and
-- inherit row-level scope, but the SNAPSHOT METADATA itself (snapshot_id,
-- anchor_event_id, window_start, window_end, …) is not yet scoped — a
-- project-scoped Viewer can list every snapshot in the tenant, including
-- snapshots anchored on events from projects they cannot read.
--
-- This migration adds the `project_id` column so list/get can drop rows
-- whose anchor falls outside the operator's allowed-project set. Tenant-
-- wide anchors (e.g. snapshots taken on a `tenant.settings.changed`
-- event) legitimately have NULL `project_id` and are filtered out by the
-- WS-14a strict-NULL policy when a project-bound operator is reading.
--
-- New rows: populated at INSERT time by `create_snapshot_inner` from the
-- resolved anchor's `project_id`.
-- Pre-WS-14a rows: best-effort backfill if `audit_events` lives in the
-- same database (Postgres). Production runs the audit pipeline against
-- ClickHouse — those backfills run as a separate admin job. Either way
-- the schema migration adds the column nullable so the table never wedges.

ALTER TABLE incident_snapshots
    ADD COLUMN IF NOT EXISTS project_id TEXT;

-- Partial index — the read-path filter is `WHERE project_id = ANY ($N)`
-- so only non-NULL rows benefit; legacy NULL rows are excluded from the
-- index by design to keep it small.
CREATE INDEX IF NOT EXISTS ix_incident_snapshots_project
    ON incident_snapshots(project_id)
    WHERE project_id IS NOT NULL;
