-- migrations/137_alerts_workspace_project_device.sql
-- EV-01: scope columns + indexes + one-shot backfill for the `alerts` table.
--
-- Pre-state: `alerts` (006 + 020 + 087) carries `tenant_id` and `agent_id`
-- but NOT workspace/project/device — the workspace-rollup endpoint visibility
-- inbox can only filter through a join on `agents.project_id` (added in 113),
-- which fails for endpoint-plane alerts where the agent row may not exist.
-- Mirror the columns that landed on `alert_rules` in mig 133 onto `alerts`.

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS workspace_id UUID NULL,
    ADD COLUMN IF NOT EXISTS project_id   UUID NULL,
    ADD COLUMN IF NOT EXISTS device_id    UUID NULL;

-- Workspace + project inboxes filter open-or-investigating alerts most
-- recent first; index for that hot-path. `device_id` queries are typically
-- "everything ever for this device", so plain (device_id, ts DESC).
CREATE INDEX IF NOT EXISTS ix_alerts_workspace_status_ts
    ON alerts (workspace_id, status, ts DESC);
CREATE INDEX IF NOT EXISTS ix_alerts_project_status_ts
    ON alerts (project_id, status, ts DESC);
CREATE INDEX IF NOT EXISTS ix_alerts_device_ts
    ON alerts (device_id, ts DESC);

-- One-shot backfill: derive workspace + project from the agent chain.
-- `agents` carries `project_id` (mig 113) but no `workspace_id` directly —
-- workspace is reached via the project. Two-hop join.
-- Idempotent thanks to `workspace_id IS NULL`: re-running this migration
-- against an already-backfilled table is a no-op.
UPDATE alerts a
   SET workspace_id = p.workspace_id,
       project_id   = ag.project_id
  FROM agents   ag
  JOIN projects p ON p.project_id = ag.project_id
 WHERE a.agent_id = ag.agent_id
   AND a.workspace_id IS NULL;
