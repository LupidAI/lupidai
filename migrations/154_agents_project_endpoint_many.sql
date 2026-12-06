-- 154_agents_project_endpoint_many.sql
-- R42-PROJECT-BIND: relax agents.project_id 1:1 → 1:N for endpoint-kind
-- projects so multiple R42-discovered binaries on the same device share
-- one endpoint project.
--
-- Pre-state (mig 113 + mig 132):
--   * `uq_agents_project ON agents (project_id) WHERE project_id IS NOT NULL`
--     enforces "at most one agent per project" from the agent side.
--   * `uq_projects_agent  ON projects (agent_id) WHERE agent_id IS NOT NULL`
--     enforces "at most one agent per project" from the project side.
--   * `projects.agent_id NOT NULL` (mig 132) requires every project to
--     declare its primary agent.
--
-- Why the 1:1 breaks for endpoints:
--   * `kind='agent'` (SDK web plane) → 1 project = 1 SDK agent. The 1:1
--     stays appropriate and is now enforced ONLY from the project side
--     (`projects.agent_id` unique).
--   * `kind='endpoint'` → 1 project can host MANY discovered agents
--     (claude, codex, gemini-cli, ...). R42's `find_or_create_agent`
--     inserts one row per `(tenant, device, exec_path, exec_hash,
--     parent_launcher)` tuple — all sharing the same `project_id`
--     resolved from the device's enrol token.
--
-- Net change:
--   * Drop `uq_agents_project` (the agent-side 1:1 enforcer).
--   * Keep `idx_agents_project` (the lookup index) — it was a regular
--     index per mig 113 line 22 and stays load-bearing for the
--     project-detail device list.
--   * 1:1 for SDK plane stays enforced by `projects.agent_id UNIQUE`.

BEGIN;

DROP INDEX IF EXISTS uq_agents_project;

-- Reinforce the lookup index in case migration 113 was partially applied.
CREATE INDEX IF NOT EXISTS idx_agents_project
    ON agents (project_id) WHERE project_id IS NOT NULL;

COMMENT ON COLUMN agents.project_id IS
    'Project the agent belongs to. NOT NULL for fresh registrations (SDK '
    '/sdk/register and R42 endpoint ingest both require a project). '
    '1:N for endpoint-kind projects (mig 154 dropped uq_agents_project); '
    '1:1 for SDK-kind projects is still enforced by projects.agent_id UNIQUE.';

COMMIT;
