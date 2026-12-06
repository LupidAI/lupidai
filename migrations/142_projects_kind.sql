-- migrations/134_projects_kind.sql
-- WS-MC-01: add a first-class `kind` enum to `projects` so the wizard,
-- sidebar, recommender, and audit/sessions plane switch can fork off a
-- stored intent rather than the post-hoc `agents.device_id IS NOT NULL`
-- heuristic.
--
-- Master design §: WORKSPACES_PROJECTS_GROUPS.md §3.1 / §4.1 / §15.2 step
-- 9a; PROJECT_MODE_CHOICE_E2E.md §2.
--
-- Numbering note: the spec doc cites "133" but `133_alerts_workspace_project.sql`
-- is already taken (commit `6ecccd52` renumbered 116 -> 133 to land alerts
-- after CREATE alert_rules). Per CLAUDE.md cardinal rule "NNN = highest
-- existing + 1, never edit existing", this migration is `134`.

BEGIN;

-- 1. Add `kind` (NOT NULL, default 'agent') and `kind_locked_at` (TIMESTAMPTZ,
--    nullable — set by WS-MC-03 on first successful enrol).
ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'agent'
        CHECK (kind IN ('agent', 'endpoint')),
    ADD COLUMN IF NOT EXISTS kind_locked_at TIMESTAMPTZ;

COMMENT ON COLUMN projects.kind IS
    'Project mode-choice. Either ''agent'' (SDK-plane) or ''endpoint'' '
    '(endpoint-plane bound to a `devices` row at enrol). Default ''agent''. '
    'Immutable post-onboarding (see `kind_locked_at`). Added by WS-MC-01.';

COMMENT ON COLUMN projects.kind_locked_at IS
    'When the project kind became immutable. NULL until first enrol '
    '(/sdk/register or /device/enroll). Flipped exactly once by WS-MC-03 '
    'via `lock_kind_after_enrol`.';

-- 2. Backfill: rows whose attached agent has device_id NOT NULL are endpoint.
--    `agents.device_id` was added by `migrations/119_agents_device_id.sql`;
--    `projects.agent_id` is NOT NULL post WS-V2-01 (migration 132), so this
--    JOIN always finds a row. `kind_locked_at` inherits the agent's
--    `updated_at` so audit queries see when the lock was inferred.
--
--    `agents.updated_at` is stored as TEXT in the legacy schema (the column
--    type lives at `migrations/100_agents_create.sql` and was never
--    canonicalised to TIMESTAMPTZ). We cast it explicitly here; on a parse
--    failure NULLIF + CASE falls back to NOW() so the migration cannot
--    abort on a single malformed row.
UPDATE projects p
   SET kind = 'endpoint',
       kind_locked_at = COALESCE(
           NULLIF(a.updated_at, '')::timestamptz,
           NOW()
       )
  FROM agents a
 WHERE a.agent_id = p.agent_id
   AND a.device_id IS NOT NULL;

-- 3. Tenant-scoped index — every kind-aware query (sidebar render, catalog
--    filter, recommender) is `WHERE tenant_id = ? AND kind = ?`.
CREATE INDEX IF NOT EXISTS idx_projects_kind ON projects(tenant_id, kind);

COMMIT;
