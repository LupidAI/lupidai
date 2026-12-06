-- WS-21 — `agent_id → (project_id, workspace_id, tenant_id)` resolver
-- invalidation triggers. Fires on every change that affects the cached
-- resolution so the per-agent moka cache in
-- `crates/agentum-core/src/agent_resolver.rs` is evicted across every
-- replica within the pg_notify fan-out latency window (~ms in practice).
--
-- Channel:   `agentum_agent_project_change` (constant in
--            `crates/agentum-api/src/agent_resolver_bridge.rs::AGENT_PROJECT_CHANGE_CHANNEL`)
-- Bridge:    `crates/agentum-api/src/agent_resolver_bridge.rs::run_agent_resolver_bridge`
--            (parses `{"agent_id": ".."}` and calls
--             `state.agent_resolver.invalidate(agent_id)`).
-- Precedent: `migrations/123_role_grants_notify_trigger.sql` moved a
-- pg_notify emission from app code into a trigger for the same correctness
-- reason — eliminate writer-side drift.
--
-- We DO use FOR EACH ROW (not STATEMENT) because the payload carries
-- `agent_id` and per-row payloads let the bridge do an O(1) per-agent
-- invalidate instead of a global flush. The cascade trigger below
-- intentionally fans out N notifies (one per attached agent) on a single
-- `UPDATE projects SET deleted_at = ...` — see comments on
-- `notify_agent_project_change_via_projects`.

-- 1) Primary trigger on the `agents` table.
--    Fires on INSERT (new agent registers — cache may hold a `None`) or
--    UPDATE OF project_id (onboarding flow attaches an agent to a
--    project). Uses `COALESCE(NEW.agent_id, OLD.agent_id)` so a future
--    DELETE-trigger addition would also work without revisiting the
--    function body; today we don't install AFTER DELETE because a deleted
--    agent's cached entry will TTL out naturally and the bridge has
--    nothing meaningful to do.
CREATE OR REPLACE FUNCTION notify_agent_project_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify(
        'agentum_agent_project_change',
        json_build_object('agent_id', COALESCE(NEW.agent_id, OLD.agent_id))::text
    );
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_agent_project_change ON agents;
CREATE TRIGGER trg_agent_project_change
    AFTER INSERT OR UPDATE OF project_id ON agents
    FOR EACH ROW EXECUTE FUNCTION notify_agent_project_change();

-- 2) Cascade trigger on the `projects` table.
--    A soft-delete (`UPDATE projects SET deleted_at = ...`, the only path
--    that flips `deleted_at` — see `crates/agentum-api/src/routes/projects.rs:1057`)
--    affects the cached scope of EVERY agent attached to that project.
--    We iterate the attached `agent_id` rows and fire one pg_notify per
--    agent so the bridge can do per-agent invalidation.
--
--    Uses `FOR a_row IN SELECT agent_id FROM agents WHERE project_id = ... LOOP`
--    to match the only in-tree precedent at
--    `migrations/115_default_workspace_backfill.sql:19` (the lone
--    set-iterating PL/pgSQL body in the migration corpus).
--
--    For a project with N attached agents this fires N pg_notify calls in
--    one transaction. Intentional fan-out, not a bug — bulk soft-deletes
--    are rare and the bridge's `invalidate(agent_id)` is O(1) per agent.
--    If this ever becomes a hot path, switch to a single broadcast notify
--    + listener-side scan.
CREATE OR REPLACE FUNCTION notify_agent_project_change_via_projects() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    a_row RECORD;
BEGIN
    FOR a_row IN SELECT agent_id FROM agents WHERE project_id = NEW.project_id LOOP
        PERFORM pg_notify(
            'agentum_agent_project_change',
            json_build_object('agent_id', a_row.agent_id)::text
        );
    END LOOP;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_project_soft_delete ON projects;
CREATE TRIGGER trg_project_soft_delete
    AFTER UPDATE OF deleted_at ON projects
    FOR EACH ROW EXECUTE FUNCTION notify_agent_project_change_via_projects();
