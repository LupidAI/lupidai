-- WS-MC-04 — `device_id → (project_id, workspace_id, tenant_id)` resolver
-- invalidation triggers. Mirrors migration 125 (the SDK-flat
-- `agent_id` resolver) for the endpoint plane. Fires on every change
-- that affects the cached resolution so the per-device moka cache in
-- `crates/agentum-core/src/device_resolver.rs` is evicted across every
-- replica within the pg_notify fan-out latency window (~ms in practice).
--
-- Channel:   `agentum_device_project_change` (constant in
--            `crates/agentum-api/src/device_resolver_bridge.rs::DEVICE_PROJECT_CHANGE_CHANNEL`)
-- Bridge:    `crates/agentum-api/src/device_resolver_bridge.rs::run_device_resolver_bridge`
--            (parses `{"device_id": ".."}` and calls
--             `state.device_resolver.invalidate(device_id)`).
-- Precedent: `migrations/125_agent_resolver_notify.sql` (the sibling
--            agent_resolver trigger this file mirrors).
--
-- Per-row payloads (FOR EACH ROW, not STATEMENT) so the bridge can do
-- O(1) per-device invalidation instead of a global flush. The cascade
-- trigger below intentionally fans out N notifies (one per device-bound
-- agent under the soft-deleted project) on a single
-- `UPDATE projects SET deleted_at = ...` — see comments on
-- `notify_device_project_change_via_projects`.

-- 1) Primary trigger on the `agents` table.
--    Fires on INSERT OR UPDATE OF device_id. The agent_resolver
--    sibling listens for `project_id` changes; the device_resolver
--    listens for `device_id` changes because the device row binds to
--    the agent here (per `migrations/119_agents_device_id.sql:7`: the
--    FK side is `agents.device_id → devices.device_id`). A
--    `device_id` re-binding or unset can flip the resolved scope.
--
--    Uses `COALESCE(NEW.device_id, OLD.device_id)` so a future
--    DELETE-trigger addition would also work without revisiting the
--    function body. The trigger ignores rows where the resulting
--    `device_id` is NULL — a pure agent INSERT with no device binding
--    has nothing to invalidate.
CREATE OR REPLACE FUNCTION notify_device_project_change() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    dev_id TEXT;
BEGIN
    dev_id := COALESCE(NEW.device_id, OLD.device_id);
    IF dev_id IS NOT NULL THEN
        PERFORM pg_notify(
            'agentum_device_project_change',
            json_build_object('device_id', dev_id)::text
        );
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_agent_device_change ON agents;
CREATE TRIGGER trg_agent_device_change
    AFTER INSERT OR UPDATE OF device_id, project_id ON agents
    FOR EACH ROW EXECUTE FUNCTION notify_device_project_change();

-- 2) Cascade trigger on the `projects` table.
--    A soft-delete (`UPDATE projects SET deleted_at = ...`, the only
--    path that flips `deleted_at` — see
--    `crates/agentum-api/src/routes/projects.rs:1057`) affects the
--    cached scope of EVERY device-bound agent on that project. We
--    iterate the device-bound `agents.device_id` rows and fire one
--    pg_notify per device so the bridge can do per-device invalidation.
--
--    For a project with N device-bound agents this fires N pg_notify
--    calls in one transaction. Intentional fan-out, not a bug — bulk
--    soft-deletes are rare and the bridge's `invalidate(device_id)` is
--    O(1) per entry. If this ever becomes a hot path, switch to a
--    single broadcast notify + listener-side scan.
CREATE OR REPLACE FUNCTION notify_device_project_change_via_projects() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    a_row RECORD;
BEGIN
    FOR a_row IN
        SELECT device_id FROM agents
         WHERE project_id = NEW.project_id
           AND device_id IS NOT NULL
    LOOP
        PERFORM pg_notify(
            'agentum_device_project_change',
            json_build_object('device_id', a_row.device_id)::text
        );
    END LOOP;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_project_soft_delete_device ON projects;
CREATE TRIGGER trg_project_soft_delete_device
    AFTER UPDATE OF deleted_at ON projects
    FOR EACH ROW EXECUTE FUNCTION notify_device_project_change_via_projects();
