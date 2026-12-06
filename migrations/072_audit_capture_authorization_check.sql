-- Migration 072: Postgres trigger for capture authorization (Sprint 2.8.3.4).
--
-- Adds a BEFORE INSERT trigger on `audit_events` that validates any
-- `agent_reasoning_step`, `agent_plan_step`, or `agent_observation` event
-- against the `audit_capture_triggers` table.
--
-- Without this trigger, a compromised SDK could inject arbitrary reasoning
-- steps into the audit trail without an active capture authorization. The
-- trigger enforces the authorization at the database layer — defense in depth
-- beyond the application-layer check in `ingest_audit_event`.
--
-- Validation logic:
--   1. Only fires for event_type IN ('agent_reasoning_step', 'agent_plan_step',
--      'agent_observation'). All other event types pass through unchanged.
--   2. Looks for an active (released_at IS NULL, active = TRUE) trigger in
--      `audit_capture_triggers` where:
--        - tenant_id matches AND
--        - scope = 'tenant'
--          OR scope = 'session:' || NEW.session_id
--          OR scope = 'agent:'   || NEW.agent_id
--        - expires_at > now()
--   3. If no matching active trigger is found, the INSERT is aborted with:
--        SQLSTATE P0001 / "capture not authorized: no active trigger for scope"
--
-- `reasoning_capture_recorded` meta-events (event_type = 'reasoning_capture_recorded')
-- are NOT checked — they are emitted by the SDK to record that capture
-- occurred and must always be accepted to prevent recursion.
--
-- The trigger uses a function so it can be replaced independently on schema
-- evolution (DROP FUNCTION ... CASCADE drops the trigger automatically).

CREATE OR REPLACE FUNCTION check_capture_authorization()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Only validate reasoning-capture event types.
    IF NEW.event_type NOT IN (
        'agent_reasoning_step',
        'agent_plan_step',
        'agent_observation'
    ) THEN
        RETURN NEW;
    END IF;

    -- Check for an active trigger scoped to tenant, session, or agent.
    IF EXISTS (
        SELECT 1
        FROM audit_capture_triggers
        WHERE tenant_id = NEW.tenant_id
          AND active = TRUE
          AND released_at IS NULL
          AND expires_at > now()
          AND (
              scope = 'tenant'
              OR scope = ('session:' || NEW.session_id)
              OR scope = ('agent:'   || NEW.agent_id)
          )
        LIMIT 1
    ) THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'capture not authorized: no active trigger for scope (tenant=%, session=%, agent=%)',
        NEW.tenant_id, NEW.session_id, NEW.agent_id
        USING ERRCODE = 'P0001';
END;
$$;

-- Drop and recreate the trigger so re-runs are idempotent.
DROP TRIGGER IF EXISTS trg_audit_capture_authorization ON audit_events;

CREATE TRIGGER trg_audit_capture_authorization
    BEFORE INSERT ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION check_capture_authorization();
