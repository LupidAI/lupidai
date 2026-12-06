-- SEC-7 — Tenant-freeze kill-switch, Phase-1 (engine-reaching fan-out).
--
-- A freeze is a rare emergency operator action that suspends EVERY currently
-- active agent in a tenant, driving each one through the existing per-agent
-- suspend primitives so governed LLM/MCP traffic actually STOPS at the engine
-- (durable bundle `agent_status != "active"` early-deny + fast SSE
-- `UrgentEvent::AgentSuspended`). This table is the durable record of a freeze
-- and — critically — of EXACTLY which agents it transitioned active→suspended,
-- so an unfreeze reactivates precisely those and never an agent that was
-- suspended independently before the freeze.
--
-- `tenant_id` is TEXT to match `role_grants.tenant_id` (mig 110) and
-- `agents.tenant_id` (mig 020) — the freeze is keyed on the same tenant scope.
--
-- No auto-expiry column by design: a freeze DENIES access, so a TTL would
-- silently AUTO-REACTIVATE (un-govern) agents — the unsafe direction. Recovery
-- is the always-available same-privilege explicit unfreeze, not a timer.
--
-- Forward-only, additive; no down migration.
CREATE TABLE IF NOT EXISTS tenant_freeze (
    freeze_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           TEXT NOT NULL,
    frozen_by_email     TEXT NOT NULL,
    reason              TEXT NOT NULL,
    frozen_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- NULL = currently frozen; non-NULL = this freeze has been lifted.
    unfrozen_at         TIMESTAMPTZ,
    unfrozen_by_email   TEXT,
    -- The agents THIS freeze transitioned active→suspended. Unfreeze
    -- reactivates EXACTLY these ids (never agents suspended for other reasons).
    --
    -- Stored as a JSON array in a TEXT column (NOT Postgres `TEXT[]`): the
    -- runtime pool is `sqlx::AnyPool` (Postgres + SQLite), and `Any` cannot
    -- bind/decode array types. This mirrors the existing `agents.declared_tools`
    -- / `agents.data_classes` TEXT-`'[]'` convention (mig 001).
    frozen_agent_ids    TEXT NOT NULL DEFAULT '[]'
);

-- At most ONE active (un-lifted) freeze per tenant — a double-freeze is a 409.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_freeze_active_uq
    ON tenant_freeze (tenant_id) WHERE unfrozen_at IS NULL;
