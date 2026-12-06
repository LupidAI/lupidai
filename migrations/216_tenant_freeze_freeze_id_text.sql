-- SEC-7 fix: `tenant_freeze.freeze_id` must be TEXT, not UUID.
--
-- Migration 215 created `freeze_id UUID DEFAULT gen_random_uuid()`. The runtime
-- pool is `sqlx::AnyPool` (Postgres + SQLite); the handler generates the id and
-- `Any` binds it as TEXT, so Postgres rejects the INSERT with SQLSTATE 42804
-- ("column freeze_id is of type uuid but expression is of type text"),
-- 500-ing EVERY freeze while the per-agent suspend fan-out had already run —
-- leaving agents suspended with no freeze row to unfreeze. Caught in r4
-- live-verify (2026-07-11).
--
-- SQLite cannot `ALTER COLUMN ... TYPE`, so — per `.claude/rules/migrations.md`
-- ("add a new migration that fixes the broken one … drop and re-add with
-- correct type") and because this table is brand-new (215, same wave) with no
-- production data — we DROP + re-CREATE it with `freeze_id TEXT` (matching the
-- codebase's AnyPool id convention: agents/tenants ids are TEXT). The handler
-- supplies `freeze_id` on every INSERT, so no server-side default is needed.
--
-- Forward-only, additive; no down migration.
DROP TABLE IF EXISTS tenant_freeze;
CREATE TABLE IF NOT EXISTS tenant_freeze (
    freeze_id           TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL,
    frozen_by_email     TEXT NOT NULL,
    reason              TEXT NOT NULL,
    frozen_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- NULL = currently frozen; non-NULL = this freeze has been lifted.
    unfrozen_at         TIMESTAMPTZ,
    unfrozen_by_email   TEXT,
    -- The agents THIS freeze transitioned active→suspended (JSON array in TEXT,
    -- NOT Postgres TEXT[] — AnyPool cannot bind array types). Unfreeze
    -- reactivates EXACTLY these ids.
    frozen_agent_ids    TEXT NOT NULL DEFAULT '[]'
);

-- At most ONE active (un-lifted) freeze per tenant — a double-freeze is a 409.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_freeze_active_uq
    ON tenant_freeze (tenant_id) WHERE unfrozen_at IS NULL;
