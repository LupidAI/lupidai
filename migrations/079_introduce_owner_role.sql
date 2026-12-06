-- Migration 079: Introduce 'owner' role distinct from 'admin'.
--
-- Role hierarchy:
--   viewer (0) < operator (1) < admin (2) < owner (3) < superadmin (4)
--
-- Semantics:
--   * `owner` is the one-per-tenant root account. Functionally equivalent
--     to `admin` for RBAC checks (Owner > Admin in the ordering, so any
--     `require_role(Admin)` callsite accepts Owner unchanged), but
--     conceptually marks the tenant's "billing/identity root" — the
--     account that should never be deleted casually and that owns
--     non-delegable settings.
--   * `superadmin` remains platform-level. Owner is tenant-level.
--   * Each non-system tenant has at most one Owner; the partial unique
--     index below enforces that invariant at the DB layer.
--
-- Migration steps (PG-only, matches the style of migration 026):
--   1. Drop the existing role CHECK constraints on operators + api_keys.
--   2. Re-add them with 'owner' included in the allowed set.
--   3. Backfill: for every non-system tenant that has at least one
--      `role='admin'` operator, promote the earliest-created admin to
--      `role='owner'`. The earliest-created tie-breaker (created_at,
--      then operator_id) is deterministic across re-runs.
--   4. Add a partial UNIQUE INDEX guaranteeing at most one Owner per
--      tenant going forward.
--
-- Idempotency:
--   * IF EXISTS / IF NOT EXISTS guards on every DDL statement.
--   * The backfill is idempotent: tenants that already have an Owner
--     are left alone (the `WHERE NOT EXISTS (... role='owner')` clause).

-- ─── 1+2. Replace operators.role CHECK constraint ────────────────────────────
ALTER TABLE operators DROP CONSTRAINT IF EXISTS operators_role_check;
ALTER TABLE operators
    ADD CONSTRAINT operators_role_check CHECK (
        role IN ('viewer', 'operator', 'admin', 'owner', 'superadmin')
    ) NOT VALID;
ALTER TABLE operators VALIDATE CONSTRAINT operators_role_check;

-- ─── 1+2. Replace api_keys.role CHECK constraint ─────────────────────────────
-- Migration 033 declared the constraint inline in CREATE TABLE; on PG that
-- gives it the auto-generated name `api_keys_role_check`. Drop-and-readd
-- so 'owner' is accepted in api_keys.role (used when the minted key
-- belongs to an Owner-level automation principal).
ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_role_check;
ALTER TABLE api_keys
    ADD CONSTRAINT api_keys_role_check CHECK (
        role IN ('viewer', 'operator', 'admin', 'owner', 'superadmin')
    ) NOT VALID;
ALTER TABLE api_keys VALIDATE CONSTRAINT api_keys_role_check;

-- ─── 3. Backfill earliest admin → owner per non-system tenant ────────────────
-- The system tenant ('00000000-...-0001') hosts SuperAdmins; it does not
-- get an Owner. For each *other* tenant that has at least one admin and
-- no existing Owner, promote the earliest-created admin.
WITH earliest_admin AS (
    SELECT DISTINCT ON (tenant_id) tenant_id, operator_id
    FROM operators
    WHERE role = 'admin'
      AND tenant_id != '00000000-0000-0000-0000-000000000001'
      AND NOT EXISTS (
          SELECT 1 FROM operators o2
          WHERE o2.tenant_id = operators.tenant_id
            AND o2.role = 'owner'
      )
    ORDER BY tenant_id, created_at ASC, operator_id ASC
)
UPDATE operators
SET role = 'owner', updated_at = now()
FROM earliest_admin
WHERE operators.operator_id = earliest_admin.operator_id;

-- ─── 4. One-Owner-per-tenant invariant ───────────────────────────────────────
-- Partial unique index — the partial predicate keeps the index small
-- (just one row per tenant) and lets non-Owner roles coexist freely.
-- Future inserts of a second Owner row for the same tenant fail at the
-- DB layer rather than slipping past application checks.
CREATE UNIQUE INDEX IF NOT EXISTS idx_operators_one_owner_per_tenant
    ON operators (tenant_id)
    WHERE role = 'owner';
