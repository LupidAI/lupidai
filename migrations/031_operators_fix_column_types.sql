-- Migration 031: Fix operators table column types.
--
-- Converts SQLite-style INTEGER is_active to PostgreSQL-native BOOLEAN,
-- and TEXT timestamps to TIMESTAMPTZ for correct timezone-aware comparisons.

-- Step 1: Convert is_active from INTEGER to BOOLEAN.
-- Uses a temporary column to safely transform the data.
ALTER TABLE operators ADD COLUMN is_active_bool BOOLEAN NOT NULL DEFAULT true;
UPDATE operators SET is_active_bool = (is_active = 1);
ALTER TABLE operators DROP COLUMN is_active;
ALTER TABLE operators RENAME COLUMN is_active_bool TO is_active;

-- Step 2: Convert created_at and updated_at from TEXT to TIMESTAMPTZ.
ALTER TABLE operators ADD COLUMN created_at_ts TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE operators ADD COLUMN updated_at_ts TIMESTAMPTZ NOT NULL DEFAULT NOW();
UPDATE operators SET
    created_at_ts = created_at::timestamptz,
    updated_at_ts = updated_at::timestamptz;
ALTER TABLE operators DROP COLUMN created_at;
ALTER TABLE operators DROP COLUMN updated_at;
ALTER TABLE operators RENAME COLUMN created_at_ts TO created_at;
ALTER TABLE operators RENAME COLUMN updated_at_ts TO updated_at;

-- Recreate the covering index that included is_active (dropped with the column).
CREATE INDEX IF NOT EXISTS idx_operators_tenant_active ON operators(tenant_id, is_active);
