-- Migration 157 — add `rotated_at` to audit_integrity_keys (fresh-install 500 fix).
--
-- Bug: migration 061 (061_audit_integrity_signing.sql) created
-- `audit_integrity_keys` WITHOUT a `rotated_at` column. The runtime, however,
-- assumes the column exists in three places:
--   * crates/agentum-api/src/lib.rs:2174-2175 — a runtime `CREATE TABLE IF NOT
--     EXISTS audit_integrity_keys (... rotated_at TIMESTAMPTZ)` plus an
--     active-key partial index `... WHERE rotated_at IS NULL`. Because 061 has
--     already created the table, this `CREATE IF NOT EXISTS` is a no-op and the
--     column is never added.
--   * crates/agentum-api/src/routes/compliance.rs — the evidence-pack exporter
--     selects/filters on `rotated_at` (latest active signing key).
--   * crates/agentum-api/src/routes/audit.rs:1843 — active-key lookup
--     (`rotated_at IS NULL`).
--
-- On a fresh Postgres DB (the migration creates the table first) the column is
-- missing, so `POST /tenant/compliance/evidence-pack` and the audit signing-key
-- endpoints fail with: `column "rotated_at" does not exist` → HTTP 500.
--
-- Fix: add the nullable column + the active-key partial index that lib.rs
-- expects. Forward-only and idempotent (IF NOT EXISTS), so it is a no-op on any
-- environment whose `audit_integrity_keys` already carries the column (e.g. one
-- bootstrapped purely from the lib.rs runtime DDL before 061 ran).

ALTER TABLE audit_integrity_keys
    ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMPTZ;

-- Active-key lookup: "the latest non-rotated signing key for tenant T".
-- Mirrors crates/agentum-api/src/lib.rs:2175.
CREATE INDEX IF NOT EXISTS idx_audit_integrity_keys_tenant_active
    ON audit_integrity_keys (tenant_id, created_at DESC)
    WHERE rotated_at IS NULL;
