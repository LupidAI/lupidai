-- Migration 103: D16 — first-class `target_tenant_id` on audit_events
-- (Postgres legacy / dev-fallback shadow table).
--
-- Production audit data lives in ClickHouse; the matching ClickHouse
-- ALTER lives in `ClickHouseAuditStore::ensure_schema()` in
-- `crates/agentum-audit/src/store.rs` (silent-`.ok()` batch). This
-- migration keeps the Postgres `audit_events` schema in lockstep so
-- `DbAuditStore::write_batch` (test / dev / endpoint-replica fallback)
-- can write the new column without parameter-count mismatch.
--
-- Why a column instead of squeezing it into `detail` JSON
-- ===
-- The pre-D16 cross-tenant emit sites (S1-08 schema install, S1-10 scope
-- set_metadata / archive) already stuff the target tenant id into the
-- `detail` JSON. That value is unindexed and unfilterable — a tenant
-- operator querying their own audit feed can't see SuperAdmin actions
-- that targeted them because `WHERE tenant_id = $caller_tenant` matches
-- the actor's home tenant, not the JSON-stuffed target. Promoting
-- `target_tenant_id` to a first-class column closes the visibility gap
-- and lets the read-path widen to `(tenant_id = ? OR target_tenant_id =
-- ?)` cheaply.
--
-- Storage shape mirrors the ClickHouse side (`LowCardinality(String)
-- DEFAULT ''` there; `TEXT NOT NULL DEFAULT ''` here). Empty string
-- means "same-tenant action" (the dominant case); the Rust boundary
-- collapses `''` to `None` and back symmetrically. `NOT NULL DEFAULT ''`
-- chosen so the INSERT path in `DbAuditStore::write_batch` doesn't need
-- a special NULL-bind code path — matches the `policy_hash` / `advice` /
-- `decision_source` convention from migration 092.
--
-- Performance
-- ===
-- Postgres >= 11 treats `ADD COLUMN ... DEFAULT ''` on TEXT as a
-- metadata-only operation (no row rewrite). Completes in milliseconds
-- regardless of table size.
--
-- Coordination
-- ===
-- The matching ClickHouse ALTER lands in the same PR via the
-- `ensure_schema()` ALTER batch. Old API replicas writing without this
-- column continue to work because the legacy code path doesn't emit a
-- `target_tenant_id` value at all — the column defaults to '' and the
-- read path treats '' as "same tenant". A rolling upgrade is safe.

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS target_tenant_id TEXT NOT NULL DEFAULT '';

-- Partial index keyed on (target_tenant_id, ts DESC). Skips same-tenant
-- rows via `WHERE target_tenant_id != ''` so the index stays small for
-- the dominant traffic pattern. Powers the D16 read-path widen on
-- per-tenant audit feeds without forcing a full scan when SuperAdmin
-- actions are sparse.
CREATE INDEX IF NOT EXISTS idx_audit_target_tenant
    ON audit_events (target_tenant_id, ts DESC)
    WHERE target_tenant_id != '';
