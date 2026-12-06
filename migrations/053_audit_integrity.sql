-- Migration 053: Audit integrity / hash chaining (Sprint 2.5.1, Task 2.5.1.4).
--
-- Tamper-evidence for the audit trail. Without a hash chain, a compromised
-- DBA (or a compromised ClickHouse operator) can modify audit rows to cover
-- their tracks. A per-tenant append-only chain of (merkle_root, previous_root)
-- makes any modification detectable: changing an event breaks the merkle root
-- of its batch; changing the batch row breaks the next batch's `previous_root`
-- backlink; and so on to the present.
--
-- This is a SOC 2 CC7.2 ("detection of unauthorized changes to system
-- components") and HIPAA §164.312(b) ("audit controls") requirement.
--
-- Per-tenant chain. Each tenant has an independent chain so tenant A's audit
-- verification does not depend on tenant B's events. `previous_root` points
-- at the immediately-prior batch for the same tenant, ordered by batch_id.
-- The first batch for a tenant has `previous_root = NULL`.
--
-- Batch → event correlation. The plan's spec used `first_ts` + `last_ts`
-- alone to scope a batch back to its events, but the audit_events store
-- records `ts` with second-level precision (ClickHouse DateTime, 4 bytes)
-- and at moderate throughput multiple batches for the same tenant can share
-- a timestamp boundary. To keep verification deterministic under any rate,
-- the batch's member event_ids are stored explicitly in `event_ids` as a
-- JSON array — verification re-fetches exactly those events by ID and
-- re-computes the merkle root.
--
-- Storage. TEXT columns for the JSON (sqlx::Any has no portable JSONB codec
-- across PostgreSQL/SQLite — matches precedent from migrations 033, 038, 040,
-- 052).
--
-- Ordering invariants.
--   * batch_id is a monotonic SERIAL (unique across tenants — the tenant
--     dimension is a filter, not a key).
--   * (tenant_id, batch_id) is the natural per-tenant chain order.
--   * previous_root must equal the merkle_root of the immediately-prior row
--     for the same tenant_id, or NULL if this is the tenant's first row.

CREATE TABLE IF NOT EXISTS audit_integrity (
    -- BIGSERIAL (bigint): SERIAL (int4) runs out at ~2.1 B batches — a few
    -- months at 100 batches/s. Bigint keeps the ordering invariant good
    -- for the process lifetime.
    batch_id       BIGSERIAL    PRIMARY KEY,
    tenant_id      TEXT         NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    merkle_root    TEXT         NOT NULL,
    -- SHA-256 hex digest of the previous batch's merkle root, for the same
    -- tenant. NULL on the first batch for a given tenant.
    previous_root  TEXT,
    event_count    INTEGER      NOT NULL,
    first_ts       TIMESTAMPTZ  NOT NULL,
    last_ts        TIMESTAMPTZ  NOT NULL,
    -- JSON array of event_ids (UUIDs as strings) in the batch, in the order
    -- they were hashed into the merkle tree. Verification reconstructs the
    -- root by fetching these events by ID and re-hashing in the same order.
    event_ids      TEXT         NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- Per-tenant ordered scan for verify: `WHERE tenant_id = ? ORDER BY batch_id ASC`.
CREATE INDEX IF NOT EXISTS idx_audit_integrity_tenant_batch
    ON audit_integrity (tenant_id, batch_id);

-- Time-range filter: the verify route takes `from`/`to` on event timestamps
-- and needs to find all batches that overlap. A composite index on (tenant,
-- last_ts) covers the usual "verify the last hour" query.
CREATE INDEX IF NOT EXISTS idx_audit_integrity_tenant_last_ts
    ON audit_integrity (tenant_id, last_ts);
