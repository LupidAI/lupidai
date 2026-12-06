-- Migration 082: Incident snapshots — pointer table for the G5 incident-
-- snapshot feature. A row here records that an operator (or the anomaly
-- engine) anchored a forensic capture on a specific audit event and
-- computed a surrounding time window. The actual events live in
-- `audit_events` (the existing durable store); this table only stores
-- the metadata needed to reconstruct or re-run the query later.
--
-- Why pointers, not bundles
-- -------------------------
-- An earlier design considered storing the full event payload as JSONB,
-- creating a separate forensic copy. That design was rejected because:
--   1. Every event already lives in `audit_events` (PG or ClickHouse,
--      depending on tier) with the integrity hash chain attached.
--   2. Duplicating the payload creates a second source of truth that
--      can drift after retention/erasure operations.
--   3. The existing `evidence_pack_exported` flow (compliance.rs) already
--      generates a cryptographically sealed bundle for any time range —
--      operators can call it for a snapshot's window when they need a
--      sealed zip; storing one preemptively is wasteful.
--
-- The snapshot endpoint reconstructs the events by re-querying
-- `audit_events` with the stored window. Retention may have moved the
-- events to cold tier — readers join through the existing cold-tier
-- scan path, transparent to the caller.
--
-- Auto-capture
-- ------------
-- A background subscriber (`anomaly_auto_snapshot`) listens on the
-- FlightRecorder broadcast for critical-severity anomaly events and
-- inserts a row here automatically. `trigger_reason` distinguishes
-- manual captures (`manual:<operator_email>`) from automatic ones
-- (`anomaly:<event_type>`).

CREATE TABLE IF NOT EXISTS incident_snapshots (
    snapshot_id      TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    -- The audit event the snapshot is anchored on. Stored as TEXT to
    -- match `audit_events.event_id` (UUID stored as text in this DB).
    anchor_event_id  TEXT NOT NULL,
    -- The anchor's `ts` denormalised here so the list/get endpoints can
    -- render a snapshot summary without having to re-query the audit
    -- store. Keep in sync with the anchor row at insert time only;
    -- never updated after creation.
    anchor_event_ts  TEXT NOT NULL,
    window_start     TEXT NOT NULL,
    window_end       TEXT NOT NULL,
    -- 'manual:<operator_email>' for explicit captures via the API,
    -- 'anomaly:<event_type>' for auto-captures from the background task.
    -- Free-form to allow future trigger sources without a schema change.
    trigger_reason   TEXT NOT NULL,
    triggered_by     TEXT NOT NULL,
    event_count      INTEGER NOT NULL,
    created_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Tenant-scoped list endpoint orders by created_at DESC.
CREATE INDEX IF NOT EXISTS ix_incident_snapshots_tenant_created
    ON incident_snapshots(tenant_id, created_at DESC);

-- Lookup-by-anchor lets us deduplicate auto-captures (one snapshot per
-- distinct anchor event_id) and supports cross-referencing from the
-- audit detail view.
CREATE INDEX IF NOT EXISTS ix_incident_snapshots_anchor
    ON incident_snapshots(anchor_event_id);
