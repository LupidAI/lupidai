-- Slice 2 of the alert-module overhaul: a real lifecycle, deduplication,
-- and per-alert occurrence merging.
--
-- Pre-existing schema (006_alerts.sql + 020_multi_tenant.sql) gave us:
--   alert_id, ts, tenant_id, agent_id, alert_type, severity, title,
--   detail, acked (0|1), acked_by, acked_at
--
-- Operators only had a binary ack toggle. There was no:
--   * status beyond acked        — no investigating / resolved /
--                                   false_positive / suppressed states
--   * dedup mechanism            — every audit event minted a new row,
--                                   so 4 firecrawl deny hits = 4 alerts
--   * incident grouping          — N related alerts couldn't roll up
--   * occurrence tracking        — operator couldn't see "fired 12×"
--   * assignment / ownership
--
-- This migration adds those columns. The audit→alert bridge in
-- `agentum-api/src/lib.rs` and the notifier in
-- `agentum-lifecycle/src/notifier.rs` will use the new `dedup_key` to
-- upsert via ON CONFLICT instead of a blind INSERT, replacing the
-- in-memory `recent` HashMap (lost on restart, too coarse).
--
-- Schema additions are all NULL-safe-with-default so existing rows
-- backfill cleanly without writes. The unique partial index on
-- (tenant_id, dedup_key) is created at the END of the migration after
-- we've nullified or made-unique the dedup_key on existing rows; without
-- the cleanup step Postgres rejects the index creation.

-- ── 1. New columns ────────────────────────────────────────────────────
ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive', 'suppressed')),
    ADD COLUMN IF NOT EXISTS incident_id      TEXT,
    ADD COLUMN IF NOT EXISTS assigned_to      TEXT,
    ADD COLUMN IF NOT EXISTS first_seen_at    TEXT,
    ADD COLUMN IF NOT EXISTS last_seen_at     TEXT,
    ADD COLUMN IF NOT EXISTS occurrence_count INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS dedup_key        TEXT;

-- ── 2. Backfill ──────────────────────────────────────────────────────
-- status — derived from the legacy `acked` flag so the dashboard sees
-- the right pill on every existing row without reading historical
-- behaviour. Pre-existing acked rows become 'resolved'; everything
-- else stays 'open' (the column default).
UPDATE alerts SET status = 'resolved'
 WHERE COALESCE(acked, 0) = 1
   AND status = 'open';

-- first_seen_at / last_seen_at — both default to the original `ts` so
-- "fired ×1, ts === first_seen_at === last_seen_at" is a valid initial
-- state. Pre-existing rows are merge-eligible going forward.
UPDATE alerts SET first_seen_at = ts WHERE first_seen_at IS NULL;
UPDATE alerts SET last_seen_at  = ts WHERE last_seen_at  IS NULL;

-- ── 3. Backfill dedup_key for existing rows ──────────────────────────
-- Pre-Slice-2 rows had no dedup_key concept. We backfill them with a
-- per-row unique value (alert_id) so the unique index below doesn't
-- collide on historical duplicates and the legacy rows are immediately
-- "out of the dedup pool" (any new alert with the canonical key starts
-- a fresh occurrence, even if old un-resolved rows match its other
-- fields). Going forward, the notifier will write the canonical
-- sha256-derived key.
--
-- Important: the notifier's canonical key uses lowercase hex SHA-256;
-- we backfill with the alert_id UUID prefixed by a recognisable
-- "legacy:" tag so a future operator can audit the gap.
UPDATE alerts
   SET dedup_key = 'legacy:' || alert_id
 WHERE dedup_key IS NULL;

-- ── 4. Pre-resolve duplicate "open" rows from the legacy era ─────────
-- Without this, the partial unique index below would fail to build
-- because legacy duplicates exist (same agent_id + alert_type from
-- before dedup_key). Strategy: keep the most-recent open row per
-- (tenant_id, alert_type, agent_id) trio; mark older open duplicates
-- as 'resolved' with reason. This is identical in spirit to migration
-- 085's session-row reaper.
WITH ranked AS (
    SELECT
        alert_id,
        ROW_NUMBER() OVER (
            PARTITION BY tenant_id, alert_type, COALESCE(agent_id, '')
            ORDER BY ts DESC, alert_id DESC
        ) AS rn
    FROM alerts
    WHERE status IN ('open', 'investigating')
)
UPDATE alerts SET
    status = 'resolved',
    acked = 1,
    acked_by = 'slice2-backfill',
    acked_at = NOW()::text
 WHERE alert_id IN (SELECT alert_id FROM ranked WHERE rn > 1);

-- ── 5. Re-write dedup_key for the surviving open rows ────────────────
-- The surviving open rows are the canonical occurrence per
-- (tenant_id, alert_type, agent_id). Give them the canonical-shape key
-- so when a new audit event matches, the notifier's ON CONFLICT
-- correctly bumps occurrence_count instead of writing a new row.
--
-- Format mirrors `dedup_key_for(tenant, type, agent, resource)` in the
-- notifier: 'v1:' || lower(hex(sha256(tenant_id || '\x1f' || alert_type
-- || '\x1f' || COALESCE(agent_id,'') || '\x1f' || COALESCE(resource,'')))).
-- Postgres has digest(...) under the pgcrypto extension. We use the
-- explicit ENCODE(DIGEST(...)) form so the migration is self-contained
-- (no extension assumed; if pgcrypto isn't available the UPDATE skips
-- and these rows remain on the legacy: prefix — still correct, just no
-- dedup match against new traffic).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto')
       OR EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pgcrypto')
    THEN
        BEGIN
            CREATE EXTENSION IF NOT EXISTS pgcrypto;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'pgcrypto unavailable to non-superuser — skipping canonical dedup_key backfill';
            RETURN;
        END;

        UPDATE alerts SET dedup_key = 'v1:' || ENCODE(
            DIGEST(
                tenant_id   || E'\x1f' ||
                alert_type  || E'\x1f' ||
                COALESCE(agent_id, '') || E'\x1f' ||
                ''  -- resource hint not stored on legacy rows; future
                    -- alerts will encode resource into the key.
            , 'sha256'),
            'hex'
        )
         WHERE status IN ('open', 'investigating');
    END IF;
END $$;

-- ── 6. The dedup invariant ───────────────────────────────────────────
-- One open/investigating row per (tenant, dedup_key). resolved /
-- false_positive / suppressed rows are intentionally NOT covered so
-- that a recurring problem AFTER an operator resolves the alert does
-- create a fresh row (correct UX: the operator's "resolved" verdict
-- shouldn't suppress the next occurrence forever).
CREATE UNIQUE INDEX IF NOT EXISTS u_alerts_open_dedup
    ON alerts (tenant_id, dedup_key)
    WHERE status IN ('open', 'investigating');

-- ── 7. Supporting indexes for the new query patterns ─────────────────
CREATE INDEX IF NOT EXISTS idx_alerts_tenant_status_ts
    ON alerts (tenant_id, status, ts DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_incident
    ON alerts (tenant_id, incident_id)
    WHERE incident_id IS NOT NULL;
