-- Migration 075: Sequence-gap detection view + supporting index (Sprint audit-hardening).
--
-- Purpose
-- ───────
-- Per-tenant monotonic sequence numbers were added in migration 064. The gap-
-- detection query (used by GET /api/v1/audit/verify-sequence and the background
-- sequence-check task) needs to find discontinuities efficiently without a
-- full table scan.
--
-- This migration creates:
--   1. idx_audit_events_seq_no — supports the LAG() window query used by the
--      gap-detection function; partial index covers only non-NULL sequence_no
--      rows (pre-064 rows are excluded automatically).
--
--   2. audit_sequence_gaps — a non-materialized view wrapping the LAG() query.
--      The view is not materialized so it always reflects the live table state;
--      callers can cache results in application memory if needed.
--
-- Gap-detection query semantics
-- ──────────────────────────────
-- A gap exists when sequence_no > prev_sequence_no + 1 for consecutive rows
-- within the same tenant (ordered by sequence_no ASC). This detects:
--   - Wholesale batch deletion (T3 insider attack described in audit design doc)
--   - Partial segment loss (storage failure between cold-tier writes)
--   - Misconfigured allocation (BUG: sequence allocator skipped a value)
--
-- Note: sequence_no is allocated per-tenant via SELECT MAX+1 FOR UPDATE. A
-- gap of 1 (prev=N, cur=N+2) means exactly one event with sequence_no=N+1
-- is missing. The view reports the boundaries so callers can query for the
-- specific missing range.
--
-- The view exposes:
--   tenant_id        — tenant that owns the gap
--   gap_after_seq    — the last valid sequence_no before the gap (inclusive)
--   gap_before_seq   — the first valid sequence_no after the gap (inclusive)
--   gap_size         — number of missing sequence numbers (gap_before - gap_after - 1)
--   gap_after_ts     — ts of the event just before the gap (approximate time anchor)
--   gap_before_ts    — ts of the event just after the gap
--
-- PCI-DSS 10.3.3 requires protection of audit logs from destruction and
-- unauthorised modification. Sequence-gap monitoring is the primary mechanism
-- for detecting deletion-based log tampering in Agentum's threat model.

-- Index: (tenant_id, sequence_no) for efficient per-tenant ordered scans.
-- Partial: WHERE sequence_no IS NOT NULL excludes legacy pre-064 rows so
-- the index stays compact as the historical backlog grows.
CREATE INDEX IF NOT EXISTS idx_audit_events_seq_no
    ON audit_events (tenant_id, sequence_no ASC)
    WHERE sequence_no IS NOT NULL;

-- View: per-tenant sequence gaps.
-- Uses LAG() window function; planner will use the index above for the
-- ORDER BY inside the window frame.
CREATE OR REPLACE VIEW audit_sequence_gaps AS
WITH ordered AS (
    SELECT
        tenant_id,
        sequence_no,
        ts,
        LAG(sequence_no) OVER (PARTITION BY tenant_id ORDER BY sequence_no) AS prev_seq,
        LAG(ts)          OVER (PARTITION BY tenant_id ORDER BY sequence_no) AS prev_ts
    FROM audit_events
    WHERE sequence_no IS NOT NULL
)
SELECT
    tenant_id,
    prev_seq                   AS gap_after_seq,
    sequence_no                AS gap_before_seq,
    (sequence_no - prev_seq - 1)::BIGINT AS gap_size,
    prev_ts                    AS gap_after_ts,
    ts                         AS gap_before_ts
FROM ordered
WHERE prev_seq IS NOT NULL
  AND sequence_no > prev_seq + 1;

-- Grant read access to the application role (adjust role name to match your
-- Postgres setup; the migration runner should be superuser or the owner).
-- GRANT SELECT ON audit_sequence_gaps TO agentum_app;
