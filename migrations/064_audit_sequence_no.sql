-- Migration 064: Per-tenant monotonic sequence number on audit_events
-- (Sprint 2.7.2.1).
--
-- Adds a `sequence_no` column to `audit_events`. Values are allocated
-- server-side at batch-write time via:
--
--   SELECT COALESCE(MAX(sequence_no), 0) + <batch_offset>
--   FROM audit_events WHERE tenant_id = $1
--   FOR UPDATE
--
-- This creates a per-tenant monotonic counter. A gap in `sequence_no` for a
-- tenant reveals wholesale batch deletion (T3 insider threat) even when the
-- Merkle chain + Ed25519 signatures remain intact — a attacker who deletes a
-- range of events also destroys the contiguous sequence.
--
-- Version semantics: canonical_event_bytes() in agentum-audit::integrity uses:
--   v1\x00 — pre-migration 064 events (sequence_no IS NULL)
--   v2\x00 — post-migration events (sequence_no appended at end)
--
-- Pre-migration rows keep NULL, ensuring old integrity batches still verify
-- correctly under the v1 canonical form.

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS sequence_no BIGINT;

-- Per-tenant lookup: detect gaps by scanning (tenant_id, sequence_no) in order.
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_seq
    ON audit_events (tenant_id, sequence_no)
    WHERE sequence_no IS NOT NULL;
