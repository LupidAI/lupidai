-- Migration 070: Composite index for audit trace lookup (Sprint 2.8.2.5).
--
-- The `GET /api/v1/audit/trace/:trace_id` endpoint fetches all audit events
-- for a distributed trace scoped to the operator's tenant. Without a composite
-- index the query requires a full-table scan over `audit_events` filtered by
-- `(tenant_id, trace_id)`, which is expensive at scale.
--
-- This migration adds a composite index on `(tenant_id, trace_id)` to make
-- the trace-lookup query an efficient index-range scan. The partial index
-- predicate `WHERE trace_id IS NOT NULL` excludes pre-3.3 events and
-- non-traced requests, keeping the index compact.
--
-- The `trace_id` column itself was added by migration 060. The `span_id` and
-- `parent_span_id` columns (added inline with the AuditEvent struct) were not
-- individually migrated — they live in the same `ALTER TABLE` group as `trace_id`
-- for deployments that applied 060 with the full set; this migration adds the
-- covering index that makes the query planner choose the right path.

-- Add span_id and parent_span_id columns if not already present (idempotent).
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS span_id        TEXT,
    ADD COLUMN IF NOT EXISTS parent_span_id TEXT;

-- Composite index: tenant-scoped trace lookup.
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_trace
    ON audit_events (tenant_id, trace_id)
    WHERE trace_id IS NOT NULL;

-- Span-level lookup for tree-rendering in the audit UI.
-- Parent-child relationships are resolved by fetching all events with the
-- same trace_id and then reconstructing the tree in application code.
CREATE INDEX IF NOT EXISTS idx_audit_events_span
    ON audit_events (tenant_id, span_id)
    WHERE span_id IS NOT NULL;
