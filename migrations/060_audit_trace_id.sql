-- Sprint 3.3 Task 3.3: Add W3C trace_id column to audit_events for
-- end-to-end distributed-trace correlation. Populated from either the
-- inbound `traceparent` header (propagated by SDKs / upstream frameworks)
-- or, for SDK-emitted events, from the request body's `trace_id` field
-- which the SDK derives from its local OpenTelemetry span context.
--
-- The column is a 32-hex-char W3C trace id (no dashes, no version prefix).
-- Nullable so pre-3.3 events and non-traced requests keep working.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS trace_id TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_trace_id ON audit_events(trace_id)
    WHERE trace_id IS NOT NULL;
