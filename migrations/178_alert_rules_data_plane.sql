-- R38 — orthogonal data-plane selector for alert rules.
--
-- Until this migration, every rule's SQL builder was hard-wired to read
-- `audit_events` (cloud plane). Endpoint events shipped to ClickHouse
-- `endpoint_audit_events` (the table the endpoint plane writes to) were
-- structurally invisible to the rule engine. This column lets a rule
-- declare which data plane it runs against:
--   - 'cloud'    → reads audit_events (legacy, default — backfill value)
--   - 'endpoint' → reads endpoint_audit_events (kind/occurred_at/payload)
--   - 'any'      → UNION ALL across both planes
--
-- Defaulting existing rows to 'cloud' preserves historical behaviour.
-- The CHECK is NOT VALID so the constraint applies to new/updated rows
-- without locking the table to re-scan existing rows (which were just
-- backfilled to the literal 'cloud' anyway).
ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS data_plane text NOT NULL DEFAULT 'cloud';

ALTER TABLE alert_rules
    DROP CONSTRAINT IF EXISTS alert_rules_data_plane_check;

ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_data_plane_check
    CHECK (data_plane IN ('cloud', 'endpoint', 'any')) NOT VALID;
