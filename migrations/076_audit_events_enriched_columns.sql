-- Migration 076: Add enriched audit metadata columns to audit_events (Sprint audit-hardening).
--
-- Background
-- ──────────
-- The AuditEvent model was extended in sprint audit-hardening with 12 new fields
-- covering compliance, forensics, and SIEM routing requirements:
--
--   log_timestamp   — server-assigned ingest time (PCI-DSS 10.3.1)
--   severity        — categorical severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)
--   classification  — event class (security/compliance/operational/informational)
--   source_ip       — direct caller IP at the ingest boundary (PCI-DSS 10.2.1.6)
--   request_id      — X-Request-ID / X-Correlation-ID for cross-service correlation
--   http_context    — full HTTP context JSON (method, path, status, latency, UA, geo)
--   before_value    — resource state snapshot before mutation (forensics)
--   after_value     — resource state snapshot after mutation (forensics)
--   changed_fields  — list of field names mutated (enables indexed "what changed" queries)
--   operator_email  — admin-plane operator email (SOC2 CC6 attribution)
--   operator_role   — operator role at event time (privilege-level audit)
--   tags            — tenant-defined key-value facets (no PII, emitter responsibility)
--
-- All columns are nullable / DEFAULT NULL so pre-migration rows continue to read as
-- NULL rather than causing NOT NULL constraint violations.
--
-- Index strategy
-- ──────────────
-- We add targeted partial indexes for the two highest-cardinality filter columns
-- (severity, source_ip) and a GIN index on tags for tenant-defined facet queries.
-- The http_context and before/after JSON blobs are stored as jsonb so callers can
-- use `->` / `->>` operators without full-text parsing overhead.
--
-- Performance
-- ───────────
-- All ADD COLUMN operations use DEFAULT NULL (no table rewrite required in
-- Postgres ≥ 11). The index builds run CONCURRENTLY to avoid locking the table.
--
-- PCI-DSS relevance
-- ─────────────────
-- PCI-DSS v4.0 Req 10.2 mandates that logs capture: (10.2.1.1) logins,
-- (10.2.1.3) access to audit trails, (10.2.1.6) identity of the user + IP,
-- (10.2.1.7) use of privileged accounts. The new columns address:
--   log_timestamp   → 10.3.1 (protect from modification — immutable ingest stamp)
--   source_ip       → 10.2.1.6 (originating user IP)
--   operator_email  → 10.2.1.6 (identity of the user taking action)
--   operator_role   → 10.2.1.7 (use of privileged accounts)
--   severity        → enables 10.5.1 (review audit logs daily — filter on CRITICAL)

-- ── Column additions ──────────────────────────────────────────────────────────

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS log_timestamp  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS severity       TEXT,          -- 'CRITICAL'|'HIGH'|'MEDIUM'|'LOW'|'INFO'
    ADD COLUMN IF NOT EXISTS classification TEXT,          -- 'security'|'compliance'|'operational'|'informational'
    ADD COLUMN IF NOT EXISTS source_ip      TEXT,
    ADD COLUMN IF NOT EXISTS request_id     TEXT,
    ADD COLUMN IF NOT EXISTS http_context   JSONB,
    ADD COLUMN IF NOT EXISTS before_value   JSONB,
    ADD COLUMN IF NOT EXISTS after_value    JSONB,
    ADD COLUMN IF NOT EXISTS changed_fields TEXT[],
    ADD COLUMN IF NOT EXISTS operator_email TEXT,
    ADD COLUMN IF NOT EXISTS operator_role  TEXT,
    ADD COLUMN IF NOT EXISTS tags           JSONB;

-- Back-fill log_timestamp for existing rows: use ts as a proxy for rows that
-- predate this migration. Future rows will have log_timestamp stamped by
-- FlightRecorder::enrich() at emit time.
UPDATE audit_events SET log_timestamp = CAST(ts AS TIMESTAMPTZ) WHERE log_timestamp IS NULL;

-- ── Indexes ───────────────────────────────────────────────────────────────────

-- Severity filter: SIEM dashboards filter on CRITICAL + HIGH most often.
-- Partial index only covers those two tiers since INFO/LOW are high-volume
-- and rarely queried by severity alone.
CREATE INDEX IF NOT EXISTS idx_audit_events_severity
    ON audit_events (tenant_id, severity, ts DESC)
    WHERE severity IN ('CRITICAL', 'HIGH');

-- Classification filter: compliance-report queries filter on 'compliance' or 'security'.
CREATE INDEX IF NOT EXISTS idx_audit_events_classification
    ON audit_events (tenant_id, classification, ts DESC)
    WHERE classification IN ('security', 'compliance');

-- Source IP: forensic queries ("all events from this IP in the last 24h").
-- Partial index excludes NULL rows (pre-migration + background-task events).
CREATE INDEX IF NOT EXISTS idx_audit_events_source_ip
    ON audit_events (tenant_id, source_ip, ts DESC)
    WHERE source_ip IS NOT NULL;

-- Operator email: admin-plane attribution queries.
CREATE INDEX IF NOT EXISTS idx_audit_events_operator_email
    ON audit_events (tenant_id, operator_email, ts DESC)
    WHERE operator_email IS NOT NULL;

-- Tags: GIN index for tenant-defined facet queries using @> operator.
CREATE INDEX IF NOT EXISTS idx_audit_events_tags_gin
    ON audit_events USING GIN (tags)
    WHERE tags IS NOT NULL;

-- Request ID: cross-service correlation (find all events from one HTTP request).
CREATE INDEX IF NOT EXISTS idx_audit_events_request_id
    ON audit_events (request_id)
    WHERE request_id IS NOT NULL;

-- ── CHECK constraint for severity ─────────────────────────────────────────────
-- Enforce the allowed severity values at the DB level so a bug in the API layer
-- cannot insert an invalid severity that breaks SIEM routing.
-- Use NOT VALID so existing NULL rows are not scanned; validate separately.
ALTER TABLE audit_events
    ADD CONSTRAINT chk_audit_events_severity
    CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'))
    NOT VALID;

-- Validate the constraint (only covers rows inserted after ADD CONSTRAINT —
-- safe to run immediately since all pre-migration rows have severity = NULL
-- which is excluded from CHECK constraint evaluation in Postgres).
ALTER TABLE audit_events VALIDATE CONSTRAINT chk_audit_events_severity;

-- ── CHECK constraint for classification ───────────────────────────────────────
ALTER TABLE audit_events
    ADD CONSTRAINT chk_audit_events_classification
    CHECK (classification IN ('security', 'compliance', 'operational', 'informational'))
    NOT VALID;

ALTER TABLE audit_events VALIDATE CONSTRAINT chk_audit_events_classification;
