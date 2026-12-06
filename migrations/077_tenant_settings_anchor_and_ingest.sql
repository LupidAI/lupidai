-- Add three columns that runtime code (agentum-audit + agentum-api) expects on
-- `tenant_settings` but that no prior numbered migration created.
--
-- Symptoms this fixes:
--   * `agentum_audit::integrity` logs a WARN every integrity batch:
--       failed to anchor integrity batch
--       error=tenant_settings query: column "external_anchor_backend" does not exist
--     (external_anchor_backend — queried by anchor_batch_async in integrity.rs)
--   * Tenant-specific audit ingest rate limit falls back to the global default
--     because `SELECT audit_ingest_rate_per_sec FROM tenant_settings` errors.
--   * `audit_ingest_require_freshness` is always effectively false because
--     the COALESCE query fails (caller treats error as "no column → default").
--
-- Columns are all nullable with sensible defaults so existing rows need no
-- backfill.

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS external_anchor_backend TEXT NULL,
    ADD COLUMN IF NOT EXISTS audit_ingest_rate_per_sec BIGINT NULL,
    ADD COLUMN IF NOT EXISTS audit_ingest_require_freshness BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN tenant_settings.external_anchor_backend IS
    'Optional external audit-anchor backend (''rekor'' | ''s3'' | NULL=disabled). Read by agentum_audit::integrity::anchor_batch_async.';
COMMENT ON COLUMN tenant_settings.audit_ingest_rate_per_sec IS
    'Per-tenant override for audit-ingest rate limit (events/sec). NULL = use global default.';
COMMENT ON COLUMN tenant_settings.audit_ingest_require_freshness IS
    'When true, rejects audit ingest requests with stale timestamps (replay protection beyond nonce check).';
