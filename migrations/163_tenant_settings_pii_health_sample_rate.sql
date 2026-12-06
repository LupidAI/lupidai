-- Y07 — server-side redaction-health sampler.
--
-- Adds a per-tenant override for the diagnostic 1% sampler that re-scans
-- incoming audit events with the canonical Y01 PII patterns and records
-- findings to `pii_health_findings` (ClickHouse) when the SDK-side
-- pipeline missed something.
--
-- Resolution at `/audit/ingest`:
--   * row absent OR column NULL  -> use app default (0.01 = 1%).
--   * 0.0                        -> disabled.
--   * 0.0 < x <= 1.0             -> sample at rate x (staging may bump to 0.1).
--
-- DOUBLE PRECISION (Postgres `float8`) is decodable through `sqlx::AnyPool`
-- — the same gotcha that prompted the `audit_pg_pool` sidecar for BOOL
-- does NOT apply here, so reads can route through `state.audit_pg_pool`
-- without ceremony (Y07 spec § Risk, Q4 cross-reference).

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS pii_health_sample_rate DOUBLE PRECISION NULL;

COMMENT ON COLUMN tenant_settings.pii_health_sample_rate IS
    'Y07: per-tenant override for the redaction-health sampler. NULL = app default (0.01). Range [0.0, 1.0]. 0.0 disables; values >0.01 raise the diagnostic load.';
