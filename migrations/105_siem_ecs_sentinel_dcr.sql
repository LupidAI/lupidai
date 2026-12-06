-- R30 — SIEM client-onboarding gaps:
--   * `json_shape` selects 'v1' (default) or 'ecs' for the StructuredJSON
--     backend so the same transport can target Elastic SIEM with ECS
--     dotted field names without the customer hand-rolling field maps.
--   * `sentinel_*` columns drive direct Sentinel ingestion via Logs
--     Ingestion API + Data Collection Rule (DCR). The AAD
--     client_credentials secret is AES-GCM-encrypted with AAD
--     `siem:{tenant_id}:sentinel_aad_client_secret`.
--
-- All columns are nullable and additive — pre-R30 rows continue to
-- dispatch on their existing backend with no behavior change.

ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS json_shape TEXT;
ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS sentinel_dce_host TEXT;
ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS sentinel_dcr_immutable_id TEXT;
ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS sentinel_stream_name TEXT;
ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS sentinel_aad_tenant_id TEXT;
ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS sentinel_aad_client_id TEXT;
ALTER TABLE siem_config ADD COLUMN IF NOT EXISTS sentinel_aad_client_secret_encrypted TEXT;
