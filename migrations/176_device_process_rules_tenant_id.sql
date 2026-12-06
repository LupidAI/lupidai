-- PDPC-B1 — Tenant-scope `device_process_rules` so the endpoint-plane
-- policy-distribution path (`publish_process_rules` /
-- `load_all_process_rules`) can partition rule sets per tenant. Before
-- this, `load_all_process_rules` did an unfiltered `SELECT ... FROM
-- device_process_rules`, so a publish from any tenant shipped every
-- tenant's process-exec rules into one global signed bundle (GR-01
-- cross-tenant read).
--
-- Forward-only, additive. Existing rows default to the system tenant
-- (`SYSTEM_TENANT_ID_STR`, the same coercion target the YAML/HMAC
-- operator path uses) so the pre-migration single-tenant deployments
-- keep loading their rules under the system tenant.
--
-- Postgres syntax only — `device_process_rules` lives in Postgres, not
-- ClickHouse.
ALTER TABLE device_process_rules
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL
    DEFAULT '00000000-0000-0000-0000-000000000001';

CREATE INDEX IF NOT EXISTS idx_device_process_rules_tenant
    ON device_process_rules (tenant_id);
