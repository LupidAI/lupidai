-- S1-08: idempotency for POST /api/v1/tenants/:tid/schema.
--
-- Identical re-installs return 200 with the existing row instead of
-- creating a new version. The dedupe key is a sha256 over the
-- canonicalised JSON of `definition` (sorted-key form is enforced by
-- the handler via `serde_json::to_value(&TenantSchema)`).
--
-- We compute the hash inside Postgres as a STORED generated column so
-- the dedupe is correct even on direct SQL inserts and the index is
-- deterministic across PG versions.
--
-- pgcrypto note: migration 087_alerts_lifecycle.sql installs pgcrypto
-- inside a DO/EXCEPTION block that silently no-ops on non-superuser
-- deployments. We re-issue CREATE EXTENSION here so this migration
-- fails loudly at `make migrate` time on a deployment where pgcrypto
-- is unavailable, rather than silently breaking the schema-install
-- endpoint at runtime. The IF NOT EXISTS guard makes it a no-op on
-- environments where 087 succeeded.
--
-- Tradeoff: every insert pays the sha256 cost once. Installs are
-- rare, so the cost is negligible.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

ALTER TABLE tenant_schemas
  ADD COLUMN IF NOT EXISTS definition_hash bytea
    GENERATED ALWAYS AS (digest(definition::text, 'sha256')) STORED;

CREATE UNIQUE INDEX IF NOT EXISTS tenant_schemas_dedupe_idx
  ON tenant_schemas (tenant_id, definition_hash);
