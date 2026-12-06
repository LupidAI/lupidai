-- S1-01 — tenant_schemas: persisted, versioned tenant identity schemas
-- (Spec 1 / IDENTITY_SCHEMA_PRIMITIVE.md §Data model — Postgres).
--
-- Each tenant publishes a typed identity-schema definition (the
-- declarative dimension model). Rows are append-only — a new version
-- inserts a new row, `promote()` flips it live and retires older
-- rows. The partial unique index enforces "at most one live schema per
-- tenant" without a stored procedure.
--
-- `manifest_revision_id` is deliberately NULLABLE in S1 (divergence from
-- IDENTITY_SCHEMA_PRIMITIVE.md:279 which declares NOT NULL). Spec 2 will
-- land the `agent_revisions` table, backfill, and tighten in a follow-up
-- migration that adds the FK + NOT NULL constraints together. Until then
-- callers MUST leave this column NULL.
CREATE TABLE tenant_schemas (
  tenant_id            UUID NOT NULL,
  version              INTEGER NOT NULL,
  definition           JSONB NOT NULL,
  scoping_dimension    TEXT,
  manifest_revision_id UUID,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  applied_at           TIMESTAMPTZ,
  retired_at           TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, version)
);

CREATE INDEX tenant_schemas_live_idx
  ON tenant_schemas (tenant_id)
  WHERE retired_at IS NULL AND applied_at IS NOT NULL;
