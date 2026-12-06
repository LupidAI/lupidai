-- S1-02 — scope_index: searchable directory of known scope-dimension values
-- per tenant (Spec 1 / IDENTITY_SCHEMA_PRIMITIVE.md §Data model — scope_index,
-- lines 290-309).
--
-- Read-side companion to tenant_schemas. Embed UI scope dropdowns ("show me
-- this tenant's known account_id values") read from this table; ClickHouse is
-- never queried on the embed-UI hot path. Rows are maintained asynchronously
-- by `ScopeIndexPopulator` (60s tokio interval) out of the audit ingest path,
-- so per-event Postgres writes never block audit emission
-- (IDENTITY_SCHEMA_PRIMITIVE.md:309).
--
-- S1-02 lands schema + DAO + no-op populator skeleton. The actual
-- ClickHouse-reading body is filled by S1-05.
--
-- The partial index on (tenant_id, scope_dimension, last_seen_at DESC) WHERE
-- archived_at IS NULL backs the keyset-paginated newest-first list used by
-- the embed UI; archived rows fall off the dropdown automatically.
CREATE TABLE scope_index (
  tenant_id        UUID NOT NULL,
  scope_dimension  TEXT NOT NULL,
  scope_value      TEXT NOT NULL,
  first_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  event_count      BIGINT NOT NULL DEFAULT 0,
  metadata         JSONB NOT NULL DEFAULT '{}',
  archived_at      TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, scope_dimension, scope_value)
);

CREATE INDEX scope_index_last_seen_idx
  ON scope_index (tenant_id, scope_dimension, last_seen_at DESC)
  WHERE archived_at IS NULL;
