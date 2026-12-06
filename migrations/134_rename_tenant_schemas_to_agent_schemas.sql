-- PRE-S2-08 — per-agent identity schema.
-- The data source IS per-agent (the SDK + PDP in the customer's codebase
-- emits dimensions specific to the agent's use case). This migration moves
-- `tenant_schemas` to `agent_schemas` with PK (tenant_id, agent_id, version)
-- and splits `scope_index` per-agent likewise.
--
-- See `.claude/plan/issues/PRE-S2-08-per-agent-identity-schema.md`.

BEGIN;

-- 1. Add agent_id column to tenant_schemas.
ALTER TABLE tenant_schemas ADD COLUMN agent_id UUID;

-- 2. Backfill: pick the tenant's earliest-created agent. At MVP-1 (the initial single-tenant design partner
--    single-tenant) this is unambiguous.
--
--    Type-cast note: `agents.tenant_id` is TEXT (migration 020), while
--    `tenant_schemas.tenant_id` is UUID (migration 100). Postgres has no
--    implicit conversion between text and uuid in a WHERE clause, so we
--    cast the text side to uuid. The text values are valid UUIDs (the
--    legacy default and any real tenant id), so the cast is safe.
UPDATE tenant_schemas ts
SET agent_id = (
    SELECT a.agent_id::uuid FROM agents a
    WHERE a.tenant_id::uuid = ts.tenant_id
    ORDER BY a.created_at ASC
    LIMIT 1
)
WHERE agent_id IS NULL;

-- 3. Tenants with no agents yet: delete the schema row (empty schema is fine).
DELETE FROM tenant_schemas WHERE agent_id IS NULL;

-- 4. Tighten the new column.
ALTER TABLE tenant_schemas ALTER COLUMN agent_id SET NOT NULL;

-- 5. Drop old PK + live-uniqueness index.
ALTER TABLE tenant_schemas DROP CONSTRAINT tenant_schemas_pkey;
DROP INDEX IF EXISTS tenant_schemas_live_idx;

-- 6. Rename the table.
ALTER TABLE tenant_schemas RENAME TO agent_schemas;

-- 7. New PK + live-uniqueness index.
ALTER TABLE agent_schemas
    ADD CONSTRAINT agent_schemas_pkey PRIMARY KEY (tenant_id, agent_id, version);

CREATE UNIQUE INDEX agent_schemas_live_idx
    ON agent_schemas (tenant_id, agent_id)
    WHERE retired_at IS NULL AND applied_at IS NOT NULL;

-- 7b. Migration 102 created `tenant_schemas_dedupe_idx` on
--     (tenant_id, definition_hash) for idempotent re-install. The RENAME
--     TABLE in step 6 carries that index over (now named the same on
--     `agent_schemas`); drop it and rebuild keyed on agent_id so two
--     agents in the same tenant can install identical definitions.
DROP INDEX IF EXISTS tenant_schemas_dedupe_idx;
CREATE UNIQUE INDEX IF NOT EXISTS agent_schemas_dedupe_idx
    ON agent_schemas (tenant_id, agent_id, definition_hash);

-- 8. scope_index per-agent split.
ALTER TABLE scope_index ADD COLUMN agent_id UUID;

-- Same text-vs-uuid cast as the tenant_schemas backfill above.
UPDATE scope_index si
SET agent_id = (
    SELECT a.agent_id::uuid FROM agents a
    WHERE a.tenant_id::uuid = si.tenant_id
    ORDER BY a.created_at ASC
    LIMIT 1
);

DELETE FROM scope_index WHERE agent_id IS NULL;
ALTER TABLE scope_index ALTER COLUMN agent_id SET NOT NULL;
ALTER TABLE scope_index DROP CONSTRAINT scope_index_pkey;
ALTER TABLE scope_index
    ADD CONSTRAINT scope_index_pkey PRIMARY KEY (tenant_id, agent_id, scope_dimension, scope_value);

-- 9. FK tightening deferred until S2-LAYER-A ships agent_revisions.
COMMENT ON COLUMN agent_schemas.manifest_revision_id IS
    'PRE-S2-08: stays nullable until S2-LAYER-A ships agent_revisions. Follow-up migration will SET NOT NULL + FK once available.';

COMMIT;
