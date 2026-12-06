-- OPEN-17: Tighten agent_schemas.manifest_revision_id with a FK into
-- agent_revisions. The column was added by migration 134 (PRE-S2-08) as
-- nullable "until agent_revisions ships"; agent_revisions landed in migration
-- 137. This migration adds the FK constraint only. NOT NULL tightening is
-- deferred: every existing row is NULL (the stamping wiring shipped with this
-- ticket), so a NOT NULL constraint would break `make migrate` on any
-- environment with existing data. New live rows are stamped by the
-- apply_revision handler going forward; legacy NULLs can be patched by the
-- operator-runnable backfill query documented in the COMMENT below.
--
-- ON DELETE SET NULL: a revision delete must not cascade-delete the live
-- schema row; the forensic link simply drops to NULL.

ALTER TABLE agent_schemas
    ADD CONSTRAINT fk_agent_schemas_revision
    FOREIGN KEY (manifest_revision_id)
    REFERENCES agent_revisions(revision_id)
    ON DELETE SET NULL;

COMMENT ON COLUMN agent_schemas.manifest_revision_id IS
    'FK into agent_revisions. Stamped by the apply_revision handler after a '
    'revision goes live (OPEN-17). NULL for schema rows installed before '
    'OPEN-17 shipped or installed via direct POST without a revision_id. '
    'Operator-runnable backfill for legacy NULLs: '
    'UPDATE agent_schemas s SET manifest_revision_id = r.revision_id '
    'FROM agent_revisions r '
    'WHERE r.tenant_id = s.tenant_id AND r.agent_id = s.agent_id '
    'AND r.is_live = TRUE AND s.manifest_revision_id IS NULL '
    'AND s.retired_at IS NULL AND s.applied_at IS NOT NULL;';
