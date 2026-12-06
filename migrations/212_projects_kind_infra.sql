-- migrations/212_projects_kind_infra.sql
-- W3-S1: add a third `projects.kind` value 'infra' (Wave 3 infra/K8s agent
-- class). Behaviourally inert in this slice — the Infra kind behaves EXACTLY
-- like 'agent' everywhere; enrol remains closed (W3-S3 opens it). This only
-- widens the CHECK constraint so an infra project is storable.
--
-- The `kind` column + its inline CHECK were added by
-- `migrations/142_projects_kind.sql:20-21` (`ADD COLUMN ... CHECK (kind IN
-- ('agent', 'endpoint'))`). Postgres auto-names an inline column CHECK
-- `<table>_<column>_check`, i.e. `projects_kind_check`. We DROP that
-- constraint (IF EXISTS, so a partially-applied state cannot wedge) and
-- re-add it widened to include 'infra'. No data migration, no table reshape.

BEGIN;

ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_kind_check;

ALTER TABLE projects
    ADD CONSTRAINT projects_kind_check
        CHECK (kind IN ('agent', 'endpoint', 'infra'));

COMMENT ON COLUMN projects.kind IS
    'Project mode-choice. One of ''agent'' (SDK-plane), ''endpoint'' '
    '(endpoint-plane bound to a `devices` row at enrol), or ''infra'' '
    '(Wave-3 infra/K8s agent class; behaviourally inert = agent until '
    'later slices). Default ''agent''. Immutable post-onboarding (see '
    '`kind_locked_at`). Added by WS-MC-01; ''infra'' added by W3-S1.';

COMMIT;
