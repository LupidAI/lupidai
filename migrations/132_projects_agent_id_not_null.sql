-- migrations/132_projects_agent_id_not_null.sql
-- WS-V2-01: enforce projects.agent_id NOT NULL after WS-V2-02 makes create atomic.
-- Orphan projects (agent_id IS NULL) are test artifacts from the two-step create→onboard flow.

BEGIN;

-- Step 1: hard-delete ALL orphan projects (agent_id IS NULL), soft-deleted or not.
-- Orphans are test artifacts from the removed two-step create→onboard flow; they
-- never had an agent attached, so there is nothing of forensic value to preserve
-- for the WS-18 30-day sweeper.
--
-- Why hard-delete and NOT the sentinel-UUID approach a prior draft proposed:
-- the unique index `uq_projects_agent` (migrations/108_projects.sql:21) is
-- `... ON projects (agent_id) WHERE agent_id IS NOT NULL` — it has NO
-- `deleted_at IS NULL` predicate. Setting two or more soft-deleted orphans to
-- the same sentinel UUID would put them all inside that partial index and the
-- second row would raise a unique-constraint violation, aborting the migration.
-- Hard-deleting every orphan sidesteps the index entirely and yields the clean
-- invariant "no orphan project ever exists." (Verified against live schema in
-- the WS-V2-01 /plan research pass, 2026-05-28.)
DO $$
DECLARE
    orphan_count integer;
BEGIN
    SELECT count(*) INTO orphan_count FROM projects WHERE agent_id IS NULL;
    RAISE NOTICE 'WS-V2-01: hard-deleting % orphan projects (agent_id IS NULL)', orphan_count;
END $$;

DELETE FROM projects
WHERE agent_id IS NULL;

-- Step 2: add the NOT NULL constraint.
ALTER TABLE projects
    ALTER COLUMN agent_id SET NOT NULL;

-- Step 3: extend the comment for future readers.
COMMENT ON COLUMN projects.agent_id IS
    'Required reference to agents.agent_id. Enforced NOT NULL by mig 132 (WS-V2-01). '
    'Atomic project+agent create lands in WS-V2-02; the two-step create→onboard flow is removed.';

COMMIT;
