-- 152_projects_type_to_kind_unification.sql
--
-- merge/project-mode-choice — reconcile `projects.type` (chore PRE-S2-09,
-- mig 133) with `projects.kind` (feat WS-MC-01, mig 142). The two columns
-- modelled the same concept ("what mode is this project") with different
-- vocabularies and lifetimes:
--
--   `type`  : web-based | endpoint | cluster — placeholder enum reserved
--             at the schema layer; only `web-based` ever had runtime
--             support; `endpoint`/`cluster` were 501-gated at
--             `routes/projects.rs::validate_project_type`.
--   `kind`  : agent | endpoint — first-class mode-choice enum with
--             `kind_locked_at` immutability semantics; drives the wizard,
--             sidebar, audit/sessions table choice, Cedar template, and
--             add-on `allowed_kinds` filter.
--
-- The merge dossier §3 (`.claude/plan/PROJECT_MODE_CHOICE_MERGE_DOSSIER.md`)
-- decided `kind` wins. This migration:
--
-- 1. Backfills any pre-existing rows with `type = 'endpoint'` to
--    `kind = 'endpoint'` (defensive — production rows should all be
--    `type = 'web-based'` since the 501-gate ensured this, but safer to
--    catch the edge case before dropping the column).
-- 2. Drops the `projects_type_idx` index.
-- 3. Drops the `type` column from `projects`.
--
-- Mapping:
--   type = 'web-based' → kind = 'agent'    (already the default for new rows)
--   type = 'endpoint'  → kind = 'endpoint'
--   type = 'cluster'   → kind = 'agent'    (cluster never shipped; treat as default)
--
-- The Rust code that referenced `projects.type` (`ProjectType` enum,
-- `validate_project_type` 501-gate) was already removed when the merge
-- took feat's `models/project.rs` and `routes/projects.rs`. This
-- migration completes the schema-layer cleanup.

-- 1. Defensive backfill (probably a no-op on chore environments due to the
--    501-gate; non-empty only on dev clones that bypassed it).
UPDATE projects
   SET kind = 'endpoint',
       kind_locked_at = COALESCE(kind_locked_at, NOW())
 WHERE type = 'endpoint'
   AND kind = 'agent';

-- 2. Drop the supporting index and the column.
DROP INDEX IF EXISTS projects_type_idx;
ALTER TABLE projects DROP COLUMN IF EXISTS type;
