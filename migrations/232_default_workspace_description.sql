-- UI fix wave U1 (N-1) — plain-language default workspace description.
--
-- 115 seeded every tenant's default workspace with a description that
-- carried an internal ticket id. Replace exactly that seeded text; a
-- description an operator has since edited is left alone.
--
-- Forward-only; no down.
UPDATE workspaces
   SET description = 'Default workspace for this organization.'
 WHERE description = 'Auto-provisioned Default Workspace (WS-04 backfill).';
