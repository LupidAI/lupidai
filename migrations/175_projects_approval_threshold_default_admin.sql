-- POLR-4 (owner decision D1): change the SAFE DEFAULT for
-- projects.approval_threshold_role from 'Owner' to 'Admin'.
--
-- Rationale: the previous 'Owner' default meant a single Owner was both
-- proposer and approver of any change on a project that never configured a
-- threshold. D1 sets the safe default to 'Admin' so an Admin-or-above
-- approver is required on an unconfigured project. Cedar/Identity edits
-- ALWAYS queue for a second approver regardless of this value (enforced in
-- agentum-revisions::orchestrator::fast_path_eligible); an Owner emergency
-- override is the explicit break-glass path, which still records a signed,
-- loud decision row.
--
-- Forward-only. This only changes the DEFAULT applied to NEW rows; existing
-- projects keep whatever value they already hold (ALTER COLUMN SET DEFAULT
-- does not rewrite existing rows). Migration 161 is NOT edited.

ALTER TABLE projects
    ALTER COLUMN approval_threshold_role SET DEFAULT 'Admin';
