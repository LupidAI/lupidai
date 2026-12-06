-- Z21 — projects.approval_threshold_role for the cascade-RBAC self-approve
-- model per WEB_AGENT_GOVERNANCE_PLAN.md D4.
--
-- Semantics:
--
--   * 'Owner' (default, most restrictive) — only Owners can self-approve
--     their own Revision on this project. Operators + Admins must wait for
--     a separate Owner-or-higher approval.
--
--   * 'Admin' (cascade enabled) — Owners + Admins can self-approve. Operators
--     still wait for an Admin-or-higher approval.
--
-- Operators NEVER self-approve, regardless of the threshold value. This is
-- a hard invariant in approval.rs::check_sod (Z22).
--
-- Owner+ can change this setting via the project Settings page (Z23 UI).
-- Changes apply only to NEW revisions; in-flight revisions keep the rules
-- they were created under (approval_decisions rows already exist with the
-- prior threshold semantics).

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS approval_threshold_role TEXT NOT NULL DEFAULT 'Owner'
    CHECK (approval_threshold_role IN ('Owner', 'Admin'));
