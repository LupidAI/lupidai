-- Z20 — cedar_policies.source column for Cedar manifest-derived vs operator-authored coexistence.
--
-- Per WEB_AGENT_GOVERNANCE_PLAN.md D3: Cedar policy rows have two coexisting
-- sources of truth, never overlapping:
--
--   * `manifest_derived` — auto-generated from manifest.capability_tree +
--     manifest.policy.rails block. Written only by manifest revision apply
--     steps (Z25-Z30 backend). Never touched by the Policies-page editor.
--
--   * `operator_authored` — hand-authored Cedar text from the Policies page
--     editor. Written only by Policies-page revision apply steps (Z26).
--     Never touched by manifest revisions.
--
-- The PDP loads ALL rows regardless of source. Cedar's forbid-over-permit
-- semantics handles cross-section conflicts: an operator hand-authored
-- `forbid` overrides an auto-generated `permit` on the same tool, so capability
-- changes never silently erase operator hand-edits.
--
-- Backfill: every existing row defaults to `operator_authored` (matches "every
-- row written via the Policies page today"). Manifest-derived rows will only
-- start appearing after Z25-Z31 ship the revision-routing — at which point the
-- manifest apply step inserts new rows with `source='manifest_derived'`.

ALTER TABLE cedar_policies
    ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'operator_authored'
    CHECK (source IN ('manifest_derived', 'operator_authored'));

-- Composite index supports the apply-step's "delete-and-reinsert only my source"
-- pattern: WHERE tenant_id = $1 AND source = $2.
CREATE INDEX IF NOT EXISTS cedar_policies_tenant_source_idx
    ON cedar_policies(tenant_id, source);
