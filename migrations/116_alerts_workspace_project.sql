-- WS-13 — Alerts + HITL retrofit (post-merge audit v2: alerts tables already
-- shipped at HEAD via WS-00 renumber; approval_requests shipped at 007).
-- Adds workspace_id + project_id nullable columns. Existing tenant-wide rows
-- carry NULL in both columns and continue to function as today.
-- Rules/requests created via the new wizards (WS-23, WS-24) populate
-- project_id explicitly.

ALTER TABLE alert_rules         ADD COLUMN IF NOT EXISTS workspace_id UUID;
ALTER TABLE alert_rules         ADD COLUMN IF NOT EXISTS project_id   UUID;
ALTER TABLE alert_rule_state    ADD COLUMN IF NOT EXISTS workspace_id UUID;
ALTER TABLE alert_rule_state    ADD COLUMN IF NOT EXISTS project_id   UUID;

-- HITL retrofit (architecture diagram labels HITL_Q as RETROFIT; WS-24
-- HITL re-home depends on server-side project_id filtering on
-- list_pending. Adding here in the same coordinated migration avoids a
-- separate WS-13b ticket and unblocks WS-24 in the same PR window.)
ALTER TABLE approval_requests   ADD COLUMN IF NOT EXISTS workspace_id UUID;
ALTER TABLE approval_requests   ADD COLUMN IF NOT EXISTS project_id   UUID;

CREATE INDEX IF NOT EXISTS idx_alert_rules_project
    ON alert_rules (project_id) WHERE project_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_rules_workspace
    ON alert_rules (workspace_id) WHERE workspace_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_rule_state_project
    ON alert_rule_state (project_id) WHERE project_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_approval_requests_project
    ON approval_requests (project_id) WHERE project_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_approval_requests_workspace
    ON approval_requests (workspace_id) WHERE workspace_id IS NOT NULL;
