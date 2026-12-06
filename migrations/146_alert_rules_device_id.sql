-- migrations/138_alert_rules_device_id.sql
-- EV-01: operator-authored rules can now target a single endpoint device.
--
-- Pre-state: `alert_rules` (120 + 121 + 133) scopes rules to tenant /
-- workspace / project. Endpoint-plane operators also need a per-device
-- toggle for narrow rules ("alert me if THIS device blocks a tool call").

ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS device_id UUID NULL;

-- Partial index: most rules will not target a specific device, so a full
-- index on a mostly-null column wastes pages. The partial form matches
-- the precedent set by mig 133 for `workspace_id` / `project_id`.
CREATE INDEX IF NOT EXISTS ix_alert_rules_device
    ON alert_rules (device_id)
 WHERE device_id IS NOT NULL;
