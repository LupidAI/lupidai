-- V.2c — Per-device process-exec rule set, shipped to Shield endpoints via
-- the policy-distribution manifest. Mirrors `device_tool_policies` (per-
-- device, server-authored, endpoint reads via heartbeat-triggered re-sync)
-- but carries the V.2b `ProcessRule` vocabulary (exe glob + argv regex +
-- warn/block/block_and_alert mode + optional alert label).
--
-- The endpoint reads these rules through the signed policy manifest; the
-- YAML-file fallback at `$AGENTUM_PROCESS_RULES_FILE` stays as a
-- dev / air-gapped backstop (see docs/sprints/V.2c.md for precedence).
--
-- `mode` is a plain text column rather than a CHECK-constrained enum so a
-- future `warn_and_alert` or `observe_only` tier can land without a schema
-- migration. The endpoint's `ProcessRuleLoader::ModeSpec` deserializer
-- falls back to `warn` for unknown values with a log-warn (same
-- fail-soft discipline as the YAML loader).
CREATE TABLE IF NOT EXISTS device_process_rules (
    rule_id       TEXT PRIMARY KEY,
    device_id     TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    exe_pattern   TEXT NOT NULL,
    argv_pattern  TEXT,
    mode          TEXT NOT NULL DEFAULT 'warn',
    alert_label   TEXT,
    created_at    TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at    TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
);

CREATE INDEX IF NOT EXISTS idx_device_process_rules_device
    ON device_process_rules (device_id);
