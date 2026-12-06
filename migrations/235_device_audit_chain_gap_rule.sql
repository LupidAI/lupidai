-- migrations/235_device_audit_chain_gap_rule.sql
-- R17: give every existing tenant the "Endpoint audit chain gap" default alert rule.
--
-- Central now accepts an endpoint audit segment that does not link to the last one it
-- accepted for that device chain, and emits a `device_audit_chain_gap` audit event,
-- instead of rejecting every later segment (which silently halted the device's audit).
-- This rule turns that event into an alert.
--
-- New tenants get the rule from `agentum_lifecycle::system_rules::seed_system_alert_rules`
-- at tenant creation. Tenants that already exist (including the on-prem system tenant,
-- which was never seeded) get it here. The literal values must match that seed entry;
-- `system_rules.rs::migration_235_matches_the_seeded_rule` checks them.
--
-- Idempotent: a tenant that already has the rule_id, or a rule with the same name
-- (unique (tenant_id, name), migration 120), is left alone. Operators can disable the
-- rule but not delete it (is_system = TRUE).
INSERT INTO alert_rules
    (rule_id, tenant_id, name, enabled, match_predicate, window_secs, threshold, action,
     metric, plane, created_at, updated_at, created_by, is_system)
SELECT
    'sys_' || t.tenant_id || '_device_audit_chain_gap',
    t.tenant_id,
    'Endpoint audit chain gap',
    TRUE,
    '{"leaf":{"field":"event_type","op":"eq","value":"device_audit_chain_gap"}}'::jsonb, 3600, 1,
    '{"alert_type":"operational_alert","severity":"critical","title_template":"Audit gap on device {{device_id}}: some of its audit never reached central","dedup_key_template":"{{tenant_id}}:device_audit_chain_gap:{{device_id}}","suppress_system":false}'::jsonb,
    'count',
    'auto',
    now(),
    now(),
    'system',
    TRUE
FROM tenants t
ON CONFLICT DO NOTHING;
