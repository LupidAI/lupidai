-- Migration 081: Extend audit_anomaly_state for Sprint-2.9 rules and document
-- the now-real vacuum.
--
-- Background
-- ----------
-- Migration 067 introduced `audit_anomaly_state` to persist the AnomalyEngine's
-- in-memory sliding-window state. Its docstring listed six rule_id values and
-- mentioned that `vacuum_old_state()` was a stub. As of Sprint 2.9 the engine
-- now persists three additional rule kinds and the vacuum is fully wired:
--
-- New rule_id values written by `AnomalyEngine::save_state()`:
--   * 'rapid_credential_rotation' — EventWindow keyed by (tenant_id, principal)
--                                   tracking TenantAuditKeysRotated /
--                                   ApiKeyRotated / ApiKeyRevoked events
--                                   (ATT&CK T1098). 10-minute window.
--   * 'account_enumeration'        — ResourceWindow keyed by (tenant_id,
--                                   principal) tracking distinct resource_id
--                                   touches (ATT&CK T1087). 2-minute window.
--   * 'impossible_travel'          — JSON {"country": "...", "ts": "..."}
--                                   capturing the last authenticated country
--                                   per (tenant_id, principal) so cross-country
--                                   auth gaps under 1 h can fire.
--
-- Updated rule_id semantics:
--   * 'new_geo' is now keyed by (tenant_id, principal) instead of tenant alone
--     so one user's first visit to a country no longer masks every other
--     user's "new geo" event. The schema accommodates this without change —
--     restore_state() simply uses the existing `principal` column where the
--     pre-Sprint-2.9 rows had stored the empty string.
--
-- Vacuum
-- ------
-- `AnomalyEngine::vacuum_old_state()` is no longer a stub. It runs every 24 h
-- inside the engine task and issues:
--   DELETE FROM audit_anomaly_state WHERE updated_at < now() - INTERVAL '60 days'
-- The `idx_audit_anomaly_state_updated` index added by migration 067 already
-- supports this query — no new index is required. This migration is therefore
-- documentation-only.
--
-- No DDL changes are required. The statement below is a no-op `COMMENT ON`
-- update so the migration leaves a record in pg_description.

COMMENT ON TABLE audit_anomaly_state IS
    'Persisted sliding-window state for AnomalyEngine. rule_id values: '
    '''auth_spike'', ''bulk_access'', ''audit_dump'', ''policy_change_storm'', '
    '''privilege_escalation'', ''new_geo'', ''rapid_credential_rotation'', '
    '''account_enumeration'', ''impossible_travel'', ''dedup:<rule_name>''. '
    'Vacuumed by AnomalyEngine::vacuum_old_state() at 60-day retention. '
    'See migrations 067 and 081.';
