-- R-spec 2026-06-03 Gap C.1: promote rule_id to a first-class column on alerts.
--
-- Today rule_id lives inside alerts.detail (TEXT JSON). Queries pay
-- (detail::jsonb)->>'rule_id' per row (proven slow during R40). We add a
-- column, backfill once from the legacy JSON, and the application keeps
-- dual-writing detail.rule_id for one release for rollback safety.
--
-- Index is PARTIAL on open/investigating because triage queries always
-- filter status; historical firings paginate by last_seen and don't need it.

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_id UUID;

UPDATE alerts
   SET rule_id = ((detail::jsonb)->>'rule_id')::uuid
 WHERE rule_id IS NULL
   AND (detail::jsonb)->>'rule_id' IS NOT NULL
   AND (detail::jsonb)->>'rule_id' ~ '^[0-9a-f-]{36}$';

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_rule_open
    ON alerts (tenant_id, rule_id)
    WHERE status IN ('open', 'investigating');
