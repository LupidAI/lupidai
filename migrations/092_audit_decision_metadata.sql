-- Migration 092: Cedar decision-trace metadata on audit_events.
--
-- Adds three columns required by the cedar-observability plan, Phase 1
-- (tickets R10, R11, R12). All forward-only, all default-defaulted so
-- pre-migration rows continue to read as the empty value rather than
-- causing NOT NULL constraint violations during the rolling deploy
-- window.
--
-- Background -- what each column does
--
--   policy_hash      (R10)  SHA-256 content hash of the Cedar PolicySet
--                          that produced this decision. Lower-case hex,
--                          64 chars. Empty string for non-decision events
--                          (AgentRegistered, SessionStart, etc.). Lets an
--                          auditor correlate any decision row back to a
--                          specific policy version even after subsequent
--                          edits.
--
--   advice           (R11)  Comma-joined values of the @advice("...")
--                          annotations on every policy that contributed
--                          to this decision. Empty for non-decision
--                          events. Mirrors AuthzDecision.advice so HITL
--                          escalations can be correlated with the
--                          original Cedar deny that triggered them.
--
--   decision_source  (R12)  Where in the request-path stack this decision
--                          was produced -- one of central_evaluated,
--                          central_cache_hit, local_pdp_evaluated,
--                          local_pdp_cache_hit. Empty for non-decision
--                          events. Drives the cache-effectiveness panels
--                          in the Phase 3 Grafana dashboard and (once L01
--                          lands) lets ops verify local-PDP failover.
--
-- Performance
-- All three columns are TEXT with DEFAULT '' so the ALTER does not rewrite
-- existing rows in Postgres >= 11 -- it's a metadata-only operation that
-- completes in milliseconds regardless of table size.
--
-- Coordination
-- The matching ClickHouse ALTER lives in
-- crates/agentum-audit/clickhouse_schema.sql; both must be applied
-- before deploying the new agentum-audit code. Old API replicas writing
-- without these columns continue to work -- the columns default to empty
-- strings -- so a rolling upgrade is safe.

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS policy_hash     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS advice          TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS decision_source TEXT NOT NULL DEFAULT '';

-- Targeted partial index on policy_hash so dashboards can quickly find
-- "all decisions made under policy version X" without a full scan.
-- WHERE policy_hash != '' keeps the index small (skips non-decision rows).
CREATE INDEX IF NOT EXISTS idx_audit_policy_hash
    ON audit_events (policy_hash, ts DESC)
    WHERE policy_hash != '';

-- Index on (decision_source, ts) so the cache-effectiveness Grafana panel
-- can compute per-source rates without a sequential scan.
CREATE INDEX IF NOT EXISTS idx_audit_decision_source
    ON audit_events (decision_source, ts DESC)
    WHERE decision_source != '';
