-- ENG-4 — engine applied-bundle-hash heartbeat.
--
-- The agentum-engine (agentum-pdp R22/PDP sidecar) periodically heartbeats the
-- content_hash of the EnforcementBundle it has ACTUALLY APPLIED back to central.
-- Central compares that against the desired hash for the agent's tenant to
-- render a sync state (in_sync / pending / stale / drifted) in the console
-- (ENG-5 panel).
--
-- There is NO dedicated `agent_status` table in this schema — per-agent runtime
-- status lives on the `agents` row (see `last_seen_at`, `last_seen_ip`,
-- `traffic_mode`, `runtime_context`). These heartbeat columns follow that same
-- precedent (mirrors the nullable-TEXT ALTER of `213_agents_runtime_context.sql`).
--
-- Additive + nullable only: no backfill, every legacy `agents` row keeps NULL.
-- Timestamps are TEXT (rfc3339) to stay portable across the sqlx::Any backends
-- (Postgres / SQLite) the runtime uses; the enrol/refresh handlers already bind
-- rfc3339 strings via CAST($n AS TIMESTAMPTZ). Forward-only; no down.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS applied_bundle_hash TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS applied_at TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS engine_protocol_version INTEGER;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS heartbeat_at TEXT;
