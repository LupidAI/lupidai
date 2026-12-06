-- Phase 5 — per-agent interception health surface.
--
-- Closes the silent-misconfig gap operators hit when an agent is
-- registered but no traffic ever reaches Agentum (HTTPS_PROXY missing
-- in the webapp container, eBPF redirect not loaded, MCP not pointed
-- at the gateway, …). Without this column-set the UI has nothing to
-- distinguish "agent is healthy and quiet" from "agent has never
-- successfully traversed the proxy".
--
-- Distinct from the existing `last_active TEXT NULL` column. That field
-- is touched by the lifecycle code-path on heartbeat / API actions and
-- does NOT prove the gateway is intercepting traffic from this agent
-- (it can be updated by a launcher heartbeat that rides a different
-- path). `last_seen_at` is updated EXCLUSIVELY by the gateway hot path
-- after a successful Allow decision, making it a true "did interception
-- work?" signal.
--
-- All columns are additive and have NOT NULL DEFAULTs (or are NULL-
-- allowed in `last_seen_at`'s case) so existing rows do not regress —
-- they simply surface as `never_seen` until traffic arrives.

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS last_seen_at TEXT NULL;

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS traffic_mode TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS last_seen_ip TEXT NOT NULL DEFAULT '';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS request_count_24h INTEGER NOT NULL DEFAULT 0;

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS request_count_total INTEGER NOT NULL DEFAULT 0;

-- Used by the interception-health endpoint and any future dashboards
-- that want to slice "agents we have never seen" without a sequential
-- scan. Cheap on small tables, indispensable once the agents table
-- crosses 10k rows.
CREATE INDEX IF NOT EXISTS idx_agents_last_seen_at ON agents(last_seen_at);
