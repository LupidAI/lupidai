-- Migration 022: Additional tenant-scoped composite indexes + per-tenant shadow_agents UNIQUE
--
-- Goal 1: Replace the global UNIQUE(source_ip, endpoint) on shadow_agents with a
--         per-tenant constraint so two tenants probing the same IP:endpoint get
--         separate rows rather than merging into the same record.
--
-- Goal 2: Add covering composite indexes for the common hot-path query patterns
--         that filter on tenant_id first and a secondary column second.  These
--         complement the indexes added in migrations 019 and 020 for more specific
--         multi-column patterns seen in the API handlers.

-- ── 1. shadow_agents: per-tenant UNIQUE ──────────────────────────────────────
-- Drop the old cross-tenant unique index (added in migration 016).
-- The new index adds tenant_id as the leading column so each tenant maintains
-- its own shadow record per (source_ip, endpoint) pair.
DROP INDEX IF EXISTS idx_shadow_source_endpoint;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shadow_tenant_source_endpoint
    ON shadow_agents (tenant_id, source_ip, endpoint);

-- ── 2. audit_events: additional covering indexes ──────────────────────────────
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_agent_ts
    ON audit_events (tenant_id, agent_id, ts DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_type_ts
    ON audit_events (tenant_id, event_type, ts DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_outcome_ts
    ON audit_events (tenant_id, outcome, ts DESC);

-- ── 3. alerts: additional covering indexes ────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_alerts_tenant_acked_ts
    ON alerts (tenant_id, acked, ts DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_agent_ts
    ON alerts (tenant_id, agent_id, ts DESC);

-- ── 4. agents: creation-time ordering within a tenant ────────────────────────
CREATE INDEX IF NOT EXISTS idx_agents_tenant_created
    ON agents (tenant_id, created_at DESC);

-- ── 5. approval_requests: status / timeout hot paths ─────────────────────────
CREATE INDEX IF NOT EXISTS idx_approval_requests_tenant_status_timeout
    ON approval_requests (tenant_id, status, timeout_at);

CREATE INDEX IF NOT EXISTS idx_approval_requests_tenant_agent_status
    ON approval_requests (tenant_id, agent_id, status);

-- ── 6. sessions: active session listing ──────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_sessions_tenant_status_started
    ON sessions (tenant_id, status, started_at DESC);

-- ── 7. mcp_sessions: status + URL lookups ────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_mcp_sessions_tenant_status_connected
    ON mcp_sessions (tenant_id, status, connected_at DESC);

CREATE INDEX IF NOT EXISTS idx_mcp_sessions_tenant_url
    ON mcp_sessions (tenant_id, mcp_server_url);

-- ── 8. mcp_servers: status lookups ───────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_mcp_servers_tenant_status
    ON mcp_servers (tenant_id, status);

-- ── 9. credential_leases: expiry + per-agent lookups ─────────────────────────
CREATE INDEX IF NOT EXISTS idx_credential_leases_tenant_status_expires
    ON credential_leases (tenant_id, status, expires_at);

CREATE INDEX IF NOT EXISTS idx_credential_leases_tenant_agent_status
    ON credential_leases (tenant_id, agent_id, status);
