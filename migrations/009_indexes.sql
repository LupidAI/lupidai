-- Migration 009: Add missing performance indexes
-- These indexes cover the most frequently queried columns identified in audit.

-- Agents table: queried by name and status
CREATE INDEX IF NOT EXISTS idx_agents_name ON agents(name);
CREATE INDEX IF NOT EXISTS idx_agents_status ON agents(status);
CREATE INDEX IF NOT EXISTS idx_agents_team ON agents(owner_team);
CREATE INDEX IF NOT EXISTS idx_agents_created_at ON agents(created_at);

-- Sessions table: queried by agent_id + status (already has one via FK but adding explicit)
CREATE INDEX IF NOT EXISTS idx_sessions_agent_status ON sessions(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at DESC);

-- Audit events: queried by agent_id + ts, event_type + ts, outcome + ts
CREATE INDEX IF NOT EXISTS idx_audit_agent_ts ON audit_events(agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_type_ts ON audit_events(event_type, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_outcome_ts ON audit_events(outcome, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);

-- Shadow agents: queried by source_ip + endpoint, and by promoted
CREATE INDEX IF NOT EXISTS idx_shadow_source_endpoint ON shadow_agents(source_ip, endpoint);
CREATE INDEX IF NOT EXISTS idx_shadow_promoted_seen ON shadow_agents(promoted, last_seen DESC);

-- Alerts: queried by agent_id, severity, acked status
CREATE INDEX IF NOT EXISTS idx_alerts_agent_id ON alerts(agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity_ts ON alerts(severity, ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_acked_ts ON alerts(acked, ts DESC);

-- Approval requests: queried by status
CREATE INDEX IF NOT EXISTS idx_approval_status ON approval_requests(status);
CREATE INDEX IF NOT EXISTS idx_approval_agent ON approval_requests(agent_id);
