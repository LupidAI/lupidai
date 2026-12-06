-- Phase 2: indexes to speed up timeline + analytics range scans.
-- Both are non-destructive. ON CONFLICT / IF NOT EXISTS makes them idempotent.

-- Primary: tenant-scoped time-range scan used by /audit/timeline and /analytics/*
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_ts
  ON audit_events (tenant_id, ts DESC);

-- Secondary: per-agent scoped time-range scan used by /audit/timeline?agent_id=
CREATE INDEX IF NOT EXISTS idx_audit_events_agent_ts
  ON audit_events (agent_id, ts DESC);
