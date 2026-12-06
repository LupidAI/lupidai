-- Migration 038: API key scoping — agent binding, expiration, IP allowlist,
-- and feature restrictions for Sprint 1.2 SDK key lifecycle.

ALTER TABLE api_keys ADD COLUMN agent_scope    TEXT;
ALTER TABLE api_keys ADD COLUMN expires_at     TIMESTAMPTZ;
ALTER TABLE api_keys ADD COLUMN ip_allow_cidrs TEXT;
ALTER TABLE api_keys ADD COLUMN scope_features TEXT;

-- Fast lookup for keys bound to a specific agent within a tenant.
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant_agent_scope
    ON api_keys (tenant_id, agent_scope) WHERE agent_scope IS NOT NULL;

-- Efficient expiration checks (middleware scans only keys that can expire).
CREATE INDEX IF NOT EXISTS idx_api_keys_expires_at
    ON api_keys (expires_at) WHERE expires_at IS NOT NULL;
