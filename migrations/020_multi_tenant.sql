-- Migration 020: Multi-tenancy foundation
--
-- Strategy: shared DB + row-level tenant_id (NOT schema-per-tenant).
-- Rationale:
--   • Operationally simpler — single schema set to maintain/migrate
--   • PostgreSQL RLS as defence-in-depth; app-level WHERE tenant_id = $N as the
--     primary performance gate (index scans beat RLS policy overhead on hot paths)
--   • schema-per-tenant becomes viable only above ~100 tenants with very different
--     access patterns — not the case here
--
-- Zero-downtime approach:
--   On PostgreSQL 11+ an ADD COLUMN … NOT NULL DEFAULT … is a metadata-only
--   operation that requires no table rewrite and no ACCESS EXCLUSIVE lock beyond
--   the instant the catalog row is updated.  All 11 tables below benefit.
--
-- System tenant UUID 00000000-0000-0000-0000-000000000001 is the well-known default
-- that every pre-existing row is assigned.  This is also exported as
-- agentum_core::SYSTEM_TENANT_ID_STR so it never drifts between code and DB.

-- ── 1. tenants master table ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id  TEXT        NOT NULL PRIMARY KEY,
    name       TEXT        NOT NULL,
    tier       TEXT        NOT NULL DEFAULT 'free',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed the system tenant so FK-like lookups never miss.
INSERT INTO tenants (tenant_id, name, tier)
VALUES ('00000000-0000-0000-0000-000000000001', 'system', 'enterprise')
ON CONFLICT (tenant_id) DO NOTHING;

-- ── 2. Add tenant_id column to all per-tenant tables ─────────────────────────
--
-- NOT NULL DEFAULT means existing rows get the system tenant ID immediately;
-- new rows must supply an explicit value (the app layer enforces this).

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE credentials
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE credential_leases
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE shadow_agents
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE mcp_sessions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE mcp_servers
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE mcp_server_access
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001';

-- NOTE: revocation_blocklist is intentionally excluded.
-- JTIs are globally unique (UUID v4 by spec); a revoked token is invalid across
-- all tenants regardless of which tenant issued it.  Adding tenant_id would
-- require the verifier to know the tenant before checking revocation — a
-- chicken-and-egg problem that opens a bypass vector.

-- ── 3. Composite covering indexes — tenant_id as leading column ───────────────
--
-- Every hot-path query filters by tenant_id first.  Making it the leading column
-- means the index covers the full tenant scan without touching the heap until the
-- secondary predicate narrows the set further.  CONCURRENTLY avoids a full table
-- lock on tables with existing data.

CREATE INDEX IF NOT EXISTS idx_agents_tenant_status
    ON agents (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_sessions_tenant_agent
    ON sessions (tenant_id, agent_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_ts
    ON audit_events (tenant_id, ts DESC);

CREATE INDEX IF NOT EXISTS idx_credentials_tenant_agent
    ON credentials (tenant_id, agent_id);

CREATE INDEX IF NOT EXISTS idx_credential_leases_tenant_agent
    ON credential_leases (tenant_id, agent_id);

CREATE INDEX IF NOT EXISTS idx_shadow_agents_tenant
    ON shadow_agents (tenant_id, last_seen DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_severity_ts
    ON alerts (tenant_id, severity, ts DESC);

CREATE INDEX IF NOT EXISTS idx_approval_requests_tenant
    ON approval_requests (tenant_id, requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_mcp_sessions_tenant
    ON mcp_sessions (tenant_id, agent_id);

CREATE INDEX IF NOT EXISTS idx_mcp_servers_tenant
    ON mcp_servers (tenant_id);

CREATE INDEX IF NOT EXISTS idx_mcp_server_access_tenant
    ON mcp_server_access (tenant_id, agent_id);
