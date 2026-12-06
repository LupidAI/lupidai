-- Migration 027: Fix cross-tenant UNIQUE constraints introduced before multi-tenancy
--
-- Problem: agents.name, mcp_servers.name, mcp_servers.url, and operators.email all
-- carry global UNIQUE constraints from migrations 001/015/021, which were written
-- before migration 020 added tenant_id. In a multi-tenant deployment these prevent
-- Tenant B from registering a resource that Tenant A has already claimed — e.g.
-- two tenants cannot independently have an agent named "payment-agent".
--
-- Fix: Drop the global single-column UNIQUE constraints and replace them with
-- per-tenant UNIQUE(tenant_id, column) composite constraints.
--
-- Note on operators.email: per-tenant uniqueness is correct. SuperAdmin accounts
-- live in the system tenant (00000000-0000-0000-0000-000000000001), so their emails
-- remain globally unique within that one tenant.
--
-- Idempotency: every ADD CONSTRAINT is wrapped in a PL/pgSQL exception handler
-- (duplicate_object → NULL) so re-running this migration is safe.

-- ── agents.name ───────────────────────────────────────────────────────────────
ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_name_key;
DO $$ BEGIN
    ALTER TABLE agents ADD CONSTRAINT agents_tenant_name_key UNIQUE (tenant_id, name);
EXCEPTION WHEN duplicate_object THEN NULL;
END; $$;

-- ── mcp_servers.name and mcp_servers.url ─────────────────────────────────────
ALTER TABLE mcp_servers DROP CONSTRAINT IF EXISTS mcp_servers_name_key;
ALTER TABLE mcp_servers DROP CONSTRAINT IF EXISTS mcp_servers_url_key;
DO $$ BEGIN
    ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_tenant_name_key UNIQUE (tenant_id, name);
EXCEPTION WHEN duplicate_object THEN NULL;
END; $$;
DO $$ BEGIN
    ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_tenant_url_key UNIQUE (tenant_id, url);
EXCEPTION WHEN duplicate_object THEN NULL;
END; $$;

-- ── operators.email ───────────────────────────────────────────────────────────
ALTER TABLE operators DROP CONSTRAINT IF EXISTS operators_email_key;
DO $$ BEGIN
    ALTER TABLE operators ADD CONSTRAINT operators_tenant_email_key UNIQUE (tenant_id, email);
EXCEPTION WHEN duplicate_object THEN NULL;
END; $$;
