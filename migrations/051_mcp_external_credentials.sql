-- Migration 051: External secrets manager reference for MCP server credentials
-- (Sprint 2.4, Task 2.4.6 — G47).
--
-- Lets MCP server credentials be resolved at injection time from an external
-- secrets manager (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault)
-- instead of being stored statically in `mcp_servers.api_key_enc`. Operators
-- rotate the secret in their own secrets manager and the gateway picks up the
-- new value on the next cache miss — no Agentum API call or restart needed.
--
-- Resolution at the gateway (see `crates/agentum-mcp/src/server_store.rs`
-- `resolve_external_credential` and `crates/agentum-mcp/src/gateway.rs`):
--   1. `credential_source = 'static'` (default) → existing path: decrypt
--      `api_key_enc` and inject as the `auth_type` header scheme dictates.
--   2. `credential_source IN ('aws_sm','hashicorp','azure_kv')` →
--      a. Cache hit (TTL = `credential_cache_ttl_seconds`, default 300) →
--         inject the cached plaintext.
--      b. Cache miss / expired → call the configured vault backend's
--         `fetch_by_reference(credential_ref)` and cache the result.
--      c. Fetch failure → serve stale within `2 * credential_cache_ttl_seconds`
--         grace; past grace, return 503 + emit `mcp_credential_fetch_failed`.
--
-- All three columns are NULLable so existing rows keep their static-key
-- semantics with no migration data. `credential_source` defaults to `'static'`
-- on insert to make the wire contract additive: callers that don't pass it get
-- the historical behaviour. `credential_ref` is required when source != static
-- (route-layer enforcement; no DB CHECK because sqlx::Any can't reliably bind
-- multi-column CHECK predicates across PG + SQLite test fixtures).
--
-- `credential_cache_ttl_seconds` is per-server so a low-volatility credential
-- (e.g. a long-lived API key) can use a long TTL while a high-rotation one
-- (90-day enterprise rotation cadence) can use 60s. Default 300s matches the
-- plan's 5-minute spec and amortises external-secrets-manager latency on the
-- MCP tool-call hot path (see Risk register row "External secrets manager
-- latency in MCP gateway hot path" in SDK_AGENT_ONBOARDING_PLAN.md:1854).

ALTER TABLE mcp_servers
    ADD COLUMN IF NOT EXISTS credential_source TEXT DEFAULT 'static',
    ADD COLUMN IF NOT EXISTS credential_ref TEXT,
    ADD COLUMN IF NOT EXISTS credential_cache_ttl_seconds INTEGER DEFAULT 300;
