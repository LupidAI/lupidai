-- Migration 047: OAuth 2.0 client-credentials support for MCP servers
-- (Sprint 2.4, Task 2.4.3 — G29).
--
-- Extends `mcp_servers` so operators can register upstream MCP servers that
-- authenticate via OAuth 2.0 client-credentials (RFC 6749 §4.4) instead of a
-- static API key. The gateway refreshes the access token on demand when it is
-- about to expire, so agents never see a 401 caused by an expired token.
--
-- Resolution at the gateway (see `crates/agentum-mcp/src/gateway.rs`):
--   1. `auth_type = 'oauth2_cc'` and `oauth_expires_at` is unset or <= now()+60s
--      -> refresh via POST `oauth_token_url` (grant_type=client_credentials,
--         client_id=oauth_client_id, client_secret=<decrypted>, scope=oauth_scopes).
--   2. On refresh success -> encrypt the new access_token, UPDATE
--      `oauth_access_token_enc` + `oauth_expires_at`, inject as `Bearer <token>`.
--   3. On refresh failure -> serve the last known good token for up to 5 minutes
--      past its expiry (grace window); after that, return 503 and emit a
--      `mcp_token_refresh_failed` audit event.
--
-- All OAuth columns are NULLable so non-OAuth servers (auth_type='none'/
-- 'bearer'/'header') can keep their existing storage shape with no migration
-- cost. The secret is stored AES-256-GCM encrypted under the same
-- `CredentialEncryptor` that protects `api_key_enc`.
--
-- `oauth_expires_at` is stored as TEXT (RFC3339) to match the codebase-wide
-- sqlx::Any convention for timestamp columns that must round-trip through the
-- Any driver without per-backend cast helpers (see migrations 033 / 039 / 041
-- / 043 and the `CAST(col AS TEXT)` reads in admin_keys.rs and
-- policy_proposals.rs).

ALTER TABLE mcp_servers
    ADD COLUMN IF NOT EXISTS oauth_client_id TEXT,
    ADD COLUMN IF NOT EXISTS oauth_client_secret_enc TEXT,
    ADD COLUMN IF NOT EXISTS oauth_token_url TEXT,
    ADD COLUMN IF NOT EXISTS oauth_scopes TEXT,
    ADD COLUMN IF NOT EXISTS oauth_access_token_enc TEXT,
    ADD COLUMN IF NOT EXISTS oauth_expires_at TEXT;
