-- Migration 046: Per-tenant MCP gateway observe-mode unauth behavior
-- (Sprint 2.4, Task 2.4.2).
--
-- Extends the `tenant_settings` overlay (migration 040) with a fourth toggle
-- that controls how the MCP gateway handles requests that fall through to
-- the observe-mode paths:
--
--   * ServerNotRegistered     — upstream URL isn't in mcp_servers
--   * AgentNotAuthorized      — agent lacks a grant for this server
--   * ToolNotAllowed          — grant exists but tool isn't in the allow-list
--
-- In enforce mode these return 403 and nothing changes. In observe mode the
-- gateway has historically forwarded the request upstream without injecting
-- the server's API key, which can surprise operators who expect observe mode
-- to be purely read-only.
--
-- Allowed values:
--   'forward_no_key'                  — historical behavior. Forward upstream
--                                       without key injection; emit a loud
--                                       warn log on every hit.
--   'return_401'                      — reject the request with 401 Unauthorized
--                                       so misconfigured clients see a clear
--                                       signal instead of a silent forward.
--   'return_200_with_warning_header'  — forward upstream without key injection
--                                       (as today) but add the response
--                                       header `X-Agentum-Observe-Unauth: true`
--                                       so downstream tooling can flag the
--                                       unauthenticated call.
--
-- Resolution order at the gateway:
--   1. tenant_settings.mcp_observe_unauth_behavior IS NOT NULL -> use persisted override.
--   2. otherwise -> default 'forward_no_key' (backwards compat for existing tenants).
--
-- The signup handler seeds new tenants with 'return_200_with_warning_header'
-- so SaaS-provisioned tenants see the safer default without breaking any
-- existing on-prem deployment.
ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS mcp_observe_unauth_behavior TEXT
        CHECK (mcp_observe_unauth_behavior IN (
            'forward_no_key',
            'return_401',
            'return_200_with_warning_header'
        ));
