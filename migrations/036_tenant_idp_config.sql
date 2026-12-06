-- Per-tenant IdP configuration for SDK session-user binding (verified mode).
-- See SDK_E2E_DESIGN_DECISIONS.md §D4a.
--
-- Each tenant that wants the "verified" trust mode registers their IdP's
-- issuer, JWKS URI, expected audience, and signing algorithm. The session
-- route loads this row when `StartSessionBody.user_token` is present and
-- uses it to verify the forwarded end-user JWT via `agentum-identity::user_auth`.
--
-- Trusted mode (where the SDK caller asserts a {id,email} without a JWT) does
-- NOT require a row in this table. Absence of a row simply disables verified
-- mode for that tenant.
CREATE TABLE IF NOT EXISTS tenant_idp_config (
    tenant_id   text        PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    issuer      text        NOT NULL,
    jwks_uri    text        NOT NULL,
    audience    text        NOT NULL,
    algorithm   text        NOT NULL DEFAULT 'RS256'
                            CHECK (algorithm IN ('RS256','RS384','RS512','ES256','ES384','EdDSA')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tenant_idp_config_issuer ON tenant_idp_config(issuer);
