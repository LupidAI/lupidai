-- migrations/206_customer_tier_map.sql
--
-- B4: operator-declared customer→tier map for zero-code tier resolution. The
-- parallel to `customer_segment_posture` (migration 205). `scope_value` is the
-- agent's identity_model.primary_key dimension value (e.g. a customer_id
-- "acme.com"); `tier` is a canonical `user_tier` (CANONICAL_USER_TIER_VOCAB) or
-- a tenant-extended enum value.
--
-- Central pre-resolves this into the EnforcementBundle's `tier_by_scope` map at
-- bundle-assembly time; the R22 resolver (`proxy.rs::resolve_and_mask`) fills
-- `user_tier` from the live scope value in-process when the turn did not
-- already resolve one (L01: the PDP stays DB-free — no webhook, no network hop).
CREATE TABLE IF NOT EXISTS customer_tier_map (
    tenant_id        TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    scope_value      TEXT NOT NULL,
    tier             TEXT NOT NULL,     -- canonical user_tier (CANONICAL_USER_TIER_VOCAB or tenant enum)
    updated_by_email TEXT NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_id, scope_value)
);
