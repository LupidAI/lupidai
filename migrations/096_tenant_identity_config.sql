-- U01a — tenant-level controls for user analytics.
--
-- * `identity_config` picks which `SessionUser` field is canonical (drives
--   the agent_users primary key derivation).
-- * `user_analytics_enabled` is the privacy opt-out (EU tenants without
--   lawful basis flip this to FALSE).
-- * `anon_retention_days` caps the lifetime of anonymous `agent_users`
--   rows (the reaper deletes rows past this window).

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS identity_config JSONB NOT NULL DEFAULT '{
        "field": "user_id",
        "custom_key": null
    }';

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS user_analytics_enabled BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS anon_retention_days INTEGER NOT NULL DEFAULT 30;
