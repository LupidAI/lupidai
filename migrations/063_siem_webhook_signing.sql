-- Migration 063: SIEM webhook signing (Sprint 2.7.1.3).
--
-- Adds HMAC-SHA-256 webhook signing support to the SIEM integration.
-- The `SIEMDeliveryEngine` computes a signature over (nonce + timestamp + body)
-- using a per-tenant secret and sends it in the `X-Agentum-Signature` header.
-- Recipients can verify delivery authenticity and detect replay attacks.
--
-- Two columns are added to `siem_config`:
--   * `webhook_secret_encrypted` — AES-GCM encrypted HMAC key (same scheme as
--     `auth_token_encrypted` in migration 035). Null means signing is disabled
--     for this tenant's SIEM config.
--   * `webhook_secret_rotated_at` — timestamp of the last secret rotation.
--     Populated by `POST /admin/siem/:tenant_id/rotate-secret`.
--
-- The `agentum-api` route layer auto-mints a secret on first PUT to
-- `/admin/siem/:tenant_id` if none exists yet.

ALTER TABLE siem_config
    ADD COLUMN IF NOT EXISTS webhook_secret_encrypted  TEXT,
    ADD COLUMN IF NOT EXISTS webhook_secret_rotated_at TEXT;
