-- Migration 045: Per-tenant proposal webhook config (Sprint 2.1, Task 2.1.7).
--
-- Adds two nullable columns to the `tenant_settings` overlay so tenants can
-- opt their own proposal-lifecycle events into an outbound webhook:
--
--   * proposal_webhook_url    - HTTPS(S) endpoint that receives POST deliveries.
--                               NULL / row-absent -> no webhook fires (default).
--   * proposal_webhook_secret - optional HMAC-SHA256 shared secret used to sign
--                               deliveries via the `X-Agentum-Signature` header.
--                               NULL -> deliveries are unsigned.
--
-- The dispatcher fires on `PolicyProposed`, `PolicyProposalApproved`, and
-- `PolicyProposalRejected` (withdrawals are modelled as rejections per the
-- audit convention in policy_proposals.rs). Delivery is fire-and-forget with
-- bounded retries; failures route to an in-memory dead letter queue and emit
-- `webhook_delivery_failed` audit events.
--
-- Secret is stored as plain TEXT because it is the shared value the tenant
-- chose for signing — encrypting it here would add complexity without a
-- meaningful threat-model win (any attacker with DB access can already read
-- every secret in this deployment), and the response surface in
-- routes/tenant_settings.rs never returns it verbatim (callers see a
-- `has_webhook_secret` boolean instead).
ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS proposal_webhook_url    TEXT,
    ADD COLUMN IF NOT EXISTS proposal_webhook_secret TEXT;
