-- Migration 050: Per-tenant generic event webhooks (Sprint 2.4, Task 2.4.4 / G35).
--
-- Separate from the Sprint 2.1.7 proposal-webhook columns on `tenant_settings`
-- because those only fire on three proposal lifecycle events; this table lets
-- tenants configure any number of webhooks that each match an arbitrary subset
-- of audit event types (e.g. PolicyUpdated, EmergencyRevocation, ApprovalGranted).
--
-- Column choices:
--
--   * webhook_id — UUID stored as TEXT so sqlx::Any (which has to be portable
--     across PG + SQLite for the in-process test harness) doesn't need the
--     Postgres UUID type extension.
--
--   * event_types — JSON-encoded TEXT array of AuditEventType snake_case names
--     (e.g. `["policy_updated","emergency_revocation"]`). Would ideally be
--     TEXT[] on Postgres, but sqlx::Any can't bind/decode PG arrays — same
--     constraint that forced migration 038 (`ip_allow_cidrs`, `scope_features`)
--     to TEXT. Empty array means "no events" (i.e. effectively disabled).
--
--   * active — SMALLINT 0/1 (not BOOL) because sqlx::Any reports Postgres BOOL
--     as different types across driver versions (i32/i64); the rest of the
--     codebase standardises on SMALLINT for nullable-bool overlays and sets
--     defaults at the column level. NOT NULL + DEFAULT 1 so a freshly created
--     webhook fires without the admin having to pass `active: true` explicitly.
--
--   * secret — optional shared HMAC-SHA256 secret used to sign deliveries.
--     Stored plaintext for the same reason as proposal_webhook_secret
--     (migration 045): it is the shared value the tenant chose, the API never
--     returns it verbatim (response surfaces `has_secret: bool`), and any
--     attacker with DB access can already read every other secret in the
--     deployment — encrypting adds complexity without a threat-model win.
--
--   * created_by — operator email (not UUID) to match api_keys.created_by and
--     audit.user_email conventions.
--
-- Delivery semantics (see crates/agentum-api/src/tenant_webhooks.rs):
--   * Fire-and-forget from the caller's POV — a broadcast receiver subscribes
--     to the FlightRecorder audit stream and spawns per-event delivery tasks.
--   * 3 attempts with exponential backoff (500 ms, 1500 ms); 10 s per attempt.
--   * Failures land in an in-memory per-tenant DLQ and emit `webhook_delivery_failed`
--     audit events. Successful deliveries emit `webhook_delivered` with the
--     target webhook_id in `detail` so the audit feed can be correlated back.
--   * Filter `WebhookDelivered` / `WebhookDeliveryFailed` out of the fan-out
--     loop to prevent an infinite retry cascade if a tenant configures a
--     webhook that matches its own delivery events.
CREATE TABLE IF NOT EXISTS tenant_webhooks (
    webhook_id   TEXT        NOT NULL PRIMARY KEY,
    tenant_id    TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    url          TEXT        NOT NULL,
    secret       TEXT,
    event_types  TEXT        NOT NULL DEFAULT '[]',
    active       SMALLINT    NOT NULL DEFAULT 1,
    created_by   TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Hot path for the broadcast subscriber: look up every active webhook for a
-- tenant to decide which events to fan out. Active-first partial index keeps
-- the index small because `active=0` rows are rare (soft-delete style).
CREATE INDEX IF NOT EXISTS idx_tenant_webhooks_tenant_active
    ON tenant_webhooks (tenant_id, active);
