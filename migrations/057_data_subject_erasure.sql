-- Migration 057: Data-subject erasure log (Sprint 2.5.3, Task 2.5.3.3).
--
-- Backs GDPR Article 17 ("right to erasure") without breaking the rest of
-- the audit schema.  Agentum's current masking pipeline (`agentum-audit::pipeline`)
-- stores sensitive identity fields (user_email/user_id/actor) as HMAC-SHA256
-- digests under the per-tenant salt from migration 052.  Because `MaskingMode::Encrypt`
-- still falls back to `Redact` inside `apply_string_mode` (pipeline.rs ~line 87/759),
-- there is no per-event ciphertext to shred by destroying a key.  The path
-- we actually execute — and the one the plan's second bullet describes as
-- the fallback for tenants on per-tenant keys — is a **destructive redact
-- rewrite**: at grace expiration, a sweeper rewrites the identifying
-- columns of every matching `audit_events` row to the literal string
-- `[ERASED]` so the subject is no longer addressable either by plaintext
-- search or by HMAC correlation.
--
-- Why a log table at all?
--   * **Grace period.** GDPR erasure requests are occasionally mistaken
--     (wrong account, rescinded consent, compliance hold).  The default
--     30-day grace lets an Admin cancel in time without touching the
--     audit store.  During the grace window the row's `status = 'pending'`
--     and nothing has been rewritten yet.
--   * **Idempotency.** The sweeper can crash between `UPDATE audit_events`
--     and `UPDATE erasure_log SET status='erased'`.  A retry re-runs the
--     same UPDATE; rewriting a field that is already `[ERASED]` is a
--     no-op.  The row flips to `erased` once both passes succeed.
--   * **Discoverability.** Auditors of the audit log need to see *which*
--     events were rewritten, or the post-erasure audit trail becomes
--     unverifiable.  `event_ids` is a JSON array captured **at request
--     time** (not at sweep time) so the sweeper's blast radius is
--     deterministic from the request body, not re-derived.
--
-- Why no plaintext subject_id?
--   The `subject_hmac` is sufficient to render the row useful in DSAR
--   exports (the export emits only HMAC too) and for audit-of-the-audit
--   purposes; keeping the plaintext would create a side-channel that
--   outlives the erasure itself.  Callers who need the plaintext to
--   double-check their request get it in the API response only — never
--   from the DB afterwards.
--
-- Storage notes:
--   * `event_ids` is TEXT (JSON-encoded array of UUIDs).  Same
--     sqlx::Any + PG-TEXT[] compatibility rationale as migrations
--     033/038/050/055.  Application layer validates the JSON shape at
--     write time.
--   * `grace_period_seconds` is persisted so the (request_at +
--     grace_period) deadline stays stable even if the deployment-wide
--     default is reconfigured later.  Also lets tests set a short grace
--     for the sweeper without a fixture hack.
--   * `status` is TEXT with a CHECK constraint (matches
--     `approval_requests`/`policy_proposals` precedent) so a future
--     `holding` or `failed` state can be added without a schema migration.
--   * `(tenant_id, requested_at)` is indexed to serve the list endpoint's
--     default "recent first" ordering.  `(status, grace_until)` supports
--     the sweeper's scan of pending+past-grace rows in O(log N).

CREATE TABLE IF NOT EXISTS erasure_log (
    id                   TEXT        NOT NULL PRIMARY KEY,
    tenant_id            TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    subject_type         TEXT        NOT NULL
                                     CHECK (subject_type IN ('user', 'agent')),
    subject_hmac         TEXT        NOT NULL,
    event_ids            TEXT        NOT NULL DEFAULT '[]',
    event_count          INTEGER     NOT NULL DEFAULT 0,
    grace_period_seconds INTEGER     NOT NULL,
    requested_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    grace_until          TIMESTAMPTZ NOT NULL,
    requested_by         TEXT        NOT NULL,
    status               TEXT        NOT NULL DEFAULT 'pending'
                                     CHECK (status IN ('pending', 'erased', 'cancelled')),
    erased_at            TIMESTAMPTZ,
    cancelled_at         TIMESTAMPTZ,

    CONSTRAINT erasure_log_terminal_consistency
        CHECK (
            (status = 'pending'   AND erased_at IS NULL AND cancelled_at IS NULL)
            OR
            (status = 'erased'    AND erased_at IS NOT NULL)
            OR
            (status = 'cancelled' AND cancelled_at IS NOT NULL)
        )
);

CREATE INDEX IF NOT EXISTS erasure_log_tenant_requested_idx
    ON erasure_log (tenant_id, requested_at DESC);

CREATE INDEX IF NOT EXISTS erasure_log_status_grace_idx
    ON erasure_log (status, grace_until)
    WHERE status = 'pending';
