-- Migration 066: Audit legal holds (Sprint 2.7.2.4).
--
-- Adds the `audit_legal_holds` table. A legal hold freezes a subject (tenant,
-- agent, user, session, or trace) against retention deletion and GDPR erasure
-- for the duration of litigation discovery or a breach investigation.
--
-- Workflow:
--   POST /api/v1/audit/legal-holds            → open_legal_hold (Admin)
--   DELETE /api/v1/audit/legal-holds/:hold_id → release_legal_hold (Admin)
--   GET  /api/v1/audit/legal-holds            → list_legal_holds (Viewer)
--
-- The `RetentionEngine::export_hot_to_cold` checks `is_subject_held()` before
-- deleting events from the hot tier. The `ErasureEngine::run_tick` returns
-- HTTP 422 when a hold blocks the requested erasure. Both operations emit
-- `LegalHoldBlockedRetention` / `LegalHoldBlockedErasure` audit events.
--
-- Compliance: FRCP Rule 37(e) (US litigation hold), EU Regulation 2016/679
-- Art. 17(3)(e) (GDPR hold during legal proceedings), HIPAA §164.316 (policies
-- and procedures — requires documented hold capability).

CREATE TABLE IF NOT EXISTS audit_legal_holds (
    hold_id      TEXT        PRIMARY KEY,
    tenant_id    TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- Subject scope: 'tenant' | 'agent' | 'user' | 'session' | 'trace'.
    subject_kind TEXT        NOT NULL,
    -- Subject identifier (tenant_id, agent UUID, user_id, session_id, trace_id).
    subject_id   TEXT        NOT NULL,
    -- When the hold was opened.
    opened_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Operator who opened the hold (email).
    opened_by    TEXT        NOT NULL,
    -- Human-readable reason for the hold (litigation case reference, etc.).
    reason       TEXT        NOT NULL,
    -- Optional expiry — NULL means the hold is indefinite until manually released.
    expires_at   TIMESTAMPTZ,
    -- When the hold was released (NULL = still active).
    released_at  TIMESTAMPTZ
);

-- Primary lookup used by is_subject_held(): given (tenant, kind, id), find
-- active (released_at IS NULL) holds. The partial index covers only active rows
-- so the planner can do an index-only scan for the common case.
CREATE INDEX IF NOT EXISTS idx_audit_legal_holds_subject
    ON audit_legal_holds (tenant_id, subject_kind, subject_id)
    WHERE released_at IS NULL;

-- Full-history scan for GET /audit/legal-holds (includes released holds).
CREATE INDEX IF NOT EXISTS idx_audit_legal_holds_tenant_opened
    ON audit_legal_holds (tenant_id, opened_at DESC);
