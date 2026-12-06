-- Migration 041: Multi-approver HITL (Sprint 1.5.10, gap G39).
--
-- Adds the server-side state required to enforce N-of-N approvals before
-- an approval request finalises.  Two changes:
--
--   1. `approval_requests.required_approvals` — how many distinct approvers
--      a request needs before it can be marked `approved`.  Default `1`
--      preserves single-approver semantics for pre-1.5.10 rows.  The route
--      layer clamps new values to 1..=10 so dashboards don't pin on an
--      absurd threshold.
--
--   2. `approval_decisions` — an append-only child table tracking each
--      individual approver's weigh-in.  The composite PK `(request_id,
--      decided_by)` enforces "same approver can't decide twice" at the DB
--      layer as a defence-in-depth backup to the in-memory check in
--      `HumanApprovalGate::decide`.  `approved` is SMALLINT 0/1 to match
--      the sqlx::Any codec story we already use for tenant_settings
--      (see 040_tenant_settings.sql: no reliable Option<bool>).
--
-- Restart semantics: `HumanApprovalGate::load_pending_from_db` re-reads
-- both tables so partial-approval state survives a server restart.

ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS required_approvals INTEGER NOT NULL DEFAULT 1
    CHECK (required_approvals BETWEEN 1 AND 10);

CREATE TABLE IF NOT EXISTS approval_decisions (
    request_id  TEXT        NOT NULL REFERENCES approval_requests(request_id) ON DELETE CASCADE,
    approved    SMALLINT    NOT NULL CHECK (approved IN (0, 1)),
    decided_by  TEXT        NOT NULL,
    reason      TEXT,
    decided_at  TEXT        NOT NULL,
    PRIMARY KEY (request_id, decided_by)
);

CREATE INDEX IF NOT EXISTS idx_approval_decisions_request
    ON approval_decisions (request_id);
