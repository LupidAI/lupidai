-- Migration 043: Policy proposal/approval workflow (Sprint 2.1, gap G14).
--
-- Backs the proposal/approval path that validates SDK_E2E_DESIGN_DECISIONS
-- D1's security promise without forcing policy writes to SuperAdmin-only:
-- Operators may submit proposals, Admins approve (or reject) them, and only
-- the on-disk Cedar file moves forward once an Admin (other than the
-- proposer) signs off.  Direct policy writes continue to work by default;
-- the per-tenant flag `tenant_settings.require_policy_proposal` (added in
-- a follow-on task) flips a tenant into proposal-only mode.
--
-- Key design points:
--
--   * `cedar_source` XOR `declarative_spec` — a proposal is either a
--     hand-written Cedar payload (same shape as `PUT /policies/:agent_id`)
--     or a JSON-encoded `DeclarativePolicySpec` (same shape as
--     `POST /policies/declarative/:agent_id`).  The CHECK enforces exactly
--     one is set so downstream handlers can dispatch without ambiguity.
--
--   * `proposed_by` / `reviewed_by` store the operator email (not a UUID)
--     to match the rest of the codebase (api_keys.created_by, audit.user_email,
--     approval_requests.decided_by).  Anti-self-approval is enforced at the
--     route layer by comparing `op.email != proposal.proposed_by`.
--
--   * Status is TEXT with a CHECK constraint rather than an enum so new
--     states can be added without a schema migration (matches the existing
--     `approval_requests.status` and `api_keys` soft-delete patterns).
--
--   * Indexes support the two dashboard queries: list-pending-for-tenant
--     (used by `GET /policies/proposals?status=pending`) and
--     list-for-agent (used by the per-agent policy history view).

CREATE TABLE IF NOT EXISTS policy_proposals (
    proposal_id      TEXT        NOT NULL PRIMARY KEY,
    tenant_id        TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    agent_id         TEXT        NOT NULL,
    proposed_by      TEXT        NOT NULL,
    proposed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    cedar_source     TEXT,
    declarative_spec TEXT,
    status           TEXT        NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn')),
    reviewed_by      TEXT,
    reviewed_at      TIMESTAMPTZ,
    reviewer_note    TEXT,

    -- Exactly one of the two payload columns must be non-null.  Applies to
    -- every row regardless of status so a 'withdrawn' proposal still shows
    -- what the proposer originally asked for.
    CONSTRAINT policy_proposals_payload_xor
        CHECK ((cedar_source IS NOT NULL) <> (declarative_spec IS NOT NULL)),

    -- Review metadata must be populated iff the proposal has been reviewed
    -- (approved or rejected).  Pending and withdrawn rows keep both fields
    -- NULL.
    CONSTRAINT policy_proposals_review_consistency
        CHECK (
            (status IN ('approved', 'rejected') AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)
            OR
            (status IN ('pending', 'withdrawn') AND reviewed_by IS NULL AND reviewed_at IS NULL)
        )
);

CREATE INDEX IF NOT EXISTS idx_policy_proposals_tenant_status
    ON policy_proposals (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_policy_proposals_agent_status
    ON policy_proposals (agent_id, status);

CREATE INDEX IF NOT EXISTS idx_policy_proposals_proposed_by
    ON policy_proposals (proposed_by)
    WHERE status = 'pending';
