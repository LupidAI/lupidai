-- Migration 171: pending-approval gate for auto-provisioned operators.
--
-- PASS2-ONBOARD-01. When `POST /sdk/register` runs the slow path with a real
-- `owner_email`, the system auto-provisions a console operator for that email so
-- the agent can be governed from the dashboard. That operator MUST NOT be able
-- to authenticate until an Admin/SuperAdmin approves it.
--
-- We express "exists but cannot log in until approved" with a single boolean.
-- A pending operator is `is_active = true` (so approval is a single flip, not a
-- reactivation) but `pending_approval = true`, which the login chokepoint
-- (`POST /auth/operator-verify`) filters out — fail-CLOSED. Approval sets
-- `pending_approval = false` via `POST /tenant/operators/:id/approve`.
--
-- DEFAULT FALSE keeps every pre-existing operator (and every operator minted via
-- the Admin-gated `POST /tenant/operators` path) immediately loginable, so this
-- column only ever gates the system-initiated auto-provision flow.

ALTER TABLE operators ADD COLUMN IF NOT EXISTS pending_approval BOOLEAN NOT NULL DEFAULT FALSE;

-- Partial index for the dashboard "operators awaiting approval" banner query.
CREATE INDEX IF NOT EXISTS idx_operators_pending_approval
    ON operators(tenant_id)
    WHERE pending_approval = true;
