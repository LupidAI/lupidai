-- ENGINE-LIVE-ASSESSMENT 2026-06-20 (Revision section) — per-tenant
-- two-person (segregation-of-duties) hard switch for revisions.
--
-- Finding: the console fast-path lets an at-or-above-threshold actor
-- (default threshold `admin`) self-approve-and-go-live in one gesture, so
-- two-person change control was OPT-IN per threshold, not enforceable. For
-- a regulated ICP this undercuts dual-control: the live tenant ran 30+
-- revisions entirely submitter==approver self-approvals.
--
-- When ON, the Revisions orchestrator REFUSES self-approval (submitter ==
-- approver) even on the cascade fast-path: the revision is routed to the
-- queued `awaiting_approval` path and requires a DISTINCT approver before
-- it can go live.
--
-- DEFAULT 1 (ON) for NEW tenant_settings rows — the secure posture.
-- EXISTING rows keep their stored value (NULL), which the resolver treats
-- as OFF, so the running single-operator dev tenant and any in-flight
-- revisions are NOT retroactively bricked. An operator opts an existing
-- tenant in explicitly (PUT /admin/tenant-settings require_two_person=true)
-- once a second approver exists.
--
-- SMALLINT (not BOOLEAN) because BOOL is not decodable through sqlx
-- `AnyPool` — same gotcha that drove mcp_fence_enabled (migration 192/193).
-- Resolution: row absent OR column NULL OR 0 -> OFF; 1 -> ON.

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS require_two_person SMALLINT NULL DEFAULT 1;

COMMENT ON COLUMN tenant_settings.require_two_person IS
    'ENGINE-LIVE-ASSESSMENT 2026-06-20: per-tenant two-person revision control. NULL/0 = OFF (legacy: cascade fast-path may self-approve); 1 = ON (submitter==approver self-approval refused; revision queues for a distinct approver). New rows DEFAULT 1; existing rows stay NULL (OFF) so already-onboarded single-operator tenants are not retroactively blocked.';
