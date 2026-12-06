-- U01a — per-agent authentication mode.
-- `authenticated` (default) requires the SDK to provide a user/user_token/service
-- on start_session; `public` allows anonymous starts (canonical user resolved
-- via the tiered identity algorithm). Cardinal-rule cross-reference: ADR-0007
-- (default-deny posture). `shared_user_model` (migration 086) is orthogonal —
-- it tells the hijack detector "many real users behind one agent is normal"
-- and is unaffected by this column.

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS auth_mode TEXT NOT NULL DEFAULT 'authenticated'
    CHECK (auth_mode IN ('public', 'authenticated'));
