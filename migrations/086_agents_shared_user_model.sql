-- Slice 1 of the alert-module overhaul: tag agents that intentionally
-- represent multiple end-users behind a single registered identity.
--
-- The session-hijack detector in `routes/sessions.rs` was emitting
-- `SessionHijackDetected` (severity = critical) every time a *new* user
-- of a multi-tenant SaaS-style agent (LibreChat, an internal copilot,
-- a Slack bot) connected from a fresh IP. The rule's "different IP for
-- the same agent_id" trigger is correct for a single-user agent and a
-- false-positive for a shared-user agent — every legitimate new login
-- looks identical to a stolen token. We need a per-agent flag to tell
-- the detector "many real users sharing this principal is normal".
--
-- The flag has two writers:
--
--   1. Explicit on registration via `RegisterAgentRequest.shared_user_model`
--      (added in agentum-core models alongside this migration).
--   2. Backfill heuristic: existing agents whose `purpose` matches one
--      of the well-known SaaS-mux strings are auto-tagged so deployments
--      that registered before this column existed start behaving
--      correctly without a re-registration step.
--
-- Backfill rules — we look for tokens that are characteristic of agents
-- whose AGENTUM_AGENT_ID is shared across human end-users. The match is
-- intentionally conservative (case-insensitive substring check on
-- specific words). Operators can flip the bit explicitly via the API
-- on any false-negative.

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS shared_user_model BOOLEAN NOT NULL DEFAULT FALSE;

-- Backfill — match the same patterns the SDK's frameworks emit:
--   - 'express-middleware' is the literal `purpose` LibreChat & generic
--     Express drop-ins set when calling `runtime.connect({ purpose: ... })`.
--   - 'librechat', 'webapp', 'saas', 'multi-user', 'shared' as substrings
--     cover hand-rolled deployments that name themselves descriptively.
--   - 'webhook' / 'cron' / 'ci' are intentionally NOT in the list — those
--     are non-human service identities and should keep the strict rule.
UPDATE agents
SET shared_user_model = TRUE
WHERE shared_user_model = FALSE
  AND (
       LOWER(purpose) LIKE '%express-middleware%'
    OR LOWER(purpose) LIKE '%librechat%'
    OR LOWER(purpose) LIKE '%webapp%'
    OR LOWER(purpose) LIKE '%saas%'
    OR LOWER(purpose) LIKE '%multi-user%'
    OR LOWER(purpose) LIKE '%multi_user%'
    OR LOWER(purpose) LIKE '%shared user%'
    OR LOWER(name)    LIKE '%librechat%'
  );

-- No additional index — the column is read once per `start_session` call
-- via the Agent registry cache (DashMap, O(1)), not via a SQL filter, so
-- a btree on a 1-bit flag would be pure overhead.
