-- Per-conversation sessions for SDK-direct (inproc / audit-derived) agents.
--
-- Migration 085 added `u_sessions_active_per_user` (one ACTIVE session per
-- (agent_id, tenant_id, user_id)) to stop session-row EXPLOSION from buggy SDK
-- pools that minted a fresh session on every JWT-perceived refresh (a single
-- user accumulated 1089 rows in one afternoon via UNSTABLE session ids). That
-- protection is still required for the explicit `/sessions` (start_session) and
-- gateway JWT path, where the session id is a per-call jti.
--
-- SDK-direct sessions are different: they are keyed on a STABLE per-conversation
-- id (e.g. the chat topic id `tpc_*`) supplied by the embedded SDK, so the
-- upsert fast-path + the session_id PK already dedupe repeat requests in the
-- same conversation. Collapsing them one-per-user wrongly merges every distinct
-- conversation into a single session. Exclude `directive = 'sdk-direct'` from
-- the per-user uniqueness so each conversation is its own Lupid session; the
-- anti-explosion guarantee is preserved because the conversation id is stable
-- (an unstable id would just re-create the 085 problem, which only afflicts the
-- non-sdk-direct paths still covered below).
--
-- The partial index is small (active rows only), so the DROP+CREATE lock is
-- brief; no CONCURRENTLY needed. No backfill: the old index PREVENTED duplicate
-- active sdk-direct rows, so none exist to clean up — we are widening, not
-- narrowing, the allowed set.

DROP INDEX IF EXISTS u_sessions_active_per_user;

CREATE UNIQUE INDEX IF NOT EXISTS u_sessions_active_per_user
    ON sessions (agent_id, tenant_id, user_id)
    WHERE status = 'active'
      AND user_id IS NOT NULL
      AND (directive IS NULL OR directive <> 'sdk-direct');
