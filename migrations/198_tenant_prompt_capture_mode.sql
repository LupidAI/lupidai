-- eP0c (ENGINE-TELEMETRY-REWORK-2026-06-19): operator capture-control toggles.
-- Spec: .claude/plan/issues/ENGINE-TELEMETRY-REWORK-2026-06-19.md
--
-- Two per-tenant toggles the operator controls:
--   1. `prompt_capture_mode` — the audit-floor capture level for REQUEST
--      prompts. NULL = default 'redacted'. Operator may set 'redacted'
--      (default) or 'raw' (enterprise-gated by effective_capture_mode) but
--      NOT 'none' — the masked-request floor is always-on (owner decision
--      2026-06-19). Stored as AnyPool-safe TEXT (NOT an enum) — the same trap
--      that drives user_tier_vocab (197) to TEXT instead of jsonb.
--   2. `behavior_analytics` — the opt-in that eP1 will consume to enable the
--      richer governed-turn dataset (responses + tool sequences + enrichment).
--      Stored as SMALLINT (0/1), mirroring `mcp_fence_enabled`: sqlx::AnyPool
--      cannot decode a Postgres BOOL, so booleans live as SMALLINT and are
--      read via decode_smallint_bool. DEFAULT 0 = opt-out (analytics off until
--      the operator explicitly enables it).
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS prompt_capture_mode TEXT;
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS behavior_analytics SMALLINT DEFAULT 0;
