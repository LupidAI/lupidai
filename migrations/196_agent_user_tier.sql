-- P1 (SUC-B2B2B-TIER-REWORK): per-end-user tier on the canonical agent_users
-- registry. Agent-forwarded (X-Agentum-User-Tier) with a Lupid fallback
-- ('no-login' for anonymous). Nullable; tier_source records provenance.
ALTER TABLE agent_users ADD COLUMN IF NOT EXISTS tier TEXT;
ALTER TABLE agent_users ADD COLUMN IF NOT EXISTS tier_source TEXT;
