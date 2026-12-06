-- Compound index for the common agents list query pattern:
--   WHERE status = ? AND owner_team = ? ORDER BY created_at DESC
-- The DESC on created_at matches the default list ordering, letting SQLite
-- satisfy both the WHERE and ORDER BY from a single index range scan.
CREATE INDEX IF NOT EXISTS idx_agents_status_team_created
    ON agents(status, owner_team, created_at DESC);

-- Separate index for name substring search via LIKE 'term%' pattern
-- (only useful for prefix searches, not mid-string, but covers the common case)
CREATE INDEX IF NOT EXISTS idx_agents_name_lower
    ON agents(lower(name));
