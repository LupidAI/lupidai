-- P2 (SUC-B2B2B-TIER-REWORK): per-tenant end-user tier vocabulary. Stored as a
-- JSON-array TEXT (NOT jsonb) so sqlx::AnyPool can decode it as String (AnyPool
-- cannot decode several Postgres types incl. jsonb/bool — same trap as the
-- COALESCE guards in routes/compliance.rs / integrity.rs). NULL = use the
-- Lupid default vocabulary.
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS user_tier_vocab TEXT;
