-- Add UNIQUE constraint on sessions.jwt_jti to prevent duplicate JTI rows
-- that can occur under request retries, inflating session counts and
-- producing inconsistent audit replays.
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_jwt_jti_unique ON sessions(jwt_jti);
