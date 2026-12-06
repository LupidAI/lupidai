-- migrations/208_audit_ingest_nonces.sql
--
-- P0-S5: persistent nonce-dedup for the audit ingest freshness gate. Hardens the
-- P0-S1 residual — the in-memory (moka) nonce cache goes COLD on a central
-- restart, so within the 24h late-accept window a replayed audit batch could
-- double-write (data-quality) or be replay-flooded. This table makes the dedup
-- survive restarts: the freshness gate does an INSERT ... ON CONFLICT DO NOTHING
-- and treats a conflict as a nonce replay. The moka cache stays as an L1 fast
-- path (skips the DB hit for rapid duplicates); this table is the L2 authority.
--
-- Retention: rows older than the 24h late-accept window can never be
-- replay-accepted anyway (the timestamp check rejects them first), so a periodic
-- sweep (background/audit_nonce_sweep.rs) prunes them to bound growth.
CREATE TABLE IF NOT EXISTS audit_ingest_nonces (
    tenant_id  TEXT NOT NULL,
    nonce      TEXT NOT NULL,
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_audit_ingest_nonces_seen_at
    ON audit_ingest_nonces (seen_at);
