-- Migration 065: External integrity anchors (Sprint 2.7.2.2).
--
-- Adds the `audit_integrity_anchors` table for storing receipts from external
-- witness services (Rekor transparency log, S3 Object Lock). After a
-- `audit_integrity` batch is written and signed, `anchor_batch_async` in
-- agentum-audit::integrity submits the batch's merkle_root + signature to the
-- configured backend and writes the receipt here.
--
-- Anchoring provides an independent third-party timestamp and immutability
-- guarantee: even if the Postgres server is compromised, an auditor can
-- verify the Rekor log entry or S3 Object Lock version independently.
--
-- PCI-DSS v4.0 Req 10.5.4 requires external validation of audit log
-- integrity. This table provides the evidence chain for that requirement.

CREATE TABLE IF NOT EXISTS audit_integrity_anchors (
    -- UUID primary key (anchor_id minted by the anchor backend or locally).
    anchor_id        TEXT        PRIMARY KEY,
    -- FK to the integrity batch that was anchored.
    batch_id         BIGINT      NOT NULL REFERENCES audit_integrity(batch_id) ON DELETE CASCADE,
    tenant_id        TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- Backend used: 'rekor' | 's3'. Matches AnchorBackend::to_string().
    anchor_backend   TEXT        NOT NULL,

    -- Rekor-specific fields (NULL when anchor_backend = 's3').
    -- Rekor UUID is the hex-encoded SHA-256 of the log entry's leaf hash.
    rekor_uuid       TEXT,
    -- Integer index into the Rekor log (monotonically increasing).
    rekor_log_index  BIGINT,
    -- URL to retrieve the full Rekor entry for offline verification.
    rekor_entry_url  TEXT,

    -- S3-specific fields (NULL when anchor_backend = 'rekor').
    s3_bucket        TEXT,
    s3_key           TEXT,
    -- S3 Object Lock version ID (immutability proof).
    s3_version_id    TEXT,

    -- When the receipt was received from the backend.
    anchored_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Lookup anchors for a given integrity batch.
CREATE INDEX IF NOT EXISTS idx_audit_integrity_anchors_batch
    ON audit_integrity_anchors (tenant_id, batch_id);

-- Time-range query for the compliance evidence-pack endpoint
-- (`GET /api/v1/audit/integrity/anchors?from=...&to=...`).
CREATE INDEX IF NOT EXISTS idx_audit_integrity_anchors_tenant_time
    ON audit_integrity_anchors (tenant_id, anchored_at);
