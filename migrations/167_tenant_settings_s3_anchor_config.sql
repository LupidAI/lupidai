-- OPEN-33: S3 Object Lock anchor backend per-tenant config.
-- Required when external_anchor_backend = 's3'.
--   anchor_s3_bucket     — required; the anchor path returns Config error if NULL when backend=s3.
--   anchor_s3_region     — optional; defaults to 'us-east-1' at runtime when NULL.
--   anchor_s3_key_prefix — optional; defaults to 'agentum/anchors' at runtime when NULL.
ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS anchor_s3_bucket      TEXT,
    ADD COLUMN IF NOT EXISTS anchor_s3_region      TEXT,
    ADD COLUMN IF NOT EXISTS anchor_s3_key_prefix  TEXT;
