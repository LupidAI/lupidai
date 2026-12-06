-- SIEM integration: per-tenant configuration + dead letter queue
CREATE TABLE IF NOT EXISTS siem_config (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    backend TEXT NOT NULL DEFAULT 'structured_json',
    endpoint_url TEXT NOT NULL DEFAULT '',
    auth_token_encrypted TEXT NOT NULL DEFAULT '',
    enabled_triggers TEXT NOT NULL DEFAULT '["policy_deny","risk_threshold","lifecycle"]',
    risk_threshold REAL NOT NULL DEFAULT 0.7,
    max_retries INTEGER NOT NULL DEFAULT 3,
    enabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    UNIQUE(tenant_id)
);

CREATE TABLE IF NOT EXISTS siem_dead_letter_queue (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    trigger_type TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    retry_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    retried_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_siem_dlq_tenant ON siem_dead_letter_queue (tenant_id, created_at DESC);
