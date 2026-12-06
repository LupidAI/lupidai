-- ClickHouse schema for Agentum audit events.
-- Apply this once against your ClickHouse instance before setting clickhouse_url.
--
-- Usage (clickhouse-client — handles multi-statement files natively):
--   clickhouse-client --host localhost --multiquery < clickhouse_schema.sql
--
-- Usage (HTTP API — one statement per request):
--   curl "http://localhost:8123/" --data-urlencode "query=CREATE DATABASE IF NOT EXISTS agentum"
--   sed -n '/^CREATE TABLE/,$p' clickhouse_schema.sql | curl "http://localhost:8123/" --data-binary @-
--
-- Notes:
--   • MergeTree ORDER BY (ts, agent_id) makes per-agent time-range scans ~100x
--     faster than a heap scan by collocating the same agent's events on disk.
--   • LowCardinality(String) for event_type and outcome enables dictionary
--     compression; typical values number fewer than 30 distinct strings.
--   • TTL deletes rows older than 365 days automatically — no cron needed.
--   • index_granularity=8192 is the ClickHouse default; tune down to 4096 for
--     workloads with many small per-agent queries.

CREATE DATABASE IF NOT EXISTS agentum;

CREATE TABLE IF NOT EXISTS agentum.audit_events
(
    event_id   String,
    event_type LowCardinality(String),
    ts         DateTime,
    tenant_id  LowCardinality(String) DEFAULT '',
    agent_id   String,
    session_id String,
    actor      LowCardinality(String),
    tool       String,
    resource   String,
    outcome    LowCardinality(String),
    rule_id    Nullable(String),
    -- R10: SHA-256 content hash of the Cedar PolicySet that produced this
    -- decision (lower-case hex, 64 chars). Empty for non-Cedar events.
    policy_hash      String           DEFAULT '',
    -- R11: comma-joined `@advice("…")` annotation values from contributing
    -- policies. Empty for non-decision events.
    advice           String           DEFAULT '',
    -- R12: where the decision was produced — `central_evaluated`,
    -- `central_cache_hit`, `local_pdp_evaluated`, `local_pdp_cache_hit`,
    -- or empty for non-decision events. LowCardinality keeps the column
    -- dictionary-compressed (4 distinct values).
    decision_source  LowCardinality(String) DEFAULT '',
    risk_score Float32,
    detail     String,  -- JSON-serialised serde_json::Value
    -- Bloom-filter skip index on agent_id:
    -- agent_id is the 3rd element of ORDER BY so ClickHouse cannot use the
    -- primary sparse index for WHERE agent_id = '...' queries.  A bloom-filter
    -- skip index lets the engine skip entire 8192-row granules that cannot
    -- contain the target agent, reducing I/O for per-agent audit log lookups by
    -- 90-95% on tables with many tenants.
    INDEX idx_agent_id  agent_id  TYPE bloom_filter GRANULARITY 4,
    INDEX idx_session_id session_id TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree()
-- PARTITION BY toYYYYMM(ts) is recommended for production deployments with >6
-- months of data: enables instant partition-level TTL drops, GDPR erasure via
-- DROP PARTITION, and partition pruning for time-range queries.  It is omitted
-- here so the schema can be applied idempotently on existing tables without
-- requiring a DROP + RECREATE.  New deployments should uncomment this line.
-- PARTITION BY toYYYYMM(ts)
ORDER BY (tenant_id, ts, agent_id)
TTL ts + INTERVAL 365 DAY DELETE
SETTINGS index_granularity = 8192;

-- Optional: replicated variant for multi-node clusters.
-- Replace ENGINE line above with:
--   ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/audit_events', '{replica}')

-- Phase 1 (R10/R11/R12) backfill for existing tables created before this
-- schema rev. New deployments do not need these — `CREATE TABLE IF NOT
-- EXISTS` above already includes the columns. Existing tables: apply
-- once on rollout. Idempotent; ClickHouse rejects the duplicate column
-- but leaves the existing one untouched.
ALTER TABLE agentum.audit_events ADD COLUMN IF NOT EXISTS policy_hash      String                 DEFAULT '';
ALTER TABLE agentum.audit_events ADD COLUMN IF NOT EXISTS advice           String                 DEFAULT '';
ALTER TABLE agentum.audit_events ADD COLUMN IF NOT EXISTS decision_source  LowCardinality(String) DEFAULT '';
