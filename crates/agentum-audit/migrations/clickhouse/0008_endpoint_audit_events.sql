-- R07-C — Endpoint audit events: durable ClickHouse store.
--
-- Apply manually until release-eng wires automated ClickHouse migration:
--
--   clickhouse-client --host localhost --multiquery \
--     < crates/agentum-audit/migrations/clickhouse/0008_endpoint_audit_events.sql
--
-- Or via the HTTP API (one statement per request — split on the blank
-- line separating CREATE TABLE from the subsequent ALTER):
--
--   curl "http://localhost:8123/?database=agentum" --data-binary @- \
--     <<'EOF'
--   CREATE TABLE IF NOT EXISTS endpoint_audit_events ( ... ) ENGINE = MergeTree ...;
--   EOF
--
-- This migration is forward-only and idempotent (CREATE TABLE IF NOT
-- EXISTS + MODIFY TTL is overwrite-safe). Append a new file for any
-- subsequent ClickHouse schema change; never edit this one.
--
-- Schema notes:
--   * ORDER BY (tenant_id, device_id, occurred_at, event_id) is
--     load-bearing. The dominant query is "show me events for this
--     tenant's device in this time window"; preserving that prefix on
--     any future migration keeps `query_endpoint_events` performant.
--   * `payload` carries the full JSON of an `agentum_audit::endpoint::AuditEvent`
--     so a future schema migration on the typed columns does not lose
--     the original record. ZSTD(3) is the sweet spot between CPU cost
--     and ratio for prompt-shaped JSON.
--   * `body_redacted` is intentionally Nullable + ZSTD(3); R07-D adds a
--     sibling `body_raw` column once R06b lands raw retention. Do NOT
--     add `body_raw` here — that is a separate ticket (R07-D).
--   * Bloom-filter skip indexes on `kind` and `pii_kinds` accelerate
--     dashboard queries that filter on event kind or PII category.
--   * Per-tier TTL (`free` 30 d, `paid`/`enterprise` 365 d) matches
--     `agentum_core::tier_limits` and is enforced by ClickHouse's
--     background merge — no cron required.

CREATE TABLE IF NOT EXISTS endpoint_audit_events (
    tenant_id      UUID,
    device_id      UUID,
    agent_id       UUID,
    event_id       UUID,
    occurred_at    DateTime64(6, 'UTC'),
    received_at    DateTime64(6, 'UTC'),
    kind           LowCardinality(String),
    severity       LowCardinality(String),
    payload        String CODEC(ZSTD(3)),
    body_redacted  Nullable(String) CODEC(ZSTD(3)),
    pii_kinds      Array(LowCardinality(String)),
    segment_id     UUID,
    tenant_tier    LowCardinality(String),
    INDEX bf_kind kind TYPE bloom_filter GRANULARITY 1,
    INDEX bf_pii  pii_kinds TYPE bloom_filter GRANULARITY 1
) ENGINE = MergeTree
  PARTITION BY toYYYYMM(occurred_at)
  ORDER BY (tenant_id, device_id, occurred_at, event_id);

ALTER TABLE endpoint_audit_events
  MODIFY TTL
    occurred_at + INTERVAL 30  DAY DELETE WHERE tenant_tier = 'free',
    occurred_at + INTERVAL 365 DAY DELETE WHERE tenant_tier IN ('paid','enterprise');
