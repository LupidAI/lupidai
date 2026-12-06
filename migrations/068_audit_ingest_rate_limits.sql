-- Migration 068: Audit ingest rate-limit configuration (Sprint 2.7.3.3).
--
-- Adds the `audit_ingest_rate_limits` table for storing per-tenant rate-limit
-- configuration for the `/audit/ingest` and `/audit/ingest/batch` endpoints.
--
-- The in-process rate limiter (governor token-bucket) uses the values from
-- this table as its rate/burst parameters. If no row exists for a tenant, the
-- global defaults (2000 events/sec, 5000 burst) are used.
--
-- Configuration is managed via the admin API:
--   PUT /admin/tenant-settings/:tenant_id (sets rate_per_sec + burst_size)
--
-- When the limiter fires, a single `AuditIngestThrottled` audit event is
-- emitted per (tenant, minute) to prevent log flooding. The `retry_after_sec`
-- field in that event is derived from the token refill period.
--
-- NOTE: The runtime enforcement is in-process via the `audit_ingest_limiter`
-- DashMap in AppState — this table is the durable configuration source that
-- survives process restarts without requiring an admin to reconfigure.

CREATE TABLE IF NOT EXISTS audit_ingest_rate_limits (
    tenant_id      TEXT        PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- Maximum sustained events per second (token refill rate).
    rate_per_sec   INTEGER     NOT NULL DEFAULT 2000,
    -- Maximum burst size (token bucket capacity).
    burst_size     INTEGER     NOT NULL DEFAULT 5000,
    -- Whether rate limiting is enabled for this tenant (true by default).
    enabled        BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
