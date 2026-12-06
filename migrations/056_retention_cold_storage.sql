-- Migration 056: Tiered retention cold-storage directory (Sprint 2.5.3, Task 2.5.3.1).
--
-- The tiered retention engine transitions audit events from the hot tier
-- (ClickHouse `audit_events`) to a cold tier (compressed JSONL files on the
-- filesystem or a mounted bucket) when they age past `retention_hot_days`,
-- and deletes cold files after `retention_cold_days`. Hot/cold age thresholds
-- are already persisted via `tenant_settings.compliance_overrides` (migration
-- 054) and resolved through `agentum_compliance::effective_retention_days`.
--
-- This migration adds a per-tenant optional override for the cold-storage
-- location so SaaS tenants can point at tenant-specific buckets / directories
-- while on-prem single-tenant deployments fall back to the process-wide
-- `AgentumConfig.retention_cold_storage_dir`.
--
-- Resolution order (see `agentum_audit::retention::resolve_cold_dir`):
--   1. `tenant_settings.retention_cold_storage_dir` — per-tenant override.
--   2. `AgentumConfig.retention_cold_storage_dir` — deployment default.
--   3. `<policies_dir>/../retention` — fallback so the engine never writes
--      to an unexpected path by accident.
--
-- Storage notes:
--   * TEXT for sqlx::Any portability across PG + SQLite test harness
--     (same precedent as migrations 040/054/055).
--   * Path values are validated at the API layer: absolute, no `..` segments,
--     no URL schemes (cold export to S3/GCS is a future sprint).

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS retention_cold_storage_dir TEXT;
