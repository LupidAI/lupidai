# ADR-0001: Audit store is ClickHouse, not Postgres or Scylla

**Status:** accepted
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `audit`, `storage`, `compliance`

## Context

Agentum has three datastores already in play: Postgres (primary state — schema, agents, tenant config, policies-on-disk metadata), Scylla (sessions, leases, agent_cache), and a candidate audit store. Audit events are emitted on every tool-call, policy evaluation, DLP finding, and HTTP request through the gateway — peak rates are ~1000 ev/s per tenant, dominated by append-only writes, with read patterns dominated by time-range scans (compliance reports, anomaly windows, FlightRecorder snapshots). Retention sweeps run daily for free-tier tenants (30-day rolling window) and quarterly for paid tiers.

The choice was: keep events in Postgres alongside schema, in Scylla alongside sessions, or stand up a third store optimized for the access pattern.

## Decision

Audit events are persisted to **ClickHouse**. Postgres holds the schema (policy definitions, tenant metadata, agent_policies rows) only. Scylla holds session and lease state only. The `AuditStore` trait has multiple impls but the production wiring uses `ClickHouseAuditStore`.

## Alternatives considered

- **Postgres-only.** Rejected: write contention with schema CRUD on the hot path; time-series scans degrade under bloat; vacuuming a 50M-row table interferes with operational queries.
- **Scylla-only.** Rejected: session reads and audit writes have wildly different consistency needs (sessions need read-after-write per partition; audit needs durable batch append). Multiplexing the cluster on both workloads complicates capacity planning.
- **One ClickHouse instance per tenant.** Rejected for v1: operational overhead. Multi-tenant within one ClickHouse with tenant_id partitioning is sufficient.
- **Object storage + columnar files (Parquet on S3).** Rejected for v1: query latency unsuitable for the alert/anomaly path that needs sub-second windowing.

## Consequences

- Three datastores to operate, monitor, and back up. Retention, integrity-log, and erasure code all live in `agentum-audit` and target ClickHouse specifically.
- `clickhouse_url` is **required** at startup; the API server will not boot without it.
- Free-tier retention is 30 days, auto-purged. Compliance language must qualify "tamper-evident" claims accordingly. See [`AUDIT_EVENT_LIFECYCLE.md`](../architecture/AUDIT_EVENT_LIFECYCLE.md) GDPR-erasure subsection.
- Schema migrations for ClickHouse live separately from sqlx; they must be coordinated when shipping new event types or columns.
- Cross-store joins (e.g., "all events for an agent that was suspended in the last hour") require app-level fan-out — Postgres for the agent, ClickHouse for the events.

## References

- `crates/agentum-api/src/state.rs:66` — `pub audit_store: Arc<dyn AuditStore>`
- `crates/agentum-api/src/state.rs:774` — concrete `ClickHouseAuditStore` wired into `AppState`
- `crates/agentum-audit/src/store.rs:1346` — `pub struct ClickHouseAuditStore`
- `crates/agentum-audit/src/store.rs:1793` — `impl AuditStore for ClickHouseAuditStore`
- `crates/agentum-core/src/tier_limits.rs:171-210` — free-tier 30-day retention enforcement
- `docs/architecture/AUDIT_EVENT_LIFECYCLE.md` — full pipeline + GDPR-erasure interaction
