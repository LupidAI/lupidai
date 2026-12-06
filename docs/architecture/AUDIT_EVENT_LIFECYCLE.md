# Audit Event Lifecycle

## What this is

How an audit event travels from an emit site (an enforcement decision in `enforcer.rs`, a DLP finding in `agentum-dlp`, an SSE filter rewrite in `agentum-llm-filter`) to permanent ClickHouse storage, while also being broadcast to in-process subscribers (anomaly engine, alert bridge, FlightRecorder snapshots, webhook dispatchers, SSE streams).

The audit pipeline is the integration backbone — touching it without understanding the broadcast/best-effort semantics is the most common source of hard-to-reproduce bugs (see audit finding D3).

## End-to-end flow

The path from `emit_blocking()` to ClickHouse + subscribers.

1. **Emit.** The caller (e.g., `enforcer.rs`, `policy.rs`, `sse.rs`, `dlp/`) constructs an `AuditEvent` and calls `emit_blocking(event)` on the audit pipeline. The "blocking" name is historical — it does not block on storage; it pushes onto an in-process queue.
2. **In-process broadcast.** The event is published on the `FlightRecorder` broadcast channel (`crates/agentum-audit/src/flight_recorder.rs`, `BROADCAST_CAPACITY = 16_384`). Subscribers (anomaly engine, alert bridge, webhook dispatcher, audit-stream SSE handler, snapshot recorder) receive via their own `rx.recv()`. Lagged subscribers drop events; emit is never back-pressured.
3. **Annotate + mask.** `AuditPipeline::annotate_and_mask` runs the event through the tenant's masking policy. Sensitive fields (user_email, actor) are HMAC'd, redacted, dropped, or encrypted depending on tenant config. This is synchronous on the emit thread.
4. **Endpoint sink (Shield only).** On `agentum-shield`, events are pushed onto a flume bounded channel (`crates/agentum-audit/src/endpoint/sink.rs`); the ringbuf consumer (eBPF/uprobe → userspace) and direct emitters share this channel.
5. **Endpoint shipper (Shield only).** A background task batches events (~1000 events or 5 s) and POSTs to the cloud `/audit/batch` endpoint. The shipper retries with backoff; on persistent failure it spills to local disk.
6. **API ingest + ClickHouse write.** API receives the batch (or direct emits from in-process callers like the gateway) at `crates/agentum-api/src/routes/audit.rs` and calls `state.audit_store.write_batch(&events)` — the concrete impl is `ClickHouseAuditStore` (`crates/agentum-audit/src/store.rs`; the `audit_store` field is declared at `crates/agentum-api/src/state.rs:67`, constructed at `:680`, wrapped as `Arc<dyn AuditStore>` at `:691`). See [`ADR-0001`](../decisions/ADR-0001-clickhouse-audit-store.md).
7. **Integrity append + post-batch broadcast.** `IntegrityStore::anchor_batch_async` appends the batch's merkle hash to the per-tenant integrity log. `FlightRecorder::on_batch_flush` then notifies subscribers that a batch was durably written (used by the alert bridge to mark events shipped, and by FlightRecorder snapshots to know what's safe to evict).

This flow is genuinely seven steps — there is no decision cache or reload concept here. It is purely streaming with two storage touches (ClickHouse for events, integrity log for the merkle chain).

## Schema additions since the original briefing

The `AuditEvent` struct (`crates/agentum-core/src/models/audit.rs`) and the matching ClickHouse `audit_events` table have absorbed four new columns from recent work. These are non-breaking — every emitter writes them as empty-string / `None` for events that don't carry the corresponding signal, and pre-addition rows deserialize cleanly via `#[serde(default)]`.

| Column | Rust type | ClickHouse type | Source | Populated for |
|---|---|---|---|---|
| `policy_hash` | `String` (empty-string-as-absent) | `String DEFAULT ''` | R10 / cedar observability | Every decision-emitting site. SHA-256 hex (64 chars) of the Cedar `PolicySet` that produced the decision. |
| `advice` | `Vec<String>` (encoded comma-joined on the wire) | `String DEFAULT ''` (joined) | R11 / cedar observability | Every decision event. Comma-joined `@advice(...)` annotation values from contributing policies. Encoded via `encode_advice_column` so Postgres + SQLite + ClickHouse store an identical shape. |
| `decision_source` | `String` (empty-string-as-absent) | `LowCardinality(String) DEFAULT ''` | R12 / cedar observability | Decision events only. One of `central_evaluated` / `central_cache_hit` / `local_pdp_evaluated` / `local_pdp_cache_hit`. |
| `agent_user_id` | `Option<String>` | `Nullable(String)` | U01a / user analytics | Tool-call audit events that resolved a session-to-user binding. Deterministic UUIDv5 derived from `(tenant, agent, canonical_user_id)`. Stable across session expiration so behavioral metrics can group by user. |

ClickHouse `audit_events` evolves at runtime via `ClickHouseAuditStore::ensure_schema()` (`crates/agentum-audit/src/store.rs`), which idempotently appends `ALTER TABLE ... ADD COLUMN IF NOT EXISTS ...` for every additive column. The Postgres `audit_events` test-fixture schema and the SQLite test-fixture schema in `crates/agentum-api/src/lib.rs` carry the same columns for parity. `migrations/092_audit_decision_metadata.sql` is the production Postgres migration that adds the R10/R11/R12 columns; the `agent_user_id` column was added in migration `097_agent_users.sql` (renumbered from the original `094` to clear a collision with main's `094_cedar_policies.sql` ADR-0009 migration).

## GDPR erasure ↔ hash-chain interaction

The integrity log builds a merkle chain over event canonical bytes. When a user invokes GDPR Article 17 (right-to-erasure), `ErasureEngine` (`crates/agentum-audit/src/erasure.rs`) rewrites identifying fields to `[ERASED]` in ClickHouse — which **deliberately breaks** the hash chain for affected batches.

This is **not a bug**. The integrity log itself records the erasure operation as a tombstone row, so an auditor can see *that* an erasure happened without seeing *what* was erased. The legal basis (Art 17 supersedes tamper-evidence guarantees for personal data) is documented at `crates/agentum-audit/src/erasure.rs` (the `# Hash-chain tradeoff` doc-comment).

Implication: any compliance language claiming "tamper-evident forever" is wrong without qualification. Tamper-evidence holds for batches that have not been erased; once a batch is erased, its merkle hash will not verify. Retention specifics — including the free-tier 30-day auto-purge — live in [`ADR-0001`](../decisions/ADR-0001-clickhouse-audit-store.md). Free-tier purge is enforced by `crates/agentum-core/src/tier_limits.rs:171-210`.

## Key design choices

- **ClickHouse for audit events** — [`ADR-0001`](../decisions/ADR-0001-clickhouse-audit-store.md). Audit is time-series append, distinct access pattern from Postgres (schema) and Scylla (sessions).
- **Best-effort broadcast (drop-on-lag).** `BROADCAST_CAPACITY = 16_384`, ~3 minutes at 100 ev/s, ~16 s at 1000 ev/s. Lagged subscribers drop; emit never blocks. Slow webhooks must not back-pressure enforcement.
- **Erasure breaks the hash chain by design.** Documented in `erasure.rs`; the integrity log records the operation as a tombstone.
- **Free-tier retention is 30 days, auto-purged.** `tier_limits.rs:171-210`. Compliance claims must qualify.

## Common mistakes

- **Awaiting the broadcast to confirm delivery.** Subscribers are not awaited. If you need to know an event reached storage, watch for the `on_batch_flush` callback — not the broadcast.
- **Adding a new subscriber that processes events synchronously.** Subscribers must drain promptly; a slow subscriber evicts itself when its lag exceeds 16,384 events. Audit finding D3 calls out a subscriber-implementation pitfall here.
- **Assuming integrity verification covers erased batches.** It doesn't. By design.
- **Claiming "audit captures everything" for free-tier customers.** 30-day rolling window; older events are gone.
- **Assuming `emit_blocking` actually blocks.** The name is historical; it returns as soon as the queue accepts the event.

## See also

- [`ADR-0001`](../decisions/ADR-0001-clickhouse-audit-store.md) — datastore choice + retention specifics
- [`MITM_PIPELINE.md`](MITM_PIPELINE.md) — gateway emit sites (ToolUseAllowed/Denied, DlpFinding)
- [`SDK_ENFORCEMENT_MODEL.md`](SDK_ENFORCEMENT_MODEL.md) — SDK emit sites (post-flight rewrite events)
