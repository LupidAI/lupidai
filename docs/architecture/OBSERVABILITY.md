# Observability — endpoint to central audit pipeline

**TL;DR** — After D.1a moved Shield's decisioning to the endpoint, central stopped seeing every request. Observability had to be re-earned without putting central back on the hot path. The pipeline: producer call sites emit `Arc<AuditEvent>` into a bounded flume MPSC ring; a dedicated std::thread flusher drains it into rolling NDJSON segments, each closed by a blake3 merkle root and an ed25519 signature chained to the previous segment's root; a second std::thread shipper zstd-compresses and POSTs segments to central over HTTP; central's `/api/v1/logs` verifies (sig, merkle, prev-root chain, seq monotonicity), TOFU-pins the device's pubkey on first sight, and fans out to a broadcast channel that drives the dashboard's SSE feed. Per-request budget <5 µs; total subsystem RSS <50 MB; end-to-end lag budget 1.5 s p50, 5 s p99.

## The problem statement

Pre-D.1a, Shield called central on every request — every decision was a row in central's DB by construction. D.1a moved decisioning to the endpoint for latency reasons (see [POLICY_DISTRIBUTION.md](POLICY_DISTRIBUTION.md)). The new architecture is secure and fast, but from central's vantage point the fleet went dark: central has no idea which tools agents are calling, which rules fired, which events got blocked. An operator dashboard showing "0 activity" on a 10k-Shield fleet would be worse than no dashboard.

O.1–O.7 is the design that reconciles: **central sees every decision, but never on the hot path.** Decisions are buffered on the endpoint, rolled into signed segments, shipped asynchronously, and verified on arrival. The tamper-evident chain means a compromised endpoint can drop or edit evidence but not hide the gap.

## End-to-end data flow

```
 producer call sites                 endpoint (agentum-audit crate)
 ─────────────────────                ─────────────────────────────
  gateway::proxy                     ┌─────────────────────────┐
  llm_filter::arg_filter      Arc<AuditEvent>    flume MPSC      │
  enforcer                    ───────────────▶ (65 536 slots)    │
  launcher                                                       │
  eBPF ringbuf consumer (fut)                                    │
                                          │ recv (blocking)      │
                                          ▼                      │
                               ┌──────────────────────┐          │
                               │ agentum-audit-flush  │ std::thread
                               │ (NDJSON append,       │          │
                               │  blake3 per-line idx, │          │
                               │  rotate on 4 MiB/1 s) │          │
                               └──────────┬───────────┘          │
                                          │ finalize: merkle +   │
                                          │ ed25519-sign +       │
                                          │ atomic .sig rename   │
                                          ▼                      │
                               .seg / .idx / .sig files           │
                                          │                      │
                                          │ OnFinalize callback  │
                                          ▼                      │
                               ┌──────────────────────┐          │
                               │ agentum-audit-ship   │ std::thread
                               │ (zstd-3, 3-frame     │          │
                               │  layout, backoff,    │          │
                               │  circuit breaker,    │          │
                               │  disk cap eviction)  │          │
                               └──────────┬───────────┘          │
                                          │                      │
                                          │  POST /api/v1/logs   │
                                          ▼                      │
                          ┌────── central (agentum-api) ──────┐  │
                          │  unframe → zstd decode → parse    │  │
                          │  manifest → verify_strict sig →   │  │
                          │  recompute merkle → check prev-   │  │
                          │  root chain → TOFU pubkey pin →   │  │
                          │  seq monotonic → store + 202      │  │
                          │            │                       │  │
                          │            ▼                       │  │
                          │   EndpointLogStore (in-memory)     │  │
                          │            │                       │  │
                          │            ▼                       │  │
                          │   tokio::broadcast::Sender         │  │
                          │            │                       │  │
                          │            ▼                       │  │
                          │   GET /api/v1/logs/stream (SSE) ──▶│──▶ dashboard
                          │   GET /api/v1/logs/recent          │  │
                          │   GET /api/v1/logs/devices         │  │
                          └────────────────────────────────────┘
```

## Why each hop looks the way it does

### Producer → ring: `flume` over `tokio::mpsc` / `crossbeam` / `rtrb`

The channel needs two unusual properties simultaneously. Producers are tokio tasks and must `try_send` non-blocking (no `.await` on the hot path). The consumer is the flusher, which does CPU-bound compression + signing in a `std::thread` and needs a blocking `recv_timeout`. Neither `tokio::sync::mpsc` (async consumer) nor `crossbeam::ArrayQueue` (no blocking recv with timeout) nor `rtrb` (SPSC only — we have ≥5 producers) covers both. `flume` exposes both on the same channel.

Ring capacity 65 536 default (~16 MB resident upper bound), sized for burst tolerance at 2k+ concurrent agents per Shield. Default mode drops newest on full + increments `dropped_count` + logs at power-of-two thresholds. Strict mode returns `EmitError::Full` so the caller can fail-closed.

`Arc<AuditEvent>` in, not by value: producer allocates once, flusher doesn't re-clone.

### Flusher in `std::thread`, not a tokio task

Rotation-time work is serialize + blake3 + ed25519 sign + fsync. That's CPU/IO-bound and sits on the thread for tens of milliseconds per segment. Handing it a tokio worker from the shared pool would steal cycles from proxy request handling. A dedicated `std::thread` named `agentum-audit-flush` (visible in `ps -T`, EDR allowlists, perf-top) isolates the work. Same argument, same answer for `agentum-audit-ship`.

### NDJSON over protobuf

Segment wire format is newline-delimited JSON. Protobuf is a later optimization; NDJSON keeps the sprint reviewable and interoperable with every log tool in existence. The tamper-evidence chain (merkle + prev-root) is independent of wire format, so a future protobuf migration is a change to the segment encoder, not the chain protocol.

### blake3 over sha256

blake3 is ~4× faster than sha256 on every CPU Agentum runs on and covers the same threat model (preimage + collision resistance at the evidence-integrity tier). The endpoint's throughput budget is <5 µs per event; blake3 fits, sha256 marginally doesn't. Central recomputes merkle roots, so the choice propagates across both ends.

### File-backed ed25519 over TPM

For the first production tier, ed25519 seed lives in `/var/lib/agentum/keys/device.ed25519` at `0600` under the Shield daemon user. TPM-backed signing is deferred: the infrastructure to provision TPM-sealed keys at install time across heterogeneous fleets is itself a multi-sprint project. File-backed is the cheapest honest tier; the key fingerprint is logged on first boot so operators can register it out-of-band.

### `broadcast` channel (not `mpsc`) for SSE fan-out

Multiple dashboard clients subscribe; each must see every accepted segment; a slow subscriber must never stall ingest. `tokio::sync::broadcast` fits: non-blocking `send`, lagged subscribers receive a `Lagged` marker and keep going. An `mpsc`-per-subscriber design would force the ingest path to fan out and could stall on a slow subscriber. Capacity 256 per subscriber = ~50 s of lag tolerance at 4 MiB segments.

## Tamper evidence model

Every segment is closed by a manifest:

```
SegmentManifest {
    seq:           u64,        // monotonic per device
    prev_root:     [u8; 32],   // merkle_root of segment N-1, or zeros
    merkle_root:   [u8; 32],   // tree over blake3 of each event line
    record_count:  u64,
    first_ts:      u64,
    last_ts:       u64,
    signature:     [u8; 64],   // ed25519 over prev_root‖merkle_root‖seq‖count‖first_ts‖last_ts
}
```

**What the chain proves.** Any edit inside an already-signed segment breaks the merkle root, which breaks the signature. Any deleted segment breaks the prev-root chain of the next segment (central tracks last-seen merkle_root per device; a prev_root that doesn't match the stored one is rejected). Replay is rejected by seq monotonicity. Fork — producing a different chain from an old seq — fails the prev-root check against the central-stored chain.

**What an attacker would need to compromise to hide evidence.**

1. **Own the signing key.** `/var/lib/agentum/keys/device.ed25519` is `0600`; requires root on the endpoint. That's a full Shield compromise already.
2. **And** rewrite every subsequent segment's `prev_root` to skip past the omitted ones. Each requires a valid signature, so (1) is still required.
3. **And** cause central to forget the device's last-known merkle_root. With the in-memory registry (current O.5), a central restart erases this — which is why O.5b's persistent store is a production-blocking follow-up.

Short form: **tamper evidence is end-to-end-durable only when central persistence lands.** Until then, a central restart + endpoint compromise together can hide history. Acceptable as a step in a phased rollout; flagged loudly in the sprint security reviews.

**Promote-odd over duplicate-last merkle.** Simpler to verify; because `record_count` is inside the signed message, the second-preimage mitigation that duplicate-last provides is redundant here.

## Latency budget

| Stage | Budget | Contribution |
|---|---|---|
| `try_emit` (no pipeline) | zero alloc, zero syscall | `OnceLock::get` → `None` ≈ 5-10 ns |
| `try_emit` (installed) | <5 µs | `Arc::new` + flume `try_send` ≈ 150-200 ns |
| Per-event append | <10 µs | serde_json + buffered write + blake3(line) ≈ 3-6 µs |
| Per-segment finalize | <50 ms | merkle + ed25519 sign ≈ 5-20 ms on NVMe |
| Flusher wakeup lag | ≤ 250 ms | `recv_timeout=250ms` |
| Durable on disk | ≤ 1.25 s | wakeup + rotate-on-size or rotate-on-time |
| Ship body size | bundle × 0.2 | zstd-3 on JSON, ~600 KiB per 4 MiB segment |
| End-to-end event → central ack | p50 ≤ 1.5 s, p99 ≤ 5 s (healthy) | dominated by flush rotate + zstd + TLS |
| SSE dashboard lag | ≤ 250 ms LAN | broadcast µs + HTTP/SSE framing ms |
| Subsystem RSS | <50 MB | ring 16 MB + segment buffers + queues ~30 MB headroom |

The <5 µs per-request budget is the constraint that forbids any allocation / mutex / syscall on the producer side.

## Fail modes

- **Audit ring full (default).** Drop newest, increment counter, log at power-of-two drops. Enforcement continues.
- **Audit ring full (strict mode).** Return `EmitError::Full` so the caller can fail the request. Off by default; for operators who demand zero evidence gaps.
- **Disk cap exceeded.** Shipper evicts oldest pending segment + logs `disk_cap_exceeded`. Today this silently discards evidence; an `AuditGap` marker into the next successful flush is a deferred item.
- **Circuit breaker open.** N consecutive transient failures → cooldown, retry backoff. Shipper doesn't spin at 100% CPU against a down central.
- **Quarantine on permanent reject.** 4xx (except 408/429) → move to `quarantine_dir` instead of delete. Central rejected it but the segment may still be evidence for the operator to inspect.

Enforcement is fail-closed; audit is fail-open. The product must keep enforcing when audit is saturated; strict mode exists for deployments that won't tolerate silent evidence gaps.

## Trade-offs accepted explicitly

These are documented as production-blocking in the sprint security reviews and repeated here so nobody takes them as "done":

- **TOFU pubkey pinning (O.5).** A device's first segment registers its pubkey; subsequent segments must match. Permissive first-boot, strict thereafter. Rotation is out-of-band enrollment (D.1c, deferred). Risk: the first segment from a spoofed device is trusted. Mitigation shape: enrollment-bound registration replacing TOFU.
- **In-memory central store (O.5).** `EndpointLogStore` is a process-global `OnceLock<Arc<_>>`. Restart = lose recent segments + the device registry + last-known merkle roots. **This is the single biggest gap against a mature tamper-evidence claim.** O.5b is the follow-up; Postgres-partitioned-by-(tenant, day), ClickHouse upgrade path beyond 10M events/day.
- **No mTLS yet.** `POST /api/v1/logs` is plain HTTP today. The signature provides integrity and ties the caller to the TOFU-pinned pubkey, but transport-level identity + rate-limiting are mTLS's job. Recommended deployment until mTLS lands: bind the route behind a reverse proxy doing client-cert validation.
- **No per-tenant rate limit on ingest.** Central-side DoS mitigation is mTLS + rate limit; until both ship, ingest accepts any signed segment from any registered device.
- **Disk-cap eviction silently discards evidence.** Logged but not injected back as an in-band `AuditGap` event. Follow-up.
- **Unbounded `quarantine_dir`.** Operator responsibility today; an age-based reaper is a follow-up.

## Producer coverage status

O.4 wired Gate 3 (`llm_filter::arg_filter` → `gateway::proxy` → `try_emit(ArgRedaction)`) as the reference producer, proving the wiring contract end-to-end. Remaining producers are follow-up work (O.4b):

- Gateway enforcer final decision → `DecisionEmitted`
- Launcher shield attach/detach → `ShieldState`
- eBPF ringbuf consumer → `KernelEvent`
- Gateway proxy entry → `RequestReceived`

The pattern — `try_emit(EventKind::Foo { ... })` where `try_emit` returns `bool` and is a no-op when no pipeline is installed — is the copy-pasteable contract. `try_emit` never returns `Result`; a `Result<(), E>` would push every call site into `let _ = try_emit(...)` with no real handling.

## Global sink, and the OnceLock deadlock

A daemon has exactly one audit pipeline; threading an `AuditSink` handle through every struct constructor that might emit is pure friction. O.4 introduced `endpoint::global`:

```rust
pub fn install_global(sink: AuditSink) -> Result<(), ...>;
pub fn global() -> Option<&'static AuditSink>;
pub fn try_emit(event: AuditEvent) -> bool;
```

The first integration-test attempt wired `install_global(sink.clone())` inside `AuditPipeline::start_with_transport`. This deadlocked: the `OnceLock` stored a cloned `Sender` for the process lifetime, so the flusher thread's `recv` never saw a channel disconnect when the pipeline was dropped in the test, and `FlusherHandle::Drop` blocked forever on `JoinHandle::join`. Fix: `install_global` is an explicit opt-in method that the daemon's `main()` calls, not something `start` does implicitly. Tests construct pipelines without installing globals and get clean thread-join on drop. Daemons pay "process-lifetime" semantics explicitly.

The lesson: global state should be opt-in, not a side effect of construction. Applied across future subsystems.

## Cross-references

- Adjacent: [SHIELD.md](SHIELD.md) (runs the producers), [LLM_INTERCEPTION.md](LLM_INTERCEPTION.md) (emits Gate 3 decisions), [POLICY_DISTRIBUTION.md](POLICY_DISTRIBUTION.md) (uses the same signed-manifest byte-layout pattern for policy manifests).
