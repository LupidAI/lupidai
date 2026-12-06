use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossbeam_queue::ArrayQueue;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::interval;

use agentum_core::models::audit::{AuditEvent, AuditEventType, EventClassification, Severity};

use crate::integrity::{group_batch_by_tenant, AppendIntegrity, IntegrityStore, PerTenantBatch};
use crate::pipeline::AuditPipeline;
use crate::store::AuditStore;

/// Bounded broadcast channel capacity for fan-out subscribers (e.g. the
/// per-tenant webhook dispatcher). Lagged subscribers drop events rather than
/// back-pressuring the emit path — fan-out is best-effort by design.
/// 32 768 holds ~6 minutes at 100 ev/s, ~33 s at 1000 ev/s — enough headroom
/// that the anomaly engine (the highest-volume subscriber, processing every
/// non-critical event for AuthSpike/BulkAccess/Enumeration baselines) does
/// not lose detection inputs under bursty audit load. Memory cost: 32 768 ×
/// ~256 B/event ≈ 8 MB resident per FlightRecorder. Bumped from 16 384
/// to give the audit→alert bridge headroom under burst (lag is now metricked
/// at warn level via `agentum_audit_broadcast_lagged_total`).
const BROADCAST_CAPACITY: usize = 32_768;

/// Lock-free ring buffer capacity.
/// 65 536 slots × ~256 bytes/event ≈ 16 MB resident.
/// Power-of-two sizing aligns with ArrayQueue internals and provides ~6.5×
/// headroom over the previous 10 000-slot limit, which saturated under burst
/// audit loads at >2 000 concurrent agents.
const QUEUE_CAPACITY: usize = 65_536;
const BATCH_SIZE: usize = 1_000;
/// Maximum time between forced flushes (slow-path timer).
const FLUSH_INTERVAL_MS: u64 = 100;
/// Fast-path flush: trigger if queue has accumulated this many events within 10 ms.
/// Keeps audit query latency low at moderate load without extra syscalls at high load.
const EARLY_FLUSH_SIZE: usize = 10;
/// Fast-path poll interval — only fires a flush when EARLY_FLUSH_SIZE is reached.
const EARLY_FLUSH_INTERVAL_MS: u64 = 10;
/// Dead-letter queue: max number of failed batches to keep for retry.
/// 10 batches × 1000 events = up to 10 000 events held for retry.
const DLQ_CAPACITY: usize = 10;
/// Base retry interval for the dead-letter queue.  The circuit breaker doubles
/// this on each consecutive failure (exponential backoff) up to MAX_RETRY_SECS.
const RETRY_INTERVAL_SECS: u64 = 30;
/// Circuit breaker ceiling: backoff will not exceed 5 minutes regardless of
/// how many failures have accumulated.
const MAX_RETRY_SECS: u64 = 300;
/// After this many consecutive full-DLQ-flush failures the circuit is considered
/// "open" and each retry logs at ERROR instead of WARN.
const CIRCUIT_OPEN_THRESHOLD: u32 = 6;

/// OPEN-12 (A): bounded dead-letter queue for failed integrity (Merkle-chain)
/// row writes. Each entry is one per-tenant group whose `IntegrityStore::append`
/// failed after the events already landed. Previously such a failure was logged
/// once and abandoned, leaving a permanent gap in the hash chain. We now retry
/// these on the same DLQ tick as the event DLQ. One group ≈ one tenant per
/// flush batch; 64 holds a healthy backlog while bounding memory under a
/// sustained integrity-store outage. Overflow is surfaced via
/// `agentum_audit_integrity_dlq_permanent_loss_total` and still leaves the
/// (already-committed) events intact — verification treats a missing integrity
/// row as a gap, never as tamper.
const INTEGRITY_DLQ_CAPACITY: usize = 64;

/// Capacity for the per-subscriber lossless critical-event MPSC channel.
/// 4 096 slots × ~256 bytes/event ≈ 1 MB resident per subscriber. Overflow
/// blocks the writer for up to 500 ms before falling through to a
/// log-and-drop with a Prometheus counter.
const CRITICAL_MPSC_CAPACITY: usize = 4_096;

/// Maximum duration the flush loop will block waiting for a critical-event
/// MPSC receiver to consume events before dropping. 500 ms is enough to
/// tolerate transient subscriber stalls without blocking the entire pipeline.
const CRITICAL_SEND_TIMEOUT_MS: u64 = 500;

/// Bounded queue of "critical event was dropped" records pending alert
/// emission. The flush loop drains this after each `drain_and_flush` and
/// synthesises an `OperationalAlert` audit event per record. Bounded so a
/// catastrophic outage cannot OOM the process; if full, additional drops
/// are accounted for via `agentum_audit_critical_drop_alerts_overflow_total`
/// and operators rely on the existing `agentum_audit_critical_dropped_total`
/// counter for the true count.
const DROPPED_ALERTS_CAPACITY: usize = 1024;

/// Maximum number of OperationalAlert events the flush loop will synthesise
/// in a single tick. Bounds CPU work per tick during a sustained drop storm
/// so the rest of the audit pipeline keeps moving. Excess records remain in
/// `dropped_alerts` and are processed on subsequent ticks.
const MAX_DROP_ALERTS_PER_TICK: usize = 100;

/// Result of an explicit flush request. Returned by `flush_with_report`
/// to the admin endpoint so operators can confirm the flush actually
/// drained the in-memory ring.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FlushReport {
    /// Number of events drained from the ring buffer in this flush call.
    pub drained: usize,
    /// DLQ depth observed *after* the flush completed. Non-zero means
    /// previous flushes failed to write and the events are still pending
    /// retry.
    pub dlq_depth_after: usize,
}

/// Result of an explicit DLQ retry request. Counts are at batch
/// granularity — not event granularity — because retry pushes whole
/// batches back into `write_batch`. Multiply by batch size to estimate
/// affected event count.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RetryDlqReport {
    /// Number of batches we attempted to flush in this call.
    pub attempted: usize,
    /// Of those, how many succeeded and were removed from the DLQ.
    pub succeeded: usize,
    /// Of those, how many failed and were re-queued at the back of the
    /// DLQ for the next retry tick. May exceed `attempted - succeeded`
    /// if the DLQ overflowed during requeue.
    pub failed: usize,
    /// DLQ depth observed *after* the retry completed.
    pub dlq_depth_after: usize,
}

/// Distinguishes lossless critical-event subscribers (anomaly engine,
/// SIEM dispatcher) from best-effort broadcast subscribers (webhook
/// dispatcher, SSE bridges). Surfaced in `registered_subscribers()` so
/// operators can confirm which background consumers are alive without
/// having to grep the codebase.
#[derive(Debug, Clone, Copy, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubscriberKind {
    /// Lossless MPSC subscriber (`subscribe_critical_named`). Drop here
    /// is a hard error — events queue up to 4 096 then block the flush
    /// path.
    Critical,
    /// Best-effort broadcast subscriber (`subscribe_named`). Drop here
    /// is silent — lagged subscribers see `RecvError::Lagged(n)`.
    Broadcast,
}

/// One registered subscriber as seen by `registered_subscribers()` and
/// the SuperAdmin /flight-recorder snapshot endpoint. Identifies the
/// consumer by name + kind so operators can verify wiring at runtime.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SubscriberInfo {
    pub name: String,
    pub kind: SubscriberKind,
    pub registered_at: chrono::DateTime<chrono::Utc>,
}

/// RAII handle returned by the named-subscribe methods. The handle is
/// the lifetime authority: while it is alive, the subscriber appears in
/// `registered_subscribers()`. Dropping the handle deregisters
/// regardless of whether the underlying receiver is still alive — keep
/// the handle paired with the long-lived receiver in the spawning task.
pub struct SubscriberHandle {
    id: u64,
    registry: Arc<Mutex<HashMap<u64, SubscriberInfo>>>,
}

impl Drop for SubscriberHandle {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.remove(&self.id);
        }
    }
}

/// In-process counters for permanent DLQ loss. The same numbers are
/// also pushed to Prometheus via `metrics::counter!`, but having them
/// readable on the recorder lets the SuperAdmin /flight-recorder
/// snapshot endpoint surface "real data loss happened" to the UI
/// without any operator having to scrape Prometheus.
///
/// Both fields are monotonic; the API endpoint exposes them as raw
/// totals and the frontend renders a banner whenever the values are
/// non-zero.
///
/// `events` is incremented BY `batch_len` whereas `batches` is
/// incremented by one — operators get both granularities so a small
/// number of large batches and a large number of small batches surface
/// distinctly.
#[derive(Debug, Default)]
pub struct DlqLossCounters {
    pub batches: AtomicU64,
    pub events: AtomicU64,
}

impl DlqLossCounters {
    fn record_loss(&self, batch_len: usize) {
        self.batches.fetch_add(1, Ordering::Relaxed);
        self.events.fetch_add(batch_len as u64, Ordering::Relaxed);
    }
}

/// Internal request payload sent over `flush_tx` to the flush loop.
/// Carries a `oneshot::Sender` so the caller can await the result.
enum LoopRequest {
    Flush(oneshot::Sender<FlushReport>),
    RetryDlq(oneshot::Sender<RetryDlqReport>),
}

/// One queued "critical event drop" awaiting OperationalAlert emission.
/// Captured at the moment of drop so the synthesised alert preserves the
/// exact event identity even if the flush loop is several ticks behind.
#[derive(Debug, Clone)]
struct DroppedAlertRecord {
    dropped_event_id: uuid::Uuid,
    dropped_event_type: AuditEventType,
    tenant_id: String,
    dropped_at: chrono::DateTime<chrono::Utc>,
}

/// High-throughput audit event recorder.
///
/// Callers push events into a lock-free `ArrayQueue` (40–60 ns per push, no lock,
/// no Tokio waker); a background task drains the queue and batch-flushes to the
/// store every 100 ms or 1 000 events.
///
/// Failed batches are held in a bounded dead-letter queue (DLQ) and retried
/// every 30 seconds. If the DLQ is full, excess failed batches are dropped with
/// a tracing::error! — operators should alert on this metric.
///
/// # Compliance-critical event path
///
/// Events matching `AuditEventType::is_compliance_critical()` use a separate,
/// **lossless MPSC path** instead of the best-effort broadcast. Subscribers
/// call `subscribe_critical()` to receive a bounded MPSC receiver. If a
/// receiver's buffer is full, the flush loop blocks for up to 500 ms before
/// dropping the event with a `audit_critical_dropped_total` metric increment
/// and an `OperationalAlert` anomaly trigger.
///
/// # Comparison with the previous mpsc-based implementation
///
/// | Path             | Previous (mpsc::try_send) | New (ArrayQueue::push) |
/// |------------------|---------------------------|------------------------|
/// | emit_blocking()  | ~150-200 ns (lock + CAS)  | ~40-60 ns (CAS only)   |
/// | emit().await     | ~300-500 ns (yield point) | ~40-60 ns (no yield)   |
pub struct FlightRecorder {
    /// Lock-free multi-producer ring buffer.  Producers push; the flush task pops.
    queue: Arc<ArrayQueue<AuditEvent>>,
    /// Dead-letter queue for failed batches. Held on the struct so admin
    /// observability endpoints can report depth and pressure without
    /// scraping Prometheus.
    dlq: Arc<ArrayQueue<Vec<AuditEvent>>>,
    /// OPEN-12 (A): dead-letter queue for failed integrity-row writes. A
    /// per-tenant group lands here when `IntegrityStore::append` fails after
    /// the events already committed; the flush loop re-attempts it on the same
    /// retry tick as the event DLQ. Held on the struct so the admin
    /// /flight-recorder snapshot can report depth.
    integrity_dlq: Arc<ArrayQueue<PerTenantBatch>>,
    /// Admin-request channel to the flush loop. Carries `LoopRequest::Flush`
    /// or `LoopRequest::RetryDlq` so admin endpoints can drive the loop
    /// without sharing the store handle on the struct.
    flush_tx: mpsc::Sender<LoopRequest>,
    /// Fan-out channel for out-of-band subscribers (per-tenant webhook
    /// dispatcher, SSE bridges). Each `emit()` also publishes a clone of the
    /// event here. Broadcast is bounded; lagged subscribers drop events.
    /// Storage is unaffected whether the channel has zero or many receivers.
    event_tx: broadcast::Sender<AuditEvent>,
    /// Registry of lossless critical-event subscribers. Each `subscribe_critical()`
    /// call mints a bounded MPSC receiver and synchronously appends its sender
    /// here under a write lock — so events emitted *immediately* after subscribe
    /// are visible to the next `drain_and_flush` tick. The flush loop snapshots
    /// the list under a read lock and distributes critical events to each sender.
    ///
    /// Registration race fix: replaced the prior unbounded MPSC
    /// register channel, which let events emitted between `subscribe_critical()`
    /// and the next `flush_loop` tick miss the new subscriber entirely.
    /// Uses `std::sync::Mutex` (not `tokio::sync::RwLock`) so subscribe is sync
    /// and the lock is never held across awaits — distribution snapshots into a
    /// local Vec before any await.
    critical_subs: Arc<Mutex<Vec<mpsc::Sender<AuditEvent>>>>,
    /// Bounded queue of critical-event drops awaiting OperationalAlert
    /// synthesis. Producers: `distribute_critical` on MPSC overflow.
    /// Consumer: the flush loop, which drains and emits an OperationalAlert
    /// per record after each `drain_and_flush` tick.
    dropped_alerts: Arc<ArrayQueue<DroppedAlertRecord>>,
    /// Named subscriber registry. Each `subscribe_named` /
    /// `subscribe_critical_named` call inserts an entry keyed by a
    /// monotonic id; the returned `SubscriberHandle` removes itself on
    /// drop. Read by `registered_subscribers()` and the admin snapshot
    /// endpoint so operators can see exactly which consumers are wired
    /// up.
    subscribers: Arc<Mutex<HashMap<u64, SubscriberInfo>>>,
    /// Monotonic id source for the registry. `Relaxed` ordering is
    /// sufficient — we just need uniqueness, not synchronization.
    next_subscriber_id: Arc<AtomicU64>,
    /// Cumulative count of batches and events that were permanently
    /// dropped because the dead-letter queue was full. Surfaced via
    /// `dlq_batches_lost()` / `dlq_events_lost()` to the SuperAdmin
    /// /flight-recorder snapshot endpoint, where the UI renders a
    /// banner if the counters are non-zero — non-zero means real
    /// audit data loss occurred and operators should investigate the
    /// upstream store outage that drove the DLQ to full.
    dlq_loss: Arc<DlqLossCounters>,
    /// Cumulative integrity-row write failures. Each failure means a
    /// batch's Merkle commitment never landed — events are still in
    /// the store but the hash chain has a gap. Compliance auditors
    /// will flag a non-zero here. Mirrors the Prometheus counter
    /// `agentum_audit_integrity_write_failures_total`.
    integrity_write_failures: Arc<AtomicU64>,
    /// Cumulative drop-alert queue overflows. When this is non-zero,
    /// the OperationalAlerts UI list is incomplete — drops happened
    /// that won't ever surface as audit events. Mirrors
    /// `agentum_audit_critical_drop_alerts_overflow_total`.
    critical_drop_alerts_overflow: Arc<AtomicU64>,
}

impl FlightRecorder {
    /// Create and spawn the background flush task **without** the masking
    /// pipeline. Used in tests and legacy wiring; production code should use
    /// [`FlightRecorder::with_pipeline`] so every event passes through
    /// tag → mask → store before persistence.
    pub fn new(store: Arc<dyn AuditStore>) -> Self {
        Self::build(store, None, None)
    }

    /// Create and spawn the background flush task with a masking pipeline.
    /// The pipeline runs after the in-memory ring buffer is drained into the
    /// write batch and before `store.write_batch` is called, so emit-path
    /// latency is unaffected (~40-60 ns push).
    pub fn with_pipeline(store: Arc<dyn AuditStore>, pipeline: Arc<AuditPipeline>) -> Self {
        Self::build(store, Some(pipeline), None)
    }

    /// As [`FlightRecorder::with_pipeline`] but also writes a hash-chained
    /// integrity row per (tenant, flush-batch) after the events hit the
    /// store. Event write + integrity write are not
    /// atomic: events land first; if the integrity write then fails it is
    /// logged but not retried. Verification scopes to integrity rows that
    /// are present, so a missing row surfaces as a gap, not as a tamper.
    pub fn with_pipeline_and_integrity(
        store: Arc<dyn AuditStore>,
        pipeline: Arc<AuditPipeline>,
        integrity: Arc<dyn IntegrityStore>,
    ) -> Self {
        Self::build(store, Some(pipeline), Some(integrity))
    }

    fn build(
        store: Arc<dyn AuditStore>,
        pipeline: Option<Arc<AuditPipeline>>,
        integrity: Option<Arc<dyn IntegrityStore>>,
    ) -> Self {
        let queue = Arc::new(ArrayQueue::new(QUEUE_CAPACITY));
        let dlq = Arc::new(ArrayQueue::new(DLQ_CAPACITY));
        let integrity_dlq = Arc::new(ArrayQueue::new(INTEGRITY_DLQ_CAPACITY));
        let (flush_tx, flush_rx) = mpsc::channel::<LoopRequest>(4);
        let (event_tx, _) = broadcast::channel::<AuditEvent>(BROADCAST_CAPACITY);
        let critical_subs: Arc<Mutex<Vec<mpsc::Sender<AuditEvent>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let dropped_alerts = Arc::new(ArrayQueue::new(DROPPED_ALERTS_CAPACITY));
        let subscribers = Arc::new(Mutex::new(HashMap::new()));
        let next_subscriber_id = Arc::new(AtomicU64::new(1));
        let dlq_loss = Arc::new(DlqLossCounters::default());
        let integrity_write_failures = Arc::new(AtomicU64::new(0));
        let critical_drop_alerts_overflow = Arc::new(AtomicU64::new(0));
        tokio::spawn(flush_loop(
            Arc::clone(&queue),
            Arc::clone(&dlq),
            Arc::clone(&integrity_dlq),
            flush_rx,
            Arc::clone(&critical_subs),
            Arc::clone(&dropped_alerts),
            event_tx.clone(),
            Arc::clone(&dlq_loss),
            Arc::clone(&integrity_write_failures),
            Arc::clone(&critical_drop_alerts_overflow),
            store,
            pipeline,
            integrity,
        ));
        Self {
            queue,
            dlq,
            integrity_dlq,
            flush_tx,
            event_tx,
            critical_subs,
            dropped_alerts,
            subscribers,
            next_subscriber_id,
            dlq_loss,
            integrity_write_failures,
            critical_drop_alerts_overflow,
        }
    }

    // Live observability accessors used by the admin /flight-recorder
    // endpoint. All O(1) and lock-free / mutex-free where possible.

    /// Current ring-buffer depth (events queued, awaiting flush).
    pub fn queue_depth(&self) -> usize {
        self.queue.len()
    }

    /// Ring-buffer capacity (constant — `QUEUE_CAPACITY`).
    pub fn queue_capacity(&self) -> usize {
        QUEUE_CAPACITY
    }

    /// Current dead-letter queue depth (failed batches awaiting retry).
    pub fn dlq_depth(&self) -> usize {
        self.dlq.len()
    }

    /// DLQ capacity (constant — `DLQ_CAPACITY`).
    pub fn dlq_capacity(&self) -> usize {
        DLQ_CAPACITY
    }

    /// OPEN-12 (A): current integrity dead-letter queue depth (failed
    /// Merkle-chain rows awaiting retry). Non-zero means the integrity store
    /// (Postgres) is rejecting appends and the affected per-tenant groups are
    /// being retried on the DLQ tick.
    pub fn integrity_dlq_depth(&self) -> usize {
        self.integrity_dlq.len()
    }

    /// OPEN-12 (A): integrity DLQ capacity (constant — `INTEGRITY_DLQ_CAPACITY`).
    pub fn integrity_dlq_capacity(&self) -> usize {
        INTEGRITY_DLQ_CAPACITY
    }

    /// Active critical-event subscriber count.
    pub fn critical_subscriber_count(&self) -> usize {
        self.critical_subs.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// Cumulative count of audit-event batches that were permanently
    /// dropped because the dead-letter queue was full when the flush /
    /// retry path tried to re-queue them. Non-zero means real audit
    /// data loss occurred — operators should investigate the upstream
    /// store outage that drove the DLQ to capacity.
    pub fn dlq_batches_lost(&self) -> u64 {
        self.dlq_loss.batches.load(Ordering::Relaxed)
    }

    /// Cumulative count of individual audit events lost via the same
    /// path as `dlq_batches_lost`. Surfaces event-granularity impact
    /// for SLA reporting (one batch-loss can be 1 to BATCH_SIZE events).
    pub fn dlq_events_lost(&self) -> u64 {
        self.dlq_loss.events.load(Ordering::Relaxed)
    }

    /// Cumulative integrity-row write failures. Each one is a gap in
    /// the per-tenant hash chain — the events themselves are stored
    /// but the Merkle commitment never landed, so the chain-of-custody
    /// proof has a hole. Auditors flag a non-zero here.
    pub fn integrity_write_failures(&self) -> u64 {
        self.integrity_write_failures.load(Ordering::Relaxed)
    }

    /// Cumulative drop-alert queue overflows. Non-zero means the
    /// OperationalAlerts UI list is incomplete — drops happened that
    /// won't ever surface as audit events. Treat the on-page list as
    /// a lower bound during incident review when this is non-zero.
    pub fn critical_drop_alerts_overflow(&self) -> u64 {
        self.critical_drop_alerts_overflow.load(Ordering::Relaxed)
    }

    /// Number of drop records pending OperationalAlert synthesis. Non-zero
    /// means a critical event was dropped within the last flush tick (or
    /// the synthesis loop is back-pressured at MAX_DROP_ALERTS_PER_TICK).
    pub fn pending_drop_alerts(&self) -> usize {
        self.dropped_alerts.len()
    }

    /// Capacity of the pending-drop-alerts queue (constant —
    /// `DROPPED_ALERTS_CAPACITY`).
    pub fn dropped_alerts_capacity(&self) -> usize {
        DROPPED_ALERTS_CAPACITY
    }

    /// Broadcast channel capacity (constant — `BROADCAST_CAPACITY`).
    pub fn broadcast_capacity(&self) -> usize {
        BROADCAST_CAPACITY
    }

    /// Approximate count of active broadcast receivers.
    pub fn broadcast_receiver_count(&self) -> usize {
        self.event_tx.receiver_count()
    }

    /// Subscribe to the live audit event stream. Returns a broadcast receiver
    /// that yields every event passed to `emit()` / `emit_blocking()` after
    /// normalisation + sensitivity tagging. Lagged receivers observe a
    /// `RecvError::Lagged(n)` and then continue — caller decides whether to
    /// skip or resync.
    pub fn subscribe(&self) -> broadcast::Receiver<AuditEvent> {
        self.event_tx.subscribe()
    }

    /// Subscribe to the **lossless** compliance-critical event stream. Returns
    /// a bounded MPSC receiver that yields only events where
    /// `event.event_type.is_compliance_critical() == true`. The receiver is
    /// bounded at 4 096 events; overflow blocks the flush loop for up to
    /// 500 ms before dropping with a `audit_critical_dropped_total` metric.
    ///
    /// Subscribers (anomaly engine, SIEM dispatcher) MUST consume events
    /// quickly or risk blocking the flush path. For best-effort fan-out
    /// (SSE streams, telemetry), use [`FlightRecorder::subscribe`] instead.
    ///
    /// Subscribe to the broadcast stream with a named registration. The
    /// returned [`SubscriberHandle`] keeps the subscriber listed in
    /// `registered_subscribers()` until dropped. Pair the handle with the
    /// long-lived task that holds the receiver so wiring regressions
    /// surface in the snapshot endpoint instead of as silent drops.
    pub fn subscribe_named(
        &self,
        name: impl Into<String>,
    ) -> (broadcast::Receiver<AuditEvent>, SubscriberHandle) {
        let rx = self.event_tx.subscribe();
        let handle = self.register_subscriber(name.into(), SubscriberKind::Broadcast);
        (rx, handle)
    }

    /// Subscribe to the lossless critical stream with a named registration.
    /// Same handle semantics as [`Self::subscribe_named`].
    pub fn subscribe_critical_named(
        &self,
        name: impl Into<String>,
    ) -> (mpsc::Receiver<AuditEvent>, SubscriberHandle) {
        let rx = self.subscribe_critical();
        let handle = self.register_subscriber(name.into(), SubscriberKind::Critical);
        (rx, handle)
    }

    fn register_subscriber(&self, name: String, kind: SubscriberKind) -> SubscriberHandle {
        let id = self.next_subscriber_id.fetch_add(1, Ordering::Relaxed);
        let info = SubscriberInfo {
            name,
            kind,
            registered_at: chrono::Utc::now(),
        };
        if let Ok(mut reg) = self.subscribers.lock() {
            reg.insert(id, info);
        }
        SubscriberHandle {
            id,
            registry: Arc::clone(&self.subscribers),
        }
    }

    /// Snapshot of every currently-registered named subscriber. Used by
    /// the SuperAdmin /flight-recorder endpoint and tests to verify
    /// wiring.
    pub fn registered_subscribers(&self) -> Vec<SubscriberInfo> {
        match self.subscribers.lock() {
            Ok(reg) => reg.values().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn subscribe_critical(&self) -> mpsc::Receiver<AuditEvent> {
        let (tx, rx) = mpsc::channel(CRITICAL_MPSC_CAPACITY);
        // Synchronously register the sender. The lock is held only for a
        // single Vec::push, so contention with the flush-loop snapshot path
        // is microsecond-scale. Subscribers are visible to the very next
        // `drain_and_flush` tick, eliminating the prior MPSC-register race
        // where events emitted between subscribe and the next select! tick
        // bypassed the new subscriber.
        self.critical_subs
            .lock()
            .expect("critical_subs mutex poisoned")
            .push(tx);
        rx
    }

    /// Non-blocking emit — drops if ring buffer is full.
    /// The async signature is kept for API compatibility; no yield point occurs.
    pub async fn emit(&self, event: AuditEvent) {
        debug_assert!(
            event
                .risk_decomposition
                .as_ref()
                .map(|rd| rd.validate().is_ok())
                .unwrap_or(true),
            "risk_decomposition.total does not match weighted component sum (event_type={:?})",
            event.event_type
        );
        // In release builds the debug_assert is compiled out; surface corrupt
        // decompositions via a metric + log so operators can detect emitter bugs
        // without panicking in production.
        #[cfg(not(debug_assertions))]
        if let Some(rd) = &event.risk_decomposition {
            if let Err(delta) = rd.validate() {
                tracing::error!(
                    event_type = ?event.event_type,
                    delta,
                    "risk_decomposition.total mismatches weighted component sum"
                );
                metrics::counter!("agentum_audit_risk_decomposition_corrupt_total").increment(1);
            }
        }
        let event = Self::normalize_tenant(Self::enrich(event)).with_default_sensitivity();
        // Publish to fan-out subscribers first (cheap: no-op when no receivers).
        // Clone so the event can still be pushed into the ring buffer for
        // storage. `send` only errors when there are no active receivers,
        // which is the common path and is silent.
        let _ = self.event_tx.send(event.clone());
        if self.queue.push(event).is_err() {
            tracing::warn!("audit ring buffer full, dropping event");
            metrics::counter!("agentum_audit_events_dropped_total").increment(1);
        }
    }

    /// Synchronous emit — identical to `emit()` since `ArrayQueue::push` is non-blocking.
    /// Preferred on hot paths (enforcer, proxy) because it never yields the Tokio executor.
    pub fn emit_blocking(&self, event: AuditEvent) {
        debug_assert!(
            event
                .risk_decomposition
                .as_ref()
                .map(|rd| rd.validate().is_ok())
                .unwrap_or(true),
            "risk_decomposition.total does not match weighted component sum (event_type={:?})",
            event.event_type
        );
        #[cfg(not(debug_assertions))]
        if let Some(rd) = &event.risk_decomposition {
            if let Err(delta) = rd.validate() {
                tracing::error!(
                    event_type = ?event.event_type,
                    delta,
                    "risk_decomposition.total mismatches weighted component sum"
                );
                metrics::counter!("agentum_audit_risk_decomposition_corrupt_total").increment(1);
            }
        }
        let event = Self::normalize_tenant(Self::enrich(event)).with_default_sensitivity();
        let _ = self.event_tx.send(event.clone());
        if self.queue.push(event).is_err() {
            tracing::warn!("audit ring buffer full, dropping event (emit_blocking)");
            metrics::counter!("agentum_audit_events_dropped_total").increment(1);
        }
    }

    /// Central enrichment applied to every event at emit time.
    ///
    /// This is a defence-in-depth layer that ensures all events reaching
    /// the store have consistent, queryable metadata even when individual
    /// call sites forget to populate optional fields. Enrichment is cheap
    /// (O(1), no allocations for the None-is-already-set case).
    ///
    /// Rules applied:
    /// 1. `log_timestamp` — stamped to `Utc::now()` at the emit boundary
    ///    ONLY when the caller left it at the `UNIX_EPOCH` default. Backfill /
    ///    replay paths that pre-populate `log_timestamp` (e.g. ingest of
    ///    archived events, late-arrival from a buffered SDK) keep their
    ///    caller-supplied value so timeline reconstruction stays accurate.
    ///    PCI-DSS 10.3.1.
    /// 2. `severity` — derived from `event_type.default_severity()` if `None`.
    ///    Emit sites may set a higher severity based on context; this provides
    ///    the correct default. The derived value is then bumped if `risk_score`
    ///    is unusually high for the event type.
    /// 3. `classification` — derived from `event_type.default_classification()`
    ///    if `None`. Enables SIEM routing without per-site boilerplate.
    /// 4. `source_ip` — if `http_context` is populated but `source_ip` is
    ///    None, denormalize `http_context.source_ip` to the top-level field
    ///    for fast SIEM filter queries.
    fn enrich(mut event: AuditEvent) -> AuditEvent {
        use chrono::{DateTime, Utc};

        // 1. Stamp ingest timestamp at the gateway boundary, but only when the
        // caller left it at the default sentinel. Preserves backfilled values.
        if event.log_timestamp == DateTime::<Utc>::UNIX_EPOCH {
            event.log_timestamp = Utc::now();
        }

        // 2. Derive severity if not explicitly set.
        if event.severity.is_none() {
            let mut sev = event.event_type.default_severity();
            // Bump severity based on risk_score if it exceeds the intrinsic
            // severity threshold for this event type.
            sev = match (sev, event.risk_score) {
                // Any event with extremely high risk is at least HIGH.
                (Severity::Info | Severity::Low | Severity::Medium, s) if s >= 0.9 => {
                    Severity::High
                }
                // Critical-adjacent risk triggers CRITICAL on anything not already CRITICAL.
                (Severity::High, s) if s >= 0.95 => Severity::Critical,
                (existing, _) => existing,
            };
            event.severity = Some(sev);
        }

        // 3. Derive classification if not explicitly set.
        if event.classification.is_none() {
            event.classification = Some(event.event_type.default_classification());
        }

        // 4. Denormalize source_ip from http_context if bare field is absent.
        if event.source_ip.is_none() {
            if let Some(ref ctx) = event.http_context {
                if !ctx.source_ip.is_empty() {
                    event.source_ip = Some(ctx.source_ip.clone());
                }
            }
        }

        event
    }

    /// Defence-in-depth: if a call site forgets to populate
    /// `tenant_id`, warn loudly + fall back to SYSTEM_TENANT so the event
    /// still lands in the DB (rather than being rejected by the store's
    /// NOT NULL constraint and lost). The real fix is at every emission
    /// site — this is a safety net that makes regressions visible in logs
    /// and metrics rather than silently attributing events to SYSTEM.
    fn normalize_tenant(mut event: AuditEvent) -> AuditEvent {
        if event.tenant_id.is_empty() {
            tracing::warn!(
                event_type = %event.event_type,
                agent_id = %event.agent_id,
                "audit event emitted with empty tenant_id — falling back to SYSTEM; \
                 fix the call site to populate tenant_id explicitly (see REVIEW.md P1-6)"
            );
            metrics::counter!("agentum_audit_events_empty_tenant_total").increment(1);
            event.tenant_id = agentum_core::SYSTEM_TENANT_ID_STR.to_string();
        }
        event
    }

    /// Flush all buffered events to the store and wait for completion.
    /// Call before querying audit data to ensure in-flight events are included.
    ///
    /// This is the back-compat shape for the dozens of existing call sites
    /// that don't need the report. New callers (admin endpoints) should
    /// prefer [`FlightRecorder::flush_with_report`].
    pub async fn flush(&self) {
        let _ = self.flush_with_report().await;
    }

    /// Flush all buffered events to the store and return a [`FlushReport`]
    /// describing what was drained. Used by the SuperAdmin
    /// `POST /superadmin/flight-recorder/flush` endpoint so operators can
    /// verify the flush actually drained the ring.
    ///
    /// Returns a zero-valued report if the loop is closed (shutdown path);
    /// callers should not treat that as a hard error.
    pub async fn flush_with_report(&self) -> FlushReport {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .flush_tx
            .send(LoopRequest::Flush(reply_tx))
            .await
            .is_err()
        {
            return FlushReport {
                drained: 0,
                dlq_depth_after: self.dlq.len(),
            };
        }
        reply_rx.await.unwrap_or(FlushReport {
            drained: 0,
            dlq_depth_after: self.dlq.len(),
        })
    }

    /// Force the flush loop to run a DLQ retry pass right now, regardless
    /// of the circuit-breaker backoff timer. Used by the SuperAdmin
    /// `POST /superadmin/flight-recorder/dlq/retry` endpoint when an
    /// operator has just resolved an upstream outage and wants pending
    /// batches to land without waiting for the next 30 s tick.
    ///
    /// Returns a [`RetryDlqReport`] with batch-level counts. Counts are
    /// per-batch (not per-event) — multiply by `BATCH_SIZE` (1000) for an
    /// upper bound on affected events.
    pub async fn retry_dlq_now(&self) -> RetryDlqReport {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .flush_tx
            .send(LoopRequest::RetryDlq(reply_tx))
            .await
            .is_err()
        {
            return RetryDlqReport {
                attempted: 0,
                succeeded: 0,
                failed: 0,
                dlq_depth_after: self.dlq.len(),
            };
        }
        reply_rx.await.unwrap_or(RetryDlqReport {
            attempted: 0,
            succeeded: 0,
            failed: 0,
            dlq_depth_after: self.dlq.len(),
        })
    }
}

// reason: private background flush loop — every parameter is an Arc'd channel
// or counter the loop owns for its lifetime. Bundling them into a struct adds a
// new construct-then-destructure step at the single call site without
// simplifying anything.
#[allow(clippy::too_many_arguments)]
async fn flush_loop(
    queue: Arc<ArrayQueue<AuditEvent>>,
    dlq: Arc<ArrayQueue<Vec<AuditEvent>>>,
    integrity_dlq: Arc<ArrayQueue<PerTenantBatch>>,
    mut flush_rx: mpsc::Receiver<LoopRequest>,
    critical_subs: Arc<Mutex<Vec<mpsc::Sender<AuditEvent>>>>,
    dropped_alerts: Arc<ArrayQueue<DroppedAlertRecord>>,
    event_tx: broadcast::Sender<AuditEvent>,
    dlq_loss: Arc<DlqLossCounters>,
    integrity_write_failures: Arc<AtomicU64>,
    critical_drop_alerts_overflow: Arc<AtomicU64>,
    store: Arc<dyn AuditStore>,
    pipeline: Option<Arc<AuditPipeline>>,
    integrity: Option<Arc<dyn IntegrityStore>>,
) {
    let mut buffer: Vec<AuditEvent> = Vec::with_capacity(BATCH_SIZE);

    // Slow-path: guaranteed flush every FLUSH_INTERVAL_MS regardless of queue depth.
    let mut slow_timer = interval(Duration::from_millis(FLUSH_INTERVAL_MS));
    slow_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Fast-path: flush early when EARLY_FLUSH_SIZE events have accumulated,
    // reducing audit query latency from up to 100ms to up to 10ms at moderate load.
    let mut fast_timer = interval(Duration::from_millis(EARLY_FLUSH_INTERVAL_MS));
    fast_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Retry timer fires at the base interval; the circuit breaker may suppress
    // the actual attempt if backoff hasn't elapsed yet.
    let mut retry_timer = interval(Duration::from_secs(RETRY_INTERVAL_SECS));
    retry_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Circuit breaker state: tracks consecutive DLQ retry failures to implement
    // exponential backoff.  Prevents a sustained ClickHouse outage from turning
    // the retry loop into a CPU-spinning storm.
    let mut consecutive_failures: u32 = 0;
    let mut retry_backoff_secs: u64 = RETRY_INTERVAL_SECS;
    // Earliest instant at which the next DLQ retry attempt is allowed.
    let mut retry_allowed_at = tokio::time::Instant::now();

    loop {
        tokio::select! {
            _ = slow_timer.tick() => {
                drain_and_flush(&queue, &dlq, &integrity_dlq, &mut buffer, &critical_subs, &dropped_alerts, &store, pipeline.as_ref(), integrity.as_ref(), &dlq_loss, &integrity_write_failures, &critical_drop_alerts_overflow).await;
                synthesize_drop_alerts(&dropped_alerts, &queue, &event_tx);
            }
            _ = fast_timer.tick() => {
                if queue.len() >= EARLY_FLUSH_SIZE {
                    drain_and_flush(&queue, &dlq, &integrity_dlq, &mut buffer, &critical_subs, &dropped_alerts, &store, pipeline.as_ref(), integrity.as_ref(), &dlq_loss, &integrity_write_failures, &critical_drop_alerts_overflow).await;
                synthesize_drop_alerts(&dropped_alerts, &queue, &event_tx);
                }
            }
            _ = retry_timer.tick() => {
                // Circuit breaker: skip retry until backoff window has elapsed.
                if tokio::time::Instant::now() < retry_allowed_at {
                    continue;
                }
                let report = retry_dlq(&dlq, &store, &dlq_loss).await;
                // OPEN-12 (A): drain the integrity DLQ on the same tick. Kept
                // independent of the event-DLQ circuit breaker — the integrity
                // store (Postgres) and the event store (ClickHouse) fail
                // independently, so an integrity outage should not gate event
                // retries (or vice versa).
                retry_integrity_dlq(&integrity_dlq, integrity.as_ref(), &integrity_write_failures).await;
                let had_failure = report.failed > 0;
                if had_failure {
                    consecutive_failures += 1;
                    retry_backoff_secs = (retry_backoff_secs * 2).min(MAX_RETRY_SECS);
                    retry_allowed_at = tokio::time::Instant::now() + Duration::from_secs(retry_backoff_secs);
                    if consecutive_failures >= CIRCUIT_OPEN_THRESHOLD {
                        tracing::error!(
                            consecutive_failures,
                            next_retry_secs = retry_backoff_secs,
                            "audit DLQ circuit breaker: persistent ClickHouse failure — check connectivity",
                        );
                    }
                } else {
                    // Success: reset circuit breaker to base retry interval.
                    consecutive_failures = 0;
                    retry_backoff_secs = RETRY_INTERVAL_SECS;
                    retry_allowed_at = tokio::time::Instant::now();
                }
            }
            req = flush_rx.recv() => {
                match req {
                    Some(LoopRequest::Flush(reply_tx)) => {
                        let drained = drain_and_flush(&queue, &dlq, &integrity_dlq, &mut buffer, &critical_subs, &dropped_alerts, &store, pipeline.as_ref(), integrity.as_ref(), &dlq_loss, &integrity_write_failures, &critical_drop_alerts_overflow).await;
                        synthesize_drop_alerts(&dropped_alerts, &queue, &event_tx);
                        let _ = reply_tx.send(FlushReport {
                            drained,
                            dlq_depth_after: dlq.len(),
                        });
                    }
                    Some(LoopRequest::RetryDlq(reply_tx)) => {
                        // Reset circuit-breaker timing — the operator just
                        // explicitly requested a retry, presumably because
                        // the upstream is healthy again. Letting the next
                        // tick run unsuppressed avoids stalling on stale
                        // backoff state.
                        retry_allowed_at = tokio::time::Instant::now();
                        let report = retry_dlq(&dlq, &store, &dlq_loss).await;
                        // OPEN-12 (A): an explicit operator retry drains the
                        // integrity DLQ too.
                        retry_integrity_dlq(&integrity_dlq, integrity.as_ref(), &integrity_write_failures).await;
                        if report.failed == 0 {
                            consecutive_failures = 0;
                            retry_backoff_secs = RETRY_INTERVAL_SECS;
                        }
                        let _ = reply_tx.send(report);
                    }
                    None => {
                        drain_and_flush(&queue, &dlq, &integrity_dlq, &mut buffer, &critical_subs, &dropped_alerts, &store, pipeline.as_ref(), integrity.as_ref(), &dlq_loss, &integrity_write_failures, &critical_drop_alerts_overflow).await;
                        synthesize_drop_alerts(&dropped_alerts, &queue, &event_tx);
                        return;
                    }
                }
            }
        }
    }
}

/// Drain all available events from the ring buffer into `buffer`, flushing to
/// the store whenever the batch reaches `BATCH_SIZE` to bound memory usage.
/// Failed batches are placed on the dead-letter queue for retry.
///
/// Also distributes compliance-critical events to the lossless MPSC subscribers.
// reason: private helper invoked only from `flush_loop` — same inventory of
// parameters as the loop itself, by reference. Bundling adds a struct without
// reducing complexity.
#[allow(clippy::too_many_arguments)]
async fn drain_and_flush(
    queue: &ArrayQueue<AuditEvent>,
    dlq: &ArrayQueue<Vec<AuditEvent>>,
    integrity_dlq: &ArrayQueue<PerTenantBatch>,
    buffer: &mut Vec<AuditEvent>,
    critical_subs: &Arc<Mutex<Vec<mpsc::Sender<AuditEvent>>>>,
    dropped_alerts: &ArrayQueue<DroppedAlertRecord>,
    store: &Arc<dyn AuditStore>,
    pipeline: Option<&Arc<AuditPipeline>>,
    integrity: Option<&Arc<dyn IntegrityStore>>,
    dlq_loss: &DlqLossCounters,
    integrity_write_failures: &AtomicU64,
    critical_drop_alerts_overflow: &AtomicU64,
) -> usize {
    let mut drained = 0usize;
    // Snapshot the subscriber list once per drain. Keeps the critical-path
    // loop lock-free even if a new subscriber registers mid-drain (it will
    // be picked up on the next tick — events emitted during this drain
    // already entered the queue before the subscribe call returned, so
    // they're observed by the *next* drain anyway).
    let subs_snapshot: Vec<mpsc::Sender<AuditEvent>> = critical_subs
        .lock()
        .expect("critical_subs mutex poisoned")
        .clone();

    while let Some(ev) = queue.pop() {
        // Distribute critical events to lossless subscribers BEFORE pushing
        // to the main batch buffer — ensures the critical path is independent
        // of store write latency (though it still shares the flush-loop tick).
        if ev.event_type.is_compliance_critical() {
            distribute_critical(
                &subs_snapshot,
                &ev,
                dropped_alerts,
                critical_drop_alerts_overflow,
            )
            .await;
        }

        // Update Prometheus gauge for reasoning capture
        // Count active reasoning-step events per tenant for alerting on long-lived capture
        use agentum_core::models::audit::AuditEventType;
        if matches!(
            ev.event_type,
            AuditEventType::AgentReasoningStep
                | AuditEventType::AgentPlanStep
                | AuditEventType::AgentObservation
        ) {
            metrics::gauge!(
                "audit_reasoning_steps_active",
                "tenant_id" => ev.tenant_id.clone()
            )
            .increment(1.0);
        }

        buffer.push(ev);
        drained += 1;
        if buffer.len() >= BATCH_SIZE {
            do_flush(
                store,
                dlq,
                integrity_dlq,
                buffer,
                pipeline,
                integrity,
                dlq_loss,
                integrity_write_failures,
            )
            .await;
        }
    }

    // Prune dead MPSC senders — subscribers that have been dropped leave a
    // closed channel behind. is_closed() is a non-blocking O(1) Arc refcount
    // check. Running after the drain (not per-event) keeps the hot path free
    // of branch overhead while still bounding accumulation to one prune per
    // flush tick (~100 ms). Take the lock for the prune; held for one Vec
    // scan on a typically-tiny list (handful of subscribers).
    {
        let mut subs = critical_subs.lock().expect("critical_subs mutex poisoned");
        let before = subs.len();
        subs.retain(|tx| !tx.is_closed());
        let pruned = before - subs.len();
        if pruned > 0 {
            tracing::debug!(
                "pruned {pruned} closed critical-event subscriber(s) (remaining: {})",
                subs.len()
            );
        }
    }

    do_flush(
        store,
        dlq,
        integrity_dlq,
        buffer,
        pipeline,
        integrity,
        dlq_loss,
        integrity_write_failures,
    )
    .await;
    drained
}

/// Distribute a compliance-critical event to all active lossless MPSC
/// subscribers. Blocks for up to CRITICAL_SEND_TIMEOUT_MS per subscriber
/// before dropping the event with a metric increment.
///
/// Closed channels are detected and the sender is removed from the list.
///
/// On drop, a `DroppedAlertRecord` is queued onto `dropped_alerts` so the
/// flush loop can synthesise an `OperationalAlert` audit event on the next
/// tick. The synthesis is deferred (not synchronous) because the slow
/// subscriber may BE the anomaly engine — emitting back through the same
/// path that just dropped would compound the problem, not surface it.
async fn distribute_critical(
    subs: &[mpsc::Sender<AuditEvent>],
    ev: &AuditEvent,
    dropped_alerts: &ArrayQueue<DroppedAlertRecord>,
    critical_drop_alerts_overflow: &AtomicU64,
) {
    for tx in subs {
        match tokio::time::timeout(
            Duration::from_millis(CRITICAL_SEND_TIMEOUT_MS),
            tx.send(ev.clone()),
        )
        .await
        {
            Ok(Ok(())) => { /* Success */ }
            Ok(Err(_)) => {
                // Channel closed — subscriber dropped. The sender will be
                // pruned via retain() at the end of this drain_and_flush call.
            }
            Err(_timeout) => {
                tracing::warn!(
                    event_id = %ev.event_id,
                    event_type = %ev.event_type,
                    "critical event dropped — subscriber buffer full after 500ms block"
                );
                metrics::counter!("agentum_audit_critical_dropped_total").increment(1);
                let record = DroppedAlertRecord {
                    dropped_event_id: ev.event_id,
                    dropped_event_type: ev.event_type.clone(),
                    tenant_id: ev.tenant_id.clone(),
                    dropped_at: chrono::Utc::now(),
                };
                if dropped_alerts.push(record).is_err() {
                    // The dropped-alerts queue itself overflowed. Bump a
                    // distinct counter so dashboards can distinguish "many
                    // criticals were dropped" (the original counter) from
                    // "the alerter itself is saturated and operators are
                    // not seeing alerts for every drop" (this counter).
                    metrics::counter!("agentum_audit_critical_drop_alerts_overflow_total")
                        .increment(1);
                    // Mirror to in-process counter so the SuperAdmin
                    // /flight-recorder snapshot endpoint can surface
                    // this — non-zero means the OperationalAlerts UI
                    // list is incomplete and operators should treat it
                    // as such during incident response.
                    critical_drop_alerts_overflow.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Drain pending drop records and synthesise `OperationalAlert` audit events
/// per record. Called from the flush loop AFTER each `drain_and_flush` so
/// the alert events ride the next tick into the store + downstream
/// subscribers via the normal path.
///
/// Capped at `MAX_DROP_ALERTS_PER_TICK` per call so a sustained drop storm
/// cannot starve the rest of the pipeline. Excess records remain queued.
fn synthesize_drop_alerts(
    dropped_alerts: &ArrayQueue<DroppedAlertRecord>,
    queue: &ArrayQueue<AuditEvent>,
    event_tx: &broadcast::Sender<AuditEvent>,
) {
    for _ in 0..MAX_DROP_ALERTS_PER_TICK {
        let Some(record) = dropped_alerts.pop() else {
            break;
        };
        let alert = build_operational_alert_event(&record);
        // Best-effort broadcast first (no-op when no receivers — common path).
        let _ = event_tx.send(alert.clone());
        if queue.push(alert).is_err() {
            // Ring buffer full — same back-pressure path as ordinary emit.
            // We bump the standard drop counter; the alert is forfeit, but
            // the underlying critical drop has already been counted.
            tracing::warn!(
                "audit ring buffer full while synthesising operational alert; alert event dropped"
            );
            metrics::counter!("agentum_audit_events_dropped_total").increment(1);
        }
    }
}

/// Construct an `OperationalAlert` audit event describing one critical-event
/// drop. Fields are populated explicitly so the event does not rely on the
/// `enrich`/`normalize_tenant` defence-in-depth layer.
fn build_operational_alert_event(record: &DroppedAlertRecord) -> AuditEvent {
    let detail = serde_json::json!({
        "category": "audit_critical_drop",
        "dropped_event_id": record.dropped_event_id,
        "dropped_event_type": record.dropped_event_type.to_string(),
        "dropped_at": record.dropped_at,
        "drop_reason": "subscriber_buffer_full",
        "subscriber_send_timeout_ms": CRITICAL_SEND_TIMEOUT_MS,
    });
    AuditEvent {
        event_type: AuditEventType::OperationalAlert,
        log_timestamp: chrono::Utc::now(),
        tenant_id: if record.tenant_id.is_empty() {
            agentum_core::SYSTEM_TENANT_ID_STR.to_string()
        } else {
            record.tenant_id.clone()
        },
        actor: "system:flight_recorder".to_string(),
        severity: Some(Severity::High),
        classification: Some(EventClassification::Operational),
        risk_score: 0.7,
        detail,
        ..AuditEvent::default()
    }
}

/// Attempt to re-flush all batches held in the dead-letter queue.
/// Batches that still fail are re-queued at the back of the DLQ.
///
/// Returns a [`RetryDlqReport`] with batch-level counts. The circuit
/// breaker in `flush_loop` derives `had_failure = report.failed > 0`;
/// admin endpoints surface the full report to operators so they can see
/// exactly how the retry pass performed.
async fn retry_dlq(
    dlq: &ArrayQueue<Vec<AuditEvent>>,
    store: &Arc<dyn AuditStore>,
    dlq_loss: &DlqLossCounters,
) -> RetryDlqReport {
    let attempted = dlq.len();
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    for _ in 0..attempted {
        let Some(batch) = dlq.pop() else { break };
        if let Err(e) = store.write_batch(&batch).await {
            tracing::warn!("audit DLQ retry failed ({} events): {e}", batch.len());
            failed += 1;
            let batch_len = batch.len();
            if dlq.push(batch).is_err() {
                // Bump permanent-loss counter so dashboards
                // can surface this as a hard alert (gauge alone doesn't
                // capture cumulative loss). One increment per batch (not
                // per event) — batch loss is the unit of operational pain.
                tracing::error!("audit DLQ full — dropping batch on retry ({batch_len} events permanently lost)");
                metrics::counter!("agentum_audit_dlq_permanent_loss_total").increment(1);
                metrics::counter!("agentum_audit_dlq_events_permanently_lost_total")
                    .increment(batch_len as u64);
                // Mirror to in-process counter so the SuperAdmin
                // /flight-recorder snapshot endpoint can surface the
                // total without a Prometheus scrape.
                dlq_loss.record_loss(batch_len);
            }
        } else {
            succeeded += 1;
            tracing::debug!("audit DLQ retry succeeded ({} events)", batch.len());
        }
    }
    RetryDlqReport {
        attempted,
        succeeded,
        failed,
        dlq_depth_after: dlq.len(),
    }
}

// reason: private flush helper threading the same Arc'd channels/counters as
// its single caller (`drain_and_flush`). Bundling into a struct adds a
// construct-then-destructure step without simplifying the call site.
#[allow(clippy::too_many_arguments)]
async fn do_flush(
    store: &Arc<dyn AuditStore>,
    dlq: &ArrayQueue<Vec<AuditEvent>>,
    integrity_dlq: &ArrayQueue<PerTenantBatch>,
    buffer: &mut Vec<AuditEvent>,
    pipeline: Option<&Arc<AuditPipeline>>,
    integrity: Option<&Arc<dyn IntegrityStore>>,
    dlq_loss: &DlqLossCounters,
    integrity_write_failures: &AtomicU64,
) {
    if buffer.is_empty() {
        return;
    }
    let mut batch = std::mem::take(buffer);
    // F-14 — canonical outcome vocabulary chokepoint. This is the single place
    // every production row reaches (`emit`/`emit_blocking` + the `/audit/batch`
    // ingest path + DLQ re-flush), so canonicalizing here covers 100% of write
    // paths. We canonicalize BEFORE `process_batch` (the DLP/risk-scoring mask
    // pass below) so every downstream pipeline step — notably the universal
    // deny risk-floor at `pipeline.rs` — sees the canonical `blocked`/`allowed`
    // vocabulary rather than the raw `deny`/`ok`/… synonyms. We capture the raw
    // value into `outcome_raw` first so the would_block/observed/drift
    // sub-distinction survives for forensics (persisted to the ClickHouse
    // `outcome_raw` column by the `From<&AuditEvent>` impl). Idempotent: a row
    // re-flushed from the DLQ that is already canonical is a no-op, and
    // `outcome_raw` is only seeded when still `None`.
    for ev in batch.iter_mut() {
        if ev.outcome_raw.is_none() {
            ev.outcome_raw = Some(ev.outcome.clone());
        }
        let canon = crate::outcome::canonical_outcome(&ev.outcome);
        if canon != ev.outcome {
            ev.outcome = canon.into_owned();
        }
    }
    // Tag + mask before storage. The pipeline is None on the
    // `FlightRecorder::new` path (legacy/test wiring); production binaries
    // construct via `FlightRecorder::with_pipeline`. This is async so the
    // pipeline can resolve per-tenant HMAC salts from DB.
    if let Some(pipeline) = pipeline {
        pipeline.process_batch(&mut batch).await;
    }
    let write_ok = match store.write_batch(&batch).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!("audit flush failed ({} events): {e}", batch.len());
            false
        }
    };
    if write_ok {
        // Hash-chain commitment. One row per (tenant,
        // flush-batch). We write AFTER the event store succeeds so an
        // integrity row never commits to events that haven't landed;
        // the common failure mode (ClickHouse down) leaves no integrity
        // gap.
        if let Some(integrity) = integrity {
            write_integrity(
                integrity.as_ref(),
                &batch,
                integrity_dlq,
                integrity_write_failures,
            )
            .await;
        }
        metrics::gauge!("agentum_audit_dlq_depth").set(dlq.len() as f64);
        return;
    }
    // Move to dead-letter queue for retry in RETRY_INTERVAL_SECS seconds.
    if let Err(rejected) = dlq.push(batch) {
        // Mirror the metric pair from `retry_dlq` so dashboards capture
        // *first-write* DLQ overflow, not just retry-side overflow. Without
        // this counter, sustained ClickHouse outage looked clean on metrics
        // until the retry path also overflowed — masking the real onset.
        let lost = rejected.len();
        tracing::error!(
            events_lost = lost,
            "audit DLQ full — {DLQ_CAPACITY} batches already pending. \
             Events permanently dropped. Check ClickHouse/DB connectivity."
        );
        metrics::counter!("agentum_audit_dlq_permanent_loss_total").increment(1);
        metrics::counter!("agentum_audit_dlq_events_permanently_lost_total").increment(lost as u64);
        // Mirror to in-process counter — see retry_dlq for rationale.
        dlq_loss.record_loss(lost);
    }
    // Expose current DLQ depth as a gauge so operators can alert when batches
    // accumulate (indicates sustained write failures to ClickHouse/DB).
    metrics::gauge!("agentum_audit_dlq_depth").set(dlq.len() as f64);
}

/// Write one integrity row per tenant represented in `batch`. The event rows
/// already landed; a failed integrity append is now re-queued on
/// `integrity_dlq` (OPEN-12 A) and retried on the DLQ tick rather than
/// abandoned. The verify endpoint treats a still-missing integrity row as a
/// gap, never as tamper, so a transient outage that the DLQ later drains leaves
/// no lasting gap.
async fn write_integrity(
    integrity: &dyn IntegrityStore,
    batch: &[AuditEvent],
    integrity_dlq: &ArrayQueue<PerTenantBatch>,
    integrity_write_failures: &AtomicU64,
) {
    if batch.is_empty() {
        return;
    }
    for group in group_batch_by_tenant(batch) {
        if let AppendOutcome::Retry(group) =
            try_append_group(integrity, group, integrity_write_failures).await
        {
            // OPEN-12 (A): re-queue the failed group for the retry tick. If the
            // integrity DLQ is full (sustained store outage) we account the
            // overflow as a permanent gap — the events are still committed, so
            // this is a chain gap, not data loss.
            if let Err(rejected) = integrity_dlq.push(group) {
                tracing::error!(
                    tenant_id = %rejected.tenant_id,
                    event_count = rejected.event_count,
                    "integrity DLQ full ({INTEGRITY_DLQ_CAPACITY} groups pending) — \
                     permanent hash-chain gap for this batch; check integrity store connectivity"
                );
                metrics::counter!("agentum_audit_integrity_dlq_permanent_loss_total").increment(1);
            }
        }
    }
    metrics::gauge!("agentum_audit_integrity_dlq_depth").set(integrity_dlq.len() as f64);
}

/// Outcome of a single integrity-append attempt.
enum AppendOutcome {
    /// Succeeded, or a benign skip (ghost/unprovisioned tenant) that must not
    /// be retried.
    Done,
    /// Append failed against a real store error; the (owned) group is handed
    /// back so the caller can enqueue it for retry.
    Retry(PerTenantBatch),
}

/// Attempt a single integrity append. Shared by the first-write path
/// (`write_integrity`) and the retry path (`retry_integrity_dlq`) so the
/// success / ghost-tenant / real-failure handling stays in lock-step.
async fn try_append_group(
    integrity: &dyn IntegrityStore,
    group: PerTenantBatch,
    integrity_write_failures: &AtomicU64,
) -> AppendOutcome {
    let input = AppendIntegrity {
        tenant_id: &group.tenant_id,
        merkle_root: &group.merkle_root,
        event_count: group.event_count,
        first_ts: group.first_ts,
        last_ts: group.last_ts,
        event_ids: &group.event_ids,
    };
    match integrity.append(input).await {
        Ok(_) => AppendOutcome::Done,
        // Ghost / unprovisioned tenant (no `public.tenants` row): the chain
        // row legitimately can't exist. The provider already warned once
        // per tenant_id; here we emit a single quiet warn and do NOT bump
        // the failure counter or retry — this is not an integrity gap, it's a
        // tenant we never tracked (WD1 Defect 2).
        Err(agentum_core::AgentumError::NotFound(_)) => {
            tracing::warn!(
                tenant_id = %group.tenant_id,
                event_count = group.event_count,
                "skipping integrity for unprovisioned/ghost tenant (no tenants row)"
            );
            AppendOutcome::Done
        }
        Err(e) => {
            tracing::error!(
                tenant_id = %group.tenant_id,
                event_count = group.event_count,
                error = %e,
                "audit integrity write failed — events already committed, queuing for retry"
            );
            metrics::counter!("agentum_audit_integrity_write_failures_total").increment(1);
            // Mirror to in-process counter so the SuperAdmin
            // /flight-recorder snapshot endpoint can surface this — a
            // non-zero value means at least one integrity write failed and is
            // being retried (a transient gap until the DLQ drains).
            integrity_write_failures.fetch_add(1, Ordering::Relaxed);
            AppendOutcome::Retry(group)
        }
    }
}

/// OPEN-12 (A): drain the integrity DLQ, re-attempting each failed group's
/// append. Bounded per pass to the current depth so a group that fails again
/// (re-queued at the back) is not re-tried within the same pass — it waits for
/// the next DLQ tick. Mirrors the structure of `retry_dlq` for the event DLQ.
async fn retry_integrity_dlq(
    integrity_dlq: &ArrayQueue<PerTenantBatch>,
    integrity: Option<&Arc<dyn IntegrityStore>>,
    integrity_write_failures: &AtomicU64,
) {
    let Some(integrity) = integrity else {
        return;
    };
    // Snapshot the count of pending groups so a group that fails and re-queues
    // at the back is not re-processed in this same pass.
    let pending = integrity_dlq.len();
    for _ in 0..pending {
        let Some(group) = integrity_dlq.pop() else {
            break;
        };
        match try_append_group(integrity.as_ref(), group, integrity_write_failures).await {
            AppendOutcome::Done => {}
            AppendOutcome::Retry(group) => {
                if let Err(rejected) = integrity_dlq.push(group) {
                    tracing::error!(
                        tenant_id = %rejected.tenant_id,
                        event_count = rejected.event_count,
                        "integrity DLQ full on retry — permanent hash-chain gap for this batch"
                    );
                    metrics::counter!("agentum_audit_integrity_dlq_permanent_loss_total")
                        .increment(1);
                }
            }
        }
    }
    metrics::gauge!("agentum_audit_integrity_dlq_depth").set(integrity_dlq.len() as f64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::DbAuditStore;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};

    async fn test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS audit_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
                agent_id TEXT,
                session_id TEXT,
                actor TEXT,
                tool TEXT,
                resource TEXT,
                outcome TEXT,
                rule_id TEXT,
                risk_score REAL DEFAULT 0.0,
                detail TEXT DEFAULT '{}',
                user_id TEXT,
                user_email TEXT,
                user_trust TEXT CHECK (user_trust IN ('trusted', 'verified', 'service')),
                resource_id TEXT,
                trace_id TEXT,
                sequence_no BIGINT,
                log_timestamp TEXT,
                severity TEXT,
                classification TEXT,
                source_ip TEXT,
                request_id TEXT,
                http_context TEXT,
                before_value TEXT,
                after_value TEXT,
                changed_fields TEXT,
                operator_email TEXT,
                operator_role TEXT,
                tags TEXT,
                agent_user_id TEXT,
                policy_hash TEXT NOT NULL DEFAULT '',
                advice TEXT NOT NULL DEFAULT '',
                decision_source TEXT NOT NULL DEFAULT '',
                target_tenant_id TEXT NOT NULL DEFAULT '',
                operator_id TEXT,
                span_id TEXT,
                parent_span_id TEXT,
                risk_decomposition TEXT
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn make_event(agent_id: &str, event_type: AuditEventType) -> AuditEvent {
        AuditEvent {
            agent_id: agent_id.to_string(),
            event_type,
            // Explicit SYSTEM tenant for test events — keeps them out of the
            // "empty tenant_id" warn path (see `normalize_tenant`).
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.to_string(),
            ..AuditEvent::default()
        }
    }

    #[tokio::test]
    async fn empty_tenant_is_normalized_to_system_not_silently_dropped() {
        // Defense: if a call site forgets tenant_id, FlightRecorder must
        // fall back to SYSTEM_TENANT (and log warn + bump metric), not lose
        // the event. Without the DB, we can only exercise the emit path —
        // push succeeds as long as we don't panic.
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        // Event with empty tenant_id — the normalize_tenant path kicks in.
        let bad_event = AuditEvent {
            agent_id: "agent-empty-tenant".into(),
            event_type: AuditEventType::SessionStarted,
            tenant_id: String::new(),
            ..AuditEvent::default()
        };
        recorder.emit(bad_event).await;
        recorder.flush().await;

        // Event must land in the store attributed to SYSTEM tenant, not dropped.
        let events = store
            .query(
                Some(agentum_core::SYSTEM_TENANT_ID_STR),
                Some("agent-empty-tenant"),
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &std::collections::HashMap::new(),
                10,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "empty-tenant event must be normalized, not dropped"
        );
        assert_eq!(events[0].tenant_id, agentum_core::SYSTEM_TENANT_ID_STR);
    }

    #[tokio::test]
    async fn events_flushed_on_timer() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        recorder
            .emit(make_event("agent-1", AuditEventType::SessionStarted))
            .await;
        recorder
            .emit(make_event("agent-1", AuditEventType::PolicyAllow))
            .await;

        // Wait for flush interval + buffer
        tokio::time::sleep(Duration::from_millis(250)).await;

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn batch_flush_on_size_limit() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        // Send exactly BATCH_SIZE events
        for _ in 0..BATCH_SIZE {
            recorder
                .emit(make_event("agent-batch", AuditEventType::PolicyDeny))
                .await;
        }

        // Wait for timer ticks to drain and flush all events.
        tokio::time::sleep(Duration::from_millis(350)).await;

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, BATCH_SIZE as i64);
    }

    #[tokio::test]
    async fn explicit_flush_drains_immediately() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        recorder
            .emit(make_event("agent-flush", AuditEventType::PolicyAllow))
            .await;
        // flush() drains without waiting for the 100ms timer.
        recorder.flush().await;

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    /// Integration: when a FlightRecorder is built with a
    /// pipeline, events are masked before reaching the store.
    #[tokio::test]
    async fn pipeline_masks_user_email_before_write() {
        use crate::pipeline::AuditPipeline;

        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let pipeline = Arc::new(AuditPipeline::with_default_policy([9u8; 32]));
        let recorder = FlightRecorder::with_pipeline(store.clone(), pipeline);

        let mut event = make_event("agent-masked", AuditEventType::SessionStarted);
        event.user_email = Some("alice@hospital.com".into());
        recorder.emit(event).await;
        recorder.flush().await;

        let email: Option<String> =
            sqlx::query_scalar("SELECT user_email FROM audit_events WHERE agent_id = $1")
                .bind("agent-masked")
                .fetch_one(&pool)
                .await
                .unwrap();
        let email = email.expect("user_email should be populated");
        assert!(
            email.starts_with("hmac-sha256:"),
            "expected HMAC, got: {email}"
        );
        assert!(!email.contains("alice"), "cleartext email leaked: {email}");
    }

    /// Critical events flow through lossless MPSC path.
    /// Non-critical events use best-effort broadcast.
    #[tokio::test]
    async fn critical_events_use_lossless_mpsc() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        // Subscribe to critical events
        let mut rx = recorder.subscribe_critical();

        // Emit one critical event (PolicyDeny is in the critical set)
        let critical_ev = make_event("agent-critical", AuditEventType::PolicyDeny);
        recorder.emit(critical_ev.clone()).await;

        // Emit one non-critical event
        let normal_ev = make_event("agent-normal", AuditEventType::SessionStarted);
        recorder.emit(normal_ev).await;

        // Flush to ensure distribution happens
        recorder.flush().await;

        // Critical subscriber should receive exactly one event (the critical one)
        let recv = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await;
        assert!(recv.is_ok(), "critical event not received within 100ms");
        let ev = recv.unwrap().unwrap();
        assert_eq!(ev.event_type, AuditEventType::PolicyDeny);
        assert_eq!(ev.agent_id, "agent-critical");

        // No more events should be in the critical channel
        let recv2 = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;
        assert!(
            recv2.is_err(),
            "unexpected second event in critical channel"
        );
    }

    /// Slow critical subscriber causes writer to block
    /// for up to 500ms before dropping with metric.
    #[tokio::test]
    async fn critical_subscriber_overflow_blocks_then_drops() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        // Subscribe to critical events but never consume
        let _rx = recorder.subscribe_critical();

        // Emit CRITICAL_MPSC_CAPACITY + 1 critical events
        for i in 0..(CRITICAL_MPSC_CAPACITY + 1) {
            let ev = AuditEvent {
                agent_id: format!("agent-{i}"),
                event_type: AuditEventType::PolicyDeny,
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.to_string(),
                ..AuditEvent::default()
            };
            recorder.emit(ev).await;
        }

        // Flush — this should block for 500ms on the last event then drop it
        let start = tokio::time::Instant::now();
        recorder.flush().await;
        let elapsed = start.elapsed();

        // Must have blocked for approximately 500ms (allow ±200ms jitter)
        assert!(
            elapsed >= Duration::from_millis(300),
            "expected ~500ms block, got {elapsed:?}"
        );
        // Upper bound generous to absorb scheduler jitter under parallel
        // test execution — the assertion verifies "did not block excessive
        // seconds" rather than precise 500ms timing. Workspace-wide
        // `cargo test --workspace --lib` regularly produces 3+ seconds of
        // scheduler delay even though `cargo test -p agentum-audit` alone
        // measures ~500ms. 8s gives multi-x headroom while still catching
        // a true regression (would-be hangs at infinity).
        assert!(
            elapsed <= Duration::from_millis(8_000),
            "block took longer than 8000ms: {elapsed:?}"
        );

        // Metric counter should have incremented (can't check exact value
        // in this test without global metric state, so just verify function
        // doesn't panic when calling it).
    }

    /// Named subscribers appear in `registered_subscribers()` and
    /// disappear when their handle is dropped.
    #[tokio::test]
    async fn named_subscribers_lifecycle() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let recorder = FlightRecorder::new(store);

        assert!(recorder.registered_subscribers().is_empty());

        let (_rx_a, handle_a) = recorder.subscribe_named("alpha");
        let (_rx_b, handle_b) = recorder.subscribe_critical_named("beta");

        let listed = recorder.registered_subscribers();
        assert_eq!(listed.len(), 2);
        let names: Vec<_> = listed.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"alpha"));
        assert!(names.contains(&"beta"));
        assert_eq!(
            listed.iter().find(|s| s.name == "alpha").unwrap().kind,
            SubscriberKind::Broadcast
        );
        assert_eq!(
            listed.iter().find(|s| s.name == "beta").unwrap().kind,
            SubscriberKind::Critical
        );

        drop(handle_a);
        let listed = recorder.registered_subscribers();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "beta");

        drop(handle_b);
        assert!(recorder.registered_subscribers().is_empty());
    }

    /// Two subscribers can share a name — each is tracked independently
    /// by id, so dropping one handle does not deregister the other.
    #[tokio::test]
    async fn duplicate_named_subscribers_tracked_independently() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let recorder = FlightRecorder::new(store);

        let (_rx1, h1) = recorder.subscribe_named("twin");
        let (_rx2, h2) = recorder.subscribe_named("twin");
        assert_eq!(recorder.registered_subscribers().len(), 2);

        drop(h1);
        assert_eq!(recorder.registered_subscribers().len(), 1);

        drop(h2);
        assert!(recorder.registered_subscribers().is_empty());
    }

    /// integrity_write_failures must increment when the
    /// IntegrityStore returns Err during a flush. Validates that the
    /// counter is wired through `do_flush` → `write_integrity` and is
    /// observable via `recorder.integrity_write_failures()`.
    #[tokio::test]
    async fn integrity_write_failures_counter_increments() {
        use crate::integrity::{AppendIntegrity, IntegrityRecord, IntegrityStore};
        use async_trait::async_trait;
        use chrono::DateTime;
        use chrono::Utc as ChronoUtc;

        struct AlwaysFailIntegrity;
        #[async_trait]
        impl IntegrityStore for AlwaysFailIntegrity {
            async fn append(
                &self,
                _input: AppendIntegrity<'_>,
            ) -> Result<IntegrityRecord, agentum_core::AgentumError> {
                Err(agentum_core::AgentumError::AuditQuery(
                    "synthetic always-fail integrity store".into(),
                ))
            }
            async fn fetch_range(
                &self,
                _tenant_id: &str,
                _from: DateTime<ChronoUtc>,
                _to: DateTime<ChronoUtc>,
            ) -> Result<Vec<IntegrityRecord>, agentum_core::AgentumError> {
                Ok(Vec::new())
            }
        }

        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let pipeline = Arc::new(crate::pipeline::AuditPipeline::with_default_policy(
            [3u8; 32],
        ));
        let integrity: Arc<dyn IntegrityStore> = Arc::new(AlwaysFailIntegrity);
        let recorder = FlightRecorder::with_pipeline_and_integrity(store, pipeline, integrity);

        // Emit a few events with a real tenant_id so write_integrity
        // sees a non-empty batch and tries to append.
        for i in 0..5 {
            recorder
                .emit(make_event(
                    &format!("integ-fail-{i}"),
                    AuditEventType::PolicyAllow,
                ))
                .await;
        }
        recorder.flush().await;

        let failures = recorder.integrity_write_failures();
        assert!(
            failures >= 1,
            "expected ≥1 integrity_write_failures after a flush against an always-fail \
             IntegrityStore; got {failures}"
        );
    }

    /// OPEN-12 (A): a failed integrity append is re-queued on the integrity DLQ
    /// and successfully drained on the next retry pass once the store recovers.
    /// Without the DLQ the chain gap would be permanent; with it, a transient
    /// integrity-store outage self-heals. Drives the retry deterministically
    /// via `retry_dlq_now()` (which also drains the integrity DLQ) rather than
    /// waiting on the 30s timer.
    #[tokio::test]
    async fn integrity_dlq_retries_and_drains_after_recovery() {
        use crate::integrity::{AppendIntegrity, IntegrityRecord, IntegrityStore};
        use async_trait::async_trait;
        use chrono::DateTime;
        use chrono::Utc as ChronoUtc;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        /// Fails appends while `healthy == false`; succeeds once flipped.
        struct ToggleIntegrity {
            healthy: AtomicBool,
        }
        #[async_trait]
        impl IntegrityStore for ToggleIntegrity {
            async fn append(
                &self,
                input: AppendIntegrity<'_>,
            ) -> Result<IntegrityRecord, agentum_core::AgentumError> {
                if self.healthy.load(AtomicOrdering::Relaxed) {
                    Ok(IntegrityRecord {
                        batch_id: 1,
                        tenant_id: input.tenant_id.to_string(),
                        merkle_root: input.merkle_root.to_string(),
                        previous_root: None,
                        event_count: input.event_count,
                        first_ts: input.first_ts,
                        last_ts: input.last_ts,
                        event_ids: input.event_ids.to_vec(),
                        signature: None,
                        signing_key_id: None,
                        signed_at: None,
                    })
                } else {
                    Err(agentum_core::AgentumError::AuditQuery(
                        "synthetic transient integrity failure".into(),
                    ))
                }
            }
            async fn fetch_range(
                &self,
                _tenant_id: &str,
                _from: DateTime<ChronoUtc>,
                _to: DateTime<ChronoUtc>,
            ) -> Result<Vec<IntegrityRecord>, agentum_core::AgentumError> {
                Ok(Vec::new())
            }
        }

        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let pipeline = Arc::new(crate::pipeline::AuditPipeline::with_default_policy(
            [7u8; 32],
        ));
        let toggle = Arc::new(ToggleIntegrity {
            healthy: AtomicBool::new(false),
        });
        let integrity: Arc<dyn IntegrityStore> = toggle.clone();
        let recorder = FlightRecorder::with_pipeline_and_integrity(store, pipeline, integrity);

        for i in 0..5 {
            recorder
                .emit(make_event(
                    &format!("integ-dlq-{i}"),
                    AuditEventType::PolicyAllow,
                ))
                .await;
        }
        recorder.flush().await;

        // Failure path: the group should be parked on the integrity DLQ.
        assert!(
            recorder.integrity_dlq_depth() >= 1,
            "expected the failed integrity group to be queued on the integrity DLQ; depth={}",
            recorder.integrity_dlq_depth()
        );

        // Recover the store, then trigger a retry pass; the DLQ must drain.
        toggle.healthy.store(true, AtomicOrdering::Relaxed);
        recorder.retry_dlq_now().await;

        assert_eq!(
            recorder.integrity_dlq_depth(),
            0,
            "integrity DLQ should be empty after the store recovered and a retry pass ran"
        );
    }

    /// Getter for `critical_drop_alerts_overflow` returns the
    /// underlying atomic counter without any transformation. Validates
    /// the read path of the counter wiring (struct field → getter →
    /// snapshot endpoint). The TRIGGER path — `distribute_critical`'s
    /// `dropped_alerts.push(...).is_err()` branch incrementing the
    /// counter — cannot be unit-tested within reasonable timer-tick
    /// budgets: each drop takes 500 ms (CRITICAL_SEND_TIMEOUT_MS) and
    /// `DROPPED_ALERTS_CAPACITY=1024` records must accumulate WITHOUT
    /// the every-100ms synthesize-tick draining them. Sustained
    /// adversarial load that produces overflow takes minutes; that is
    /// validated by Prometheus alerting in production, not here.
    #[tokio::test]
    async fn critical_drop_alerts_overflow_getter_is_zero_at_startup() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let recorder = FlightRecorder::new(store);
        assert_eq!(recorder.critical_drop_alerts_overflow(), 0);
        // Same check for the integrity getter — startup invariant.
        assert_eq!(recorder.integrity_write_failures(), 0);
    }

    /// When the upstream store fails every write_batch and the DLQ
    /// fills up, the in-process `dlq_batches_lost` / `dlq_events_lost`
    /// counters must reflect the permanent-loss path. Validates the
    /// counter wiring through both `do_flush` and `retry_dlq` — if the
    /// Arc plumbing is wrong, the snapshot UI would show zero loss
    /// even during a real outage.
    #[tokio::test]
    async fn dlq_loss_counters_increment_when_dlq_overflows() {
        use async_trait::async_trait;
        use chrono::DateTime;
        use chrono::Utc as ChronoUtc;

        /// Stand-in store that errors on every write. Default-impl for
        /// the rest of the trait; we only exercise write_batch here.
        struct AlwaysFailStore;

        #[async_trait]
        impl AuditStore for AlwaysFailStore {
            async fn write_batch(
                &self,
                _events: &[AuditEvent],
            ) -> Result<(), agentum_core::AgentumError> {
                Err(agentum_core::AgentumError::AuditQuery(
                    "synthetic always-fail store".into(),
                ))
            }
            async fn query(
                &self,
                _tenant_id: Option<&str>,
                _agent_id: Option<&str>,
                _event_type: Option<&str>,
                _event_types: &[String],
                _from: Option<DateTime<ChronoUtc>>,
                _to: Option<DateTime<ChronoUtc>>,
                _user_email: Option<&str>,
                _user_trust: Option<&str>,
                _resource_id: Option<&str>,
                _tool: Option<&str>,
                _tool_patterns: &[String],
                _workspace_id: Option<&str>,
                _project_id: Option<&str>,
                _dim: &std::collections::HashMap<String, String>,
                _limit: u32,
                _offset: i64,
                _include_inbound_super_admin: bool,
                _decision_source: Option<&str>,
                _turn_id: Option<&str>,
                _agent_user_id: Option<&str>,
                _session_id: Option<&str>,
                _mcp_server_id: Option<&str>,
                _user_tier: Option<&str>,
            ) -> Result<Vec<AuditEvent>, agentum_core::AgentumError> {
                Ok(Vec::new())
            }
            async fn count(
                &self,
                _tenant_id: Option<&str>,
                _agent_id: Option<&str>,
                _event_type: Option<&str>,
                _event_types: &[String],
                _from: Option<DateTime<ChronoUtc>>,
                _to: Option<DateTime<ChronoUtc>>,
                _user_email: Option<&str>,
                _user_trust: Option<&str>,
                _resource_id: Option<&str>,
                _tool: Option<&str>,
                _tool_patterns: &[String],
                _workspace_id: Option<&str>,
                _project_id: Option<&str>,
                _dim: &std::collections::HashMap<String, String>,
                _allowed_projects: &[String],
                _decision_source: Option<&str>,
                _turn_id: Option<&str>,
                _agent_user_id: Option<&str>,
                _session_id: Option<&str>,
                _mcp_server_id: Option<&str>,
                _user_tier: Option<&str>,
            ) -> Result<u64, agentum_core::AgentumError> {
                Ok(0)
            }
        }

        let store = Arc::new(AlwaysFailStore);
        let recorder = FlightRecorder::new(store);

        // Emit just over (DLQ_CAPACITY × BATCH_SIZE) events so that the
        // first drain produces DLQ_CAPACITY full batches that all fail
        // write_batch and fill the DLQ, plus one more partial batch
        // whose dlq.push() rejects → dlq_loss.record_loss() fires.
        let total_events = DLQ_CAPACITY * BATCH_SIZE + 1;
        for i in 0..total_events {
            recorder
                .emit(make_event(
                    &format!("agent-{i}"),
                    AuditEventType::PolicyAllow,
                ))
                .await;
        }
        recorder.flush().await;

        let batches_lost = recorder.dlq_batches_lost();
        let events_lost = recorder.dlq_events_lost();
        assert!(
            batches_lost >= 1,
            "expected ≥1 DLQ-overflow batch lost after emitting {total_events} events into a failing store; got batches_lost={batches_lost}"
        );
        assert!(
            events_lost >= 1,
            "expected ≥1 DLQ-overflow event lost; got events_lost={events_lost}"
        );
        // The two counters must move together: if a batch is lost,
        // events lost is in [1, BATCH_SIZE]. Catches a future bug
        // where the increments diverge.
        assert!(
            events_lost <= batches_lost * BATCH_SIZE as u64,
            "events_lost={events_lost} exceeds the upper bound batches_lost*BATCH_SIZE={}; \
             a batch loss can drop at most BATCH_SIZE events",
            batches_lost * BATCH_SIZE as u64
        );
    }

    /// flush_with_report returns the count of events drained from the
    /// ring buffer in this call. Validates that the report shape is
    /// correctly populated for the SuperAdmin admin endpoint.
    #[tokio::test]
    async fn flush_with_report_returns_drained_count() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let recorder = FlightRecorder::new(store);

        for i in 0..7 {
            recorder
                .emit(make_event(
                    &format!("agent-{i}"),
                    AuditEventType::PolicyAllow,
                ))
                .await;
        }

        let report = recorder.flush_with_report().await;
        assert_eq!(
            report.drained, 7,
            "expected 7 drained, got {}",
            report.drained
        );
        assert_eq!(
            report.dlq_depth_after, 0,
            "DLQ should be empty after a clean flush"
        );
    }

    /// retry_dlq_now on an empty DLQ returns zero counts cleanly,
    /// without erroring or stalling. Operators may hit the endpoint
    /// proactively even when the DLQ is empty.
    #[tokio::test]
    async fn retry_dlq_now_on_empty_returns_zeros() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool));
        let recorder = FlightRecorder::new(store);

        let report = recorder.retry_dlq_now().await;
        assert_eq!(report.attempted, 0);
        assert_eq!(report.succeeded, 0);
        assert_eq!(report.failed, 0);
        assert_eq!(report.dlq_depth_after, 0);
    }

    /// When a critical-event subscriber blocks past the 500ms send
    /// timeout, the flush loop must synthesise an OperationalAlert audit
    /// event so operators see the drop in-band, not just in metrics.
    #[tokio::test]
    async fn critical_drop_emits_operational_alert() {
        let pool = test_pool().await;
        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = FlightRecorder::new(store.clone());

        // Subscribe to critical events but never consume — guarantees the
        // first emit past CRITICAL_MPSC_CAPACITY will block then drop.
        let _rx = recorder.subscribe_critical();

        for i in 0..(CRITICAL_MPSC_CAPACITY + 1) {
            let ev = AuditEvent {
                agent_id: format!("agent-{i}"),
                event_type: AuditEventType::PolicyDeny,
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.to_string(),
                ..AuditEvent::default()
            };
            recorder.emit(ev).await;
        }

        // First flush — drops the over-capacity event AND queues the
        // drop record. Second flush — drains drop records and synthesises
        // OperationalAlert events. Third flush — those alerts hit the
        // store via the normal drain path.
        recorder.flush().await;
        recorder.flush().await;
        recorder.flush().await;

        let alerts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE event_type = 'operational_alert'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            alerts >= 1,
            "expected at least one OperationalAlert from critical drop, got {alerts}"
        );

        let detail: String = sqlx::query_scalar(
            "SELECT detail FROM audit_events WHERE event_type = 'operational_alert' LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            detail.contains("audit_critical_drop"),
            "operational_alert.detail missing category=audit_critical_drop: {detail}"
        );
    }

    /// OperationalAlert MUST itself be non-critical, otherwise dropping
    /// it under back-pressure would synthesise another OperationalAlert in
    /// an unbounded recursion.
    #[test]
    fn operational_alert_is_not_compliance_critical() {
        assert!(!AuditEventType::OperationalAlert.is_compliance_critical());
    }

    /// AuditEventType::is_compliance_critical correctly
    /// identifies the 11 critical event types.
    #[test]
    fn is_compliance_critical_covers_expected_types() {
        use AuditEventType::*;
        assert!(PolicyDeny.is_compliance_critical());
        assert!(ApprovalGranted.is_compliance_critical());
        assert!(ApprovalDenied.is_compliance_critical());
        assert!(EmergencyRevocation.is_compliance_critical());
        assert!(DataSubjectErased.is_compliance_critical());
        assert!(TenantAuditKeysRotated.is_compliance_critical());
        assert!(LegalHoldOpened.is_compliance_critical());
        assert!(LegalHoldReleased.is_compliance_critical());
        assert!(PromptInjectionDetected.is_compliance_critical());
        assert!(BreachInvestigationOpened.is_compliance_critical());
        assert!(AuditAccessed.is_compliance_critical());

        // Non-critical examples
        assert!(!SessionStarted.is_compliance_critical());
        assert!(!LlmCall.is_compliance_critical());
        assert!(!ToolCall.is_compliance_critical());
        assert!(!PolicyAllow.is_compliance_critical());
    }
}
