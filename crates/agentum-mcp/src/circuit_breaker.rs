//! EWMA-based circuit breaker for upstream MCP servers.
//!
//! Each upstream URL gets its own circuit state tracked via a `DashMap`.
//! The circuit opens when latency EWMA exceeds `OPEN_LATENCY_MS` or when
//! the error rate over a rolling window exceeds `OPEN_ERROR_RATE`.
//! Once open, requests fail immediately (503) for `OPEN_DURATION_MS` before
//! allowing a single probe request through (half-open state).
//!
//! # Latency tracking
//! After each upstream call, record the outcome with `record_success(url, latency_ms)`
//! or `record_error(url)`. The EWMA is updated inline with α=0.1 so the average
//! decays toward recent measurements.
//!
//! # Usage
//! ```ignore
//! if !breaker.is_closed(&upstream_url) {
//!     return (StatusCode::SERVICE_UNAVAILABLE, ...);
//! }
//! let start = Instant::now();
//! match upstream_call.await {
//!     Ok(_) => breaker.record_success(&upstream_url, start.elapsed().as_millis() as u64),
//!     Err(_) => breaker.record_error(&upstream_url),
//! }
//! ```

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

/// Latency threshold (ms): open the circuit if EWMA exceeds this.
const OPEN_LATENCY_MS: u64 = 5_000;
/// Error rate threshold: open the circuit if errors/total > this (0.0–1.0).
const OPEN_ERROR_RATE: f64 = 0.5;
/// Minimum requests before error-rate check kicks in (avoids false trips on first request).
const MIN_REQUESTS_FOR_RATE: u64 = 5;
/// Duration (ms) the circuit stays open before trying a probe request.
const OPEN_DURATION_MS: u64 = 5_000;
/// EWMA smoothing factor α: 0.1 = 90% weight on history.
const ALPHA_SCALED: u64 = 10; // α = ALPHA_SCALED / 100 = 0.10

/// Per-upstream circuit state. All fields use atomics to avoid Mutex on the hot path.
struct CircuitState {
    /// EWMA latency in microseconds, scaled ×100 to use integer arithmetic.
    ewma_us_scaled: AtomicU64,
    /// Rolling request count (wraps at u64::MAX, treated as approximate).
    total_requests: AtomicU64,
    /// Rolling error count.
    error_count: AtomicU64,
    /// Unix timestamp (ms) when the circuit was opened; 0 = closed.
    opened_at_ms: AtomicI64,
}

impl CircuitState {
    fn new() -> Self {
        Self {
            ewma_us_scaled: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            opened_at_ms: AtomicI64::new(0),
        }
    }
}

/// Shared circuit breaker registry — one `CircuitBreaker` per MCP gateway instance.
pub struct CircuitBreaker {
    states: DashMap<String, Arc<CircuitState>>,
}

impl CircuitBreaker {
    pub fn new() -> Self {
        Self {
            states: DashMap::new(),
        }
    }

    /// Returns `true` if the circuit is closed (allow the request).
    /// Returns `false` if the circuit is open (fail fast, return 503).
    pub fn is_closed(&self, url: &str) -> bool {
        let Some(state) = self.states.get(url) else {
            return true; // No history yet — allow through
        };
        let opened_at = state.opened_at_ms.load(Ordering::Relaxed);
        if opened_at == 0 {
            return true; // Closed
        }
        // Check if open duration has elapsed (half-open probe window).
        // saturating_sub guards against backward NTP jumps: if now < opened_at
        // the subtraction yields 0 rather than wrapping negative, keeping the
        // circuit closed until the clock catches up.
        let now_ms = now_millis();
        if now_ms.saturating_sub(opened_at) >= OPEN_DURATION_MS as i64 {
            // Half-open transition. CAS so exactly ONE racing caller wins the
            // probe — the previous unconditional `store(0)` let every caller
            // that raced through this window flood the (possibly still-down)
            // upstream, not a single probe. Losers keep failing fast.
            if state
                .opened_at_ms
                .compare_exchange(opened_at, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                // Reset the rolling error/total counters so a recovered upstream
                // starts from a clean slate. Without this, `error_count` is never
                // cleared after the circuit opens, so the very next error after a
                // successful probe instantly re-trips the breaker (the error rate
                // is computed against the stale pre-open counts).
                state.error_count.store(0, Ordering::Relaxed);
                state.total_requests.store(0, Ordering::Relaxed);
                return true; // we own the probe
            }
            return false; // another caller is probing — stay open for us
        }
        false // Still open
    }

    /// Record a successful upstream response.
    pub fn record_success(&self, url: &str, latency_ms: u64) {
        let state = self.get_or_create(url);
        state.total_requests.fetch_add(1, Ordering::Relaxed);

        // Update EWMA: new = α × sample + (1−α) × old
        // Using integer arithmetic: multiply by 100 to avoid floats.
        // CAS loop ensures the read-modify-write is atomic — a plain load+store
        // pair would allow concurrent updates to silently overwrite each other.
        let sample_us_scaled = latency_ms.saturating_mul(1_000).saturating_mul(100);
        let mut old = state.ewma_us_scaled.load(Ordering::Relaxed);
        let new_ewma = loop {
            let new_ewma = if old == 0 {
                // First sample: seed with this measurement.
                sample_us_scaled
            } else {
                ALPHA_SCALED * sample_us_scaled / 100 + (100 - ALPHA_SCALED) * old / 100
            };
            match state.ewma_us_scaled.compare_exchange_weak(
                old,
                new_ewma,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break new_ewma,
                Err(current) => old = current,
            }
        };

        // Check latency threshold.
        let ewma_ms = new_ewma / (1_000 * 100);
        if ewma_ms > OPEN_LATENCY_MS {
            self.open_circuit(&state);
        }
    }

    /// Record a failed upstream call.
    pub fn record_error(&self, url: &str) {
        let state = self.get_or_create(url);
        // Capture our own increment value from fetch_add so that `total` and
        // `errors` are consistent with respect to this thread's contribution.
        // A separate `load` after `fetch_add` can see updates from other threads
        // that arrived between the two ops, producing a slightly inflated total
        // and an artificially low error rate.
        let total = state.total_requests.fetch_add(1, Ordering::Relaxed) + 1;
        let errors = state.error_count.fetch_add(1, Ordering::Relaxed) + 1;

        if total >= MIN_REQUESTS_FOR_RATE {
            let error_rate = errors as f64 / total as f64;
            if error_rate > OPEN_ERROR_RATE {
                self.open_circuit(&state);
            }
        }
    }

    fn open_circuit(&self, state: &CircuitState) {
        let now = now_millis();
        // Only open if not already open (avoid resetting the timer on every error burst).
        state
            .opened_at_ms
            .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed)
            .ok();
        tracing::warn!(
            "MCP circuit breaker opened for upstream (will retry in {OPEN_DURATION_MS}ms)"
        );
    }

    fn get_or_create(&self, url: &str) -> Arc<CircuitState> {
        // Use a single `entry()` call so the lookup and conditional-insert are
        // performed under one shard lock.  The previous two-step pattern
        // (get → insert-if-absent) had a TOCTOU window: two concurrent callers
        // could both observe a missing entry, both create a fresh Arc, and the
        // loser's Arc would be orphaned — its updates silently discarded.
        Arc::clone(
            self.states
                .entry(url.to_string())
                .or_insert_with(|| Arc::new(CircuitState::new()))
                .value(),
        )
    }
}

fn now_millis() -> i64 {
    // SystemTime can jump backward on NTP corrections.  For the open-duration
    // check we use saturating_sub at the call site so a backward jump keeps
    // the circuit open (safe-fail) rather than wrapping and resetting early.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}
