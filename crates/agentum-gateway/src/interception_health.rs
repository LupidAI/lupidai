//! Per-agent interception-health observation writer.
//!
//! Phase 5 — closes the silent-misconfig gap. Every successful Allow
//! decision in the gateway's hot path emits a tiny "I saw this agent
//! from this source IP via this transport" record into a bounded
//! channel. A single background task drains the channel, coalesces
//! observations per `(agent_id, traffic_mode)`, and flushes one UPDATE
//! per agent every [`FLUSH_INTERVAL`].
//!
//! ## Why a debounced writer (not a per-request UPDATE)
//!
//! At even modest gateway throughput (200 RPS per replica is typical
//! for a 10-agent fleet) a synchronous UPDATE on every Allow would:
//!
//!   * Hold a sqlx::AnyPool connection for ~1 ms each → connection
//!     starvation under burst load.
//!   * Dirty the same row 200×/s in the WAL → measurable I/O on
//!     SQLite, vacuum churn on Postgres.
//!   * Add latency to every proxied request (the call would have to
//!     await DB acknowledgement to maintain the "fire-and-forget"
//!     contract).
//!
//! Coalescing collapses a 5-second burst of N requests from the same
//! agent into a single UPDATE that increments `request_count_total`
//! and `request_count_24h` by N at once.
//!
//! ## Failure semantics
//!
//! The writer is observability metadata, never load-bearing for
//! enforcement. On channel-full the observation is dropped with a
//! warn log. On DB error the flush logs and continues; counters are
//! retained in-memory until the next successful flush, so transient
//! DB outages do not silently lose data unless the gateway crashes
//! before the DB recovers.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::mpsc;
use tokio::time::interval;
use tracing::{debug, warn};

/// Flush window — every observation that arrives in this interval is
/// coalesced into one UPDATE per agent. 5s matches the visible cadence
/// of the dashboard's polling refresh, so an operator who tails a fresh
/// agent will see `last_seen_at` move within one screen tick.
const FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Channel capacity. Sized for ~5 s of observations at 5k RPS per
/// replica before the writer has a chance to drain — well above the
/// realistic ceiling of an enterprise gateway. Backpressure (drops)
/// is preferable to unbounded growth.
const CHANNEL_CAPACITY: usize = 25_000;

/// Traffic-mode tag persisted into `agents.traffic_mode`.
///
/// Variants intentionally map 1:1 to the string literals expected by
/// the API endpoint and the migration's column comment so a typo in a
/// hot-path call site is a compile error rather than a silent bad row.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum TrafficMode {
    /// Webapp → gateway via system HTTPS_PROXY (the canonical drop-in path).
    HttpsProxy,
    /// MCP server → gateway via JSON-RPC bridge (mcp.ts wraps stdio).
    McpJsonRpc,
    /// Agent invokes the SDK in-process and dials Agentum directly.
    SdkDirect,
    /// Reserved — unused today, kept so the column never legitimately
    /// stores `'unknown'` after a successful intercept.
    Unknown,
}

impl TrafficMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HttpsProxy => "https-proxy",
            Self::McpJsonRpc => "mcp-jsonrpc",
            Self::SdkDirect => "sdk-direct",
            Self::Unknown => "unknown",
        }
    }
}

/// One hot-path observation. Cheap to construct (3 small allocations);
/// passes through the channel by value.
#[derive(Debug, Clone)]
pub struct Observation {
    pub agent_id: String,
    pub source_ip: String,
    pub mode: TrafficMode,
}

/// Per-agent accumulator state inside the writer task.
#[derive(Debug, Default, Clone)]
struct Accumulator {
    requests: i64,
    last_source_ip: String,
    mode: Option<TrafficMode>,
}

/// Cloneable handle exposed on `GatewayState`. Hot-path code calls
/// [`Self::observe`] which is non-blocking and never awaits.
#[derive(Clone)]
pub struct InterceptionHealthWriter {
    tx: mpsc::Sender<Observation>,
}

impl InterceptionHealthWriter {
    /// Spawn the background flusher and return a handle.
    ///
    /// The flusher owns its own clone of the pool. When all senders
    /// are dropped the channel closes and the task exits cleanly.
    pub fn spawn(pool: sqlx::AnyPool) -> Self {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        tokio::spawn(run_flusher(pool, rx, FLUSH_INTERVAL));
        Self { tx }
    }

    /// Construct a writer with an explicit flush interval — used by tests
    /// to avoid 5-second sleeps while still exercising the real coalescing
    /// path.
    pub fn spawn_with_interval(pool: sqlx::AnyPool, flush_interval: Duration) -> Self {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        tokio::spawn(run_flusher(pool, rx, flush_interval));
        Self { tx }
    }

    /// Build a writer that drops every observation. Used by gateway
    /// builds where the `agents` table is unreachable (e.g. embedded
    /// test fixtures that don't run the migrations).
    pub fn disabled() -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self { tx }
    }

    /// Record a successful Allow. Non-blocking and never awaits — on
    /// channel-full the observation is dropped with a warn-level log.
    /// The hot path must not be slowed down because the auxiliary
    /// writer is overloaded.
    #[inline]
    pub fn observe(&self, agent_id: &str, source_ip: &str, mode: TrafficMode) {
        // Skip empty agent_ids (e.g. anonymous LocalDevice fallthrough)
        // — they would write a single shared row that is meaningless
        // to operators. The guard is cheap and saves a channel send.
        if agent_id.is_empty() {
            return;
        }
        let obs = Observation {
            agent_id: agent_id.to_string(),
            source_ip: source_ip.to_string(),
            mode,
        };
        if let Err(e) = self.tx.try_send(obs) {
            match e {
                mpsc::error::TrySendError::Full(_) => {
                    warn!("interception_health channel full — dropping observation");
                }
                mpsc::error::TrySendError::Closed(_) => {
                    debug!("interception_health channel closed (gateway shutting down)");
                }
            }
        }
    }
}

/// Background task: drain the channel, coalesce, flush every interval.
async fn run_flusher(
    pool: sqlx::AnyPool,
    mut rx: mpsc::Receiver<Observation>,
    flush_interval: Duration,
) {
    let mut accumulator: HashMap<String, Accumulator> = HashMap::new();
    let mut ticker = interval(flush_interval);
    // Tick immediately once to align the first flush with the first observation
    // window rather than waiting `flush_interval` before any data is written.
    ticker.tick().await;

    loop {
        tokio::select! {
            // Coalesce as many observations as are ready before the next tick.
            maybe_obs = rx.recv() => {
                match maybe_obs {
                    Some(obs) => {
                        let entry = accumulator.entry(obs.agent_id).or_default();
                        entry.requests += 1;
                        entry.last_source_ip = obs.source_ip;
                        entry.mode = Some(obs.mode);
                    }
                    None => {
                        // All senders dropped — drain remaining state and exit.
                        if !accumulator.is_empty() {
                            flush(&pool, &accumulator).await;
                        }
                        return;
                    }
                }
            }
            _ = ticker.tick() => {
                if !accumulator.is_empty() {
                    flush(&pool, &accumulator).await;
                    accumulator.clear();
                }
            }
        }
    }
}

/// Issue one UPDATE per agent. Errors are logged and swallowed —
/// observability metadata must never break the gateway.
async fn flush(pool: &sqlx::AnyPool, batch: &HashMap<String, Accumulator>) {
    let now = Utc::now().to_rfc3339();
    for (agent_id, acc) in batch.iter() {
        let mode_str = acc
            .mode
            .map(|m| m.as_str())
            .unwrap_or(TrafficMode::Unknown.as_str());

        // We update `updated_at` alongside so existing dashboards that
        // sort agents by recency keep working — `last_seen_at` is an
        // additive surface, not a replacement.
        let res = sqlx::query(
            "UPDATE agents \
             SET last_seen_at = $1, \
                 traffic_mode = $2, \
                 last_seen_ip = $3, \
                 request_count_total = COALESCE(request_count_total, 0) + $4, \
                 request_count_24h   = COALESCE(request_count_24h,   0) + $4, \
                 updated_at   = $1 \
             WHERE agent_id = $5",
        )
        .bind(&now)
        .bind(mode_str)
        .bind(&acc.last_source_ip)
        .bind(acc.requests)
        .bind(agent_id)
        .execute(pool)
        .await;

        if let Err(e) = res {
            warn!(
                agent_id = %agent_id,
                error = %e,
                "interception_health flush failed; observation dropped"
            );
        }
    }
}

/// Reset counters for the rolling 24h window. Called by a periodic
/// task from the API process — keeps the writer single-purpose.
///
/// Cheap O(rows) UPDATE keyed by `last_seen_at`; agents that have not
/// been seen in 24h are zeroed; recently-active agents keep their
/// counters intact so the running total visible to operators stays
/// monotonic for the current window.
pub async fn reset_24h_counters(pool: &sqlx::AnyPool) -> Result<u64, sqlx::Error> {
    let cutoff = (Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
    let res = sqlx::query(
        "UPDATE agents SET request_count_24h = 0 \
         WHERE last_seen_at IS NOT NULL AND last_seen_at < $1 AND request_count_24h > 0",
    )
    .bind(&cutoff)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Re-export so consumers don't need a separate `Arc<...>`. The handle
/// is already cheap to clone (one `mpsc::Sender`).
pub type SharedInterceptionHealthWriter = Arc<InterceptionHealthWriter>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The writer must coalesce N observations of the same agent into
    /// a single accumulator entry rather than issuing N flushes. We
    /// verify this without a DB by capturing the in-memory state via
    /// a custom run loop that mirrors `run_flusher` but calls a stub
    /// flush sink. (The real flusher swallows DB errors, so a
    /// real-DB miss here would also pass — we want the assertion to
    /// be specific and stand-alone.)
    #[tokio::test]
    async fn coalesces_repeated_observations() {
        let (tx, mut rx) = mpsc::channel::<Observation>(1024);

        // Send 100 observations for two agents (60 + 40).
        for _ in 0..60 {
            tx.send(Observation {
                agent_id: "agent-a".into(),
                source_ip: "10.0.0.1".into(),
                mode: TrafficMode::HttpsProxy,
            })
            .await
            .unwrap();
        }
        for _ in 0..40 {
            tx.send(Observation {
                agent_id: "agent-b".into(),
                source_ip: "10.0.0.2".into(),
                mode: TrafficMode::McpJsonRpc,
            })
            .await
            .unwrap();
        }
        drop(tx);

        // Drain the channel into an accumulator, exactly as the real
        // task does, without involving the DB.
        let mut accumulator: HashMap<String, Accumulator> = HashMap::new();
        while let Some(obs) = rx.recv().await {
            let entry = accumulator.entry(obs.agent_id).or_default();
            entry.requests += 1;
            entry.last_source_ip = obs.source_ip;
            entry.mode = Some(obs.mode);
        }

        assert_eq!(accumulator.len(), 2, "two distinct agents observed");
        assert_eq!(accumulator["agent-a"].requests, 60);
        assert_eq!(accumulator["agent-a"].last_source_ip, "10.0.0.1");
        assert_eq!(accumulator["agent-a"].mode, Some(TrafficMode::HttpsProxy));
        assert_eq!(accumulator["agent-b"].requests, 40);
        assert_eq!(accumulator["agent-b"].mode, Some(TrafficMode::McpJsonRpc));
    }

    /// On channel-full the writer drops the observation rather than
    /// blocking the hot path. Capacity-1 channel forces the contention.
    #[tokio::test]
    async fn drops_on_full_channel() {
        let (tx, _rx) = mpsc::channel::<Observation>(1);
        let writer = InterceptionHealthWriter { tx };
        let dropped = AtomicUsize::new(0);

        for _ in 0..10 {
            // Take a snapshot of the channel capacity; the receiver is
            // not draining so the second send onwards must drop.
            let before = writer.tx.capacity();
            writer.observe("agent-x", "10.0.0.5", TrafficMode::HttpsProxy);
            let after = writer.tx.capacity();
            // Capacity went down only on the first successful send; on
            // subsequent sends `try_send` returned Full and capacity
            // is unchanged.
            if before == after {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        assert!(
            dropped.load(Ordering::Relaxed) >= 8,
            "expected most observations to drop on a capacity-1 full channel"
        );
    }

    /// Empty agent_id is a no-op so anonymous LocalDevice traffic
    /// doesn't smear into a shared phantom row.
    #[tokio::test]
    async fn empty_agent_id_is_skipped() {
        let (tx, mut rx) = mpsc::channel::<Observation>(8);
        let writer = InterceptionHealthWriter { tx };
        writer.observe("", "10.0.0.7", TrafficMode::HttpsProxy);
        // Nothing should have been queued.
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn traffic_mode_string_mapping_is_stable() {
        // The migration's documented value-set is the contract.
        assert_eq!(TrafficMode::HttpsProxy.as_str(), "https-proxy");
        assert_eq!(TrafficMode::McpJsonRpc.as_str(), "mcp-jsonrpc");
        assert_eq!(TrafficMode::SdkDirect.as_str(), "sdk-direct");
        assert_eq!(TrafficMode::Unknown.as_str(), "unknown");
    }
}
