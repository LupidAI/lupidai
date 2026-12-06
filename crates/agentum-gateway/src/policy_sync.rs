//! Policy sync + audit shipping for the local agent binary.
//!
//! The local agent has its own in-memory Cedar PDP. This module keeps it
//! synchronized with the central gateway:
//!
//! 1. **Policy pull**: periodically fetches Cedar policies from the gateway API
//!    and hot-reloads them into the local PolicyEngine via `ArcSwap`.
//!
//! 2. **Audit push**: buffers audit events locally and ships them to the gateway
//!    API in batches for the dashboard to display.
//!
//! # Architecture
//!
//! ```text
//! Local Agent Binary
//!     ├── PolicyEngine (in-memory Cedar PDP)
//!     │     ↑ hot-reload every 30s
//!     │     │
//!     ├── PolicySync ──GET /api/v1/policies/{agent_id}──→ Gateway API
//!     │
//!     └── AuditShipper ──POST /api/v1/audit/ingest──→ Gateway API
//!                                                        ↓
//!                                                   ClickHouse → Dashboard
//! ```

use std::sync::Arc;
use std::time::Duration;

use agentum_authz::{PolicyEngine, PolicyReloadPayload, KNOWN_REASONS, POLICY_RELOAD_CHANNEL};

/// Configuration for the policy sync and audit shipping.
#[derive(Clone)]
pub struct SyncConfig {
    /// Gateway API base URL (e.g. "http://localhost:7071")
    pub gateway_url: String,
    /// Agent JWT for authenticating with the gateway
    pub agent_jwt: String,
    /// How often to check for policy updates (default: 30s)
    pub policy_poll_interval: Duration,
    /// How often to flush audit events (default: 5s)
    pub audit_flush_interval: Duration,
    /// Agent ID for per-agent policy fetch
    pub agent_id: String,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            gateway_url: "http://localhost:7071".into(),
            agent_jwt: String::new(),
            policy_poll_interval: Duration::from_secs(30),
            audit_flush_interval: Duration::from_secs(5),
            agent_id: String::new(),
        }
    }
}

// ─── Policy Sync ────────────────────────────────────────────────────────────

/// Start the background policy sync loop.
///
/// Polls `GET /api/v1/policies/{agent_id}` on the gateway. When the
/// returned hash differs from the last seen value, calls
/// `PolicyEngine::reload()` so the in-memory PolicySet picks up
/// changes published by other replicas. The reload itself reads from
/// the canonical `cedar_policies` table — this loop is essentially a
/// polling fallback for the DB-trigger LISTEN/NOTIFY path.
///
/// Runs forever — spawn this as a `tokio::spawn` task.
pub async fn run_policy_sync(config: SyncConfig, policy_engine: Arc<PolicyEngine>) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|e| {
            tracing::error!(
                error = %e,
                "policy-sync: HTTP client build failed; \
                 falling back to default client (no timeout — policy syncs may hang)"
            );
            reqwest::Client::new()
        });

    let mut last_hash: Option<String> = None;

    tracing::info!(
        gateway = config.gateway_url,
        agent_id = config.agent_id,
        interval = ?config.policy_poll_interval,
        "policy sync started"
    );

    loop {
        tokio::time::sleep(config.policy_poll_interval).await;

        match fetch_policy(&client, &config).await {
            Ok(policy_response) => {
                let hash = policy_digest(&policy_response.policy_content);
                if last_hash.as_ref() == Some(&hash) {
                    tracing::debug!("policy unchanged (hash={hash})");
                    continue;
                }
                match policy_engine.reload().await {
                    Ok(_) => {
                        last_hash = Some(hash);
                        tracing::info!(
                            agent_id = config.agent_id,
                            "policy reload triggered by sync poll"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "policy reload failed after sync");
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "policy fetch failed (using cached)");
            }
        }
    }
}

// ─── Cross-process Cedar policy reload ─────────────────────────────────────
//
// API replicas emit `pg_notify('agentum_policy_reload', '<payload>')` after
// every successful in-process reload. Gateway processes LISTEN on the same
// channel and call the matching reload variant locally. Sub-second fanout in
// the common case; the 30s `run_policy_sync` poll above remains as the
// correctness backstop (NOTIFY drops are silent, so the poller is non-
// negotiable belt-and-braces).
//
// Payload contract:
//   * `"*"`        → call `engine.reload().await` (global).
//   * `<tenant_id>` → call `engine.reload_tenant(&tenant_id).await`.
//
// The filesystem backend was removed; both reload paths now
// read from the engine's configured `PolicyStore` and are `async`. We
// spawn the call into the runtime so a slow tenant reload does not
// block subsequent notifications.

/// Run the gateway's Postgres LISTEN loop for the `agentum_policy_reload`
/// channel. Mirrors `agentum_authn::RevocationBlocklist::spawn_notify_listener`
/// (`crates/agentum-authn/src/blocklist.rs:511-588`) — the existing template
/// for cross-replica fanout in this codebase.
///
/// Failure modes are non-fatal: the 30s poll loop above always drives
/// convergence as a backstop. PASS2-CLEAN-01 (Item C): rather than returning
/// on a `connect`/`listen` failure (which permanently demoted the gateway to
/// poll-only until restart), the connect→listen→recv sequence is wrapped in a
/// reconnect-with-backoff loop. Backoff grows 1s→30s (capped at the poll
/// cadence so the LISTEN path can never lag the poll backstop) and resets on
/// every successful (re)connect. Per-recv errors still rely on
/// `PgListener::recv`'s internal auto-reconnect first; only when an error
/// bubbles all the way out do we break to the outer loop and rebuild the
/// listener from scratch.
pub async fn run_policy_listen(database_url: String, policy_engine: Arc<PolicyEngine>) {
    use sqlx::postgres::PgListener;

    const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
    const MAX_BACKOFF: Duration = Duration::from_secs(30);
    let mut backoff = INITIAL_BACKOFF;

    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    backoff_secs = backoff.as_secs(),
                    "policy_reload LISTEN connect failed; retrying after backoff (30s poll backstop active)"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        if let Err(e) = listener.listen(POLICY_RELOAD_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = POLICY_RELOAD_CHANNEL,
                backoff_secs = backoff.as_secs(),
                "policy_reload LISTEN subscribe failed; retrying after backoff (30s poll backstop active)"
            );
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
            continue;
        }
        // Connected + subscribed — reset backoff for the next disconnect.
        backoff = INITIAL_BACKOFF;
        tracing::info!(
            channel = POLICY_RELOAD_CHANNEL,
            "policy_reload LISTEN listener active (D2)"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let payload = notification.payload().trim().to_string();
                    if payload.is_empty() {
                        tracing::warn!("policy_reload received empty NOTIFY payload; ignoring");
                        continue;
                    }
                    let engine = Arc::clone(&policy_engine);
                    tokio::spawn(async move {
                        dispatch_payload(&engine, &payload).await;
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "policy_reload LISTEN recv error; rebuilding listener with backoff"
                    );
                    // Break to the outer loop to reconnect from scratch. The
                    // outer backoff/sleep covers the retry cadence.
                    break;
                }
            }
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Lenient payload dispatch.
///
/// 1. `"*"` → global reload (unchanged).
/// 2. JSON envelope (`PolicyReloadPayload`): validate `tenant_id` as UUID,
///    warn on unknown `reason`, then `reload_tenant`.
/// 3. Bare-string fallback (legacy producer): if the payload parses as a
///    UUID, `reload_tenant`. Required for backward compat during the rolling
///    deploy window when an old replica may still emit bare strings.
async fn dispatch_payload(engine: &Arc<PolicyEngine>, payload: &str) {
    if payload == "*" {
        match engine.reload().await {
            Ok(_) => tracing::info!("policy_reload applied global reload from peer"),
            Err(e) => tracing::warn!(error = %e, "policy_reload global reload failed"),
        }
        return;
    }

    // Try JSON envelope first.
    if let Ok(parsed) = serde_json::from_str::<PolicyReloadPayload>(payload) {
        if uuid::Uuid::parse_str(&parsed.tenant_id).is_err() {
            tracing::warn!(
                payload = %payload,
                "JSON policy_reload payload has non-UUID tenant_id; skipping"
            );
            return;
        }
        if !KNOWN_REASONS.contains(&parsed.reason.as_str()) {
            tracing::warn!(
                reason = %parsed.reason,
                tenant_id = %parsed.tenant_id,
                "unknown policy_reload reason; treating as tenant_policy_update"
            );
        }
        match engine.reload_tenant(&parsed.tenant_id).await {
            Ok(_) => tracing::info!(
                tenant_id = %parsed.tenant_id,
                reason = %parsed.reason,
                "policy_reload applied per-tenant reload from peer (JSON envelope)"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                tenant_id = %parsed.tenant_id,
                "policy_reload per-tenant reload failed"
            ),
        }
        return;
    }

    // Backward-compat: bare tenant_id UUID string.
    if uuid::Uuid::parse_str(payload).is_ok() {
        match engine.reload_tenant(payload).await {
            Ok(_) => tracing::info!(
                tenant_id = %payload,
                "policy_reload applied per-tenant reload from peer (bare-string legacy)"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                tenant_id = %payload,
                "policy_reload per-tenant reload failed"
            ),
        }
        return;
    }

    tracing::warn!(
        payload = %payload,
        "policy_reload payload is neither '*', JSON envelope, nor UUID; skipping"
    );
}

#[derive(serde::Deserialize)]
struct PolicyResponse {
    #[serde(default)]
    policy_content: String,
    #[serde(default)]
    policy: Option<String>,
}

async fn fetch_policy(
    client: &reqwest::Client,
    config: &SyncConfig,
) -> Result<PolicyResponse, String> {
    let url = format!("{}/api/v1/policies/{}", config.gateway_url, config.agent_id);

    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", config.agent_jwt))
        .send()
        .await
        .map_err(|e| format!("HTTP error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("gateway returned {}", resp.status()));
    }

    let mut parsed: PolicyResponse = resp
        .json()
        .await
        .map_err(|e| format!("JSON parse error: {e}"))?;

    // The API may return the content in either field
    if parsed.policy_content.is_empty() {
        if let Some(p) = parsed.policy.take() {
            parsed.policy_content = p;
        }
    }

    if parsed.policy_content.is_empty() {
        return Err("empty policy content from gateway".into());
    }

    Ok(parsed)
}

// ─── Audit Shipping ─────────────────────────────────────────────────────────
//
// Producer/consumer with a bounded in-memory ring (VecDeque) and drop-oldest
// overflow semantics — mirrors `agentum-shield::audit_buffer::LocalAuditBuffer`.
// The previous mpsc::unbounded_channel could grow
// unbounded if the upstream `/audit/ingest/batch` endpoint was unreachable;
// drop-oldest favours recent events (more useful for incident response).
//
// Flush is true-batch: the buffer is drained into one POST body
// (`{events: [...]}`) per flush interval, instead of one HTTP call per event.

use parking_lot::Mutex;
use std::collections::VecDeque;

/// Maximum number of audit events buffered in-memory before drop-oldest kicks in.
/// Matches `agentum_shield::audit_buffer::DEFAULT_MAX_EVENTS`.
const DEFAULT_MAX_BUFFERED_EVENTS: usize = 10_000;

/// Audit event to be shipped to the gateway. Field shape is compatible with the
/// `AuditIngestRequest` accepted by `POST /api/v1/audit/ingest/batch` so events
/// serialize into the wire format directly.
#[derive(Clone, serde::Serialize)]
pub struct AuditShipment {
    pub session_id: String,
    pub event_type: String,
    pub outcome: Option<String>,
    pub tool: Option<String>,
    pub resource: Option<String>,
    pub detail: Option<serde_json::Value>,
}

/// Handle for sending audit events to the background shipper.
///
/// `send()` is non-blocking; if the buffer is at capacity the oldest pending
/// event is dropped (logged at warn) and the new event is enqueued.
#[derive(Clone)]
pub struct AuditSender {
    buffer: std::sync::Arc<AuditBuffer>,
}

struct AuditBuffer {
    events: Mutex<VecDeque<AuditShipment>>,
    max_events: usize,
}

impl AuditSender {
    /// Enqueue an audit event for background shipping. Never blocks; never panics.
    pub fn send(&self, event: AuditShipment) {
        let mut events = self.buffer.events.lock();
        if events.len() >= self.buffer.max_events {
            events.pop_front();
            tracing::warn!(
                cap = self.buffer.max_events,
                "policy_sync audit buffer full — dropping oldest event"
            );
        }
        events.push_back(event);
    }

    /// Number of events currently buffered. Test/observability helper.
    pub fn pending_count(&self) -> usize {
        self.buffer.events.lock().len()
    }
}

/// Start the background audit shipping loop.
///
/// Drains the buffer into one batched `POST /api/v1/audit/ingest/batch` per
/// flush interval. Returns an `AuditSender` handle for producers.
pub fn start_audit_shipper(config: SyncConfig) -> AuditSender {
    start_audit_shipper_with_capacity(config, DEFAULT_MAX_BUFFERED_EVENTS)
}

/// Like `start_audit_shipper` but with a custom buffer capacity. For tests.
pub fn start_audit_shipper_with_capacity(config: SyncConfig, max_events: usize) -> AuditSender {
    let buffer = std::sync::Arc::new(AuditBuffer {
        events: Mutex::new(VecDeque::with_capacity(128)),
        max_events,
    });
    let sender = AuditSender {
        buffer: buffer.clone(),
    };

    tokio::spawn(run_audit_shipper(config, buffer));

    sender
}

async fn run_audit_shipper(config: SyncConfig, buffer: std::sync::Arc<AuditBuffer>) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "audit shipper: failed to build HTTP client; aborting");
            return;
        }
    };

    let url = format!("{}/api/v1/audit/ingest/batch", config.gateway_url);

    tracing::info!(
        gateway = config.gateway_url,
        interval = ?config.audit_flush_interval,
        "audit shipper started (batched)"
    );

    loop {
        tokio::time::sleep(config.audit_flush_interval).await;

        // Drain the entire buffer into a single batch.
        let batch: Vec<AuditShipment> = {
            let mut events = buffer.events.lock();
            if events.is_empty() {
                continue;
            }
            events.drain(..).collect()
        };

        let count = batch.len();
        let body = serde_json::json!({ "events": batch });

        match client
            .post(&url)
            .header("Authorization", format!("Bearer {}", config.agent_jwt))
            .json(&body)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                tracing::debug!(count, "audit batch shipped to gateway");
            }
            Ok(resp) => {
                let status = resp.status();
                // Re-queue the failed batch (front-insert preserves age order),
                // dropping the oldest if we'd exceed capacity. Matches the
                // launcher's LocalAuditBuffer requeue-on-failure semantics.
                requeue_dropping_oldest(&buffer, batch);
                tracing::warn!(
                    %status,
                    count,
                    "audit batch ingest rejected by gateway; events re-queued"
                );
            }
            Err(e) => {
                requeue_dropping_oldest(&buffer, batch);
                tracing::warn!(
                    error = %e,
                    count,
                    "audit batch ingest failed; events re-queued"
                );
            }
        }
    }
}

/// Restore a failed batch to the front of the buffer, dropping any overflow
/// from the oldest (front) end so we stay within `max_events`.
fn requeue_dropping_oldest(buffer: &AuditBuffer, batch: Vec<AuditShipment>) {
    let mut events = buffer.events.lock();
    for event in batch.into_iter().rev() {
        events.push_front(event);
    }
    while events.len() > buffer.max_events {
        events.pop_front();
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/// True SHA-256 hex digest of the input. Used to detect policy content changes
/// so an unchanged policy doesn't trigger a hot-reload.
fn policy_digest(data: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data.as_bytes());
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest.iter() {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_config_defaults() {
        let cfg = SyncConfig::default();
        assert_eq!(cfg.policy_poll_interval, Duration::from_secs(30));
        assert_eq!(cfg.audit_flush_interval, Duration::from_secs(5));
        assert_eq!(cfg.gateway_url, "http://localhost:7071");
    }

    #[test]
    fn policy_digest_is_real_sha256() {
        // Known SHA-256 of "abc" — verifies we are not silently using a
        // weaker hasher (the previous implementation used DefaultHasher).
        let h = policy_digest("abc");
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn policy_digest_deterministic_and_changes_with_content() {
        let h1 = policy_digest("permit(...);");
        let h2 = policy_digest("permit(...);");
        assert_eq!(h1, h2);
        assert_ne!(h1, policy_digest("forbid(...);"));
        assert_eq!(h1.len(), 64); // 32-byte SHA-256 → 64 hex chars
    }

    fn make_shipment(tag: &str) -> AuditShipment {
        AuditShipment {
            session_id: "sess".into(),
            event_type: tag.into(),
            outcome: None,
            tool: None,
            resource: None,
            detail: None,
        }
    }

    #[tokio::test]
    async fn audit_sender_does_not_block_when_no_consumer() {
        // Buffer with no shipper task running — send still does not block.
        let buffer = std::sync::Arc::new(AuditBuffer {
            events: Mutex::new(VecDeque::with_capacity(8)),
            max_events: 16,
        });
        let sender = AuditSender { buffer };
        for i in 0..8 {
            sender.send(make_shipment(&format!("e{i}")));
        }
        assert_eq!(sender.pending_count(), 8);
    }

    #[tokio::test]
    async fn audit_buffer_drops_oldest_at_capacity() {
        let buffer = std::sync::Arc::new(AuditBuffer {
            events: Mutex::new(VecDeque::with_capacity(4)),
            max_events: 3,
        });
        let sender = AuditSender {
            buffer: buffer.clone(),
        };
        for i in 0..5 {
            sender.send(make_shipment(&format!("e{i}")));
        }
        assert_eq!(sender.pending_count(), 3);
        let events = buffer.events.lock();
        // The first two events (e0, e1) should have been dropped via pop_front.
        assert_eq!(events[0].event_type, "e2");
        assert_eq!(events[1].event_type, "e3");
        assert_eq!(events[2].event_type, "e4");
    }

    #[tokio::test]
    async fn requeue_dropping_oldest_preserves_age_order_and_caps() {
        let buffer = std::sync::Arc::new(AuditBuffer {
            events: Mutex::new(VecDeque::with_capacity(4)),
            max_events: 3,
        });
        // Buffer already holds two newer events.
        {
            let mut events = buffer.events.lock();
            events.push_back(make_shipment("new1"));
            events.push_back(make_shipment("new2"));
        }
        // A failed batch of three older events comes back. Since cap=3 and we
        // have 2 newer + 3 older = 5, two oldest must be dropped, leaving:
        //   [old3, new1, new2]
        let failed = vec![
            make_shipment("old1"),
            make_shipment("old2"),
            make_shipment("old3"),
        ];
        requeue_dropping_oldest(&buffer, failed);
        let events = buffer.events.lock();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event_type, "old3");
        assert_eq!(events[1].event_type, "new1");
        assert_eq!(events[2].event_type, "new2");
    }
}
