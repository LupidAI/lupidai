//! Endpoint-private live SSE subscriber (B1).
//!
//! Closes the ≤30s control-loop lag on the ENDPOINT plane: the shield daemon
//! is otherwise poll-only (the signed manifest puller + the unsigned per-agent
//! sync loop both run on ~30s timers). This subscriber connects to central's
//! `GET /api/v1/policy/stream` and turns urgent events into immediate engine
//! mutations (`suspend_agent` / `activate_agent`) or an immediate re-pull
//! wake-up (`notify.notify_one()`), so suspend/activate/policy changes land
//! sub-second instead of waiting out the poll interval.
//!
//! # Zero-code-sharing (endpoint plane)
//!
//! This module is intentionally NOT importing `agentum-pdp::sse_subscriber`
//! (or any cloud crate — `agentum-api` / `agentum-authz` / `sqlx` / Cedar).
//! The web-agent plane (PDP/R22) has its own subscriber; the endpoint plane
//! reimplements a small client here. The event JSON shape produced by central
//! (`agentum-api::routes::policy_distribution::UrgentEvent`,
//! `#[serde(tag = "kind", rename_all = "snake_case")]`) is the only contract
//! shared across the planes. We only depend on the embedded `LocalEngine`
//! (via `agentum-pdp`, already a dep) and the puller's `Arc<Notify>`.
//!
//! # Auth
//!
//! `/api/v1/policy/stream` is operator-authed (it lives inside `api_routes()`
//! behind `api_key_middleware`). The shield daemon always holds an operator
//! `X-API-Key` (`config.api_key`), which produces an `OperatorIdentity` whose
//! tenant central uses to tenant-filter the stream (GR-01). We send that key —
//! NOT the service-principal HMAC — because the operator plane REJECTS the
//! reserved `service` role (`agentum_core::operator_hmac::SERVICE_ROLE`).
//!
//! # Tenant guard (GR-01 defense in depth)
//!
//! Central tenant-scopes the stream, but as a second layer we re-check each
//! event's `tenant_id` against the daemon's enrolled tenant:
//! - `agent_suspended` mutates engine state → STRICT equality (empty or
//!   foreign tenant is dropped; fail-CLOSED relies on the poll backstop to
//!   converge on the suspended bundle within the poll interval).
//! - `agent_activated` also mutates engine state → dropped on a non-empty
//!   foreign tenant (empty tolerated for mixed-version rollout).
//! - `policy` / `lagged` / `schema_changed` / `capability_effective_set_changed`
//!   only trigger a re-pull of THIS daemon's own bundle (tenant-safe), so the
//!   re-pull is unconditional.
//!
//! # Reconnect
//!
//! Exponential backoff doubling from 1s, capped at 60s. The two poll loops are
//! the correctness backstop, so beyond 60s a longer backoff buys nothing.
//! SSE failures NEVER crash the daemon — `run()` loops forever on `Err`,
//! logging at `warn`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use futures::StreamExt;
use reqwest_eventsource::{Event, EventSource};
use tokio::sync::Notify;

use agentum_pdp::engine::LocalEngine;

/// Configuration for the endpoint SSE subscriber. Built from the daemon's
/// enrollment + config at startup; the subscriber owns cloned credentials so
/// the long-lived task does not retain a borrow into the daemon's config.
#[derive(Clone)]
pub struct SseClientConfig {
    /// Central base URL, e.g. `https://central.corp` (no trailing slash
    /// required — `resolve_url` trims it).
    pub central_url: String,
    /// Operator `X-API-Key` the daemon enrolled with (`config.api_key`).
    pub api_key: String,
    /// R07 (issue #7): per-device credential file; when it yields a live key
    /// it replaces `api_key`, re-read on every (re)connect.
    pub api_key_file: Option<std::path::PathBuf>,
    /// Enrolled tenant id; the GR-01 guard checks each event against this.
    pub tenant_id: String,
}

impl SseClientConfig {
    /// R07 — the key to connect with now.
    pub fn current_api_key(&self) -> String {
        self.api_key_file
            .as_deref()
            .and_then(agentum_core::device_credential::read_device_api_key)
            .unwrap_or_else(|| self.api_key.clone())
    }

    /// Derive `${central_url}/api/v1/policy/stream`. The `/api/v1/` prefix
    /// matches the mount in `agentum-api` (the stream is nested under
    /// `/api/v1`).
    pub fn resolve_url(central_url: &str) -> String {
        format!("{}/api/v1/policy/stream", central_url.trim_end_matches('/'))
    }
}

/// Long-lived subscriber task. Spawn via `tokio::spawn` from `shield/run.rs`
/// after enrollment.
///
/// Loops forever — the only exit is task cancellation when the runtime shuts
/// down. Does NOT propagate errors to the spawner; SSE health is a pure
/// latency optimisation, the poll loops are the correctness path.
pub async fn run(cfg: SseClientConfig, engine: Arc<LocalEngine>, notify: Arc<Notify>) {
    let url = SseClientConfig::resolve_url(&cfg.central_url);
    tracing::info!(url = %url, tenant = %cfg.tenant_id, "B1: endpoint SSE subscriber starting");

    let mut backoff = Duration::from_secs(1);
    loop {
        match listen_once(&url, &cfg, &engine, &notify).await {
            Ok(()) => {
                // Stream ended cleanly (server closed). Reset backoff and
                // reconnect immediately.
                backoff = Duration::from_secs(1);
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    backoff_secs = backoff.as_secs(),
                    "B1: endpoint SSE subscriber error; backing off"
                );
                tokio::time::sleep(backoff).await;
                // Doubling backoff capped at 60s — beyond that the poll loops
                // cover correctness regardless of SSE health.
                backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(60));
            }
        }
    }
}

/// Open one SSE connection and consume events until it errors or the remote
/// closes the stream. On (re)connect we ALWAYS fire `notify.notify_one()`
/// once — this closes the gap where a policy change happened during the
/// disconnect window: the poll loops wake and re-pull immediately rather than
/// waiting out their interval.
async fn listen_once(
    url: &str,
    cfg: &SseClientConfig,
    engine: &Arc<LocalEngine>,
    notify: &Arc<Notify>,
) -> Result<()> {
    // SSE is long-lived; do NOT set `.timeout(...)` — reqwest treats a
    // per-request timeout as an overall deadline that would kill the stream.
    // N12: a connect deadline is still bounded (half-open path → error →
    // backoff) instead of hanging the subscriber on its first connect.
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()?;
    let req = client
        .get(url)
        .header("X-API-Key", cfg.current_api_key())
        .header("Accept", "text/event-stream");

    let mut es = EventSource::new(req)?;

    // Forced re-pull on (re)connect: the reconnect TCP gap may have missed
    // events; waking the poll loops once unconditionally bounds worst-case
    // staleness to one fetch round-trip rather than the poll interval.
    notify.notify_one();

    while let Some(ev) = es.next().await {
        match ev? {
            Event::Open => {
                tracing::debug!(url = %url, "B1: endpoint SSE stream open");
                continue;
            }
            Event::Message(msg) => {
                handle_event(
                    msg.event.as_str(),
                    &msg.data,
                    engine,
                    notify,
                    &cfg.tenant_id,
                );
            }
        }
    }

    Ok(())
}

/// Dispatch a single SSE event to the engine / notify. Factored out of
/// `listen_once` so unit tests can drive it directly without standing up an
/// `EventSource`. The `event` name is the SSE `event:` field; `data` is the
/// JSON body produced by central's `UrgentEvent` serialisation.
fn handle_event(
    event: &str,
    data: &str,
    engine: &Arc<LocalEngine>,
    notify: &Arc<Notify>,
    expected_tenant: &str,
) {
    match event {
        "agent_suspended" => match serde_json::from_str::<AgentEventPayload>(data) {
            Ok(p) => {
                apply_agent_suspended(engine, &p, expected_tenant);
            }
            Err(e) => {
                tracing::warn!(error = %e, data = %data, "B1: failed to parse agent_suspended payload");
            }
        },
        "agent_activated" => match serde_json::from_str::<AgentEventPayload>(data) {
            Ok(p) => {
                apply_agent_activated(engine, &p, expected_tenant);
            }
            Err(e) => {
                tracing::warn!(error = %e, data = %data, "B1: failed to parse agent_activated payload");
            }
        },
        // Bundle/policy/schema/capability changes only require a re-pull of
        // THIS daemon's own bundle (tenant-safe). Wake the poll loops now.
        // `lagged` means the broadcast channel overflowed and we may have
        // missed an event — re-pull defensively.
        "policy"
        | "lagged"
        | "schema_changed"
        | "capability_effective_set_changed"
        | "capability_set_invalidate_all_scopes" => {
            tracing::debug!(event = %event, "B1: endpoint SSE triggering immediate re-pull");
            notify.notify_one();
        }
        other => {
            tracing::trace!(event = %other, "B1: endpoint SSE ignoring event");
        }
    }
}

/// GR-01 defense in depth: apply an `agent_suspended` event to the engine only
/// when it is stamped with OUR tenant. Returns `true` iff the suspend was
/// applied.
///
/// Fail-CLOSED — STRICT equality: an EMPTY or mismatched `payload.tenant_id`
/// is dropped. Central stamps every `agent_suspended` with a tenant (GR-01);
/// an empty one is a foreign mixed-version producer or a bug, and suspend
/// mutates engine state, so we fail safe by dropping it. The poll backstop
/// converges on the suspended bundle within the poll interval regardless.
fn apply_agent_suspended(
    engine: &LocalEngine,
    payload: &AgentEventPayload,
    expected_tenant: &str,
) -> bool {
    if payload.agent_id.is_empty() {
        tracing::warn!(
            tenant_id = %payload.tenant_id,
            "B1: agent_suspended payload had empty agent_id — ignored"
        );
        return false;
    }
    if payload.tenant_id != expected_tenant {
        tracing::warn!(
            event_tenant = %payload.tenant_id,
            expected_tenant = %expected_tenant,
            agent_id = %payload.agent_id,
            "B1: agent_suspended for foreign/empty tenant — dropped"
        );
        return false;
    }
    tracing::info!(
        agent_id = %payload.agent_id,
        tenant_id = %payload.tenant_id,
        "B1: agent_suspended — fail-CLOSED short-circuit armed"
    );
    engine.suspend_agent(&payload.agent_id);
    true
}

/// GR-09: clear the engine's fail-CLOSED blocklist for a reactivated agent so
/// the un-suspend takes effect within one SSE hop. Tenant-guarded — dropped on
/// a non-empty foreign tenant; an empty tenant is tolerated for mixed-version
/// rollout (the action is idempotent and only un-blocks an agent this daemon
/// already had blocked). Returns `true` iff the activate was applied.
fn apply_agent_activated(
    engine: &LocalEngine,
    payload: &AgentEventPayload,
    expected_tenant: &str,
) -> bool {
    if payload.agent_id.is_empty() {
        tracing::warn!(
            tenant_id = %payload.tenant_id,
            "B1: agent_activated payload had empty agent_id — ignored"
        );
        return false;
    }
    if tenant_mismatch(&payload.tenant_id, expected_tenant) {
        tracing::warn!(
            event_tenant = %payload.tenant_id,
            expected_tenant = %expected_tenant,
            agent_id = %payload.agent_id,
            "B1: agent_activated for foreign tenant — ignored"
        );
        return false;
    }
    tracing::info!(
        agent_id = %payload.agent_id,
        tenant_id = %payload.tenant_id,
        "B1: agent_activated — fail-CLOSED short-circuit cleared"
    );
    engine.activate_agent(&payload.agent_id);
    true
}

/// GR-01 convention: a payload tenant, when present, must match the daemon's
/// enrolled tenant. An empty payload tenant (older central) is tolerated.
fn tenant_mismatch(payload_tenant: &str, cfg_tenant: &str) -> bool {
    !payload_tenant.is_empty() && payload_tenant != cfg_tenant
}

/// Deserialisation target for the `agent_suspended` / `agent_activated` event
/// bodies. Mirrors the on-the-wire shape produced by central's
/// `UrgentEvent::{AgentSuspended,AgentActivated}` serialisation
/// (`#[serde(tag = "kind", rename_all = "snake_case")]`). The `kind`
/// discriminator is ignored — the event-name match arm already gated on it.
/// Both fields default so a malformed payload is dropped by the field-presence
/// guard rather than a deserialisation error.
#[derive(Debug, serde::Deserialize)]
struct AgentEventPayload {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    agent_id: String,
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_pdp::state::EnforcementBundle;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PERMIT_ALL: &str = "permit(principal, action, resource);";

    fn permit_all_engine() -> Arc<LocalEngine> {
        let engine = Arc::new(LocalEngine::new());
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("load permit-all");
        engine
    }

    #[test]
    fn resolve_url_derives_from_central() {
        assert_eq!(
            SseClientConfig::resolve_url("http://central.example"),
            "http://central.example/api/v1/policy/stream"
        );
    }

    #[test]
    fn resolve_url_strips_trailing_slash() {
        assert_eq!(
            SseClientConfig::resolve_url("http://central.example/"),
            "http://central.example/api/v1/policy/stream"
        );
    }

    #[test]
    fn agent_event_payload_deserialises_wire_shape() {
        let wire = r#"{"kind":"agent_suspended","tenant_id":"acme","agent_id":"agent-42"}"#;
        let p: AgentEventPayload = serde_json::from_str(wire).expect("wire shape must deserialise");
        assert_eq!(p.tenant_id, "acme");
        assert_eq!(p.agent_id, "agent-42");
    }

    #[test]
    fn agent_event_payload_tolerates_missing_tenant() {
        let p: AgentEventPayload =
            serde_json::from_str(r#"{"agent_id":"agent-42"}"#).expect("agent_id-only deserialises");
        assert_eq!(p.tenant_id, "");
        assert_eq!(p.agent_id, "agent-42");
    }

    /// `agent_suspended` for our tenant drives `engine.suspend_agent` — the
    /// engine then denies with `deny_code = "agent_suspended"` without
    /// consulting policy.
    #[test]
    fn agent_suspended_event_drives_engine_suspend() {
        let engine = permit_all_engine();
        let notify = Arc::new(Notify::new());
        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow"
        );

        let wire = r#"{"kind":"agent_suspended","tenant_id":"acme","agent_id":"agent-42"}"#;
        handle_event("agent_suspended", wire, &engine, &notify, "acme");

        let res = engine.authorize("agent-42", "read", "doc");
        assert_eq!(res.decision, "deny");
        assert_eq!(res.deny_code.as_deref(), Some("agent_suspended"));
    }

    /// `agent_activated` for our tenant clears a prior suspend.
    #[test]
    fn agent_activated_event_clears_engine_suspend() {
        let engine = permit_all_engine();
        let notify = Arc::new(Notify::new());
        engine.suspend_agent("agent-42");
        assert_eq!(engine.authorize("agent-42", "read", "doc").decision, "deny");

        let wire = r#"{"kind":"agent_activated","tenant_id":"acme","agent_id":"agent-42"}"#;
        handle_event("agent_activated", wire, &engine, &notify, "acme");

        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow",
            "activate event must clear the suspend"
        );
    }

    /// A `policy` event fires the notify (immediate re-pull wake).
    #[tokio::test]
    async fn policy_event_fires_notify() {
        let engine = permit_all_engine();
        let notify = Arc::new(Notify::new());

        // Arm a waiter, then dispatch — `notify_one` stores a permit even if
        // no waiter is parked, so `notified()` resolves immediately.
        handle_event("policy", "{}", &engine, &notify, "acme");

        let woke = tokio::time::timeout(Duration::from_millis(100), notify.notified()).await;
        assert!(woke.is_ok(), "policy event must fire notify within 100ms");
    }

    /// `lagged` / `schema_changed` / `capability_effective_set_changed` all fire
    /// the notify (re-pull). Foreign-tenant or unknown events do not.
    #[tokio::test]
    async fn repull_events_fire_notify_and_unknown_does_not() {
        let engine = permit_all_engine();

        for ev in [
            "lagged",
            "schema_changed",
            "capability_effective_set_changed",
            "capability_set_invalidate_all_scopes",
        ] {
            let notify = Arc::new(Notify::new());
            handle_event(ev, "{}", &engine, &notify, "acme");
            let woke = tokio::time::timeout(Duration::from_millis(100), notify.notified()).await;
            assert!(woke.is_ok(), "{ev} must fire notify");
        }

        // Unknown event must NOT fire the notify.
        let notify = Arc::new(Notify::new());
        handle_event("heartbeat", "{}", &engine, &notify, "acme");
        let woke = tokio::time::timeout(Duration::from_millis(50), notify.notified()).await;
        assert!(woke.is_err(), "unknown event must not fire notify");
    }

    /// Foreign-tenant `agent_suspended` is dropped — the engine keeps allowing.
    #[test]
    fn foreign_tenant_suspend_dropped() {
        let engine = permit_all_engine();
        let payload = AgentEventPayload {
            tenant_id: "other".to_string(),
            agent_id: "agent-42".to_string(),
        };
        assert!(!apply_agent_suspended(&engine, &payload, "acme"));
        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow"
        );
    }

    /// EMPTY-tenant `agent_suspended` is dropped (fail-CLOSED strict equality).
    #[test]
    fn empty_tenant_suspend_dropped() {
        let engine = permit_all_engine();
        let payload = AgentEventPayload {
            tenant_id: String::new(),
            agent_id: "agent-42".to_string(),
        };
        assert!(!apply_agent_suspended(&engine, &payload, "acme"));
        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow"
        );
    }

    /// Matching-tenant `agent_suspended` is applied.
    #[test]
    fn matching_tenant_suspend_applied() {
        let engine = permit_all_engine();
        let payload = AgentEventPayload {
            tenant_id: "acme".to_string(),
            agent_id: "agent-42".to_string(),
        };
        assert!(apply_agent_suspended(&engine, &payload, "acme"));
        assert_eq!(engine.authorize("agent-42", "read", "doc").decision, "deny");
    }

    #[test]
    fn tenant_mismatch_truth_table() {
        assert!(!tenant_mismatch("acme", "acme"));
        assert!(!tenant_mismatch("", "acme")); // empty tolerated
        assert!(tenant_mismatch("other", "acme"));
    }

    /// Empty agent_id is dropped on both arms.
    #[test]
    fn empty_agent_id_dropped() {
        let engine = permit_all_engine();
        let suspend = AgentEventPayload {
            tenant_id: "acme".to_string(),
            agent_id: String::new(),
        };
        assert!(!apply_agent_suspended(&engine, &suspend, "acme"));
        let activate = AgentEventPayload {
            tenant_id: "acme".to_string(),
            agent_id: String::new(),
        };
        assert!(!apply_agent_activated(&engine, &activate, "acme"));
    }

    /// Malformed JSON on a mutating event is dropped without panicking and
    /// without mutating the engine.
    #[test]
    fn malformed_suspend_payload_dropped() {
        let engine = permit_all_engine();
        let notify = Arc::new(Notify::new());
        handle_event("agent_suspended", "not json", &engine, &notify, "acme");
        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow"
        );
    }

    /// Coalescing sanity: a burst of re-pull events does not panic and at
    /// least one notify is observable (the poll loop coalesces in-flight
    /// fetches; the notify is fire-and-forget).
    #[tokio::test]
    async fn burst_of_repull_events_is_safe() {
        let engine = permit_all_engine();
        let notify = Arc::new(Notify::new());
        let wakes = Arc::new(AtomicUsize::new(0));

        let notify_consumer = Arc::clone(&notify);
        let wakes_consumer = Arc::clone(&wakes);
        let consumer = tokio::spawn(async move {
            let deadline = std::time::Instant::now() + Duration::from_millis(50);
            while std::time::Instant::now() < deadline {
                tokio::select! {
                    _ = notify_consumer.notified() => {
                        wakes_consumer.fetch_add(1, Ordering::SeqCst);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(60)) => break,
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(2)).await;
        for _ in 0..50 {
            handle_event("policy", "{}", &engine, &notify, "acme");
        }

        consumer.await.expect("consumer joins");
        assert!(
            wakes.load(Ordering::SeqCst) >= 1,
            "at least one wake observed"
        );
    }
}
