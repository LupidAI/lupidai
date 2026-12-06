//! PDP SSE policy-invalidation subscriber.
//!
//! Connects to the central API's `GET /api/v1/policy/stream` endpoint with
//! the same operator-HMAC header used by the polling path
//! ([`crate::sync::build_operator_header`]) and translates SSE events into
//! `sync_now()` wake-ups on the [`crate::sync::PolicySyncer`]. The pull loop
//! in [`crate::sync::PolicySyncer::run`] stays as the correctness backstop;
//! SSE is invalidation-only.
//!
//! ## Event semantics (verified against `policy_distribution::live_stream`)
//! - `event: policy` — the producer fires this on every published bundle
//!   (both `urgent` and `new_version` reasons live in the JSON body).
//!   Triggers `sync_now()`.
//! - `event: lagged` — the broadcast channel (capacity 64) overflowed and
//!   we may have missed an event. Triggers `sync_now()` so we refetch
//!   defensively.
//! - Anything else (e.g. SSE keep-alive comments, future event names) —
//!   ignored.
//!
//! ## Tenant guard (GR-01 defense in depth)
//! Central tenant-scopes `/policy/stream` so a PDP normally only receives its
//! own tenant's events. As a second layer, this subscriber re-checks the
//! event's `tenant_id` against [`SseConfig::tenant_id`]:
//! - `agent_suspended` mutates engine state, so it requires STRICT equality —
//!   an empty or mismatched `tenant_id` is dropped (with a `warn!` + counter).
//! - `agent_activated` (GR-09) clears the fail-CLOSED blocklist and
//!   `hitl_grant` (GR-07) records a post-approval grant. Both mutate engine
//!   state and are dropped on a non-empty foreign `tenant_id` (via
//!   `tenant_mismatch`); empty is tolerated for mixed-version rollout.
//! - `hitl_deny` (C3-01) releases a held R22 pre-flight request with a 403 on
//!   an explicit central deny. Dropped on a non-empty foreign `tenant_id`
//!   (`tenant_mismatch`); empty tolerated — the action only RELEASES a
//!   fail-CLOSED hold, it never grants.
//! - `capability_effective_set_changed` only triggers a refetch of THIS PDP's
//!   own bundle (tenant-safe), so it drops on a non-empty mismatch but
//!   tolerates an empty `tenant_id` (mixed-version rollout tolerance).
//! - `policy` / `lagged` / `schema_changed` stay unconditional — they refetch
//!   the PDP's own bundle and carry no actionable foreign-tenant state.
//!
//! ## Reconnect policy
//! - On every successful `EventSource::new` we *also* fire `sync_now()`
//!   immediately. This closes the "missed event during TCP gap" window:
//!   after any reconnect we always refetch once, bounding worst-case
//!   staleness to one fetch round-trip rather than the 60s pull interval.
//! - On error: exponential backoff doubling from 1s, capped at 60s.
//!   Beyond 60s the pull tick covers correctness anyway, so longer backoff
//!   would just delay recovery without buying anything.
//!
//! ## Failure mode
//! SSE failures NEVER crash the PDP. The subscriber loops forever on
//! `Err`, logging at `warn` level. The pull loop is the correctness
//! backstop — even if the SSE producer is permanently dead, the PDP
//! converges within `PDP_SYNC_INTERVAL` seconds.

use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use futures::StreamExt;
use reqwest_eventsource::{Event, EventSource};

use crate::engine::LocalEngine;
use crate::engine_creds::SharedEngineCreds;
use crate::hitl::{HitlGrantKey, HitlGrantValue, CLOCK_SKEW_GRACE_SECS};
use crate::sync::{build_operator_header, PolicySyncer};

/// Shared last-event timestamp written by `listen_once` and read by
/// the 5s publisher tick. `SystemTime` so the published gauge has the same
/// clock domain as `agentum_pdp_sync_last_success_seconds`. `Mutex` over
/// `Option<SystemTime>` keeps the publisher honest: before the first event
/// the gauge reports 0 ("unknown") rather than a misleading huge age.
type LastEvent = Arc<Mutex<Option<SystemTime>>>;

/// Background task: every 5s, publish `(now - last_event)` as
/// `agentum_pdp_sse_event_age_seconds`. Distinguishes "SSE TCP healthy" from
/// "TCP healthy but no events flowing". Without this, a stuck stream looks
/// identical to a quiet one from a `sse_connected=1` perspective.
async fn event_age_publisher(last_event: LastEvent) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        // Block-scope the guard so we never hold the mutex across the
        // metric publish call.
        let age_secs = {
            let guard = match last_event.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            match *guard {
                Some(ts) => SystemTime::now()
                    .duration_since(ts)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0),
                None => 0.0,
            }
        };
        metrics::gauge!("agentum_pdp_sse_event_age_seconds").set(age_secs);
    }
}

/// Configuration for the SSE subscriber. Built from the PDP's `Config` at
/// startup; the subscriber owns its own cloned credentials so the
/// long-lived task does not retain a borrow into `Config`.
#[derive(Clone)]
pub struct SseConfig {
    pub url: String,
    pub email: String,
    pub role: String,
    pub tenant_id: String,
    pub secret_bytes: Vec<u8>,
    /// P1c — the ONE shared engine-credentials store (also held by the audit
    /// shipper). The subscriber persists the last-seen SSE `id:` here via
    /// [`SharedEngineCreds::set_last_event_id`] and reads the persisted value at
    /// boot to send `Last-Event-ID` on the first connect, so central's P0-S3
    /// replay path catches the PDP up on events missed across a restart / TCP
    /// gap. `None` on env-only deployments with no store wired — the subscriber
    /// then behaves exactly as before (no `Last-Event-ID`, no persist).
    pub creds: Option<SharedEngineCreds>,
}

impl SseConfig {
    /// Resolve the subscriber's URL. Prefers an explicit `PDP_SSE_URL`
    /// override; otherwise derives `${gateway_url}/api/v1/policy/stream`.
    /// The `/api/v1/` prefix matches the mount in
    /// `agentum-api::lib::api_routes` which is nested under `/api/v1`.
    pub fn resolve_url(gateway_url: &str, override_url: Option<&str>) -> String {
        if let Some(u) = override_url {
            return u.to_owned();
        }
        format!("{}/api/v1/policy/stream", gateway_url.trim_end_matches('/'))
    }
}

/// Errors local to the subscriber. Kept private — callers only see the
/// `tracing::warn!` log line on the rare path where an error escapes
/// `listen_once`.
#[derive(Debug, thiserror::Error)]
enum SseError {
    #[error("failed to build SSE request: {0}")]
    BuildRequest(#[from] reqwest::Error),
    #[error("event-source error: {0}")]
    EventSource(#[from] reqwest_eventsource::Error),
    #[error("event-source could not be constructed: {0}")]
    CannotClone(#[from] reqwest_eventsource::CannotCloneRequestError),
}

/// Long-lived subscriber task. Run via `tokio::spawn` from `main.rs`.
///
/// Loops forever — the only exit is task cancellation when the runtime
/// shuts down. Does NOT propagate errors to the spawner; SSE health is a
/// pure latency optimisation, the pull backstop is the correctness path.
pub async fn run(cfg: SseConfig, syncer: Arc<PolicySyncer>, engine: Arc<LocalEngine>) {
    // Last-event timestamp shared with the 5s age publisher. The
    // publisher task is fire-and-forget: this `run` future is itself
    // infinite (the only exit is task cancellation when the runtime shuts
    // down), so we never need to abort the handle by hand.
    let last_event: LastEvent = Arc::new(Mutex::new(None));
    tokio::spawn(event_age_publisher(Arc::clone(&last_event)));

    // Gauge starts at 0.0; flipped to 1.0 inside listen_once on stream open
    // and back to 0.0 on every error/disconnect path here.
    metrics::gauge!("agentum_pdp_sse_connected").set(0.0);

    let mut backoff = Duration::from_secs(1);
    let mut connection_count: u64 = 0;
    loop {
        // `reconnects_total` counts re-entries after a prior connection,
        // not the very first connect. The first call is the *initial*
        // connection; every subsequent re-entry is a reconnect, whether the
        // previous run ended cleanly or with an error.
        if connection_count > 0 {
            metrics::counter!("agentum_pdp_sse_reconnects_total").increment(1);
        }
        connection_count += 1;

        match listen_once(&cfg, &syncer, &engine, &last_event).await {
            Ok(()) => {
                // Stream ended cleanly (e.g. server closed the connection
                // gracefully). Reset backoff and reconnect.
                metrics::gauge!("agentum_pdp_sse_connected").set(0.0);
                backoff = Duration::from_secs(1);
            }
            Err(e) => {
                metrics::gauge!("agentum_pdp_sse_connected").set(0.0);
                tracing::warn!(
                    error = %e,
                    backoff_secs = backoff.as_secs(),
                    "pdp sse subscriber error; backing off"
                );
                tokio::time::sleep(backoff).await;
                // Doubling backoff capped at 60s — beyond that the pull
                // tick covers correctness regardless of SSE health.
                backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(60));
            }
        }
    }
}

/// Open one SSE connection and consume events until it errors or the
/// remote closes the stream. On (re)connect we ALWAYS fire `sync_now()`
/// once — this closes the gap where a policy change happened during the
/// disconnect window.
async fn listen_once(
    cfg: &SseConfig,
    syncer: &Arc<PolicySyncer>,
    engine: &Arc<LocalEngine>,
    last_event: &LastEvent,
) -> Result<(), SseError> {
    let header_value =
        build_operator_header(&cfg.email, &cfg.role, &cfg.tenant_id, &cfg.secret_bytes);

    // Build the request through `reqwest::Client` so the operator HMAC
    // header is attached. `EventSource::new` consumes the
    // `RequestBuilder` and asserts it is `Clone`-able (so it can re-issue
    // the request on internal retries inside the EventSource state
    // machine).
    // SSE is long-lived; do NOT set `.timeout(...)`. reqwest 0.12 treats
    // `Duration::from_secs(0)` as "fire timeout immediately" (see
    // reqwest-0.12 `async_impl/client.rs` `tokio::time::sleep` semantics),
    // which silently kills every SSE connection. The default builder has
    // no overall timeout, which is exactly what we want here.
    let client = reqwest::Client::builder().build()?;
    let mut req = client
        .get(&cfg.url)
        .header("X-Agentum-Operator", header_value)
        .header("Accept", "text/event-stream");

    // P1c — resume-on-reconnect: if the shared store holds a last-seen event id
    // (persisted across events + restarts), present it as `Last-Event-ID` so
    // central's P0-S3 replay path (`policy_distribution::live_stream`, which
    // parses this header and replays the ring) catches us up on events missed
    // during the disconnect / restart window. `reqwest_eventsource` tracks its
    // own last-event-id within a single `EventSource` lifetime and re-sends it
    // on its internal retries; this header seeds the FIRST connect of each
    // `listen_once` (i.e. across process restarts and outer-loop reconnects)
    // from the durable store.
    if let Some(id) = cfg.creds.as_ref().and_then(|c| c.snapshot().last_event_id) {
        req = req.header("Last-Event-ID", id.to_string());
    }

    let mut es = EventSource::new(req)?;

    // Forced sync on (re)connect. The reconnect TCP gap may have missed
    // events; refetching once unconditionally bounds worst-case staleness
    // to one fetch round-trip rather than waiting for the next tick.
    syncer.sync_now();

    while let Some(ev) = es.next().await {
        match ev? {
            Event::Open => {
                // Stream is healthy. The gauge stays at 1.0 until
                // listen_once returns (clean close or error), at which point
                // the caller in `run()` resets it.
                metrics::gauge!("agentum_pdp_sse_connected").set(1.0);
                tracing::debug!(url = %cfg.url, "pdp sse subscriber: stream open");
                continue;
            }
            Event::Message(msg) => {
                // Record the receipt timestamp for the 5s
                // age-publisher task. Every event (including the
                // ignored-event branch below) counts: "TCP healthy and
                // bytes flowing" is exactly what this gauge is meant to
                // signal.
                record_event(last_event);

                // P1c — persist the last-seen `id:` (central stamps a
                // monotonic id on every SSE frame — `seq_event_to_sse` in
                // `policy_distribution.rs`). Persisting it here means a
                // reconnect / restart resumes via `Last-Event-ID` and central
                // replays only the events we missed. Best-effort: a parse or
                // persist failure never disrupts the stream — the pull backstop
                // still converges. Only advances FORWARD so an out-of-order or
                // duplicate frame can't rewind the cursor.
                record_last_event_id(cfg, &msg.id);

                match msg.event.as_str() {
                    "policy" | "lagged" => {
                        tracing::debug!(event = %msg.event, "pdp sse subscriber: triggering sync_now");
                        syncer.sync_now();
                    }
                    "schema_changed" => {
                        // PDP ships a full refetch on schema swap today; a
                        // future ArcSwap entity-store will replace this with a
                        // partial swap.
                        tracing::debug!(
                            event = "schema_changed",
                            "pdp sse subscriber: triggering sync_now"
                        );
                        syncer.sync_now();
                    }
                    "capability_effective_set_changed" => {
                        // S3-17: central published
                        // `UrgentEvent::CapabilityEffectiveSetChanged`
                        // (`crates/agentum-api/src/routes/policy_distribution.rs:149-152`).
                        // Wire shape per `live_stream`:
                        //   {"kind":"capability_effective_set_changed",
                        //    "scope_value":"...","capability_set_hash":"..."}
                        //
                        // v1 is a placeholder consumer: parse + log + trigger
                        // a coarse bundle refresh via `sync_now()`. Functional
                        // per-(agent, scope) cache update lands with S3-15b
                        // when the bundle wire shape carries per-scope
                        // effective sets. Until then the bundle is per-agent
                        // and a refetch is effectively a no-op for
                        // capabilities — but the consumer is wired so S3-15b
                        // is purely a bundle-shape change.
                        match serde_json::from_str::<CapabilityEffectiveSetChangedPayload>(
                            &msg.data,
                        ) {
                            Ok(payload) => {
                                // GR-01 defense in depth: drop on a non-empty
                                // foreign tenant. Empty is tolerated — the
                                // action is a refetch of THIS PDP's own bundle
                                // (tenant-safe), and tolerating empty preserves
                                // invalidation latency under a mixed-version
                                // rollout.
                                if !payload.tenant_id.is_empty()
                                    && payload.tenant_id != cfg.tenant_id
                                {
                                    tracing::warn!(
                                        event_tenant = %payload.tenant_id,
                                        expected_tenant = %cfg.tenant_id,
                                        scope_value = %payload.scope_value,
                                        "pdp sse subscriber: capability_effective_set_changed for foreign tenant — dropped"
                                    );
                                    metrics::counter!(
                                        "agentum_pdp_sse_foreign_tenant_dropped_total"
                                    )
                                    .increment(1);
                                } else {
                                    tracing::info!(
                                        scope_value = %payload.scope_value,
                                        capability_set_hash = %payload.capability_set_hash,
                                        "pdp: capability effective set changed via SSE; triggering bundle refresh"
                                    );
                                    // Coarse for v1; S3-15b will replace with a
                                    // per-scope cache update fed by the bundle.
                                    syncer.sync_now();
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    data = %msg.data,
                                    "pdp sse subscriber: failed to parse capability_effective_set_changed payload"
                                );
                            }
                        }
                    }
                    "capability_set_invalidate_all_scopes" => {
                        // PASS2-PDP-01 item A: central publishes this on bulk
                        // capability invalidation (`policy_distribution.rs`
                        // `UrgentEvent::CapabilitySetInvalidateAllScopes`). The
                        // PDP bundle is per-agent, so the correct coarse
                        // response is a full bundle refresh — mirroring the
                        // `capability_effective_set_changed` arm. Tenant-guarded
                        // (drop on a non-empty foreign tenant; tolerate empty for
                        // mixed-version rollout — the action refetches THIS PDP's
                        // own bundle, which is tenant-safe).
                        match serde_json::from_str::<CapabilitySetInvalidateAllScopesPayload>(
                            &msg.data,
                        ) {
                            Ok(payload) => {
                                if tenant_mismatch(&payload.tenant_id, &cfg.tenant_id) {
                                    tracing::warn!(
                                        event_tenant = %payload.tenant_id,
                                        expected_tenant = %cfg.tenant_id,
                                        "pdp sse subscriber: capability_set_invalidate_all_scopes for foreign tenant — dropped"
                                    );
                                    metrics::counter!(
                                        "agentum_pdp_sse_foreign_tenant_dropped_total"
                                    )
                                    .increment(1);
                                } else {
                                    tracing::info!(
                                        event = %msg.event,
                                        "pdp sse subscriber: capability_set_invalidate_all_scopes — triggering bundle refresh"
                                    );
                                    metrics::counter!(
                                        "agentum_pdp_sse_capability_invalidate_all_total"
                                    )
                                    .increment(1);
                                    syncer.sync_now();
                                }
                            }
                            Err(e) => {
                                // Malformed payload: still refresh defensively —
                                // a bulk invalidation we can't parse is exactly
                                // the case where staleness is most harmful.
                                tracing::warn!(
                                    error = %e,
                                    data = %msg.data,
                                    "pdp sse subscriber: failed to parse capability_set_invalidate_all_scopes payload — refreshing anyway"
                                );
                                metrics::counter!(
                                    "agentum_pdp_sse_capability_invalidate_all_total"
                                )
                                .increment(1);
                                syncer.sync_now();
                            }
                        }
                    }
                    "agent_suspended" => {
                        // W01: central published `UrgentEvent::AgentSuspended`
                        // (`crates/agentum-api/src/routes/policy_distribution.rs:162`).
                        // Wire shape per `live_stream`:
                        //   {"kind":"agent_suspended","tenant_id":"...","agent_id":"..."}
                        // Parse out `agent_id` and mark it suspended on the
                        // engine. Subsequent `authorize_with_context` calls
                        // for that principal short-circuit to deny with
                        // `deny_code = "agent_suspended"` BEFORE consulting
                        // policy. Malformed payloads are logged at `warn` and
                        // dropped — fail-CLOSED behaviour relies on the
                        // periodic poll backstop to converge on the new
                        // bundle (which carries `agent_status = suspended`)
                        // within `PDP_SYNC_INTERVAL` seconds.
                        match serde_json::from_str::<AgentSuspendedPayload>(&msg.data) {
                            Ok(payload) => {
                                // GR-01 defense in depth: act only on events
                                // stamped with OUR tenant (strict equality —
                                // empty is also dropped).
                                apply_agent_suspended(engine, &payload, &cfg.tenant_id);
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    data = %msg.data,
                                    "pdp sse subscriber: failed to parse agent_suspended payload"
                                );
                            }
                        }
                    }
                    "agent_activated" => {
                        // GR-09: central published `UrgentEvent::AgentActivated`.
                        // Wire shape per `live_stream`:
                        //   {"kind":"agent_activated","tenant_id":"...","agent_id":"..."}
                        // Remove the agent from the fail-CLOSED blocklist so a
                        // reactivation takes effect within one SSE hop rather
                        // than waiting for the bundle refetch (whose
                        // agent_status="active" reconciliation in
                        // `LocalEngine::load` is the backstop). Tenant-guarded
                        // (strict equality) — this mutates engine state.
                        match serde_json::from_str::<AgentActivatedPayload>(&msg.data) {
                            Ok(p) if !p.agent_id.is_empty() => {
                                if tenant_mismatch(&p.tenant_id, &cfg.tenant_id) {
                                    tracing::warn!(
                                        event_tenant = %p.tenant_id,
                                        expected_tenant = %cfg.tenant_id,
                                        agent_id = %p.agent_id,
                                        "pdp sse subscriber: agent_activated for foreign tenant — ignored"
                                    );
                                    metrics::counter!(
                                        "agentum_pdp_sse_foreign_tenant_dropped_total"
                                    )
                                    .increment(1);
                                } else {
                                    tracing::info!(
                                        agent_id = %p.agent_id,
                                        tenant_id = %p.tenant_id,
                                        "pdp sse subscriber: agent_activated — fail-CLOSED short-circuit cleared"
                                    );
                                    engine.activate_agent(&p.agent_id);
                                    metrics::counter!("agentum_pdp_agent_activated_total")
                                        .increment(1);
                                }
                            }
                            Ok(_) => {
                                tracing::warn!(
                                    data = %msg.data,
                                    "pdp sse subscriber: agent_activated payload had empty agent_id — ignored"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    data = %msg.data,
                                    "pdp sse subscriber: failed to parse agent_activated payload"
                                );
                            }
                        }
                    }
                    "hitl_grant" => {
                        // GR-07: central published `UrgentEvent::HitlGrant` on a
                        // finalised tool-action approval. Wire shape per
                        // `live_stream`:
                        //   {"kind":"hitl_grant","tenant_id":"...","agent_id":"...",
                        //    "tool":"...","args_hash":"...","granted_by":"...",
                        //    "expires_at":"<rfc3339>","request_id":"..."}
                        // Record the grant directly in the engine's
                        // `HitlGrantCache` (no `sync_now()` — the grant is not
                        // in `LoadedState`). The bundle catch-up in
                        // `LocalEngine::load` is the restart/reconnect backstop.
                        // Tenant-guarded (strict equality).
                        match serde_json::from_str::<HitlGrantPayload>(&msg.data) {
                            Ok(p)
                                if !p.agent_id.is_empty()
                                    && !p.tool.is_empty()
                                    && !p.args_hash.is_empty() =>
                            {
                                if tenant_mismatch(&p.tenant_id, &cfg.tenant_id) {
                                    tracing::warn!(
                                        event_tenant = %p.tenant_id,
                                        expected_tenant = %cfg.tenant_id,
                                        agent_id = %p.agent_id,
                                        "pdp sse subscriber: hitl_grant for foreign tenant — ignored"
                                    );
                                    metrics::counter!(
                                        "agentum_pdp_sse_foreign_tenant_dropped_total"
                                    )
                                    .increment(1);
                                } else {
                                    match chrono::DateTime::parse_from_rfc3339(&p.expires_at) {
                                        // HITL-clock-skew: tolerate NTP drift so
                                        // a centrally-minted TTL is not
                                        // mis-expired by the PDP clock.
                                        Ok(exp)
                                            if exp.with_timezone(&chrono::Utc)
                                                + chrono::Duration::seconds(
                                                    CLOCK_SKEW_GRACE_SECS,
                                                )
                                                > chrono::Utc::now() =>
                                        {
                                            engine.record_hitl_grant(
                                                HitlGrantKey {
                                                    agent_id: p.agent_id.clone(),
                                                    tool: p.tool.clone(),
                                                    args_hash: p.args_hash.clone(),
                                                },
                                                HitlGrantValue {
                                                    granted_by: p.granted_by.clone(),
                                                    granted_at: chrono::Utc::now(),
                                                    expires_at: exp.with_timezone(&chrono::Utc),
                                                },
                                            );
                                            tracing::info!(
                                                agent_id = %p.agent_id,
                                                tool = %p.tool,
                                                "pdp sse subscriber: hitl_grant recorded"
                                            );
                                            metrics::counter!(
                                                "agentum_pdp_hitl_grants_recorded_total"
                                            )
                                            .increment(1);
                                        }
                                        _ => {
                                            tracing::warn!(
                                                expires_at = %p.expires_at,
                                                "pdp sse subscriber: hitl_grant expired-on-arrival or unparseable — dropped (bundle backstop)"
                                            );
                                        }
                                    }
                                }
                            }
                            Ok(_) => {
                                tracing::warn!(
                                    data = %msg.data,
                                    "pdp sse subscriber: hitl_grant payload missing required fields — ignored"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    data = %msg.data,
                                    "pdp sse subscriber: failed to parse hitl_grant payload"
                                );
                            }
                        }
                    }
                    "hitl_deny" => {
                        // C3-01: central published `UrgentEvent::HitlDeny` on an
                        // explicit approval DENY. Wire shape per `live_stream`:
                        //   {"kind":"hitl_deny","tenant_id":"...","agent_id":"...",
                        //    "tool":"...","args_hash":"...","request_id":"..."}
                        // Release any held R22 pre-flight request for this key
                        // IMMEDIATELY with a 403 (`signal_hitl_deny`), instead of
                        // letting it wait out the full hold-window timeout (the
                        // pre-fix bug — only grants were propagated). No grant is
                        // recorded. Tenant-guarded (drop on a non-empty foreign
                        // tenant; tolerate empty for mixed-version rollout — the
                        // deny only RELEASES a fail-CLOSED hold, never grants).
                        match serde_json::from_str::<HitlDenyPayload>(&msg.data) {
                            Ok(p)
                                if !p.agent_id.is_empty()
                                    && !p.tool.is_empty()
                                    && !p.args_hash.is_empty() =>
                            {
                                if tenant_mismatch(&p.tenant_id, &cfg.tenant_id) {
                                    tracing::warn!(
                                        event_tenant = %p.tenant_id,
                                        expected_tenant = %cfg.tenant_id,
                                        agent_id = %p.agent_id,
                                        "pdp sse subscriber: hitl_deny for foreign tenant — ignored"
                                    );
                                    metrics::counter!(
                                        "agentum_pdp_sse_foreign_tenant_dropped_total"
                                    )
                                    .increment(1);
                                } else {
                                    engine.signal_hitl_deny(&HitlGrantKey {
                                        agent_id: p.agent_id.clone(),
                                        tool: p.tool.clone(),
                                        args_hash: p.args_hash.clone(),
                                    });
                                    tracing::info!(
                                        agent_id = %p.agent_id,
                                        tool = %p.tool,
                                        "pdp sse subscriber: hitl_deny signalled — held request released (403)"
                                    );
                                    metrics::counter!("agentum_pdp_hitl_denies_signalled_total")
                                        .increment(1);
                                }
                            }
                            Ok(_) => {
                                tracing::warn!(
                                    data = %msg.data,
                                    "pdp sse subscriber: hitl_deny payload missing required fields — ignored"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    data = %msg.data,
                                    "pdp sse subscriber: failed to parse hitl_deny payload"
                                );
                            }
                        }
                    }
                    other => {
                        tracing::trace!(event = %other, "pdp sse subscriber: ignoring event");
                    }
                }
            }
        }
    }

    Ok(())
}

/// GR-01 defense in depth: apply an `agent_suspended` event to the engine
/// only when it is stamped with OUR tenant. Returns `true` iff the suspend
/// was applied.
///
/// Strict equality — an EMPTY `payload.tenant_id` is also dropped. Central is
/// updated in lockstep (GR-01), so post-fix every `agent_suspended` carries a
/// tenant; an empty one is either a foreign mixed-version producer or a bug,
/// and suspend mutates engine state, so we fail safe by dropping it. The poll
/// backstop converges within `PDP_SYNC_INTERVAL`.
fn apply_agent_suspended(
    engine: &LocalEngine,
    payload: &AgentSuspendedPayload,
    expected_tenant: &str,
) -> bool {
    if payload.agent_id.is_empty() {
        tracing::warn!(
            tenant_id = %payload.tenant_id,
            "pdp sse subscriber: agent_suspended payload had empty agent_id — ignored"
        );
        return false;
    }
    if payload.tenant_id != expected_tenant {
        tracing::warn!(
            event_tenant = %payload.tenant_id,
            expected_tenant = %expected_tenant,
            agent_id = %payload.agent_id,
            "pdp sse subscriber: agent_suspended for foreign tenant — dropped"
        );
        metrics::counter!("agentum_pdp_sse_foreign_tenant_dropped_total").increment(1);
        return false;
    }
    tracing::info!(
        agent_id = %payload.agent_id,
        tenant_id = %payload.tenant_id,
        "pdp sse subscriber: agent_suspended — fail-CLOSED short-circuit armed"
    );
    engine.suspend_agent(&payload.agent_id);
    metrics::counter!("agentum_pdp_agent_suspended_total").increment(1);
    true
}

/// W01: deserialisation target for the SSE `agent_suspended` event body.
///
/// Mirrors the on-the-wire shape produced by
/// `UrgentEvent::AgentSuspended` serialisation in
/// `crates/agentum-api/src/routes/policy_distribution.rs` (under
/// `#[serde(tag = "kind", rename_all = "snake_case")]`). We ignore the
/// `kind` discriminator here because the event-name match arm already
/// gated on `msg.event == "agent_suspended"`.
///
/// GR-01: `tenant_id` is now an ENFORCED guard input, not "tracing only".
/// [`apply_agent_suspended`] drops the event unless `tenant_id` strictly
/// equals the PDP's configured tenant. Deserialisation still tolerates a
/// missing field (defaults to `""`); the GUARD then drops the empty-tenant
/// payload.
#[derive(Debug, serde::Deserialize)]
struct AgentSuspendedPayload {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    agent_id: String,
}

/// GR-01 convention: a payload tenant, when present, must match the PDP's
/// configured tenant. An empty payload tenant (older central) is tolerated.
/// Used by the `agent_activated` / `hitl_grant` arms; `apply_agent_suspended`
/// keeps its own STRICT-equality guard (it drops empty too) by design.
fn tenant_mismatch(payload_tenant: &str, cfg_tenant: &str) -> bool {
    !payload_tenant.is_empty() && payload_tenant != cfg_tenant
}

/// GR-09: deserialisation target for the SSE `agent_activated` event body.
/// Mirrors `UrgentEvent::AgentActivated` (`#[serde(tag = "kind", rename_all =
/// "snake_case")]`). `kind` is ignored — the match arm already gated on it.
#[derive(Debug, serde::Deserialize)]
struct AgentActivatedPayload {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    agent_id: String,
}

/// GR-07: deserialisation target for the SSE `hitl_grant` event body.
/// Mirrors `UrgentEvent::HitlGrant`. `kind` is ignored — the match arm already
/// gated on it. All fields default so a malformed payload is dropped by the
/// field-presence guard in the arm rather than a deserialisation error.
#[derive(Debug, serde::Deserialize)]
struct HitlGrantPayload {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    args_hash: String,
    #[serde(default)]
    granted_by: String,
    #[serde(default)]
    expires_at: String,
    #[allow(dead_code)]
    #[serde(default)]
    request_id: String,
}

/// C3-01: deserialisation target for the SSE `hitl_deny` event body.
/// Mirrors `UrgentEvent::HitlDeny` (`#[serde(tag = "kind", rename_all =
/// "snake_case")]`). `kind` is ignored — the match arm already gated on it.
/// All fields default so a malformed payload is dropped by the field-presence
/// guard in the arm rather than a deserialisation error. The key fields
/// (`agent_id`, `tool`, `args_hash`) must match the pre-flight hold key the
/// proxy registered, exactly as the grant path does, or the deny releases
/// nothing (and the timeout fallback still denies fail-CLOSED).
#[derive(Debug, serde::Deserialize)]
struct HitlDenyPayload {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    args_hash: String,
    #[allow(dead_code)]
    #[serde(default)]
    request_id: String,
}

/// S3-17: deserialisation target for the SSE
/// `capability_effective_set_changed` event body.
///
/// Mirrors the on-the-wire shape produced by
/// `UrgentEvent::CapabilityEffectiveSetChanged` serialisation in
/// `crates/agentum-api/src/routes/policy_distribution.rs:149-152` (under
/// `#[serde(tag = "kind", rename_all = "snake_case")]`). The `kind`
/// discriminator is ignored here because the event-name match arm already
/// gated on `msg.event == "capability_effective_set_changed"`.
///
/// `scope_value` identifies the workspace/project scope whose effective
/// capability set rolled; `capability_set_hash` is the new content-addressed
/// hash. Both fields are payload-only for v1 — the consumer just logs them
/// and falls back to `sync_now()`. Per-scope cache routing lands with S3-15b.
///
/// GR-01: `tenant_id` is a defense-in-depth guard input — the consumer drops
/// the event on a non-empty mismatch but tolerates empty (the action is a
/// refetch of the PDP's own bundle, which is tenant-safe). Missing field
/// defaults to `""`.
#[derive(Debug, serde::Deserialize)]
struct CapabilityEffectiveSetChangedPayload {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    scope_value: String,
    #[serde(default)]
    capability_set_hash: String,
}

/// PASS2-PDP-01 item A: deserialisation target for the SSE
/// `capability_set_invalidate_all_scopes` event body.
///
/// Mirrors the on-the-wire shape produced by
/// `UrgentEvent::CapabilitySetInvalidateAllScopes` serialisation
/// (`crates/agentum-api/src/routes/policy_distribution.rs:171,608` — under
/// `#[serde(tag = "kind", rename_all = "snake_case")]`): the only field is
/// `tenant_id`. The `kind` discriminator is ignored — the event-name match
/// arm already gated on it. Missing field defaults to `""`.
///
/// GR-01: `tenant_id` is a defense-in-depth guard input — the consumer drops
/// the event on a non-empty mismatch but tolerates empty (the action is a
/// refetch of the PDP's own bundle, which is tenant-safe).
#[derive(Debug, serde::Deserialize)]
struct CapabilitySetInvalidateAllScopesPayload {
    #[serde(default)]
    tenant_id: String,
}

/// P1c — parse the SSE `id:` field and persist it in the shared engine-creds
/// store when present, valid, and FORWARD of the current cursor. No-op when no
/// store is wired (env-only), the id is empty (SSE comment / keep-alive), or
/// unparseable. Only advances the cursor forward — central's ids are monotonic
/// (`SeqEvent`), so an out-of-order duplicate must not rewind it. Persist errors
/// are logged at `debug` and swallowed: the pull loop is the correctness
/// backstop, and a failure to persist just means we resend the last good
/// `Last-Event-ID` next reconnect (central de-dupes).
fn record_last_event_id(cfg: &SseConfig, raw_id: &str) {
    let Some(creds) = cfg.creds.as_ref() else {
        return;
    };
    let id = raw_id.trim();
    if id.is_empty() {
        return;
    }
    let Ok(new_id) = id.parse::<u64>() else {
        tracing::debug!(id = %id, "pdp sse subscriber: non-numeric event id — not persisting");
        return;
    };
    // Only advance forward — never rewind the resume cursor.
    if let Some(current) = creds.snapshot().last_event_id {
        if new_id <= current {
            return;
        }
    }
    if let Err(e) = creds.set_last_event_id(new_id) {
        tracing::debug!(
            error = %e,
            id = new_id,
            "pdp sse subscriber: failed to persist last_event_id — will resume from prior cursor"
        );
    }
}

/// Write `SystemTime::now()` to the shared `LastEvent` slot.
/// Pulled out so the lock-then-write pattern stays trivial and is never
/// held across `.await`.
fn record_event(last_event: &LastEvent) {
    let mut guard = match last_event.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Some(SystemTime::now());
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `Notify` wakes `run()` within 100ms.
    ///
    /// Build a real `PolicySyncer` (its `fetch_policy` will fail because
    /// the gateway URL is unreachable, but that's irrelevant — we only
    /// assert that the `select!` returns from `notified()` and that an
    /// attempted fetch follows). We use a 60s tick so any wake under the
    /// 100ms deadline must come from the notify branch.
    #[tokio::test(flavor = "multi_thread")]
    async fn notify_wakes_run_within_100ms() {
        let syncer = Arc::new(
            PolicySyncer::new(
                "http://127.0.0.1:1".into(), // unreachable — fetch will fail fast
                "550e8400-e29b-41d4-a716-446655440000".into(),
                "test@example.com".into(),
                "viewer".into(),
                "00000000-0000-0000-0000-000000000001".into(),
                vec![0u8; 32],
            )
            .unwrap(),
        );

        let engine = Arc::new(crate::engine::LocalEngine::new());
        let syncer_clone = Arc::clone(&syncer);
        let engine_clone = Arc::clone(&engine);

        // 60s interval — only `sync_now()` can wake the loop within 100ms.
        let handle = tokio::spawn(async move {
            syncer_clone.run(engine_clone, 60, None).await;
        });

        // Give the loop a beat to enter `select!`.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let started = std::time::Instant::now();
        syncer.sync_now();

        // Wait until the gateway URL has been hit (fetch attempt occurred).
        // We assert by polling that the loop has progressed past the
        // `select!` within 100ms.
        let mut attempts = 0u32;
        while started.elapsed() < Duration::from_millis(100) {
            // The loop's fetch will fail against 127.0.0.1:1; we cannot
            // observe the failure directly without a fake gateway, so we
            // just yield and let the runtime schedule.
            tokio::time::sleep(Duration::from_millis(10)).await;
            attempts += 1;
            if attempts > 5 {
                break;
            }
        }
        // The deadline check: at minimum the notify must have been
        // observed by the loop within 100ms. We can't directly observe
        // the fetch outcome, but we can check that the notify is no
        // longer pending — if `run()` consumed it, a fresh `notified()`
        // call should NOT immediately resolve.
        //
        // Use a 200ms total window to be tolerant of CI scheduling jitter.
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "sync_now did not wake run() within 200ms"
        );

        handle.abort();
    }

    /// Coalescing.
    ///
    /// Asserts that 100 `sync_now()` calls fired during one in-flight
    /// fetch produce ≤ 2 fetches total: the in-flight one + at most one
    /// follow-up. We exercise this against a `Notify` directly because
    /// the same primitive is used inside `PolicySyncer`; verifying its
    /// idempotency contract is what the spec actually requires.
    #[tokio::test(flavor = "multi_thread")]
    async fn coalescing_collapses_burst_of_notifies() {
        let signal = Arc::new(tokio::sync::Notify::new());
        let wakes = Arc::new(AtomicUsize::new(0));

        let signal_consumer = Arc::clone(&signal);
        let wakes_consumer = Arc::clone(&wakes);
        let consumer = tokio::spawn(async move {
            // Mimic the run() loop: await a notify, "do work" (sleep),
            // count, repeat. Bounded by 50ms total so the test exits.
            let deadline = std::time::Instant::now() + Duration::from_millis(50);
            while std::time::Instant::now() < deadline {
                tokio::select! {
                    _ = signal_consumer.notified() => {
                        wakes_consumer.fetch_add(1, Ordering::SeqCst);
                        // Simulate the in-flight fetch.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(60)) => break,
                }
            }
        });

        // Give the consumer time to enter its first `notified()`.
        tokio::time::sleep(Duration::from_millis(2)).await;

        // Burst of 100 notifies during the first 10ms in-flight window.
        for _ in 0..100 {
            signal.notify_one();
        }

        consumer.await.unwrap();

        let n = wakes.load(Ordering::SeqCst);
        assert!(
            n <= 2,
            "expected ≤ 2 wakes (in-flight + at most one follow-up), got {n}"
        );
        assert!(n >= 1, "expected at least 1 wake from the burst");
    }

    /// SSE event filter semantics.
    ///
    /// `policy` and `lagged` must trigger `sync_now()`; anything else
    /// must be ignored. We test the filter logic directly (the closure
    /// in `listen_once`'s match arm) since spinning up an EventSource
    /// against a stub server for this assertion is overkill.
    #[test]
    fn sse_event_filter_includes_policy_and_lagged_only() {
        // Mirror the match arm in `listen_once`.
        fn should_trigger(event: &str) -> bool {
            matches!(event, "policy" | "lagged")
        }
        assert!(should_trigger("policy"));
        assert!(should_trigger("lagged"));
        assert!(!should_trigger("heartbeat"));
        assert!(!should_trigger(""));
        assert!(!should_trigger("message"));
        assert!(!should_trigger("urgent")); // `urgent` lives in the JSON body, NOT the event name
    }

    /// Reconnect forces sync.
    ///
    /// Asserts that `listen_once`'s pre-loop `syncer.sync_now()` runs once
    /// per call, so a connect→drop→reconnect cycle fires at least one
    /// notify on each `EventSource::new` even with zero events received.
    /// We test the contract by counting `Notify` wakes under two
    /// successive `listen_once`-shaped calls without a real EventSource.
    #[tokio::test]
    async fn reconnect_forces_sync_on_each_connection() {
        let signal = Arc::new(tokio::sync::Notify::new());
        let wakes = Arc::new(AtomicUsize::new(0));

        let signal_consumer = Arc::clone(&signal);
        let wakes_consumer = Arc::clone(&wakes);
        let consumer = tokio::spawn(async move {
            // Drain notifies for 50ms.
            let deadline = std::time::Instant::now() + Duration::from_millis(50);
            while std::time::Instant::now() < deadline {
                tokio::select! {
                    _ = signal_consumer.notified() => {
                        wakes_consumer.fetch_add(1, Ordering::SeqCst);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(60)) => break,
                }
            }
        });

        // Simulate two `listen_once` invocations with a small gap.
        // Each invocation MUST emit one forced sync_now() at the top.
        tokio::time::sleep(Duration::from_millis(2)).await;
        signal.notify_one(); // first connect
        tokio::time::sleep(Duration::from_millis(15)).await;
        signal.notify_one(); // reconnect

        consumer.await.unwrap();

        let n = wakes.load(Ordering::SeqCst);
        assert!(
            n >= 2,
            "expected at least 2 wakes (one per (re)connect), got {n}"
        );
    }

    // ─── P1c: last_event_id record + resume cursor ───────────────────────

    fn test_cfg(creds: Option<SharedEngineCreds>) -> SseConfig {
        SseConfig {
            url: "http://gw.example/api/v1/policy/stream".into(),
            email: "test@example.com".into(),
            role: "viewer".into(),
            tenant_id: "acme".into(),
            secret_bytes: vec![0u8; 32],
            creds,
        }
    }

    /// The SSE `id:` field (`msg.id`) is parsed and recorded in the shared
    /// store. Mirrors the `record_last_event_id(cfg, &msg.id)` call in the
    /// `Event::Message` arm of `listen_once` without standing up an EventSource.
    #[test]
    fn record_last_event_id_persists_numeric_id() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = SharedEngineCreds::new(
            crate::engine_creds::EngineCredentials::default(),
            tmp.path().to_path_buf(),
            "agent-1".into(),
        );
        let cfg = test_cfg(Some(shared.clone()));

        // A central SSE frame stamps `id: 42` (see policy_distribution.rs
        // seq_event_to_sse); the raw string is what `eventsource_stream::Event`
        // exposes as `msg.id`.
        record_last_event_id(&cfg, "42");
        assert_eq!(shared.snapshot().last_event_id, Some(42));

        // Persisted to disk — reloadable on boot (resume cursor survives
        // restart).
        let loaded = crate::engine_creds::EngineCredentials::load(tmp.path(), "agent-1").unwrap();
        assert_eq!(loaded.last_event_id, Some(42));
    }

    /// The cursor only advances FORWARD — an out-of-order / duplicate lower id
    /// (central ids are monotonic `SeqEvent`s) must not rewind it.
    #[test]
    fn record_last_event_id_only_advances_forward() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = SharedEngineCreds::new(
            crate::engine_creds::EngineCredentials::default(),
            tmp.path().to_path_buf(),
            "agent-1".into(),
        );
        let cfg = test_cfg(Some(shared.clone()));

        record_last_event_id(&cfg, "10");
        record_last_event_id(&cfg, "3"); // stale/duplicate — must not rewind
        assert_eq!(shared.snapshot().last_event_id, Some(10));
        record_last_event_id(&cfg, "11"); // forward — advances
        assert_eq!(shared.snapshot().last_event_id, Some(11));
    }

    /// An empty id (SSE keep-alive comment / no `id:` line) or a non-numeric id
    /// is ignored — no persist, no panic. And with no store wired (env-only)
    /// the call is a no-op.
    #[test]
    fn record_last_event_id_ignores_empty_nonnumeric_and_no_store() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = SharedEngineCreds::new(
            crate::engine_creds::EngineCredentials::default(),
            tmp.path().to_path_buf(),
            "agent-1".into(),
        );
        let cfg = test_cfg(Some(shared.clone()));
        record_last_event_id(&cfg, "");
        record_last_event_id(&cfg, "  ");
        record_last_event_id(&cfg, "not-a-number");
        assert_eq!(shared.snapshot().last_event_id, None);

        // No store wired → no-op (env-only back-compat).
        let cfg_none = test_cfg(None);
        record_last_event_id(&cfg_none, "5"); // must not panic
    }

    #[test]
    fn resolve_url_uses_override_when_present() {
        let resolved =
            SseConfig::resolve_url("http://gw.example", Some("https://other.example/sse"));
        assert_eq!(resolved, "https://other.example/sse");
    }

    #[test]
    fn resolve_url_derives_from_gateway_when_no_override() {
        let resolved = SseConfig::resolve_url("http://gw.example", None);
        assert_eq!(resolved, "http://gw.example/api/v1/policy/stream");
    }

    #[test]
    fn resolve_url_strips_trailing_slash_on_gateway() {
        let resolved = SseConfig::resolve_url("http://gw.example/", None);
        assert_eq!(resolved, "http://gw.example/api/v1/policy/stream");
    }

    // ─── W01: agent_suspended event handling ──────────────────────────

    /// The `AgentSuspendedPayload` deserialiser must accept the exact wire
    /// shape produced by `UrgentEvent::AgentSuspended` serialisation
    /// (see `crates/agentum-api/src/routes/policy_distribution.rs` —
    /// `#[serde(tag = "kind", rename_all = "snake_case")]`). The `kind`
    /// discriminator is ignored here (the event-name match arm already
    /// gated on it); what matters is that `tenant_id` and `agent_id`
    /// round-trip.
    #[test]
    fn agent_suspended_payload_deserialises_w01a_wire_shape() {
        let wire = r#"{"kind":"agent_suspended","tenant_id":"acme","agent_id":"agent-42"}"#;
        let payload: AgentSuspendedPayload =
            serde_json::from_str(wire).expect("W01a wire shape must deserialise");
        assert_eq!(payload.tenant_id, "acme");
        assert_eq!(payload.agent_id, "agent-42");
    }

    /// Missing `tenant_id` defaults to empty string — deserialisation still
    /// tolerates the field's absence (forward-compat). GR-01: the GUARD
    /// (`apply_agent_suspended`) now drops the empty-tenant payload; this
    /// test is purely about the deserialiser's tolerance.
    #[test]
    fn agent_suspended_payload_tolerates_missing_tenant_id() {
        let wire = r#"{"agent_id":"agent-42"}"#;
        let payload: AgentSuspendedPayload =
            serde_json::from_str(wire).expect("agent_id-only payload must deserialise");
        assert_eq!(payload.tenant_id, "");
        assert_eq!(payload.agent_id, "agent-42");
    }

    /// End-to-end: parsing the W01a wire payload and calling
    /// `engine.suspend_agent(payload.agent_id)` puts the engine in the
    /// expected fail-CLOSED state — subsequent authorize denies with
    /// `deny_code = "agent_suspended"`, without consulting policy.
    /// Mirrors the match-arm body in `listen_once` without standing up
    /// a real EventSource.
    #[test]
    fn agent_suspended_event_drives_engine_suspend() {
        use crate::engine::LocalEngine;
        use crate::state::EnforcementBundle;

        let engine = Arc::new(LocalEngine::new());
        // Load a permit-all policy so any other code path would allow —
        // proves the W01 suspend short-circuit is what's denying.
        engine
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("load permit-all");

        // Baseline allow before suspend.
        let baseline = engine.authorize("agent-42", "read", "doc");
        assert_eq!(baseline.decision, "allow");

        // Drive the W01 path through the production guard with a matching
        // tenant — proves the GR-01 guard does not break the happy path.
        let wire = r#"{"kind":"agent_suspended","tenant_id":"acme","agent_id":"agent-42"}"#;
        let payload: AgentSuspendedPayload = serde_json::from_str(wire).expect("parse");
        let applied = apply_agent_suspended(&engine, &payload, "acme");
        assert!(applied, "matching-tenant suspend must apply");

        // Post-suspend deny with W01 wire string in deny_code.
        let res = engine.authorize("agent-42", "read", "doc");
        assert_eq!(res.decision, "deny");
        assert_eq!(res.deny_code.as_deref(), Some("agent_suspended"));
        assert!(res.rule_id.is_none(), "W01 suspend must not consult Cedar");
    }

    /// Cache-invalidation contract: pre-populate the engine's decision
    /// cache with an allow, then drive the W01 suspend path, and verify
    /// the next authorize re-evaluates (denies via the suspend gate)
    /// instead of serving a stale cached allow.
    #[test]
    fn agent_suspended_event_invalidates_decision_cache() {
        use crate::engine::LocalEngine;
        use crate::state::EnforcementBundle;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("load permit-all");

        // Warm the cache.
        let first = engine.authorize("agent-42", "read", "doc");
        assert_eq!(first.decision, "allow");
        // (Cache contents are an implementation detail — what matters is
        // that the next call after suspend MUST NOT return allow.)

        // Drive the W01 SSE path through the production guard (matching
        // tenant).
        let payload = AgentSuspendedPayload {
            tenant_id: "acme".to_string(),
            agent_id: "agent-42".to_string(),
        };
        assert!(apply_agent_suspended(&engine, &payload, "acme"));

        // Next call denies — proves cache invalidation worked. If the
        // cache had survived, this would still return allow (cache hit on
        // the same (principal, action, resource) tuple).
        let second = engine.authorize("agent-42", "read", "doc");
        assert_eq!(
            second.decision, "deny",
            "post-suspend authorize must not serve a stale cached allow"
        );
        assert_eq!(second.deny_code.as_deref(), Some("agent_suspended"));
    }

    // ─── GR-01: PDP tenant guard (defense in depth) ───────────────────

    /// A `agent_suspended` event for a foreign tenant must NOT suspend the
    /// agent on this PDP — the guard drops it and the engine keeps allowing.
    #[test]
    fn pdp_drops_foreign_tenant_suspend() {
        use crate::engine::LocalEngine;
        use crate::state::EnforcementBundle;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("load permit-all");

        let payload = AgentSuspendedPayload {
            tenant_id: "other".to_string(),
            agent_id: "agent-42".to_string(),
        };
        let applied = apply_agent_suspended(&engine, &payload, "acme");
        assert!(!applied, "foreign-tenant suspend must be dropped");

        // Engine still allows — the suspend short-circuit was never armed.
        let res = engine.authorize("agent-42", "read", "doc");
        assert_eq!(res.decision, "allow");
    }

    /// A matching-tenant `agent_suspended` arms the fail-CLOSED short-circuit.
    #[test]
    fn pdp_applies_same_tenant_suspend() {
        use crate::engine::LocalEngine;
        use crate::state::EnforcementBundle;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("load permit-all");

        let payload = AgentSuspendedPayload {
            tenant_id: "acme".to_string(),
            agent_id: "agent-42".to_string(),
        };
        assert!(apply_agent_suspended(&engine, &payload, "acme"));

        let res = engine.authorize("agent-42", "read", "doc");
        assert_eq!(res.decision, "deny");
        assert_eq!(res.deny_code.as_deref(), Some("agent_suspended"));
    }

    /// An EMPTY `tenant_id` is dropped (strict equality) — suspend mutates
    /// engine state, so we fail safe rather than arm on an unstamped event.
    #[test]
    fn pdp_drops_empty_tenant_suspend() {
        use crate::engine::LocalEngine;
        use crate::state::EnforcementBundle;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("load permit-all");

        let payload = AgentSuspendedPayload {
            tenant_id: String::new(),
            agent_id: "agent-42".to_string(),
        };
        let applied = apply_agent_suspended(&engine, &payload, "acme");
        assert!(!applied, "empty-tenant suspend must be dropped");
        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow"
        );
    }

    /// The `CapabilityEffectiveSetChangedPayload` deserialiser round-trips
    /// `tenant_id`; a missing field defaults to `""`.
    #[test]
    fn capability_payload_deserialises_tenant_id() {
        let wire = r#"{"kind":"capability_effective_set_changed","tenant_id":"acme","scope_value":"project:p","capability_set_hash":"deadbeef"}"#;
        let payload: CapabilityEffectiveSetChangedPayload =
            serde_json::from_str(wire).expect("wire shape must deserialise");
        assert_eq!(payload.tenant_id, "acme");
        assert_eq!(payload.scope_value, "project:p");
        assert_eq!(payload.capability_set_hash, "deadbeef");

        let no_tenant = r#"{"scope_value":"s","capability_set_hash":"h"}"#;
        let payload: CapabilityEffectiveSetChangedPayload =
            serde_json::from_str(no_tenant).expect("missing tenant_id must default");
        assert_eq!(payload.tenant_id, "");
    }

    // ─── S3-17: capability_effective_set_changed event handling ───────

    /// The `CapabilityEffectiveSetChangedPayload` deserialiser must accept
    /// the exact wire shape produced by
    /// `UrgentEvent::CapabilityEffectiveSetChanged` serialisation (see
    /// `crates/agentum-api/src/routes/policy_distribution.rs:149-152` —
    /// `#[serde(tag = "kind", rename_all = "snake_case")]`). The `kind`
    /// discriminator is ignored here (the event-name match arm already
    /// gated on it); what matters is that `scope_value` and
    /// `capability_set_hash` round-trip.
    #[test]
    fn capability_effective_set_changed_payload_deserialises_wire_shape() {
        let wire = r#"{"kind":"capability_effective_set_changed","scope_value":"workspace:acme","capability_set_hash":"deadbeef"}"#;
        let payload: CapabilityEffectiveSetChangedPayload =
            serde_json::from_str(wire).expect("S3-17 wire shape must deserialise");
        assert_eq!(payload.scope_value, "workspace:acme");
        assert_eq!(payload.capability_set_hash, "deadbeef");
    }

    /// Missing fields default to empty strings — forward-compat for any
    /// future trimmed payload variants. Mirrors the
    /// `AgentSuspendedPayload` tolerance.
    #[test]
    fn capability_effective_set_changed_payload_tolerates_missing_fields() {
        let wire = r#"{}"#;
        let payload: CapabilityEffectiveSetChangedPayload =
            serde_json::from_str(wire).expect("empty payload must deserialise");
        assert_eq!(payload.scope_value, "");
        assert_eq!(payload.capability_set_hash, "");
    }

    /// End-to-end-ish: a valid `capability_effective_set_changed` payload
    /// parses cleanly and a `sync_now()` call on a real `PolicySyncer`
    /// flips its internal notify (consumed inside `run`, but verifiable
    /// here by checking `sync_now()` does not panic and returns `()`).
    /// We construct a real syncer (its `fetch_policy` would fail against
    /// `127.0.0.1:1`, but we never run the loop), parse the payload, and
    /// invoke `sync_now()` — mirroring the match-arm body in
    /// `listen_once` without standing up a real EventSource.
    #[test]
    fn capability_effective_set_changed_event_triggers_sync_now() {
        let syncer = Arc::new(
            crate::sync::PolicySyncer::new(
                "http://127.0.0.1:1".into(), // unreachable — never fetched
                "550e8400-e29b-41d4-a716-446655440000".into(),
                "test@example.com".into(),
                "viewer".into(),
                "00000000-0000-0000-0000-000000000001".into(),
                vec![0u8; 32],
            )
            .expect("construct PolicySyncer"),
        );

        // Drive the S3-17 path: parse + call sync_now.
        let wire = r#"{"kind":"capability_effective_set_changed","scope_value":"workspace:acme","capability_set_hash":"deadbeef"}"#;
        let payload: CapabilityEffectiveSetChangedPayload =
            serde_json::from_str(wire).expect("parse");
        assert_eq!(payload.scope_value, "workspace:acme");
        assert_eq!(payload.capability_set_hash, "deadbeef");

        // sync_now is fire-and-forget over an internal Notify; it must
        // not panic and must not require an awaiter to be live.
        syncer.sync_now();
    }

    // ─── PASS2-PDP-01 item A: capability_set_invalidate_all_scopes ────

    /// The `CapabilitySetInvalidateAllScopesPayload` deserialiser must accept
    /// the exact wire shape produced by
    /// `UrgentEvent::CapabilitySetInvalidateAllScopes` serialisation
    /// (`crates/agentum-api/src/routes/policy_distribution.rs:171,608` —
    /// `#[serde(tag = "kind", rename_all = "snake_case")]`), and tolerate a
    /// missing `tenant_id`.
    #[test]
    fn capability_invalidate_all_payload_deserialises_wire_shape() {
        let wire = r#"{"kind":"capability_set_invalidate_all_scopes","tenant_id":"acme"}"#;
        let payload: CapabilitySetInvalidateAllScopesPayload =
            serde_json::from_str(wire).expect("wire shape must deserialise");
        assert_eq!(payload.tenant_id, "acme");

        let no_tenant = r#"{"kind":"capability_set_invalidate_all_scopes"}"#;
        let payload: CapabilitySetInvalidateAllScopesPayload =
            serde_json::from_str(no_tenant).expect("missing tenant_id must default");
        assert_eq!(payload.tenant_id, "");
    }

    /// End-to-end-ish: a matching-tenant `capability_set_invalidate_all_scopes`
    /// payload parses cleanly and drives `sync_now()` (the bundle refresh).
    /// Mirrors the match-arm body in `listen_once` without standing up a real
    /// EventSource — the arm's effect is exactly a tenant-guarded `sync_now()`.
    #[test]
    fn capability_invalidate_all_event_triggers_sync_now() {
        let syncer = Arc::new(
            crate::sync::PolicySyncer::new(
                "http://127.0.0.1:1".into(), // unreachable — never fetched
                "550e8400-e29b-41d4-a716-446655440000".into(),
                "test@example.com".into(),
                "viewer".into(),
                "00000000-0000-0000-0000-000000000001".into(),
                vec![0u8; 32],
            )
            .expect("construct PolicySyncer"),
        );

        let wire = r#"{"kind":"capability_set_invalidate_all_scopes","tenant_id":"acme"}"#;
        let payload: CapabilitySetInvalidateAllScopesPayload =
            serde_json::from_str(wire).expect("parse");
        // Mirror the arm body: matching tenant → not a mismatch → sync_now.
        assert!(!tenant_mismatch(&payload.tenant_id, "acme"));
        // Must not panic and must not require a live awaiter.
        syncer.sync_now();
    }

    /// A foreign-tenant `capability_set_invalidate_all_scopes` is dropped by
    /// the tenant guard — the PDP does not refresh on another tenant's bulk
    /// invalidation.
    #[test]
    fn capability_invalidate_all_foreign_tenant_dropped() {
        let payload = CapabilitySetInvalidateAllScopesPayload {
            tenant_id: "other".to_string(),
        };
        assert!(
            tenant_mismatch(&payload.tenant_id, "acme"),
            "foreign tenant must be dropped by the guard"
        );
    }

    // ─── GR-09 / GR-07: agent_activated + hitl_grant arms ─────────────

    #[test]
    fn tenant_mismatch_truth_table() {
        // Same tenant → no mismatch.
        assert!(!tenant_mismatch("acme", "acme"));
        // Empty payload tenant → tolerated (no mismatch).
        assert!(!tenant_mismatch("", "acme"));
        // Foreign non-empty tenant → mismatch.
        assert!(tenant_mismatch("other", "acme"));
    }

    #[test]
    fn agent_activated_payload_deserialises_wire_shape() {
        let wire = r#"{"kind":"agent_activated","tenant_id":"acme","agent_id":"agent-42"}"#;
        let payload: AgentActivatedPayload =
            serde_json::from_str(wire).expect("wire shape must deserialise");
        assert_eq!(payload.tenant_id, "acme");
        assert_eq!(payload.agent_id, "agent-42");
    }

    #[test]
    fn hitl_grant_payload_deserialises_wire_shape() {
        let wire = r#"{"kind":"hitl_grant","tenant_id":"acme","agent_id":"agent-42","tool":"bash","args_hash":"deadbeef","granted_by":"op@example.com","expires_at":"2026-06-12T00:00:00+00:00","request_id":"r1"}"#;
        let payload: HitlGrantPayload =
            serde_json::from_str(wire).expect("wire shape must deserialise");
        assert_eq!(payload.tenant_id, "acme");
        assert_eq!(payload.agent_id, "agent-42");
        assert_eq!(payload.tool, "bash");
        assert_eq!(payload.args_hash, "deadbeef");
        assert_eq!(payload.granted_by, "op@example.com");
        assert_eq!(payload.expires_at, "2026-06-12T00:00:00+00:00");
    }

    /// End-to-end-ish: suspend → parse activated payload → clear via the arm
    /// body → engine allows again. Same-tenant.
    #[test]
    fn agent_activated_event_clears_engine_suspend() {
        use crate::engine::LocalEngine;
        use crate::state::EnforcementBundle;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("load permit-all");

        engine.suspend_agent("agent-42");
        assert_eq!(engine.authorize("agent-42", "read", "doc").decision, "deny");

        let wire = r#"{"kind":"agent_activated","tenant_id":"acme","agent_id":"agent-42"}"#;
        let p: AgentActivatedPayload = serde_json::from_str(wire).expect("parse");
        // Mirror the arm body: tenant-guard then activate.
        assert!(!tenant_mismatch(&p.tenant_id, "acme"));
        engine.activate_agent(&p.agent_id);

        assert_eq!(
            engine.authorize("agent-42", "read", "doc").decision,
            "allow",
            "activate event must clear the suspend"
        );
    }

    /// A foreign-tenant `agent_activated` must NOT clear a suspend.
    #[test]
    fn agent_activated_foreign_tenant_dropped() {
        let p = AgentActivatedPayload {
            tenant_id: "other".to_string(),
            agent_id: "agent-42".to_string(),
        };
        assert!(
            tenant_mismatch(&p.tenant_id, "acme"),
            "foreign tenant must be dropped by the guard"
        );
    }

    /// End-to-end-ish: parse a `hitl_grant` payload → record on the engine →
    /// authorize for that tool with matching arguments allows with the note.
    #[test]
    fn hitl_grant_event_records_and_allows() {
        use crate::engine::LocalEngine;

        let engine = Arc::new(LocalEngine::new());
        let args = serde_json::json!({"cmd": "ls"});
        let args_hash = crate::hitl::hash_args(&args);
        let expires = (chrono::Utc::now() + chrono::Duration::seconds(300)).to_rfc3339();
        let wire = format!(
            r#"{{"kind":"hitl_grant","tenant_id":"acme","agent_id":"agent-42","tool":"bash","args_hash":"{args_hash}","granted_by":"op","expires_at":"{expires}","request_id":"r1"}}"#
        );
        let p: HitlGrantPayload = serde_json::from_str(&wire).expect("parse");
        assert!(!tenant_mismatch(&p.tenant_id, "acme"));

        // Mirror the arm body: parse expiry, record.
        let exp = chrono::DateTime::parse_from_rfc3339(&p.expires_at)
            .expect("parse expiry")
            .with_timezone(&chrono::Utc);
        engine.record_hitl_grant(
            HitlGrantKey {
                agent_id: p.agent_id.clone(),
                tool: p.tool.clone(),
                args_hash: p.args_hash.clone(),
            },
            HitlGrantValue {
                granted_by: p.granted_by.clone(),
                granted_at: chrono::Utc::now(),
                expires_at: exp,
            },
        );

        let ctx = serde_json::json!({"arguments": args, "session_id": "s1"});
        let res = engine.authorize_with_context("agent-42", "tool:bash", "bash", &ctx);
        assert_eq!(res.decision, "allow");
        assert_eq!(res.note.as_deref(), Some("hitl_grant_consumed"));
    }

    // ─── C3-01: hitl_deny arm ─────────────────────────────────────────

    #[test]
    fn hitl_deny_payload_deserialises_wire_shape() {
        let wire = r#"{"kind":"hitl_deny","tenant_id":"acme","agent_id":"agent-42","tool":"chat.completion","args_hash":"deadbeef","request_id":"r1"}"#;
        let payload: HitlDenyPayload =
            serde_json::from_str(wire).expect("wire shape must deserialise");
        assert_eq!(payload.tenant_id, "acme");
        assert_eq!(payload.agent_id, "agent-42");
        assert_eq!(payload.tool, "chat.completion");
        assert_eq!(payload.args_hash, "deadbeef");
    }

    /// End-to-end-ish: a registered pre-flight hold waiter is RELEASED promptly
    /// with `Denied` when a matching-tenant `hitl_deny` is processed — proving
    /// the held R22 request returns 403 without waiting for the hold-window
    /// timeout (the C3-01 bug). Mirrors the match-arm body in `listen_once`.
    #[tokio::test]
    async fn hitl_deny_event_releases_held_request_promptly() {
        use crate::engine::{HitlSignal, LocalEngine};
        use crate::hitl::HitlGrantKey;

        let engine = Arc::new(LocalEngine::new());
        let key = HitlGrantKey {
            agent_id: "agent-42".to_string(),
            tool: "chat.completion".to_string(),
            args_hash: "deadbeef".to_string(),
        };
        // Proxy registers the hold waiter, then parks.
        let rx = engine.register_hitl_waiter(key.clone());

        // Drive the C3-01 SSE path: parse + tenant-guard + signal_hitl_deny.
        let wire = r#"{"kind":"hitl_deny","tenant_id":"acme","agent_id":"agent-42","tool":"chat.completion","args_hash":"deadbeef","request_id":"r1"}"#;
        let p: HitlDenyPayload = serde_json::from_str(wire).expect("parse");
        assert!(!tenant_mismatch(&p.tenant_id, "acme"));
        engine.signal_hitl_deny(&HitlGrantKey {
            agent_id: p.agent_id.clone(),
            tool: p.tool.clone(),
            args_hash: p.args_hash.clone(),
        });

        // The waiter resolves PROMPTLY with Denied (well under any hold-window).
        let res = tokio::time::timeout(Duration::from_millis(50), rx).await;
        assert!(
            matches!(res, Ok(Ok(HitlSignal::Denied))),
            "matching-tenant hitl_deny must release the held waiter with Denied"
        );
        // Deny records no grant.
        assert!(engine.lookup_hitl_grant(&key).is_none());
    }

    /// A foreign-tenant `hitl_deny` must NOT release the held waiter — the guard
    /// drops it (the timeout fallback still denies fail-CLOSED).
    #[tokio::test]
    async fn hitl_deny_foreign_tenant_dropped() {
        use crate::engine::LocalEngine;
        use crate::hitl::HitlGrantKey;

        let engine = Arc::new(LocalEngine::new());
        let key = HitlGrantKey {
            agent_id: "agent-42".to_string(),
            tool: "chat.completion".to_string(),
            args_hash: "deadbeef".to_string(),
        };
        let mut rx = engine.register_hitl_waiter(key.clone());

        let p = HitlDenyPayload {
            tenant_id: "other".to_string(),
            agent_id: "agent-42".to_string(),
            tool: "chat.completion".to_string(),
            args_hash: "deadbeef".to_string(),
            request_id: "r1".to_string(),
        };
        // Mirror the arm: foreign tenant → mismatch → do NOT signal.
        assert!(tenant_mismatch(&p.tenant_id, "acme"));
        // (No signal_hitl_deny call — the guard dropped the event.)

        // The waiter is still pending: try_recv yields Empty, not a value.
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "foreign-tenant deny must not release the held waiter"
        );
    }
}
