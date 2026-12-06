//! Bridges `pg_notify(agentum_policy_reload, ...)` into the
//! process-local `PolicyStore.live` broadcast channel that PDPs read over SSE.
//!
//! Before this bridge existed, Cedar policy writes only triggered reloads on
//! the gateway-side `PolicyEngine` (via `agentum_gateway::policy_sync::
//! run_policy_listen`); nothing fed the `PolicyStore.live` channel that the
//! local-PDP SSE subscriber (`crates/agentum-pdp/src/sse_subscriber.rs`)
//! actually consumes, so no event-driven invalidation reached the PDP in
//! production.
//!
//! This bridge runs alongside the gateway's LISTEN loop (PostgreSQL fans out
//! notifications to every listener independently, so there is no mutual
//! exclusion required). On every `pg_notify` the bridge constructs an
//! `UrgentEvent::Policy { reason: "cedar_reload", .. }` and publishes it on
//! `PolicyStore.live`; the PDP's SSE subscriber treats it as an opaque
//! trigger and fires `sync_now()`.
//!
//! Pattern mirrors `crates/agentum-gateway/src/policy_sync.rs`. Like
//! the gateway listener, this is best-effort: connect / listen failures back
//! off 5s and reconnect, and `broadcast::send` returning `Err` (zero
//! subscribers) is intentionally ignored.
//!
//! Two sibling bridges for the schema (`agentum_schema_reload`) and
//! capability (`agentum_capability_reload`) channels live in this file,
//! mirroring the policy-bridge retry-tier pattern byte-for-byte.

use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgListener;

use agentum_authz::{
    CapabilityReloadPayload, PolicyReloadPayload, SchemaReloadPayload, ADDON_STATE_RELOAD_CHANNEL,
    CAPABILITY_RELOAD_CHANNEL, POLICY_RELOAD_CHANNEL, ROLE_GRANTS_RELOAD_CHANNEL,
    ROUTE_CACHE_BUST_CHANNEL, SCHEMA_RELOAD_CHANNEL,
};

use crate::routes::policy_distribution::{policy_store, PolicyStore, UrgentEvent};
use crate::state::AppState;

/// Run the API's Postgres LISTEN loop for `agentum_policy_reload` and bridge
/// each notification into the process-local `PolicyStore.live` broadcast
/// channel. Spawned from `spawn_background_tasks`.
///
/// `AppState.pool` is a `sqlx::AnyPool`, so we cannot use
/// `PgListener::connect_with(&PgPool)`. The bridge takes a raw `database_url`
/// instead — identical to the existing gateway pattern in
/// `crates/agentum-gateway/src/policy_sync.rs`.
pub async fn run_policy_reload_bridge(database_url: String, state: Arc<AppState>) {
    let store = policy_store(&state);
    run_policy_reload_bridge_inner(database_url, store).await;
}

/// Inner driver, parameterized on the [`PolicyStore`] handle. Exposed so
/// integration tests can run the bridge without constructing a full
/// `AppState` (which requires Postgres, ClickHouse, agent registry, vault,
/// blocklist, etc.).
pub async fn run_policy_reload_bridge_inner(database_url: String, store: Arc<PolicyStore>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "policy_reload_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(POLICY_RELOAD_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = POLICY_RELOAD_CHANNEL,
                "policy_reload_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = POLICY_RELOAD_CHANNEL,
            "policy_reload_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let payload = notification.payload();
                    // JSON envelope is the canonical shape; bare strings
                    // (legacy bare-tenant_id or `"*"`) are tolerated by
                    // falling back to an empty `policy_hash`. PDP subscribers
                    // treat the event body as an opaque trigger anyway.
                    let parsed = serde_json::from_str::<PolicyReloadPayload>(payload).ok();
                    let policy_hash = parsed
                        .as_ref()
                        .and_then(|p| p.policy_hash.clone())
                        .unwrap_or_default();
                    // GR-01: carry the originating tenant so `live_stream`
                    // can scope delivery. `"*"` wildcard / legacy bare-string
                    // payloads have no usable tenant → `None` = global.
                    let tenant_id = parsed
                        .map(|p| p.tenant_id)
                        .filter(|t| !t.is_empty() && t != "*");
                    let ev = UrgentEvent::Policy {
                        version: 0,
                        bundle_hash_hex: policy_hash,
                        // `reason` is `&'static str` on the `Policy` variant —
                        // must be a static literal, not a runtime-constructed
                        // String.
                        reason: "cedar_reload",
                        tenant_id,
                    };
                    // Best-effort. `broadcast::send` returns `Err` only when
                    // there are zero subscribers, which is the steady state
                    // before any PDP connects.
                    let _ = store.publish_urgent(ev);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "policy_reload_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("policy_reload_bridge LISTEN connection lost; reconnecting");
    }
}

// ── schema-reload bridge ───────────────────────────────────────────────────

/// Bridge `pg_notify(agentum_schema_reload, ...)` into the
/// process-local `PolicyStore.live` broadcast channel. Each notification
/// emits an `UrgentEvent::SchemaChanged` on the SSE stream so PDP
/// subscribers can wake on identity-schema swaps.
///
/// Mirrors the policy-reload bridge byte-for-byte; same retry tiers (5s
/// connect / 5s LISTEN / 1s recv) and same zero-subscriber tolerance.
pub async fn run_schema_reload_bridge(database_url: String, state: Arc<AppState>) {
    let store = policy_store(&state);
    run_schema_reload_bridge_inner(database_url, store).await;
}

/// Inner driver, parameterized on the [`PolicyStore`] handle. Exposed so
/// integration tests can run the bridge without constructing a full
/// `AppState`.
pub async fn run_schema_reload_bridge_inner(database_url: String, store: Arc<PolicyStore>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "schema_reload_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(SCHEMA_RELOAD_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = SCHEMA_RELOAD_CHANNEL,
                "schema_reload_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = SCHEMA_RELOAD_CHANNEL,
            "schema_reload_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    let payload: SchemaReloadPayload = match serde_json::from_str(raw) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "schema_reload_bridge: malformed payload; ignoring"
                            );
                            continue;
                        }
                    };
                    let ev = UrgentEvent::SchemaChanged {
                        // GR-01: scope the SSE event to the originating tenant.
                        tenant_id: payload.tenant_id,
                        schema_version: payload.schema_version,
                        schema_hash: payload.schema_hash,
                    };
                    // Best-effort; zero-subscriber send is the steady state
                    // before any PDP connects.
                    let _ = store.publish_urgent(ev);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "schema_reload_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("schema_reload_bridge LISTEN connection lost; reconnecting");
    }
}

// ── capability-reload bridge ───────────────────────────────────────────────

/// Bridge `pg_notify(agentum_capability_reload, ...)` into the
/// process-local `PolicyStore.live` broadcast channel. Each notification
/// emits an `UrgentEvent::CapabilityEffectiveSetChanged` on the SSE
/// stream so PDP subscribers can wake on per-scope toggle changes.
pub async fn run_capability_reload_bridge(database_url: String, state: Arc<AppState>) {
    let store = policy_store(&state);
    run_capability_reload_bridge_inner(database_url, store).await;
}

/// Inner driver, parameterized on the [`PolicyStore`] handle. Exposed so
/// integration tests can run the bridge without constructing a full
/// `AppState`.
pub async fn run_capability_reload_bridge_inner(database_url: String, store: Arc<PolicyStore>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "capability_reload_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(CAPABILITY_RELOAD_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = CAPABILITY_RELOAD_CHANNEL,
                "capability_reload_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = CAPABILITY_RELOAD_CHANNEL,
            "capability_reload_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    let payload: CapabilityReloadPayload = match serde_json::from_str(raw) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "capability_reload_bridge: malformed payload; ignoring"
                            );
                            continue;
                        }
                    };
                    let ev = UrgentEvent::CapabilityEffectiveSetChanged {
                        // GR-01: scope the SSE event to the originating tenant.
                        tenant_id: payload.tenant_id,
                        scope_value: payload.scope_value,
                        capability_set_hash: payload.capability_set_hash,
                    };
                    let _ = store.publish_urgent(ev);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "capability_reload_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("capability_reload_bridge LISTEN connection lost; reconnecting");
    }
}

// ── role-grants reload bridge ──────────────────────────────────────────────

/// Bridge `pg_notify(agentum_role_grants_reload, ...)` into the
/// process-local `EffectiveActionsCache::invalidate_all()` call so that
/// every `role_grants` write evicts stale operator→action sets within
/// the notify-fanout latency window (~ms in practice).
///
/// Coarse invalidation by design: per-key targeting would require
/// parsing each notify payload (operator email + scope_id) and is not
/// worth it at v1 write rates (< 1 mutation / sec peak). The cache
/// rebuilds in ≤30 s naturally; this bridge tightens the window on writes.
///
/// Mirrors the sibling bridges byte-for-byte (5 s connect / 5 s LISTEN
/// / 1 s recv retry tiers, zero-subscriber tolerance).
pub async fn run_role_grants_reload_bridge(database_url: String, state: Arc<AppState>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "role_grants_reload_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(ROLE_GRANTS_RELOAD_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = ROLE_GRANTS_RELOAD_CHANNEL,
                "role_grants_reload_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = ROLE_GRANTS_RELOAD_CHANNEL,
            "role_grants_reload_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(_notification) => {
                    // Payload is intentionally empty; the trigger is
                    // the signal. Per design we evict every cached
                    // operator→action set in this process — a writer
                    // anywhere in the tenant fleet can have changed
                    // group membership, role grant, or expiry.
                    state.effective_actions_cache.invalidate_all();
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "role_grants_reload_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("role_grants_reload_bridge LISTEN connection lost; reconnecting");
    }
}

// ── addon-state reload bridge (R38) ────────────────────────────────────────

/// Bridge `pg_notify(agentum_addon_state_reload, '<addon_id>:<scope>:<scope_id>')`
/// into a targeted refresh of the process-local
/// [`AddonStateCache`](agentum_core::addons::AddonStateCache).
///
/// Until R38, the addon routes fired this NOTIFY but nothing listened, so
/// enabling/disabling an add-on changed nothing at runtime except console tab
/// visibility. This bridge resolves the toggled scope's `enabled` value from
/// Postgres and writes it under `(scope_id, addon_id)`, so enforcement
/// consumers (the alert rule engine, the SIEM dispatcher, the
/// enforcement-bundle builder) pick up the change within the notify-fanout
/// latency window (~ms in practice).
///
/// Payload is the colon-delimited `addon_id:scope:scope_id` form the routes
/// already emit (NOT JSON) — `addon_id` itself contains dots (e.g.
/// `addon.detection.alerts`) but no colons, so a positional split on `:` is
/// unambiguous (`scope` ∈ {`tenant`,`workspace`,`project`}).
///
/// Per-scope resolution is deliberately raw (the toggled scope's own
/// `enabled` column), NOT the full hierarchy walk: consumers query the most
/// specific scope they have and `AddonStateCache::is_enabled` is fail-OPEN on
/// a cold/absent entry. A NULL `enabled` at a nullable (workspace/project)
/// scope means "inherit" — we remove the entry so the read falls open rather
/// than caching a misleading value.
///
/// Mirrors the sibling bridges' retry tiers (5s connect / 5s LISTEN / 1s
/// recv) and zero-listener tolerance.
pub async fn run_addon_state_reload_bridge(database_url: String, state: Arc<AppState>) {
    let pool = state.addon_pg_pool.clone();
    let cache = state.addon_state_cache.clone();
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "addon_state_reload_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(ADDON_STATE_RELOAD_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = ADDON_STATE_RELOAD_CHANNEL,
                "addon_state_reload_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = ADDON_STATE_RELOAD_CHANNEL,
            "addon_state_reload_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    if let Some((addon_id, scope, scope_id)) = parse_addon_state_payload(raw) {
                        refresh_addon_scope(&pool, &cache, addon_id, scope, scope_id).await;
                    } else {
                        tracing::warn!(
                            raw = raw,
                            "addon_state_reload_bridge: malformed payload; ignoring"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "addon_state_reload_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("addon_state_reload_bridge LISTEN connection lost; reconnecting");
    }
}

/// Split `addon_id:scope:scope_id` positionally. `addon_id` may contain dots
/// but never colons, so `splitn` on the first two `:` is unambiguous.
fn parse_addon_state_payload(raw: &str) -> Option<(&str, &str, &str)> {
    let (addon_id, rest) = raw.split_once(':')?;
    let (scope, scope_id) = rest.split_once(':')?;
    if addon_id.is_empty() || scope.is_empty() || scope_id.is_empty() {
        return None;
    }
    Some((addon_id, scope, scope_id))
}

/// Resolve the toggled scope's own `enabled` column and write it into the
/// cache. NULL (nullable workspace/project) → remove the entry so reads fall
/// open. A query error is logged and swallowed (best-effort; the cache simply
/// keeps its prior value or stays cold — fail-OPEN).
async fn refresh_addon_scope(
    pool: &sqlx::PgPool,
    cache: &agentum_core::addons::AddonStateCache,
    addon_id: &str,
    scope: &str,
    scope_id: &str,
) {
    // Each scope has its own state table + key column. Workspace/project
    // `enabled` are nullable (`Option<bool>`); tenant `enabled` is NOT NULL.
    let query = match scope {
        "tenant" => "SELECT enabled FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2",
        "workspace" => {
            "SELECT enabled FROM workspace_addon_state WHERE workspace_id = $1::uuid AND addon_id = $2"
        }
        "project" => {
            "SELECT enabled FROM project_addon_state WHERE project_id = $1::uuid AND addon_id = $2"
        }
        other => {
            tracing::warn!(scope = other, "addon_state_reload_bridge: unknown scope; ignoring");
            return;
        }
    };

    let row: Result<Option<(Option<bool>,)>, _> = sqlx::query_as(query)
        .bind(scope_id)
        .bind(addon_id)
        .fetch_optional(pool)
        .await;

    match row {
        Ok(Some((Some(enabled),))) => {
            cache.set(scope_id, addon_id, enabled);
        }
        Ok(Some((None,))) | Ok(None) => {
            // NULL (inherit) or no row (deleted/reset) → drop the cached
            // entry so the read falls open to the catalog default.
            cache.remove(scope_id, addon_id);
        }
        Err(e) => {
            tracing::warn!(
                addon_id = addon_id,
                scope = scope,
                scope_id = scope_id,
                error = %e,
                "addon_state_reload_bridge: refresh query failed; leaving cache unchanged (fail-OPEN)"
            );
        }
    }
}

// ── HITL pending-sync bridge (OPEN-01) ─────────────────────────────────────

/// Bridge `pg_notify(agentum_hitl_pending, ...)` into the process-local
/// HITL pending queue (`state.hitl`) so pending approvals survive a restart
/// AND are visible across replicas.
///
/// The in-memory `HumanApprovalGate` map is process-local: a request enqueued
/// on replica A is invisible to a dashboard operator connected to replica B,
/// and a `decide` on replica B can't unblock a `request_approval` caller
/// waiting on replica A. Cold-start reload (`load_pending_from_db`) only fixes
/// the restart case. This bridge closes the cross-replica gap: every enqueue /
/// decide fires a NOTIFY (see `agentum_authz::hitl::fire_notify`) and each
/// replica LISTENs here.
///
/// Payload is the JSON envelope defined alongside
/// [`agentum_authz::hitl::HITL_PENDING_NOTIFY_CHANNEL`]:
/// * `{"action":"enqueue","request_id":..}` → `load_single_from_db` rehydrates
///   the new row with `tx: None` (idempotent; never clobbers a live entry).
/// * `{"action":"decide","request_id":..,"status":..}` →
///   `apply_terminal_from_notify` syncs the terminal status and wakes any
///   local blocking caller.
///
/// Mirrors the sibling bridges' retry tiers (5s connect / 5s LISTEN / 2s recv)
/// and zero-listener tolerance.
pub async fn run_hitl_pending_sync_bridge(database_url: String, state: Arc<AppState>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "hitl_pending_sync_bridge connect failed; cross-replica HITL fill disabled — retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener
            .listen(agentum_authz::hitl::HITL_PENDING_NOTIFY_CHANNEL)
            .await
        {
            tracing::warn!(
                error = %e,
                channel = agentum_authz::hitl::HITL_PENDING_NOTIFY_CHANNEL,
                "hitl_pending_sync_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = agentum_authz::hitl::HITL_PENDING_NOTIFY_CHANNEL,
            "hitl_pending_sync_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    let v: serde_json::Value = match serde_json::from_str(raw) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "hitl_pending_sync_bridge: malformed payload; ignoring"
                            );
                            continue;
                        }
                    };
                    let action = v.get("action").and_then(|a| a.as_str()).unwrap_or("");
                    let request_id = v.get("request_id").and_then(|r| r.as_str()).unwrap_or("");
                    if request_id.is_empty() {
                        continue;
                    }
                    match action {
                        "enqueue" => {
                            // Re-query the row and insert into the in-memory
                            // map if absent (idempotent, tx: None).
                            state.hitl.load_single_from_db(request_id).await;
                        }
                        "decide" => {
                            let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
                            state.hitl.apply_terminal_from_notify(request_id, status);
                        }
                        other => {
                            tracing::warn!(
                                action = other,
                                "hitl_pending_sync_bridge: unknown action; ignoring"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "hitl_pending_sync_bridge LISTEN recv error; backing off 2s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    break;
                }
            }
        }
        tracing::warn!("hitl_pending_sync_bridge LISTEN connection lost; reconnecting");
    }
}

// ── agent-lifecycle bridge (TC1) ──────────────────────────────────────────

/// Bridge `pg_notify(agentum_agent_lifecycle, <json>)` into the
/// process-local `PolicyStore.live` broadcast channel. Each notification
/// emits either `UrgentEvent::AgentSuspended` or `UrgentEvent::AgentActivated`
/// depending on the payload's `event_kind` field. Unknown `event_kind` values
/// are logged at `warn` and discarded — forward-compat tolerance.
pub async fn run_agent_lifecycle_bridge(database_url: String, state: Arc<AppState>) {
    let store = policy_store(&state);
    run_agent_lifecycle_bridge_inner(database_url, store).await;
}

/// Inner driver, parameterized on the [`PolicyStore`] handle. Exposed so
/// integration tests can run the bridge without constructing a full
/// `AppState`.
pub async fn run_agent_lifecycle_bridge_inner(database_url: String, store: Arc<PolicyStore>) {
    use agentum_authz::{AgentLifecyclePayload, AGENT_LIFECYCLE_CHANNEL};
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "agent_lifecycle_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(AGENT_LIFECYCLE_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = AGENT_LIFECYCLE_CHANNEL,
                "agent_lifecycle_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = AGENT_LIFECYCLE_CHANNEL,
            "agent_lifecycle_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    let payload: AgentLifecyclePayload = match serde_json::from_str(raw) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "agent_lifecycle_bridge: malformed payload; ignoring"
                            );
                            continue;
                        }
                    };
                    let ev = match payload.event_kind.as_str() {
                        "agent_suspended" => UrgentEvent::AgentSuspended {
                            tenant_id: payload.tenant_id,
                            agent_id: payload.agent_id,
                        },
                        "agent_activated" => UrgentEvent::AgentActivated {
                            tenant_id: payload.tenant_id,
                            agent_id: payload.agent_id,
                        },
                        other => {
                            tracing::warn!(
                                event_kind = other,
                                "agent_lifecycle_bridge: unknown event_kind; ignoring"
                            );
                            continue;
                        }
                    };
                    let _ = store.publish_urgent(ev);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "agent_lifecycle_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("agent_lifecycle_bridge LISTEN connection lost; reconnecting");
    }
}

// ── HITL-grant bridge (TC1) ───────────────────────────────────────────────

/// Bridge `pg_notify(agentum_hitl_grant, <json>)` into the
/// process-local `PolicyStore.live` broadcast channel as
/// `UrgentEvent::HitlGrant`. Mirrors the sibling bridges' retry tiers
/// (5s connect / 5s LISTEN / 1s recv).
pub async fn run_hitl_grant_bridge(database_url: String, state: Arc<AppState>) {
    let store = policy_store(&state);
    run_hitl_grant_bridge_inner(database_url, store).await;
}

/// Inner driver, parameterized on the [`PolicyStore`] handle. Exposed so
/// integration tests can run the bridge without constructing a full
/// `AppState`.
pub async fn run_hitl_grant_bridge_inner(database_url: String, store: Arc<PolicyStore>) {
    use agentum_authz::{HitlGrantNotifyPayload, HITL_GRANT_CHANNEL};
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "hitl_grant_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(HITL_GRANT_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = HITL_GRANT_CHANNEL,
                "hitl_grant_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(channel = HITL_GRANT_CHANNEL, "hitl_grant_bridge active");

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    let p: HitlGrantNotifyPayload = match serde_json::from_str(raw) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "hitl_grant_bridge: malformed payload; ignoring"
                            );
                            continue;
                        }
                    };
                    let ev = UrgentEvent::HitlGrant {
                        tenant_id: p.tenant_id,
                        agent_id: p.agent_id,
                        tool: p.tool,
                        args_hash: p.args_hash,
                        granted_by: p.granted_by,
                        expires_at: p.expires_at,
                        request_id: p.request_id,
                    };
                    let _ = store.publish_urgent(ev);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "hitl_grant_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("hitl_grant_bridge LISTEN connection lost; reconnecting");
    }
}

// ── HITL-deny bridge (C3-01) ──────────────────────────────────────────────

/// Bridge `pg_notify(agentum_hitl_deny, <json>)` into the process-local
/// `PolicyStore.live` broadcast channel as `UrgentEvent::HitlDeny`. Mirrors
/// `run_hitl_grant_bridge` (5s connect / 5s LISTEN / 1s recv retry tiers) so an
/// explicit approval deny reaches PDPs connected to any API replica, not just
/// the originating one — releasing the held R22 request immediately instead of
/// waiting out the hold-window timeout.
pub async fn run_hitl_deny_bridge(database_url: String, state: Arc<AppState>) {
    let store = policy_store(&state);
    run_hitl_deny_bridge_inner(database_url, store).await;
}

/// Inner driver, parameterized on the [`PolicyStore`] handle. Exposed so
/// integration tests can run the bridge without constructing a full `AppState`.
pub async fn run_hitl_deny_bridge_inner(database_url: String, store: Arc<PolicyStore>) {
    use agentum_authz::{HitlDenyNotifyPayload, HITL_DENY_CHANNEL};
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "hitl_deny_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(HITL_DENY_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = HITL_DENY_CHANNEL,
                "hitl_deny_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(channel = HITL_DENY_CHANNEL, "hitl_deny_bridge active");

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    let p: HitlDenyNotifyPayload = match serde_json::from_str(raw) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "hitl_deny_bridge: malformed payload; ignoring"
                            );
                            continue;
                        }
                    };
                    let ev = UrgentEvent::HitlDeny {
                        tenant_id: p.tenant_id,
                        agent_id: p.agent_id,
                        tool: p.tool,
                        args_hash: p.args_hash,
                        request_id: p.request_id,
                    };
                    let _ = store.publish_urgent(ev);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "hitl_deny_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("hitl_deny_bridge LISTEN connection lost; reconnecting");
    }
}

// ── route-cache bust bridge (OPEN-13) ─────────────────────────────────────

/// Bridge `pg_notify(agentum_route_cache_bust, '<tenant_id>')` into the
/// process-local `RouteCache::bump_tenant` so that an agent/project write on
/// one API replica invalidates every other replica's L2 (Redis) route entries
/// for that tenant within the notify-fanout window (~ms), instead of letting
/// them serve stale route responses for up to `L2_TTL_SECS` (60s).
///
/// Payload is the bare `tenant_id` string (no JSON). An empty payload triggers
/// a blunt global `invalidate_all` (legacy / wildcard tolerance).
///
/// Mirrors the sibling bridges byte-for-byte (5s connect / 5s LISTEN / 1s recv
/// retry tiers, zero-listener tolerance). Best-effort: a bridge outage degrades
/// to the existing 60s TTL behaviour — no regression.
pub async fn run_route_cache_bust_bridge(database_url: String, state: Arc<AppState>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "route_cache_bust_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(ROUTE_CACHE_BUST_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = ROUTE_CACHE_BUST_CHANNEL,
                "route_cache_bust_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = ROUTE_CACHE_BUST_CHANNEL,
            "route_cache_bust_bridge active"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let tenant_id = notification.payload();
                    if !tenant_id.is_empty() {
                        state.route_cache.bump_tenant(tenant_id);
                    } else {
                        // Wildcard / legacy empty payload: blunt global bust.
                        state.route_cache.invalidate_all().await;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "route_cache_bust_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("route_cache_bust_bridge LISTEN connection lost; reconnecting");
    }
}

#[cfg(test)]
mod addon_bridge_tests {
    use super::parse_addon_state_payload;

    #[test]
    fn parse_dotted_addon_id() {
        assert_eq!(
            parse_addon_state_payload(
                "addon.detection.alerts:project:11111111-1111-1111-1111-111111111111"
            ),
            Some((
                "addon.detection.alerts",
                "project",
                "11111111-1111-1111-1111-111111111111"
            ))
        );
    }

    #[test]
    fn parse_tenant_scope() {
        assert_eq!(
            parse_addon_state_payload("addon.sink.slack:tenant:tenant-abc"),
            Some(("addon.sink.slack", "tenant", "tenant-abc"))
        );
    }

    #[test]
    fn parse_rejects_missing_fields() {
        assert_eq!(parse_addon_state_payload("addon.sink.slack"), None);
        assert_eq!(parse_addon_state_payload("addon.sink.slack:project"), None);
        assert_eq!(parse_addon_state_payload(":project:id"), None);
        assert_eq!(parse_addon_state_payload("a:project:"), None);
        assert_eq!(parse_addon_state_payload(""), None);
    }
}
