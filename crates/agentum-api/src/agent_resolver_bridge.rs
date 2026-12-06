//! Bridges `pg_notify(agentum_agent_project_change, ...)` into
//! `state.agent_resolver.invalidate(agent_id)` so the SDK-flat
//! `agent_id → (project_id, workspace_id, tenant_id)` cache stays
//! consistent on every:
//!
//!   - INSERT INTO agents          — new agent (cache may hold a `None`).
//!   - UPDATE agents SET project_id — onboarding flow.
//!   - UPDATE projects SET deleted_at — cascade soft-delete (fans out to
//!     every attached `agent_id`).
//!
//! The triggers live at `migrations/125_agent_resolver_notify.sql`.
//!
//! Pattern mirrors `crates/agentum-api/src/policy_reload_bridge.rs`
//! byte-for-byte: 5 s connect retry, 5 s LISTEN retry, 1 s recv-error
//! backoff, loop-on-disconnect. PostgreSQL fans out notifications to every
//! listener independently, so this bridge runs alongside any future
//! consumer of the same channel without coordination.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use sqlx::postgres::PgListener;

use crate::state::AppState;

/// pg_notify channel installed by `migrations/125_agent_resolver_notify.sql`.
pub const AGENT_PROJECT_CHANGE_CHANNEL: &str = "agentum_agent_project_change";

/// JSON envelope emitted by the `notify_agent_project_change` and
/// `notify_agent_project_change_via_projects` triggers. Both triggers
/// emit the same shape so the bridge has a single parser.
#[derive(Debug, Deserialize)]
struct AgentProjectChangePayload {
    agent_id: String,
}

/// Run the API's Postgres LISTEN loop for `agentum_agent_project_change`
/// and call `state.agent_resolver.invalidate(agent_id)` on every notify.
/// Spawned from `spawn_background_tasks` alongside the sibling bridges.
///
/// `AppState.pool` is a `sqlx::AnyPool`, so we cannot
/// use `PgListener::connect_with(&PgPool)`. The bridge takes a raw
/// `database_url` instead — identical to the existing pattern in
/// `crates/agentum-api/src/policy_reload_bridge.rs`.
pub async fn run_agent_resolver_bridge(database_url: String, state: Arc<AppState>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "agent_resolver_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(AGENT_PROJECT_CHANGE_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = AGENT_PROJECT_CHANGE_CHANNEL,
                "agent_resolver_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = AGENT_PROJECT_CHANGE_CHANNEL,
            "agent_resolver_bridge active (WS-21)"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    match serde_json::from_str::<AgentProjectChangePayload>(raw) {
                        Ok(payload) => {
                            state.agent_resolver.invalidate(&payload.agent_id);
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "agent_resolver_bridge: malformed payload; ignoring"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "agent_resolver_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("agent_resolver_bridge LISTEN connection lost; reconnecting");
    }
}
