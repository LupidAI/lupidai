//! Bridges `pg_notify(agentum_device_project_change, ...)` into
//! `state.device_resolver.invalidate(device_id)` so the endpoint-plane
//! `device_id → (project_id, workspace_id, tenant_id)` cache stays
//! consistent on every:
//!
//!   - INSERT INTO agents (device_id, ...)    — first device binding.
//!   - UPDATE agents SET device_id = ...      — device re-binding / unset.
//!   - UPDATE agents SET project_id = ...     — bound agent moves project.
//!   - UPDATE projects SET deleted_at = ...   — cascade soft-delete (fans
//!     out to every device-bound `agents.device_id` under the project).
//!
//! The triggers live at `migrations/135_device_resolver_notify.sql`.
//!
//! Mirrors `crates/agentum-api/src/agent_resolver_bridge.rs`: 5 s connect
//! retry, 5 s LISTEN retry, 1 s recv-error backoff, loop-on-disconnect.
//! PostgreSQL fans out notifications to every listener independently, so
//! this bridge runs alongside `run_agent_resolver_bridge` without
//! coordination.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use sqlx::postgres::PgListener;

use crate::state::AppState;

/// pg_notify channel installed by `migrations/135_device_resolver_notify.sql`.
pub const DEVICE_PROJECT_CHANGE_CHANNEL: &str = "agentum_device_project_change";

/// JSON envelope emitted by `notify_device_project_change` and
/// `notify_device_project_change_via_projects`. Both triggers emit the
/// same shape so the bridge has a single parser.
#[derive(Debug, Deserialize)]
struct DeviceProjectChangePayload {
    device_id: String,
}

/// Run the API's Postgres LISTEN loop for `agentum_device_project_change`
/// and call `state.device_resolver.invalidate(device_id)` on every notify.
/// Spawned from `spawn_background_tasks` alongside `run_agent_resolver_bridge`.
///
/// `AppState.pool` is a `sqlx::AnyPool`, so we cannot use
/// `PgListener::connect_with(&PgPool)`. The bridge takes a raw
/// `database_url` instead — identical to the existing pattern at
/// `crates/agentum-api/src/agent_resolver_bridge.rs:46`.
pub async fn run_device_resolver_bridge(database_url: String, state: Arc<AppState>) {
    loop {
        let mut listener = match PgListener::connect(&database_url).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "device_resolver_bridge connect failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(DEVICE_PROJECT_CHANGE_CHANNEL).await {
            tracing::warn!(
                error = %e,
                channel = DEVICE_PROJECT_CHANGE_CHANNEL,
                "device_resolver_bridge LISTEN failed; retrying in 5s"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!(
            channel = DEVICE_PROJECT_CHANGE_CHANNEL,
            "device_resolver_bridge active (WS-MC-04)"
        );

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload();
                    match serde_json::from_str::<DeviceProjectChangePayload>(raw) {
                        Ok(payload) => {
                            state.device_resolver.invalidate(&payload.device_id);
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                raw = raw,
                                "device_resolver_bridge: malformed payload; ignoring"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "device_resolver_bridge LISTEN recv error; backing off 1s before reconnecting"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
        tracing::warn!("device_resolver_bridge LISTEN connection lost; reconnecting");
    }
}
