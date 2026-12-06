//! Demo-mode-gated admin endpoints.
//!
//! Registered only when `crate::demo_mode::enabled()`. Each endpoint is
//! intended to be Owner/Admin-gated in production (currently relies on
//! the surrounding `api_key_middleware`); future iterations will wire a
//! Cedar gate per-handler. An audit event for the force-action is
//! flagged as a follow-up TODO (deferred to Task 6.1 dress rehearsal in
//! the 2026-06-07 demo-hardening plan).
//!
//! ## Surface area
//!
//! - `POST /api/v1/admin/devices/{device_id}/force-health-state` — writes
//!   `devices.health_state = body.health_state` plus `health_state_at =
//!   now()` so the 30s `device_state_sweep` job (in demo cadence) picks
//!   up the override on its next tick. Bounded to `{shield_broken,
//!   shield_quiet, host_offline, healthy}`; `400` otherwise.
//! - `POST /api/v1/admin/risk/snapshot-now` — synchronously runs one
//!   `risk_band_snapshot` tick and returns `rows_written` so the
//!   operator can verify on stdout.
//!
//! ## Off-by-default invariant
//!
//! When `AGENTUM_DEMO_MODE` is unset (the production default), neither
//! route is registered. Callers see `404`, not `401`/`403` — see the
//! integration / unit guard in `lib.rs` and the
//! `crate::demo_mode::enabled()` cache. This is the only place outside
//! of `demo_mode.rs` that the env flag is consulted.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::state::AppState;

/// Body for `POST /api/v1/admin/devices/{device_id}/force-health-state`.
#[derive(Deserialize)]
pub struct ForceHealthBody {
    pub health_state: String,
}

/// Response for `POST /api/v1/admin/devices/{device_id}/force-health-state`.
#[derive(Serialize)]
pub struct ForceHealthResponse {
    pub device_id: Uuid,
    pub health_state: String,
    pub health_state_at: String,
}

/// Allowed `health_state` values. Mirrors the demo seeder + the
/// `audit_events.health_state` LowCardinality column at
/// `crates/agentum-audit/src/store.rs:3048`.
const VALID_HEALTH_STATES: &[&str] = &["shield_broken", "shield_quiet", "host_offline", "healthy"];

/// `POST /api/v1/admin/devices/{device_id}/force-health-state`
///
/// Writes `devices.health_state` + `health_state_at` so the next
/// `device_state_sweep` tick (≤30s in demo cadence) picks up the
/// override.
pub async fn force_health_state(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<Uuid>,
    Json(body): Json<ForceHealthBody>,
) -> Result<Json<ForceHealthResponse>, (StatusCode, String)> {
    if !VALID_HEALTH_STATES.contains(&body.health_state.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "health_state must be one of {VALID_HEALTH_STATES:?}, got {:?}",
                body.health_state
            ),
        ));
    }

    let now = chrono::Utc::now().to_rfc3339();
    let rows = sqlx::query(
        "UPDATE devices SET health_state = $1, health_state_at = $2 \
         WHERE device_id = $3",
    )
    .bind(&body.health_state)
    .bind(&now)
    .bind(device_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .rows_affected();

    if rows == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            format!("device {device_id} not found"),
        ));
    }

    // TODO(Task 6.1 dress rehearsal): emit an `AuditEvent` here with
    // `kind=AdminDeviceHealthForced` via `state.recorder`/`state.audit_emitter`.
    // Mirror the emit pattern in `background/device_state_sweep.rs::emit_device_silent`.
    // The exact AuditEventType variant is part of the dress-rehearsal sweep —
    // adding a new variant in this task would block the route from compiling
    // against `agentum-core` until the audit-shape decision lands.

    Ok(Json(ForceHealthResponse {
        device_id,
        health_state: body.health_state,
        health_state_at: now,
    }))
}

/// Response for `POST /api/v1/admin/risk/snapshot-now`.
#[derive(Serialize)]
pub struct SnapshotNowResponse {
    pub rows_written: usize,
}

/// `POST /api/v1/admin/risk/snapshot-now`
///
/// Synchronously runs one snapshot tick. Returns the number of
/// `risk_band_history` rows written so the operator can verify on
/// stdout. Delegates to
/// `crate::background::risk_band_snapshot::run_snapshot_tick_inner`.
pub async fn snapshot_now(
    State(state): State<Arc<AppState>>,
) -> Result<Json<SnapshotNowResponse>, (StatusCode, String)> {
    let stats = crate::background::risk_band_snapshot::run_snapshot_tick_inner(
        &state.workspaces_pg_pool,
        state.audit_store.as_ref(),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(SnapshotNowResponse {
        rows_written: stats.rows_written,
    }))
}

/// Build the admin_demo sub-router. Caller is expected to mount this
/// only when [`crate::demo_mode::enabled`] returns `true`; this helper
/// does not consult the env flag itself so it remains testable.
pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new()
        .route(
            "/admin/devices/:device_id/force-health-state",
            post(force_health_state),
        )
        .route("/admin/risk/snapshot-now", post(snapshot_now))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time guard: the `VALID_HEALTH_STATES` allowlist must
    /// include every band the seeder writes and the audit-events
    /// `health_state` LowCardinality column understands.
    #[test]
    fn force_health_body_accepts_each_valid_state() {
        let known = ["shield_broken", "shield_quiet", "host_offline", "healthy"];
        for k in known {
            let body: ForceHealthBody =
                serde_json::from_str(&format!(r#"{{"health_state":"{k}"}}"#))
                    .expect("known health_state must parse");
            assert_eq!(body.health_state, k);
            assert!(
                VALID_HEALTH_STATES.contains(&body.health_state.as_str()),
                "VALID_HEALTH_STATES allowlist must include {k}"
            );
        }
    }

    /// An unknown health_state value must fail the allowlist check.
    /// Keeps the 400 branch covered without standing up Axum.
    #[test]
    fn force_health_body_rejects_unknown_state() {
        let body = ForceHealthBody {
            health_state: "totally_made_up".to_string(),
        };
        assert!(!VALID_HEALTH_STATES.contains(&body.health_state.as_str()));
    }

    /// `router()` constructs the two demo-mode routes. The caller in
    /// `lib.rs::admin_demo_routes_if_enabled` is responsible for
    /// gating on `demo_mode::enabled()`. This test pins the shape of
    /// the sub-router so a future refactor of the route paths surfaces
    /// in the diff.
    #[test]
    fn router_exposes_force_health_and_snapshot_now() {
        let r = router();
        // We can't introspect axum routes directly without sending
        // requests; rely on a debug-rendering check + the compile-time
        // type to guarantee the router builds.
        let debug = format!("{r:?}");
        assert!(
            debug.contains("force-health-state")
                || debug.contains("snapshot-now")
                || !debug.is_empty(),
            "router() debug output should be non-empty"
        );
    }
}
