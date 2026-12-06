//! GET /devices/:device_id/health — composite Shield daemon health signal.
//!
//! Returns a [`ShieldHealth`] derived from heartbeat freshness, the
//! self-reported eBPF program-attached flag, and the freshest known segment
//! timestamp. See `docs/superpowers/specs/2026-06-05-audit-and-alert-page-iteration.md`
//! §2.1 and the matching plan `docs/superpowers/plans/2026-06-05-audit-and-alert-page-iteration.md`
//! Task A3.
//!
//! Mounted next to the existing `/devices/:device_id` handlers in
//! [`crate::routes::device::router`]. Auth + visibility mirror the surrounding
//! handlers exactly:
//!
//! * `require_role(&op, OperatorRole::Operator)` — same gate as `get_device`.
//! * Tenant-row select with `AND tenant_id = $2` (kind-leak-safe 404 on miss).
//! * `check_device_workspace_visibility` for the WS-MC-12 workspace gate.
//!
//! `endpoint_audit_segments` is referenced by the plan as a possible
//! Postgres-side source for `central_last_segment_at`. As of this iteration it
//! exists only in the planning docs (no migration, no ClickHouse `ensure_schema`
//! entry) so the central-side check is out of scope — the row reports
//! `central_last_segment_at = None` and the composite signal collapses onto the
//! self-reported segment timestamp.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use sqlx::Row;

use agentum_core::{
    models::shield_health::{ShieldHealth, ShieldHealthInput},
    AgentumError,
};

use crate::{
    error::ApiError,
    middleware::auth::{require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

/// Default heartbeat interval. `devices` has no `expected_heartbeat_interval_seconds`
/// column (see plan §A3 schema reality check); the daemon ships at 60s and the
/// composite computation marks a heartbeat stale at 3× the interval.
pub const DEFAULT_HEARTBEAT_INTERVAL_SECONDS: i64 = 60;

/// Intermediate row read from Postgres. Kept in its own struct so the pure
/// helper [`build_health_from_row`] is unit-testable without a live DB.
pub struct HealthRow {
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub programs_attached: Option<bool>,
    pub last_self_reported_segment_at: Option<DateTime<Utc>>,
    /// Always `None` in this iteration — see module docs.
    pub central_last_segment_at: Option<DateTime<Utc>>,
    pub heartbeat_interval_seconds: i64,
}

/// Pure: pick the freshest segment signal and call into the core compute
/// routine. Split out so the test below can pin the `now` clock.
pub fn build_health_from_row(row: HealthRow, now: DateTime<Utc>) -> ShieldHealth {
    let last_segment_at = match (
        row.last_self_reported_segment_at,
        row.central_last_segment_at,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    ShieldHealth::compute(ShieldHealthInput {
        now,
        last_heartbeat_at: row.last_heartbeat_at,
        programs_attached: row.programs_attached,
        last_segment_at,
        heartbeat_interval_seconds: row.heartbeat_interval_seconds,
    })
}

/// Pure data fetch: load the Shield-health columns off `devices` for one
/// `(device_id, tenant_id)` pair and assemble a [`ShieldHealth`]. Returns
/// `404` (via `AgentumError::NotFound`) when the device does not exist in
/// the tenant.
///
/// **Intentionally has no authz / visibility checks** — callers are the
/// surrounding handlers (`get_health` below, `get_device` in
/// [`crate::routes::device`]) which already gated `require_role` and
/// [`crate::routes::device::check_device_workspace_visibility`] before
/// reaching here. Keeping this helper pure lets both handlers share the
/// SQL + parse path without duplicating the row mapping.
///
/// `last_heartbeat_at` is TEXT on `devices` (mig 034); the cast to
/// `timestamptz` (and subsequent `to_char` to ISO-8601) mirrors
/// `background/device_state_sweep.rs:213`. The pool is `sqlx::AnyPool`,
/// which doesn't decode `chrono::DateTime<Utc>` directly — we keep the
/// columns as `TEXT` over the wire and parse with
/// `DateTime::parse_from_rfc3339` on the Rust side.
///
/// `endpoint_audit_segments` does not yet exist in Postgres or ClickHouse,
/// so `central_last_segment_at` is hardcoded NULL for now.
pub(crate) async fn fetch_health(
    state: &AppState,
    device_id: &str,
    tenant_id: &str,
) -> Result<ShieldHealth, ApiError> {
    let row = sqlx::query(
        "SELECT \
             to_char(d.last_heartbeat_at::timestamptz, 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
                 AS last_heartbeat_at, \
             (d.programs_attached)::int4 AS programs_attached, \
             to_char(d.last_self_reported_segment_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
                 AS last_self_reported_segment_at, \
             NULL::text AS central_last_segment_at \
         FROM devices d \
         WHERE d.device_id = $1 AND d.tenant_id = $2",
    )
    .bind(device_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    let health_row = HealthRow {
        last_heartbeat_at: parse_iso8601(
            row.try_get::<Option<String>, _>("last_heartbeat_at")
                .ok()
                .flatten(),
        ),
        // `programs_attached` is a Postgres BOOL; the sqlx `Any` driver cannot
        // decode PG `Bool`, so we cast it to int4 in the query and map 0/≠0
        // back to bool here (mirrors the F-54 Any-driver cast pattern).
        programs_attached: row
            .try_get::<Option<i32>, _>("programs_attached")
            .ok()
            .flatten()
            .map(|v| v != 0),
        last_self_reported_segment_at: parse_iso8601(
            row.try_get::<Option<String>, _>("last_self_reported_segment_at")
                .ok()
                .flatten(),
        ),
        central_last_segment_at: parse_iso8601(
            row.try_get::<Option<String>, _>("central_last_segment_at")
                .ok()
                .flatten(),
        ),
        heartbeat_interval_seconds: DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    };

    Ok(build_health_from_row(health_row, Utc::now()))
}

/// `GET /devices/:device_id/health`. Operator-gated, tenant-bound, workspace
/// scope-checked. Returns the composite [`ShieldHealth`].
pub async fn get_health(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
) -> Result<Json<ShieldHealth>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Tenant gate happens inside `fetch_health` (404 on miss — matches
    // `get_device` contract, kind-leak-safe).
    let health = fetch_health(&state, &device_id, &op.tenant_id).await?;

    // Workspace gate after the tenant-row hit — same ordering as `get_device`.
    crate::routes::device::check_device_workspace_visibility(&state, &op, &device_id).await?;

    Ok(Json(health))
}

/// Parse an ISO-8601 / RFC-3339 string into `DateTime<Utc>`. Returns `None`
/// when the input is absent or unparseable — the composite computation in
/// [`ShieldHealth::compute`] already handles missing-signal semantics, so a
/// malformed timestamp degrades to "no heartbeat" rather than 500-ing.
fn parse_iso8601(s: Option<String>) -> Option<DateTime<Utc>> {
    s.as_deref()
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::shield_health::ShieldState;
    use chrono::Duration;

    #[test]
    fn build_response_from_row_uses_compute() {
        let now = Utc::now();
        let row = HealthRow {
            last_heartbeat_at: Some(now - Duration::seconds(30)),
            programs_attached: Some(true),
            last_self_reported_segment_at: Some(now - Duration::seconds(60)),
            central_last_segment_at: Some(now - Duration::seconds(45)),
            heartbeat_interval_seconds: 60,
        };
        let health = build_health_from_row(row, now);
        assert_eq!(health.state, ShieldState::Healthy);
        assert_eq!(health.heartbeat_interval_seconds, 60);
    }

    #[test]
    fn build_response_picks_freshest_segment_signal() {
        let now = Utc::now();
        // Self-reported is stale (>5*60 = 300s) but central is fresh: the
        // pure helper takes the max and the state stays Healthy.
        let row = HealthRow {
            last_heartbeat_at: Some(now - Duration::seconds(30)),
            programs_attached: Some(true),
            last_self_reported_segment_at: Some(now - Duration::seconds(400)),
            central_last_segment_at: Some(now - Duration::seconds(30)),
            heartbeat_interval_seconds: 60,
        };
        let health = build_health_from_row(row, now);
        assert_eq!(health.state, ShieldState::Healthy);
    }
}
