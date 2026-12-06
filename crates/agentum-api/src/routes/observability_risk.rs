//! Task 1.5 — ObservabilityPage RiskHeader read surface.
//!
//! Four GET endpoints that return a unified `RiskResponse` describing
//! the risk posture of a given scope entity and its direct children:
//!
//!   - `GET /api/v1/tenant/risk`
//!     → gated by `Action::TenantAuditReadCrossWorkspace`
//!   - `GET /api/v1/workspaces/:workspace_id/risk`
//!     → gated by `Action::WorkspaceAuditRead`
//!   - `GET /api/v1/workspaces/:workspace_id/projects/:project_id/risk`
//!     → gated by `Action::WorkspaceAuditRead`
//!   - `GET /api/v1/workspaces/:workspace_id/projects/:project_id/fleets/:fleet_id/risk`
//!     → gated by `Action::WorkspaceAuditRead`
//!
//! ## Pool choice
//!
//! The sparkline and child-name lookups use Postgres-specific syntax
//! (`= ANY($1)`, `interval`). `state.workspaces_pg_pool` (a `PgPool`
//! wired to the same database URL) is used throughout, matching the
//! `risk_band_snapshot` background job's precedent.
//!
//! ## Band computation
//!
//! `counts_to_breakdown` maps the six `RiskSignalCounts` fields to four
//! axis-bands (`shield`, `alerts`, `anomaly`, `hitl`).  The rules are
//! identical to `background::risk_band_snapshot::compute_breakdown_bands`
//! so the snapshot job and the live read surface always agree.
//!
//! ## Schema notes (from migrations/)
//!
//! - `workspaces`: PK = `workspace_id` (UUID), display column = `name`
//! - `projects`: PK = `project_id` (UUID), display column = `name`
//! - `fleets`: PK = `id` (UUID, NOT `fleet_id`), display column = `name`
//! - `devices`: PK = `device_id` (TEXT), NO `name` column;
//!   fallback display = `machine_hostname`
//!
//! ## `RiskChildAgg.name` caveat
//!
//! The audit-store currently populates `RiskChildAgg.name` with the
//! child-scope kind label (e.g. `"project"`) rather than the entity
//! display name — this is a Task 1.2 known limitation noted in the
//! code-quality review.  The route handler overrides that value with
//! the real display name from `lookup_child_names`, falling back to the
//! UUID string if the Postgres lookup misses.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_audit::{
    RiskAggregateFilter, RiskAggregateResult, RiskBand, RiskScope, RiskSignalCounts,
};
use agentum_core::models::project::ProjectKind;
use agentum_core::AgentumError;

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

// ───── Wire shapes ────────────────────────────────────────────────────────────

/// Per-axis breakdown entry in the risk response.
#[derive(Debug, Clone, Serialize)]
pub struct RiskBreakdownEntry {
    pub band: RiskBand,
    pub counts: serde_json::Value,
}

/// Four-axis breakdown attached to each risk entity.
#[derive(Debug, Clone, Serialize)]
pub struct RiskBreakdown {
    pub shield: RiskBreakdownEntry,
    pub alerts: RiskBreakdownEntry,
    pub anomaly: RiskBreakdownEntry,
    pub hitl: RiskBreakdownEntry,
}

/// One bucket in the 24h sparkline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SparklinePoint {
    pub ts: String,
    pub band: String,
}

/// The "self" risk node in the response.
#[derive(Debug, Clone, Serialize)]
pub struct RiskSelf {
    pub band: RiskBand,
    pub breakdown: RiskBreakdown,
    /// Timestamp of the most-recent band transition derived by walking the
    /// ASC-ordered `sparkline_24h` backwards and finding the newest point
    /// where the band differs from its successor.  `None` when there is no
    /// sparkline data or when the band has not changed within the 24h window.
    pub band_changed_at: Option<String>,
    pub sparkline_24h: Vec<SparklinePoint>,
}

/// One child entity in the children array.
#[derive(Debug, Clone, Serialize)]
pub struct RiskChild {
    pub id: Uuid,
    pub name: String,
    /// Scope kind of the child entity (e.g. `"workspace"`, `"project"`,
    /// `"endpoint"`, `"device"`). Derived from the parent scope's
    /// `child_kind()` so all children at a given scope level share
    /// the same kind label.
    pub kind: String,
    pub band: RiskBand,
    pub breakdown: RiskBreakdown,
    pub band_changed_at: Option<String>,
}

/// Top-level response shape for all four risk routes.
#[derive(Debug, Clone, Serialize)]
pub struct RiskResponse {
    #[serde(rename = "self")]
    pub self_: RiskSelf,
    pub children: Vec<RiskChild>,
}

// ───── Band computation ───────────────────────────────────────────────────────

/// Map `RiskSignalCounts` → four-axis `RiskBreakdown`.
///
/// Rules are identical to `background::risk_band_snapshot::compute_breakdown_bands`
/// so the snapshot job and this live read surface always agree.
pub fn counts_to_breakdown(c: &RiskSignalCounts) -> RiskBreakdown {
    use RiskBand::*;

    let shield_band = if c.shield_broken > 0 {
        Critical
    } else if c.shield_quiet > 0 {
        Medium
    } else {
        Ok
    };

    let alerts_band = if c.alerts_critical > 0 {
        Critical
    } else if c.alerts_high > 0 {
        High
    } else {
        Ok
    };

    let anomaly_band = if c.anomaly_new_capability > 0 {
        High
    } else {
        Ok
    };

    let hitl_band = if c.hitl_waiting_long > 0 { High } else { Ok };

    RiskBreakdown {
        shield: RiskBreakdownEntry {
            band: shield_band,
            counts: serde_json::json!({
                "broken_count": c.shield_broken,
                "quiet_count": c.shield_quiet,
            }),
        },
        alerts: RiskBreakdownEntry {
            band: alerts_band,
            counts: serde_json::json!({
                "critical_count": c.alerts_critical,
                "high_count": c.alerts_high,
            }),
        },
        anomaly: RiskBreakdownEntry {
            band: anomaly_band,
            counts: serde_json::json!({
                "new_capability_count": c.anomaly_new_capability,
            }),
        },
        hitl: RiskBreakdownEntry {
            band: hitl_band,
            counts: serde_json::json!({
                "waiting_long_count": c.hitl_waiting_long,
            }),
        },
    }
}

/// Convert a `RiskBand` to its lowercase DB/wire string.
/// Matches the CHECK constraint in `migrations/154_risk_band_history.sql`.
pub fn band_str(b: RiskBand) -> &'static str {
    match b {
        RiskBand::Critical => "critical",
        RiskBand::High => "high",
        RiskBand::Medium => "medium",
        RiskBand::Ok => "ok",
    }
}

// ───── Sparkline helper ───────────────────────────────────────────────────────

/// Read all rows within the last 24 hours from `risk_band_history`
/// for the given `(tenant_id, scope, entity_id)`.
///
/// Rows are returned in ascending `snapshot_at` order so the resulting
/// `Vec<SparklinePoint>` is chronological (oldest first, newest last).
///
/// The sparkline is best-effort: an empty Vec is returned on any DB
/// error so the handler degrades gracefully.
async fn load_sparkline(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    scope: RiskScope,
    entity_id: Uuid,
) -> Vec<SparklinePoint> {
    let scope_label = scope_str(scope);

    #[derive(sqlx::FromRow)]
    struct Row {
        snapshot_at: chrono::DateTime<Utc>,
        band: String,
    }

    let rows: Result<Vec<Row>, _> = sqlx::query_as::<_, Row>(
        "SELECT snapshot_at, band \
         FROM risk_band_history \
         WHERE tenant_id = $1 AND scope = $2 AND entity_id = $3 \
           AND snapshot_at > now() - interval '24 hours' \
         ORDER BY snapshot_at ASC",
    )
    .bind(tenant_id)
    .bind(scope_label)
    .bind(entity_id)
    .fetch_all(pool)
    .await;

    match rows {
        Ok(rows) => rows
            .into_iter()
            .map(|r| SparklinePoint {
                ts: r.snapshot_at.to_rfc3339(),
                band: r.band,
            })
            .collect(),
        Err(e) => {
            tracing::warn!(
                error = %e,
                tenant_id = %tenant_id,
                scope = scope_label,
                entity_id = %entity_id,
                "observability_risk: sparkline query failed; returning empty"
            );
            Vec::new()
        }
    }
}

// ───── Child-name lookup helpers ──────────────────────────────────────────────

/// Look up display names for a list of child UUIDs at a given scope.
/// Returns a `HashMap<Uuid, String>` — missing keys fall back to
/// `uuid.to_string()` at the call site.
async fn lookup_child_names(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    scope: RiskScope,
    child_ids: &[Uuid],
) -> HashMap<Uuid, String> {
    if child_ids.is_empty() {
        return HashMap::new();
    }

    match scope {
        RiskScope::Tenant => lookup_workspace_names(pool, tenant_id, child_ids).await,
        RiskScope::Workspace => lookup_project_names(pool, tenant_id, child_ids).await,
        RiskScope::Project => lookup_fleet_names(pool, tenant_id, child_ids).await,
        RiskScope::Fleet => lookup_device_names(pool, tenant_id, child_ids).await,
    }
}

/// workspaces: PK = `workspace_id` (UUID), name = `name`
async fn lookup_workspace_names(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> HashMap<Uuid, String> {
    #[derive(sqlx::FromRow)]
    struct Row {
        workspace_id: Uuid,
        name: String,
    }

    let rows: Result<Vec<Row>, _> = sqlx::query_as::<_, Row>(
        "SELECT workspace_id, name FROM workspaces \
         WHERE tenant_id = $1 AND workspace_id = ANY($2) AND deleted_at IS NULL",
    )
    .bind(tenant_id.to_string())
    .bind(ids)
    .fetch_all(pool)
    .await;

    rows.unwrap_or_default()
        .into_iter()
        .map(|r| (r.workspace_id, r.name))
        .collect()
}

/// projects: PK = `project_id` (UUID), name = `name`
async fn lookup_project_names(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> HashMap<Uuid, String> {
    #[derive(sqlx::FromRow)]
    struct Row {
        project_id: Uuid,
        name: String,
    }

    let rows: Result<Vec<Row>, _> = sqlx::query_as::<_, Row>(
        "SELECT project_id, name FROM projects \
         WHERE tenant_id = $1 AND project_id = ANY($2) AND deleted_at IS NULL",
    )
    .bind(tenant_id.to_string())
    .bind(ids)
    .fetch_all(pool)
    .await;

    rows.unwrap_or_default()
        .into_iter()
        .map(|r| (r.project_id, r.name))
        .collect()
}

/// fleets: PK = `id` (UUID, NOT `fleet_id`), name = `name`
/// `tenant_id` is TEXT in the DB.
async fn lookup_fleet_names(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> HashMap<Uuid, String> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        name: String,
    }

    let rows: Result<Vec<Row>, _> = sqlx::query_as::<_, Row>(
        "SELECT id, name FROM fleets \
         WHERE tenant_id = $1 AND id = ANY($2)",
    )
    .bind(tenant_id.to_string())
    .bind(ids)
    .fetch_all(pool)
    .await;

    rows.unwrap_or_default()
        .into_iter()
        .map(|r| (r.id, r.name))
        .collect()
}

/// devices: PK = `device_id` (TEXT), no `name` column.
/// Falls back to `machine_hostname` as the display name.
/// `device_id` is TEXT so we cast uuid→text for the ANY($2) match.
async fn lookup_device_names(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> HashMap<Uuid, String> {
    #[derive(sqlx::FromRow)]
    struct Row {
        device_id: String,
        machine_hostname: String,
    }

    // `device_id` is TEXT; cast the input UUIDs to text for the ANY comparison.
    let id_strs: Vec<String> = ids.iter().map(|u| u.to_string()).collect();

    let rows: Result<Vec<Row>, _> = sqlx::query_as::<_, Row>(
        "SELECT device_id, machine_hostname FROM devices \
         WHERE tenant_id = $1 AND device_id = ANY($2)",
    )
    .bind(tenant_id.to_string())
    .bind(&id_strs)
    .fetch_all(pool)
    .await;

    rows.unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            Uuid::parse_str(&r.device_id)
                .ok()
                .map(|u| (u, r.machine_hostname))
        })
        .collect()
}

// ───── Scope string helper ─────────────────────────────────────────────────────

/// Lowercase DB string for a `RiskScope`.  Matches the CHECK constraint
/// in `migrations/154_risk_band_history.sql`.
pub fn scope_str(s: RiskScope) -> &'static str {
    match s {
        RiskScope::Tenant => "tenant",
        RiskScope::Workspace => "workspace",
        RiskScope::Project => "project",
        RiskScope::Fleet => "fleet",
    }
}

// ───── Sparkline analysis helpers ────────────────────────────────────────────

/// Walk an ASC-ordered sparkline backwards to find the most recent band
/// transition.
///
/// Returns the `ts` of the point at which the band changed INTO its new value
/// (i.e. `w[1].ts` in the ASC sequence where `w[0].band != w[1].band`).
/// Returns `None` if the slice is empty, has a single point, or all points
/// share the same band.
pub fn last_band_transition(s: &[SparklinePoint]) -> Option<String> {
    s.windows(2)
        .rev()
        .find_map(|w| (w[0].band != w[1].band).then(|| w[1].ts.clone()))
}

// ───── Shared inner handler ───────────────────────────────────────────────────

/// Core logic shared by all four risk routes.
///
/// `scope` — the scope of the entity being queried.
/// `entity_id` — the UUID of the entity itself (used for sparkline and
///   `RiskAggregateFilter::tenant_id` at the tenant scope).
/// `parent_id` — the `RiskAggregateFilter::parent_id` (see mapping in
///   the task brief).
async fn inner_get_risk(
    state: Arc<AppState>,
    op: OperatorIdentity,
    scope: RiskScope,
    entity_id: Uuid,
    parent_id: Option<Uuid>,
) -> Result<Json<RiskResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let tenant_id = Uuid::parse_str(&op.tenant_id).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "tenant_id is not a valid UUID: {e}"
        )))
    })?;

    let now = Utc::now();
    let since = now - chrono::Duration::hours(24);

    // Resolve project_kind for Project scope so endpoint-mode projects route to
    // the `endpoint_audit_events` plane on this on-demand path — parity with the
    // snapshot job. Other scopes don't depend on project_kind (Fleet always
    // routes to the endpoint plane; Tenant/Workspace always to the cloud plane).
    // A missing row or NULL `kind` flattens to `None` → store treats as Agent.
    let project_kind: Option<ProjectKind> = if scope == RiskScope::Project {
        sqlx::query_scalar::<_, Option<ProjectKind>>(
            "SELECT kind FROM projects WHERE project_id = $1 AND deleted_at IS NULL",
        )
        .bind(entity_id)
        .fetch_optional(&state.workspaces_pg_pool)
        .await
        .ok()
        .flatten()
        .flatten()
    } else {
        None
    };

    // Query the audit store for risk aggregates.
    let agg: RiskAggregateResult = state
        .audit_store
        .query_risk_aggregates(RiskAggregateFilter {
            tenant_id,
            scope,
            parent_id,
            since,
            until: now,
            project_kind,
        })
        .await
        .map_err(ApiError)?;

    // Compute "self" band + breakdown from overall_counts.
    let self_breakdown = counts_to_breakdown(&agg.overall_counts);

    // Load the 24h sparkline for this entity.
    let sparkline_24h =
        load_sparkline(&state.workspaces_pg_pool, tenant_id, scope, entity_id).await;

    // Determine the child kind label (all children share the same kind at a given scope).
    let child_kind = scope.child_kind().to_string();

    // Look up display names for all child entities.
    let child_ids: Vec<Uuid> = agg.children.iter().map(|c| c.entity_id).collect();
    let name_map =
        lookup_child_names(&state.workspaces_pg_pool, tenant_id, scope, &child_ids).await;

    // Build children array.
    let children: Vec<RiskChild> = agg
        .children
        .iter()
        .map(|c| {
            let display_name = name_map
                .get(&c.entity_id)
                .cloned()
                .unwrap_or_else(|| c.entity_id.to_string());
            let breakdown = counts_to_breakdown(&c.signals);
            RiskChild {
                id: c.entity_id,
                name: display_name,
                kind: child_kind.clone(),
                band: c.band,
                breakdown,
                band_changed_at: None,
            }
        })
        .collect();

    let band_changed_at = last_band_transition(&sparkline_24h);

    let resp = RiskResponse {
        self_: RiskSelf {
            band: agg.overall_band,
            breakdown: self_breakdown,
            band_changed_at,
            sparkline_24h,
        },
        children,
    };

    Ok(Json(resp))
}

// ───── Handlers ───────────────────────────────────────────────────────────────

/// `GET /api/v1/tenant/risk`
///
/// Tenant-wide risk: children = workspaces.
/// Gated by `Action::TenantAuditReadCrossWorkspace`.
pub async fn get_tenant_risk(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<RiskResponse>, ApiError> {
    let tenant_id = Uuid::parse_str(&op.tenant_id).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "tenant_id is not a valid UUID: {e}"
        )))
    })?;

    // At Tenant scope: entity_id = tenant_id, parent_id = None.
    inner_get_risk(state, op, RiskScope::Tenant, tenant_id, None).await
}

/// `GET /api/v1/workspaces/:ws_id/risk`
///
/// Workspace risk: children = projects under this workspace.
/// Gated by `Action::WorkspaceAuditRead`.
pub async fn get_workspace_risk(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(ws_id): Path<Uuid>,
) -> Result<Json<RiskResponse>, ApiError> {
    // At Workspace scope: entity_id = ws_id, parent_id = Some(ws_id).
    inner_get_risk(state, op, RiskScope::Workspace, ws_id, Some(ws_id)).await
}

/// `GET /api/v1/workspaces/:ws_id/projects/:project_id/risk`
///
/// Project risk: children = fleets under this project.
/// Gated by `Action::WorkspaceAuditRead`.
pub async fn get_project_risk(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_ws_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RiskResponse>, ApiError> {
    // At Project scope: entity_id = project_id, parent_id = Some(project_id).
    inner_get_risk(state, op, RiskScope::Project, project_id, Some(project_id)).await
}

/// `GET /api/v1/workspaces/:ws_id/projects/:project_id/fleets/:fleet_id/risk`
///
/// Fleet risk: children = devices under this fleet.
/// Gated by `Action::WorkspaceAuditRead`.
pub async fn get_fleet_risk(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((ws_id, project_id, fleet_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<RiskResponse>, ApiError> {
    // The route's permission gate is evaluated against the URL workspace, so
    // the fleet must actually live in the URL project, and that project in the
    // URL workspace, in the caller's tenant. Without this, any fleet in the
    // tenant was readable through a workspace the caller can see.
    let owned = sqlx::query(
        "SELECT 1 AS one FROM fleets f \
           JOIN projects p ON p.project_id = f.project_id \
          WHERE f.id = $1::uuid AND f.project_id = $2::uuid \
            AND f.tenant_id = $3 AND p.workspace_id = $4::uuid",
    )
    .bind(fleet_id.to_string())
    .bind(project_id.to_string())
    .bind(&op.tenant_id)
    .bind(ws_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    if owned.is_none() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "fleet not found: {fleet_id}"
        ))));
    }
    // At Fleet scope: entity_id = fleet_id, parent_id = Some(fleet_id).
    inner_get_risk(state, op, RiskScope::Fleet, fleet_id, Some(fleet_id)).await
}

// ───── Router ─────────────────────────────────────────────────────────────────

/// Mount all four risk routes.
///
/// Routes:
///   - `GET /tenant/risk`
///   - `GET /workspaces/:ws_id/risk`
///   - `GET /workspaces/:ws_id/projects/:project_id/risk`
///   - `GET /workspaces/:ws_id/projects/:project_id/fleets/:fleet_id/risk`
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/tenant/risk",
            get(get_tenant_risk).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantAuditReadCrossWorkspace),
            )),
        )
        .route(
            "/workspaces/:workspace_id/risk",
            get(get_workspace_risk).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/risk",
            get(get_project_risk).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/fleets/:fleet_id/risk",
            get(get_fleet_risk).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::WorkspaceAuditRead),
            )),
        )
}

// ───── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! Unit tests for the pure helpers in this module.
    //! Full HTTP integration tests are in `crates/agentum-api/tests/observability_risk.rs`.

    use super::*;
    use agentum_audit::RiskSignalCounts;

    // ── counts_to_breakdown ───────────────────────────────────────────────────

    #[test]
    fn shield_broken_yields_critical() {
        let c = RiskSignalCounts {
            shield_broken: 1,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.shield.band), "critical");
        assert_eq!(band_str(bd.alerts.band), "ok");
        assert_eq!(band_str(bd.anomaly.band), "ok");
        assert_eq!(band_str(bd.hitl.band), "ok");
    }

    #[test]
    fn shield_quiet_yields_medium() {
        let c = RiskSignalCounts {
            shield_quiet: 2,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.shield.band), "medium");
    }

    #[test]
    fn alerts_critical_yields_critical() {
        let c = RiskSignalCounts {
            alerts_critical: 3,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.alerts.band), "critical");
    }

    #[test]
    fn alerts_high_yields_high() {
        let c = RiskSignalCounts {
            alerts_high: 1,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.alerts.band), "high");
    }

    #[test]
    fn anomaly_new_capability_yields_high() {
        let c = RiskSignalCounts {
            anomaly_new_capability: 1,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.anomaly.band), "high");
    }

    #[test]
    fn hitl_waiting_long_yields_high() {
        let c = RiskSignalCounts {
            hitl_waiting_long: 5,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.hitl.band), "high");
    }

    #[test]
    fn all_zero_yields_ok_everywhere() {
        let c = RiskSignalCounts::default();
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.shield.band), "ok");
        assert_eq!(band_str(bd.alerts.band), "ok");
        assert_eq!(band_str(bd.anomaly.band), "ok");
        assert_eq!(band_str(bd.hitl.band), "ok");
    }

    #[test]
    fn shield_broken_wins_over_quiet() {
        // If both broken and quiet > 0, broken wins (critical > medium).
        let c = RiskSignalCounts {
            shield_broken: 1,
            shield_quiet: 1,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.shield.band), "critical");
    }

    #[test]
    fn alerts_critical_wins_over_high() {
        let c = RiskSignalCounts {
            alerts_critical: 1,
            alerts_high: 1,
            ..Default::default()
        };
        let bd = counts_to_breakdown(&c);
        assert_eq!(band_str(bd.alerts.band), "critical");
    }

    // ── band_str ──────────────────────────────────────────────────────────────

    #[test]
    fn band_str_matches_migration_check_constraint() {
        assert_eq!(band_str(RiskBand::Critical), "critical");
        assert_eq!(band_str(RiskBand::High), "high");
        assert_eq!(band_str(RiskBand::Medium), "medium");
        assert_eq!(band_str(RiskBand::Ok), "ok");
    }

    // ── scope_str ─────────────────────────────────────────────────────────────

    #[test]
    fn scope_str_matches_migration_check_constraint() {
        assert_eq!(scope_str(RiskScope::Tenant), "tenant");
        assert_eq!(scope_str(RiskScope::Workspace), "workspace");
        assert_eq!(scope_str(RiskScope::Project), "project");
        assert_eq!(scope_str(RiskScope::Fleet), "fleet");
    }

    // ── child_kind ────────────────────────────────────────────────────────────

    #[test]
    fn scope_child_kind_is_consistent_with_audit_store() {
        assert_eq!(RiskScope::Tenant.child_kind(), "workspace");
        assert_eq!(RiskScope::Workspace.child_kind(), "project");
        assert_eq!(RiskScope::Project.child_kind(), "endpoint");
        assert_eq!(RiskScope::Fleet.child_kind(), "device");
    }

    // ── counts JSON shape ─────────────────────────────────────────────────────

    #[test]
    fn breakdown_counts_json_has_expected_keys() {
        let c = RiskSignalCounts {
            shield_broken: 1,
            shield_quiet: 2,
            alerts_critical: 3,
            alerts_high: 4,
            anomaly_new_capability: 5,
            hitl_waiting_long: 6,
        };
        let bd = counts_to_breakdown(&c);

        // shield counts
        assert_eq!(bd.shield.counts["broken_count"], serde_json::json!(1_u64));
        assert_eq!(bd.shield.counts["quiet_count"], serde_json::json!(2_u64));

        // alerts counts
        assert_eq!(bd.alerts.counts["critical_count"], serde_json::json!(3_u64));
        assert_eq!(bd.alerts.counts["high_count"], serde_json::json!(4_u64));

        // anomaly counts
        assert_eq!(
            bd.anomaly.counts["new_capability_count"],
            serde_json::json!(5_u64)
        );

        // hitl counts
        assert_eq!(
            bd.hitl.counts["waiting_long_count"],
            serde_json::json!(6_u64)
        );
    }

    // ── serialised RiskResponse has all required top-level fields ─────────────

    #[test]
    fn risk_response_serialises_all_required_fields() {
        let c = RiskSignalCounts::default();
        let bd = counts_to_breakdown(&c);

        let resp = RiskResponse {
            self_: RiskSelf {
                band: RiskBand::Ok,
                breakdown: bd,
                band_changed_at: None,
                sparkline_24h: vec![],
            },
            children: vec![],
        };

        let v = serde_json::to_value(&resp).expect("serialise");

        // Top-level "self" key (serialised as "self")
        let self_v = &v["self"];
        assert!(!self_v.is_null(), "self key must be present");
        assert!(!self_v["band"].is_null(), "self.band");
        assert!(!self_v["breakdown"].is_null(), "self.breakdown");
        assert!(
            self_v["sparkline_24h"].is_array(),
            "self.sparkline_24h must be array"
        );

        // Breakdown axes
        for axis in &["shield", "alerts", "anomaly", "hitl"] {
            assert!(
                !self_v["breakdown"][axis].is_null(),
                "self.breakdown.{axis}"
            );
            assert!(
                !self_v["breakdown"][axis]["band"].is_null(),
                "self.breakdown.{axis}.band"
            );
        }

        // children array
        assert!(v["children"].is_array(), "children must be array");
    }

    // ── last_band_transition ──────────────────────────────────────────────────

    #[test]
    fn last_band_transition_empty_returns_none() {
        assert_eq!(last_band_transition(&[]), None);
    }

    #[test]
    fn last_band_transition_no_change_returns_none() {
        let points = vec![
            SparklinePoint {
                ts: "2026-06-06T00:00:00Z".to_string(),
                band: "ok".to_string(),
            },
            SparklinePoint {
                ts: "2026-06-06T00:05:00Z".to_string(),
                band: "ok".to_string(),
            },
            SparklinePoint {
                ts: "2026-06-06T00:10:00Z".to_string(),
                band: "ok".to_string(),
            },
        ];
        assert_eq!(last_band_transition(&points), None);
    }

    #[test]
    fn last_band_transition_change_returns_newest_transition_ts() {
        // Three points: ok → ok → high.  The band changed at the third point.
        let points = vec![
            SparklinePoint {
                ts: "2026-06-06T00:00:00Z".to_string(),
                band: "ok".to_string(),
            },
            SparklinePoint {
                ts: "2026-06-06T00:05:00Z".to_string(),
                band: "ok".to_string(),
            },
            SparklinePoint {
                ts: "2026-06-06T00:10:00Z".to_string(),
                band: "high".to_string(),
            },
        ];
        assert_eq!(
            last_band_transition(&points),
            Some("2026-06-06T00:10:00Z".to_string())
        );
    }
}
