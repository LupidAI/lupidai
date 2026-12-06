//! Tenant usage + addon-rollup API.
//!
//! Two endpoints:
//!
//! 1. `GET /api/v1/tenant/usage?from=<rfc3339>&to=<rfc3339>&group_by=...`
//!    — time-series rollup over `usage_events`.
//!    Group keys: `addon` | `workspace` | `project`. Returns up to 200
//!    rows ordered by event count descending.
//!
//! 2. `GET /api/v1/tenant/addon-rollup` — cross-scope aggregate of
//!    `*_addon_state` tables. Returns per-addon enable counts at
//!    tenant/workspace/project scopes plus the first 10 workspace IDs
//!    that have the addon enabled (popover preview).
//!
//! The cross-tenant `installs_count` aggregate is intentionally NOT
//! included (privacy concern).

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Query, State},
    middleware as axum_middleware,
    routing::get,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{require_action, Action};
use crate::state::AppState;

// ───── /tenant/usage — time-series rollup ─────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct UsageQuery {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub group_by: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UsageRollupEntry {
    pub key: String,
    pub events: i64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct UsageResponse {
    pub from: String,
    pub to: String,
    pub group_by: &'static str,
    pub rollup: Vec<UsageRollupEntry>,
}

/// `GET /api/v1/tenant/usage?from=<rfc3339>&to=<rfc3339>&group_by=addon|workspace|project`
///
/// Range-bounded aggregate over `usage_events` (migration 112). Indexed by
/// `(tenant_id, ts DESC)` so the scan is bounded by the requested window.
///
/// TODO(scale-perf): for tenants with millions of usage rows, a
/// materialized view per group_by axis would amortise the GROUP BY. Out of
/// scope here; current shape is "good enough" up to ~100k events/day.
async fn get_tenant_usage(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<UsageQuery>,
) -> Result<Json<UsageResponse>, ApiError> {
    let from = parse_rfc3339(&params.from, "from")?;
    let to = parse_rfc3339(&params.to, "to")?;
    if from >= to {
        return Err(ApiError(AgentumError::Config(
            "from must be strictly less than to".into(),
        )));
    }
    let group_by_owned = params.group_by.as_deref().unwrap_or("addon");
    let group_by: &'static str = match group_by_owned {
        "addon" => "addon",
        "workspace" => "workspace",
        "project" => "project",
        other => {
            return Err(ApiError(AgentumError::Config(format!(
                "group_by must be addon|workspace|project; got {other}"
            ))))
        }
    };

    // `usage_events` schema (migration 112): tenant_id TEXT, workspace_id
    // UUID NULL, project_id UUID NULL, event_type TEXT, ts TIMESTAMPTZ,
    // metadata JSONB. There is no first-class `addon_id` column — we read
    // it out of `metadata->>'addon_id'` when group_by=addon.
    let sql_key_expr = match group_by {
        "addon" => "COALESCE(metadata->>'addon_id', event_type)",
        "workspace" => "workspace_id::text",
        "project" => "project_id::text",
        _ => unreachable!("validated above"),
    };

    // `SUM(quantity)` instead of `COUNT(*)`. The
    // `ClickHouseAuditStore::write_batch` emit coalesces by
    // (tenant, workspace, project) and writes one row per scope tuple
    // with `quantity = batch.len()`. A
    // plain `COUNT(*)` would collapse a 100-event batch to 1 in the
    // rollup; `SUM(quantity)` reads the per-batch event count back out.
    // All other event types use `quantity = 1` per `UsageEmitter::emit`,
    // so `SUM(quantity)` is byte-identical to `COUNT(*)` for them.
    // `COALESCE` defends against any future `NULL` quantity (the
    // migration-112 schema is `NOT NULL` today; defensive is cheap).
    let sql = format!(
        r#"
        SELECT
            {key_expr} AS key,
            COALESCE(SUM(quantity), 0)::bigint AS events,
            MIN(ts) AS first_seen,
            MAX(ts) AS last_seen
        FROM usage_events
        WHERE tenant_id = $1
          AND ts >= $2
          AND ts < $3
          AND {key_expr} IS NOT NULL
        GROUP BY key
        ORDER BY events DESC
        LIMIT 200
        "#,
        key_expr = sql_key_expr,
    );

    let rows = sqlx::query(&sql)
        .bind(&op.tenant_id)
        .bind(from)
        .bind(to)
        .fetch_all(&state.workspaces_pg_pool)
        .await
        .map_err(AgentumError::Database)?;

    let mut rollup = Vec::with_capacity(rows.len());
    for row in rows {
        let key: String = row.try_get("key").map_err(AgentumError::Database)?;
        let events: i64 = row.try_get("events").map_err(AgentumError::Database)?;
        let first_seen: Option<DateTime<Utc>> =
            row.try_get("first_seen").map_err(AgentumError::Database)?;
        let last_seen: Option<DateTime<Utc>> =
            row.try_get("last_seen").map_err(AgentumError::Database)?;
        rollup.push(UsageRollupEntry {
            key,
            events,
            first_seen,
            last_seen,
        });
    }

    Ok(Json(UsageResponse {
        from: params.from,
        to: params.to,
        group_by,
        rollup,
    }))
}

fn parse_rfc3339(s: &str, field: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "{field} must be RFC3339 timestamp: {e}"
            )))
        })
}

// ───── /tenant/addon-rollup — cross-scope aggregate ────────────────────────

#[derive(Debug, Serialize, Default)]
pub struct AddonRollupEntry {
    pub addon_id: String,
    pub enabled_at_tenant: bool,
    pub enabled_workspace_count: i64,
    pub enabled_project_count: i64,
    /// Up to 10 workspace IDs (oldest-first by `updated_at`) that have the
    /// addon enabled. Powers the frontend popover preview ("Used by
    /// Workspace A, Workspace B, and 5 others").
    pub workspaces_with_enable: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AddonRollupResponse {
    pub rollup: Vec<AddonRollupEntry>,
}

/// `GET /api/v1/tenant/addon-rollup`
///
/// Joins the three `*_addon_state` tables filtered to the operator's
/// tenant. Three indexed COUNT queries, one round-trip per table. The
/// cross-tenant `installs_count` is intentionally absent (privacy).
async fn get_addon_rollup(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<AddonRollupResponse>, ApiError> {
    let pool = &state.workspaces_pg_pool;

    // Tenant-scope enable bits.
    let tenant_rows = sqlx::query(
        "SELECT addon_id FROM tenant_addon_state WHERE tenant_id = $1 AND enabled = TRUE",
    )
    .bind(&op.tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut entries: HashMap<String, AddonRollupEntry> = HashMap::new();
    for r in tenant_rows {
        let addon_id: String = r.try_get("addon_id").map_err(AgentumError::Database)?;
        entries
            .entry(addon_id.clone())
            .or_insert_with(|| AddonRollupEntry {
                addon_id,
                ..Default::default()
            })
            .enabled_at_tenant = true;
    }

    // Workspace-scope enables (count + first-10 workspace IDs per addon).
    // Workspace rows that resolve to `enabled = TRUE` only — NULL (inherit)
    // doesn't count, since the rollup wants explicit per-scope enrollment.
    let ws_rows = sqlx::query(
        r#"
        SELECT was.addon_id      AS addon_id,
               was.workspace_id  AS workspace_id,
               was.updated_at    AS updated_at
        FROM workspace_addon_state was
        JOIN workspaces w
          ON w.workspace_id = was.workspace_id
         AND w.tenant_id = $1
         AND w.deleted_at IS NULL
        WHERE was.enabled = TRUE
        ORDER BY was.addon_id, was.updated_at ASC
        "#,
    )
    .bind(&op.tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    for r in ws_rows {
        let addon_id: String = r.try_get("addon_id").map_err(AgentumError::Database)?;
        let workspace_id: Uuid = r.try_get("workspace_id").map_err(AgentumError::Database)?;
        let entry = entries
            .entry(addon_id.clone())
            .or_insert_with(|| AddonRollupEntry {
                addon_id,
                ..Default::default()
            });
        entry.enabled_workspace_count += 1;
        if entry.workspaces_with_enable.len() < 10 {
            entry.workspaces_with_enable.push(workspace_id.to_string());
        }
    }

    // Project-scope enables.
    let pj_rows = sqlx::query(
        r#"
        SELECT pas.addon_id AS addon_id, COUNT(*)::bigint AS cnt
        FROM project_addon_state pas
        JOIN projects p
          ON p.project_id = pas.project_id
         AND p.tenant_id = $1
         AND p.deleted_at IS NULL
        WHERE pas.enabled = TRUE
        GROUP BY pas.addon_id
        "#,
    )
    .bind(&op.tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    for r in pj_rows {
        let addon_id: String = r.try_get("addon_id").map_err(AgentumError::Database)?;
        let cnt: i64 = r.try_get("cnt").map_err(AgentumError::Database)?;
        let entry = entries
            .entry(addon_id.clone())
            .or_insert_with(|| AddonRollupEntry {
                addon_id,
                ..Default::default()
            });
        entry.enabled_project_count = cnt;
    }

    let mut rollup: Vec<AddonRollupEntry> = entries.into_values().collect();
    rollup.sort_by(|a, b| a.addon_id.cmp(&b.addon_id));
    Ok(Json(AddonRollupResponse { rollup }))
}

// ───── Router ──────────────────────────────────────────────────────────────

/// Build the tenant-usage sub-router. Mounted in `lib.rs::api_routes` so
/// the routes resolve under `/api/v1/tenant/usage` and
/// `/api/v1/tenant/addon-rollup`.
///
/// Both routes gate on `Action::TenantRead` — broad "any operator can see
/// their own tenant's rollup".
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/tenant/usage",
            get(get_tenant_usage).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        .route(
            "/tenant/addon-rollup",
            get(get_addon_rollup).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantRead),
            )),
        )
}

// Quiet `unused_imports` if `json` / `JsonValue` aren't directly referenced
// — they're kept available for future expansion (e.g., embedding a
// drill-in payload in the rollup response).
#[allow(dead_code)]
const _UNUSED_TYPES_KEEPALIVE: fn() -> (JsonValue, JsonValue) = || (json!({}), json!([]));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rfc3339_accepts_z_offset() {
        assert!(parse_rfc3339("2026-05-22T00:00:00Z", "from").is_ok());
    }

    #[test]
    fn parse_rfc3339_accepts_explicit_offset() {
        assert!(parse_rfc3339("2026-05-22T00:00:00+05:30", "from").is_ok());
    }

    #[test]
    fn parse_rfc3339_rejects_garbage() {
        assert!(parse_rfc3339("not-a-date", "from").is_err());
    }
}
