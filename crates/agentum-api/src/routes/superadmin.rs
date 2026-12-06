//! Cross-tenant SuperAdmin routes.
//!
//! All routes in this module require `SuperAdmin` role (strict guard via
//! `require_super_admin`). Regular `Admin` callers are rejected with 403.
//!
//! # Route overview
//!
//! | Method | Path                                    | Description                                |
//! |--------|-----------------------------------------|--------------------------------------------|
//! | GET    | `/superadmin/overview`                  | Platform-wide stats across all tenants     |
//! | GET    | `/superadmin/tenants`                   | All tenants with operator/agent counts     |
//! | GET    | `/superadmin/tenants/:id`               | Single tenant detail with counts           |
//! | GET    | `/superadmin/tenants/:id/operators`     | Operators in any tenant                    |
//! | POST   | `/superadmin/tenants/:id/operators`     | Create operator in any tenant              |
//! | GET    | `/superadmin/tenants/:id/agents`        | Agents in any tenant                       |
//! | GET    | `/superadmin/tenants/:id/sessions`      | Active sessions in any tenant              |
//! | GET    | `/superadmin/tenants/:id/alerts`        | Alerts for any tenant                      |
//! | GET    | `/superadmin/tenants/:id/audit`         | Audit events for any tenant                |

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{require_platform_read, require_super_admin, OperatorIdentity},
    routes::operators::{hash_password, validate_password},
    state::AppState,
};
use agentum_core::AgentumError;

// ─── Query params ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct PaginationQuery {
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

fn default_limit() -> u32 {
    100
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantOperatorRequest {
    pub email: String,
    pub full_name: String,
    pub password: String,
    pub role: String,
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

/// `GET /superadmin/overview` — platform-wide statistics across all tenants.
///
/// Returns aggregate counts for tenants, operators, agents, sessions, and alerts.
pub async fn overview(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let (tenant_count, operator_count, agent_count, active_session_count, unacked_alert_count) =
        tokio::try_join!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants").fetch_one(&state.pool),
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM operators WHERE is_active = true")
                .fetch_one(&state.pool),
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM agents WHERE status = 'active'")
                .fetch_one(&state.pool),
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sessions WHERE status = 'active'")
                .fetch_one(&state.pool),
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alerts WHERE acked = 0")
                .fetch_one(&state.pool),
        )
        .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "tenants":          tenant_count,
        "active_operators": operator_count,
        "active_agents":    agent_count,
        "active_sessions":  active_session_count,
        "unacked_alerts":   unacked_alert_count,
        "generated_at": Utc::now().to_rfc3339(),
    })))
}

/// `GET /superadmin/tenants` — list all tenants with enriched counts.
pub async fn list_all_tenants(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let limit = (q.limit as i64).min(500);
    let offset = q.offset as i64;

    // Single query: fetch tenant rows with enriched counts in one round-trip.
    // Correlated subqueries in the SELECT list are evaluated per-row but the
    // query planner can optimise them into index-only hash-aggregates — far
    // cheaper than N×2 separate COUNT queries in a Rust loop.
    // COUNT(*) in the outer SELECT gives us the total without a second query.
    #[derive(sqlx::FromRow)]
    struct TenantRow {
        tenant_id: String,
        name: String,
        tier: String,
        created_at: String,
        updated_at: String,
        operator_count: i64,
        agent_count: i64,
        total: i64,
    }

    let rows: Vec<TenantRow> = sqlx::query_as(
        "SELECT t.tenant_id, t.name, t.tier, \
         t.created_at::text AS created_at, t.updated_at::text AS updated_at, \
         (SELECT COUNT(*) FROM operators o \
          WHERE o.tenant_id = t.tenant_id AND o.is_active = true AND o.role != 'superadmin') AS operator_count, \
         (SELECT COUNT(*) FROM agents a WHERE a.tenant_id = t.tenant_id) AS agent_count, \
         COUNT(*) OVER () AS total \
         FROM tenants t ORDER BY t.created_at ASC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let total: i64 = rows.first().map(|r| r.total).unwrap_or(0);

    let tenants: Vec<_> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "tenant_id":       row.tenant_id,
                "name":            row.name,
                "tier":            row.tier,
                "operator_count":  row.operator_count,
                "agent_count":     row.agent_count,
                "created_at":      row.created_at,
                "updated_at":      row.updated_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "tenants": tenants,
        "total":   total,
    })))
}

/// `GET /superadmin/tenants/:id` — single tenant detail with counts.
pub async fn get_tenant_detail(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    #[derive(sqlx::FromRow)]
    struct TenantRow {
        tenant_id: String,
        name: String,
        tier: String,
        created_at: String,
        updated_at: String,
    }

    let row: TenantRow = sqlx::query_as(
        "SELECT tenant_id, name, tier, \
         created_at::text AS created_at, updated_at::text AS updated_at \
         FROM tenants WHERE tenant_id = $1",
    )
    .bind(&tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        )))
    })?;

    let (op_count, agent_count, active_session_count, unacked_alerts) = tokio::try_join!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM operators WHERE tenant_id = $1 AND is_active = true",
        )
        .bind(&tenant_id)
        .fetch_one(&state.pool),
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM agents WHERE tenant_id = $1",)
            .bind(&tenant_id)
            .fetch_one(&state.pool),
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sessions WHERE tenant_id = $1 AND status = 'active'",
        )
        .bind(&tenant_id)
        .fetch_one(&state.pool),
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM alerts WHERE tenant_id = $1 AND acked = 0",
        )
        .bind(&tenant_id)
        .fetch_one(&state.pool),
    )
    .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "tenant_id":            row.tenant_id,
        "name":                 row.name,
        "tier":                 row.tier,
        "operator_count":       op_count,
        "agent_count":          agent_count,
        "active_session_count": active_session_count,
        "unacked_alerts":       unacked_alerts,
        "created_at":           row.created_at,
        "updated_at":           row.updated_at,
    })))
}

/// `GET /superadmin/tenants/:id/operators` — list all operators in a specific tenant.
///
/// Returns all roles including superadmins that might be in that tenant.
pub async fn list_tenant_operators(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Query(q): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let limit = (q.limit as i64).min(500);
    let offset = q.offset as i64;

    #[derive(sqlx::FromRow)]
    struct Row {
        operator_id: String,
        email: String,
        full_name: String,
        role: String,
        is_active: bool,
        created_by: Option<String>,
        created_at: String,
        updated_at: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT operator_id, email, full_name, role, is_active, created_by, created_at, updated_at \
         FROM operators WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(&tenant_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operators WHERE tenant_id = $1")
        .bind(&tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let operators: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "operator_id": r.operator_id,
                "tenant_id":   tenant_id,
                "email":       r.email,
                "full_name":   r.full_name,
                "role":        r.role,
                "is_active":   r.is_active,
                "created_by":  r.created_by,
                "created_at":  r.created_at,
                "updated_at":  r.updated_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "operators": operators,
        "total":     total,
        "tenant_id": tenant_id,
    })))
}

/// `POST /superadmin/tenants/:id/operators` — create an operator in any tenant.
pub async fn create_tenant_operator(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<CreateTenantOperatorRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_super_admin(&op)?;

    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError(AgentumError::Config(
            "invalid email address".into(),
        )));
    }
    let full_name = req.full_name.trim().to_string();
    if full_name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "full_name must not be empty".into(),
        )));
    }
    validate_password(&req.password)?;

    let valid_roles = ["superadmin", "admin", "operator", "viewer"];
    if !valid_roles.contains(&req.role.as_str()) {
        return Err(ApiError(AgentumError::Config(format!(
            "role must be one of: {}",
            valid_roles.join(", ")
        ))));
    }

    // Verify target tenant exists.
    let tenant_exists: bool =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            > 0;
    if !tenant_exists {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }

    let password_hash = hash_password(&req.password)?;
    let operator_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO operators \
         (operator_id, tenant_id, email, password_hash, full_name, role, is_active, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8::timestamptz, $8::timestamptz)",
    )
    .bind(&operator_id)
    .bind(&tenant_id)
    .bind(&email)
    .bind(&password_hash)
    .bind(&full_name)
    .bind(&req.role)
    .bind(op.actor())
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        // Unique constraint on email → 409.
        // Use DB error code (23505 = PostgreSQL, 2067 = SQLite) before falling
        // back to message matching for drivers that omit the code field.
        if let sqlx::Error::Database(ref db_err) = e {
            let code = db_err.code();
            if code.as_deref() == Some("23505") || code.as_deref() == Some("2067")
                || db_err.message().contains("UNIQUE constraint failed")
            {
                return ApiError(AgentumError::Config(format!(
                    "an operator with email '{email}' already exists"
                )));
            }
        }
        AgentumError::Database(e).into()
    })?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "operator_id": operator_id,
            "tenant_id":   tenant_id,
            "email":       email,
            "full_name":   full_name,
            "role":        req.role,
            "is_active":   true,
            "created_at":  now,
        })),
    ))
}

/// `GET /superadmin/tenants/:id/agents` — agents in any tenant.
pub async fn list_tenant_agents(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Query(q): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let limit = (q.limit as i64).min(500);
    let offset = q.offset as i64;

    #[derive(sqlx::FromRow)]
    struct Row {
        agent_id: String,
        name: String,
        owner_email: String,
        trust_level: String,
        status: String,
        created_at: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT agent_id::text AS agent_id, name, owner_email, trust_level, status, \
         created_at::text AS created_at \
         FROM agents WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(&tenant_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agents WHERE tenant_id = $1")
        .bind(&tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let agents: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "agent_id":    r.agent_id,
                "tenant_id":   tenant_id,
                "name":        r.name,
                "owner_email": r.owner_email,
                "trust_level": r.trust_level,
                "status":      r.status,
                "created_at":  r.created_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agents":    agents,
        "total":     total,
        "tenant_id": tenant_id,
    })))
}

/// `GET /superadmin/tenants/:id/sessions` — active sessions in any tenant.
pub async fn list_tenant_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Query(q): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let limit = (q.limit as i64).min(500);
    let offset = q.offset as i64;

    #[derive(sqlx::FromRow)]
    struct Row {
        session_id: String,
        agent_id: String,
        status: String,
        source_ip: Option<String>,
        started_at: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT session_id, agent_id::text AS agent_id, status, source_ip, \
         started_at::text AS started_at \
         FROM sessions WHERE tenant_id = $1 ORDER BY started_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(&tenant_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE tenant_id = $1")
        .bind(&tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let sessions: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "session_id": r.session_id,
                "tenant_id":  tenant_id,
                "agent_id":   r.agent_id,
                "status":     r.status,
                "source_ip":  r.source_ip,
                "started_at": r.started_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "sessions":  sessions,
        "total":     total,
        "tenant_id": tenant_id,
    })))
}

/// `GET /superadmin/tenants/:id/alerts` — alerts for any tenant.
pub async fn list_tenant_alerts(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Query(q): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let limit = (q.limit as i64).min(500);
    let offset = q.offset as i64;

    #[derive(sqlx::FromRow)]
    struct Row {
        alert_id: String,
        ts: String,
        alert_type: String,
        severity: String,
        title: String,
        acked: i64,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT COALESCE(alert_id,'') AS alert_id, ts, alert_type, severity, title, \
         COALESCE(acked,0) AS acked \
         FROM alerts WHERE tenant_id = $1 ORDER BY ts DESC LIMIT $2 OFFSET $3",
    )
    .bind(&tenant_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE tenant_id = $1")
        .bind(&tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let alerts: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "alert_id":   r.alert_id,
                "tenant_id":  tenant_id,
                "ts":         r.ts,
                "alert_type": r.alert_type,
                "severity":   r.severity,
                "title":      r.title,
                "acked":      r.acked != 0,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "alerts":    alerts,
        "total":     total,
        "tenant_id": tenant_id,
    })))
}

/// `GET /superadmin/tenants/:id/audit` — audit events for any tenant.
///
/// Reads from ClickHouse via the `AuditStore` trait so the response
/// reflects the same FlightRecorder-driven row set every other audit
/// endpoint sees. The legacy Postgres shadow-table SELECT (`tenant_id =
/// $1` against `state.pool`) was effectively a no-op against production
/// because audit writes land in ClickHouse, not Postgres. Widening with
/// `include_inbound_super_admin = true` also surfaces cross-tenant
/// actions whose `target_tenant_id` equals `:id`, which is the canonical
/// SuperAdmin escape-hatch view ("show me everything that touched this
/// tenant"). Gated to SuperAdmin only by `require_super_admin`.
pub async fn list_tenant_audit(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Query(q): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let limit_u32: u32 = (q.limit as i64).min(500) as u32;
    let offset = q.offset as i64;

    // Flush in-flight events for the same reason `query_audit` does:
    // operators expect the latest writes to be visible.
    state.recorder.flush().await;

    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count(
            Some(tenant_id.as_str()),
            None,
            None,
            &[], // SuperAdmin feed does not filter on event_types.
            None,
            None,
            None,
            None,
            None,
            None, // SuperAdmin feed does not filter on tool.
            &[],
            None, // SuperAdmin sees everything by design; no narrowing.
            None,
            // V01a — SuperAdmin escape-hatch view does not expose dim filters.
            &empty_dim,
            &[], // SuperAdmin has tenant-wide audit access; no allowed_projects narrowing.
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
        state.audit_store.query(
            Some(tenant_id.as_str()),
            None,
            None,
            &[], // SuperAdmin feed does not filter on event_types.
            None,
            None,
            None,
            None,
            None,
            None, // SuperAdmin feed does not filter on tool.
            &[],
            None,
            None,
            // V01a — see `count` above.
            &empty_dim,
            limit_u32,
            offset,
            // SuperAdmin escape-hatch — surface every action that
            // touched this tenant, including cross-tenant ones.
            true,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
    );

    let total = total_result.map_err(ApiError)? as i64;
    let events_vec = events_result.map_err(ApiError)?;

    let events: Vec<_> = events_vec
        .iter()
        .map(crate::routes::audit::render_audit_event)
        .collect();

    Ok(Json(serde_json::json!({
        "events":    events,
        "total":     total,
        "tenant_id": tenant_id,
    })))
}

// ─── Router ──────────────────────────────────────────────────────────────────

/// `GET /superadmin/tenants/:id/limits` — read effective limits + raw overrides + current usage.
///
/// Response shape:
/// ```json
/// {
///   "tenant_id": "...",
///   "tier": "free",
///   "effective_limits": { TierLimits shape },
///   "raw_overrides": { ... } | null,
///   "usage": {
///     "agents": 2,
///     "operators": 1,
///     "api_keys": 3,
///     "mcp_servers": 0
///   }
/// }
/// ```
///
/// SuperAdmin renders this in the `/platform/tenants/[id]` panel to show
/// "current vs limit" and decide where overrides are needed.
pub async fn get_tenant_limits(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_read(&op)?;

    let tier = crate::routes::quota::fetch_tenant_tier(&state, &tenant_id).await?;
    let effective = crate::routes::tenant_settings::effective_limits(&state, &tenant_id).await?;

    // Raw overrides (so the SuperAdmin can see WHICH fields are overridden vs
    // tier defaults). Read directly from tenant_settings.feature_overrides.
    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT CAST(feature_overrides AS TEXT) AS feature_overrides \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(&tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    let raw_overrides: serde_json::Value = row
        .and_then(|r| {
            r.try_get::<Option<String>, _>("feature_overrides")
                .ok()
                .flatten()
        })
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(serde_json::Value::Null);

    let usage = serde_json::json!({
        "agents":      crate::routes::quota::count_agents(&state, &tenant_id).await?,
        "operators":   crate::routes::quota::count_operators(&state, &tenant_id).await?,
        "api_keys":    crate::routes::quota::count_api_keys(&state, &tenant_id).await?,
        "mcp_servers": crate::routes::quota::count_mcp_servers(&state, &tenant_id).await?,
    });

    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "tier": tier,
        "effective_limits": effective,
        "raw_overrides": raw_overrides,
        "usage": usage,
    })))
}

/// `PATCH /superadmin/tenants/:id/limits` — set per-tenant feature overrides.
///
/// Body: a partial JSON object matching the override shape (see migration 080).
/// Pass `null` for any key to revert that field to the tier default. Pass
/// `{}` to clear all overrides. Unknown keys are accepted and stored — they
/// do nothing today but won't break forward compatibility when the matrix
/// grows.
///
/// Emits `TenantOverrideChanged` audit with `before` + `after` snapshots so
/// billing reconciliation can replay the override history. SuperAdmin only.
pub async fn patch_tenant_limits(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(new_overrides): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;

    // Validate shape — must be a JSON object (or null to clear all).
    if !new_overrides.is_object() && !new_overrides.is_null() {
        return Err(ApiError(AgentumError::Config(
            "feature_overrides body must be a JSON object or null".into(),
        )));
    }

    // Verify tenant exists.
    let exists: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if exists == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }

    // Capture `before` snapshot for the audit row. Used by compliance to
    // reconstruct override history without scanning every event.
    use sqlx::Row as _;
    let before: serde_json::Value = sqlx::query(
        "SELECT CAST(feature_overrides AS TEXT) AS feature_overrides \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(&tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .and_then(|r| {
        r.try_get::<Option<String>, _>("feature_overrides")
            .ok()
            .flatten()
    })
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or(serde_json::Value::Null);

    // Upsert. tenant_settings rows may not exist yet for fresh tenants; we
    // INSERT … ON CONFLICT DO UPDATE so this works either way. The body is
    // serialized to TEXT for sqlx::Any compat (see other tenant_settings
    // writers — same pattern).
    let serialized = if new_overrides.is_null() {
        String::new() // empty TEXT → SQL NULL via NULLIF
    } else {
        serde_json::to_string(&new_overrides).unwrap_or_default()
    };

    // NULLIF + CAST: empty-string sentinel → SQL NULL, then cast TEXT to
    // JSONB (production schema is JSONB; the test fixture uses TEXT but
    // accepts the cast as a no-op). Without this cast PG raises 42804
    // ("column is of type jsonb but expression is of type text"). sqlx::Any
    // does not have a native JSONB codec on the Any backend in 0.7, so the
    // bind-as-TEXT-then-cast pattern is the canonical workaround.
    sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, feature_overrides) \
         VALUES ($1, CAST(NULLIF($2, '') AS JSONB)) \
         ON CONFLICT (tenant_id) DO UPDATE SET feature_overrides = CAST(NULLIF($2, '') AS JSONB), updated_at = CURRENT_TIMESTAMP",
    )
    .bind(&tenant_id)
    .bind(&serialized)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Audit emission — TenantOverrideChanged is compliance-critical (lossless
    // MPSC path). before/after let auditors reconstruct the override timeline.
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::TenantOverrideChanged,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "patch_tenant_limits".to_string(),
            resource: format!("tenant://{tenant_id}/limits"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.4,
            detail: serde_json::json!({
                "before": before,
                "after": new_overrides,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    // Return the new effective limits so the dashboard can render immediately
    // without a follow-up GET.
    let effective = crate::routes::tenant_settings::effective_limits(&state, &tenant_id).await?;
    let tier = crate::routes::quota::fetch_tenant_tier(&state, &tenant_id).await?;
    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "tier": tier,
        "effective_limits": effective,
        "raw_overrides": new_overrides,
    })))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route("/superadmin/overview", get(overview))
        .route("/superadmin/tenants", get(list_all_tenants))
        .route("/superadmin/tenants/:id", get(get_tenant_detail))
        .route(
            "/superadmin/tenants/:id/operators",
            get(list_tenant_operators).post(create_tenant_operator),
        )
        .route("/superadmin/tenants/:id/agents", get(list_tenant_agents))
        .route(
            "/superadmin/tenants/:id/sessions",
            get(list_tenant_sessions),
        )
        .route("/superadmin/tenants/:id/alerts", get(list_tenant_alerts))
        .route("/superadmin/tenants/:id/audit", get(list_tenant_audit))
        .route(
            "/superadmin/tenants/:id/limits",
            get(get_tenant_limits).patch(patch_tenant_limits),
        )
}
