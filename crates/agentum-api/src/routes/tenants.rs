use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use chrono::Utc;
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{require_role, require_super_admin, OperatorIdentity, OperatorRole},
    state::AppState,
};
use agentum_core::AgentumError;

#[derive(Debug, Deserialize)]
pub struct CreateTenantRequest {
    pub name: String,
    #[serde(default = "default_tier")]
    pub tier: String,
}

fn default_tier() -> String {
    "free".to_string()
}

#[derive(Debug, Deserialize)]
pub struct UpdateTenantRequest {
    pub name: Option<String>,
    pub tier: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct ListTenantsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// GET /tenants — list all tenants (SuperAdmin only).
/// Regular Admins are scoped to their own tenant and cannot enumerate others.
pub async fn list_tenants(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListTenantsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;

    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);

    #[derive(sqlx::FromRow)]
    struct TenantRow {
        tenant_id: String,
        name: String,
        tier: String,
        created_at: String,
        updated_at: String,
    }

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tenants")
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let rows: Vec<TenantRow> = sqlx::query_as(
        "SELECT tenant_id, name, tier, created_at::text AS created_at, updated_at::text AS updated_at \
         FROM tenants ORDER BY created_at ASC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let tenants: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "tenant_id": r.tenant_id,
                "name": r.name,
                "tier": r.tier,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "tenants": tenants,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

/// GET /tenants/:id — get a single tenant.
/// All authenticated users may read their own tenant; SuperAdmin may read any.
pub async fn get_tenant(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // Only platform operators (SuperAdmin/Support/Auditor) may read a foreign
    // tenant (RBAC-03b read widen) — return NotFound to avoid leaking existence.
    if !op.can_read_all_tenants() && op.tenant_id != tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }

    #[derive(sqlx::FromRow)]
    struct TenantRow {
        tenant_id: String,
        name: String,
        tier: String,
        created_at: String,
        updated_at: String,
    }

    let row: TenantRow = sqlx::query_as(
        "SELECT tenant_id, name, tier, created_at::text AS created_at, updated_at::text AS updated_at \
         FROM tenants WHERE tenant_id = $1",
    )
    .bind(&tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("tenant not found: {tenant_id}"))))?;

    Ok(Json(serde_json::json!({
        "tenant_id": row.tenant_id,
        "name": row.name,
        "tier": row.tier,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })))
}

/// POST /tenants — create a new tenant (SuperAdmin only).
pub async fn create_tenant(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateTenantRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_super_admin(&op)?;

    if req.name.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "name must not be empty".into(),
        )));
    }
    if req.name.len() > 200 {
        return Err(ApiError(AgentumError::Config(
            "name must not exceed 200 characters".into(),
        )));
    }
    const VALID_TIERS: &[&str] = &["free", "starter", "pro", "enterprise"];
    if !VALID_TIERS.contains(&req.tier.as_str()) {
        return Err(ApiError(AgentumError::Config(format!(
            "tier must be one of: {}",
            VALID_TIERS.join(", ")
        ))));
    }

    let tenant_id = uuid::Uuid::new_v4().to_string();
    let workspace_id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let workspace_name = format!("{} Workspace", req.name);

    // A new tenant ships with a Default Workspace
    // (cascade_tenant_admins = TRUE) plus a WorkspaceOwner grant for the
    // invoking SuperAdmin. Mirrors the backfill semantics of migration
    // 115. All three inserts run inside one transaction; a failure on
    // the workspace or role_grant insert rolls the tenant insert back so
    // callers never observe a tenant row without its Default Workspace.
    //
    // NOTE on `op.email`: the operator email is parsed from the
    // `X-Agentum-Operator` HMAC header (`middleware/auth.rs:394-418`).
    // The HMAC proves the caller holds the shared secret, but the email
    // itself is an unsigned bearer claim — whatever the caller encoded
    // lands in `created_by_email` + `role_grants.grantee_id`. For
    // SuperAdmin runbook callers this is typically a team email
    // or service-account email (e.g. `system@lupid.local`). It is NOT
    // OIDC-verified. SuperAdmin provisioning intentionally bypasses
    // `enforce_numeric_quota` here so a tenant's own (likely unset)
    // `max_workspaces` limit cannot block the auto-provisioning step.
    let owner_email = op.email.as_str();

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier, created_at, updated_at) VALUES ($1, $2, $3, $4::timestamptz, $4::timestamptz)",
    )
    .bind(&tenant_id)
    .bind(&req.name)
    .bind(&req.tier)
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // F-17: seed `tenant_settings` with an EXPLICIT `require_two_person` so
    // two-person approval resolves deterministically. The wizard path
    // previously created NO settings row, leaving `require_two_person` absent
    // → silently OFF for every admin-provisioned tenant (the documented
    // "new tenants default ON" was false). Enterprise gets it ON; lighter
    // tiers stay OFF. Explicit values bypass the column DEFAULT muddied by
    // migration 201.
    let require_two_person: i16 = if req.tier == "enterprise" { 1 } else { 0 };
    sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, require_two_person, created_at, updated_at) \
         VALUES ($1, $2, $3::timestamptz, $3::timestamptz) \
         ON CONFLICT (tenant_id) DO UPDATE SET require_two_person = EXCLUDED.require_two_person",
    )
    .bind(&tenant_id)
    .bind(require_two_person)
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Default Workspace — cascade_tenant_admins = TRUE.
    // Nullable columns deliberately omitted from the column list:
    // `template_id`, `deleted_at`, `delete_purge_after`. `description`
    // is explicitly NULL here (no canned description; mig 115 used a
    // backfill-specific string that isn't appropriate at runtime).
    sqlx::query(
        "INSERT INTO workspaces \
         (workspace_id, tenant_id, name, slug, description, cascade_tenant_admins, \
          created_by_email, created_at, updated_at) \
         VALUES ($1::uuid, $2, $3, 'default', NULL, TRUE, $4, $5::timestamptz, $5::timestamptz)",
    )
    .bind(&workspace_id)
    .bind(&tenant_id)
    .bind(&workspace_name)
    .bind(owner_email)
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // WorkspaceOwner grant for the invoking SuperAdmin.
    // `role_grants.grant_id` is `UUID PK DEFAULT gen_random_uuid()`
    // (mig 110:8) so it is omitted from the column list.
    sqlx::query(
        "INSERT INTO role_grants \
         (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
          granted_by_email, granted_at) \
         VALUES ($1, 'operator', $2, 'WorkspaceOwner', 'workspace', $3, $4, $5::timestamptz)",
    )
    .bind(&tenant_id)
    .bind(owner_email)
    .bind(&workspace_id)
    .bind("system")
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Seed three `is_system = TRUE` alert rules inside the same
    // transaction so a tenant row never exists without its default rule
    // set. A failure here rolls back the tenant + workspace + role_grant
    // inserts above.
    agentum_lifecycle::system_rules::seed_system_alert_rules(&tenant_id, &mut tx).await?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // N26 — a tenant with no active approval key can never approve a
    // revision (`POST /revisions/:id/approve` → 422 `approval_key_missing`).
    // Mint the first key here, post-commit and fail-soft; WARN + audit fire
    // inside the helper when it actually mints.
    let _ = crate::routes::admin_approval_keys::ensure_tenant_approval_key(
        &state,
        &tenant_id,
        &op.actor(),
    )
    .await;

    // Post-commit, best-effort tenant-create audit emit. The audit
    // pipeline is a fire-and-forget ClickHouse queue and there is no
    // `emit_in_tx`, so a crash here loses one audit row, not tenant
    // data. `agent_id` is empty (administrative event), so `write_batch`
    // passes the `workspace_id` (the new Default Workspace) through to
    // the ClickHouse scope column. The bootstrap `WorkspaceOwner` grant
    // is FOLDED into this event (recorded in `detail`) rather than
    // double-emitted as a separate `workspace.member.added`.
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "tenant.created".to_string(),
            resource: format!("tenant://{tenant_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            workspace_id: Some(workspace_id.clone()),
            project_id: None,
            detail: serde_json::json!({
                "tenant_name": req.name,
                "tier": req.tier,
                "owner_email": owner_email,
                "default_workspace_id": workspace_id,
                "initial_role_grant": "WorkspaceOwner",
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "name": req.name,
            "tier": req.tier,
            "created_at": now,
            "default_workspace_id": workspace_id,
        })),
    ))
}

/// PATCH /tenants/:id — update tenant name or tier (SuperAdmin only).
pub async fn update_tenant(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<UpdateTenantRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;

    // Disallow modifying the system tenant to prevent bootstrapping issues.
    if tenant_id == agentum_core::SYSTEM_TENANT_ID_STR {
        return Err(ApiError(AgentumError::Config(
            "system tenant cannot be modified".into(),
        )));
    }

    const VALID_TIERS: &[&str] = &["free", "starter", "pro", "enterprise"];
    if let Some(ref tier) = req.tier {
        if !VALID_TIERS.contains(&tier.as_str()) {
            return Err(ApiError(AgentumError::Config(format!(
                "tier must be one of: {}",
                VALID_TIERS.join(", ")
            ))));
        }
    }
    if let Some(ref name) = req.name {
        if name.trim().is_empty() {
            return Err(ApiError(AgentumError::Config(
                "name must not be empty".into(),
            )));
        }
        if name.len() > 200 {
            return Err(ApiError(AgentumError::Config(
                "name must not exceed 200 characters".into(),
            )));
        }
    }

    let now = Utc::now().to_rfc3339();
    // Sentinel-based to avoid SQLx OID cache poison; empty string = no change.
    let result = sqlx::query(
        "UPDATE tenants SET \
         name = CASE WHEN $1 = '' THEN name ELSE $1 END, \
         tier = CASE WHEN $2 = '' THEN tier ELSE $2 END, \
         updated_at = $3::timestamptz \
         WHERE tenant_id = $4",
    )
    .bind(req.name.as_deref().unwrap_or(""))
    .bind(req.tier.as_deref().unwrap_or(""))
    .bind(&now)
    .bind(&tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }

    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "updated": true,
        "updated_at": now,
    })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/tenants", get(list_tenants).post(create_tenant))
        .route("/tenants/:id", get(get_tenant).patch(update_tenant))
}
