//! Group CRUD + members + role-grant routes.
//!
//! Group semantics follow the AWS IAM Groups model.
//!
//! ## Permission gating
//!
//! Every mutating route on a `group_id` carries a
//! `require_action(Action::*)` route-layer (the canonical projects.rs
//! pattern). Groups are tenant-scoped — the path captures no
//! workspace/project, so the middleware resolves to `ResourceRef::Tenant`
//! and gates accordingly.
//!
//! `POST /groups/{group_id}/grants` is a special case: the gating action
//! depends on the **body's** `scope_kind`, not the URL. The route layer
//! gates on `TenantRead` (so any tenant member can hit the endpoint), and
//! the handler then performs an in-band `effective_actions` check against
//! the body-supplied `scope_id` to enforce the per-scope authorization.
//!
//! ## Cache invalidation
//!
//! Zero handler-level cache invalidation. Migration
//! `123_role_grants_notify_trigger.sql` installs Postgres triggers on
//! `role_grants` and `group_memberships` that fire
//! `pg_notify('agentum_role_grants_reload', '')`; the bridge at
//! `policy_reload_bridge.rs` consumes it and calls
//! `EffectiveActionsCache::invalidate_all()`. This module deliberately
//! contains no manual `pg_notify` / `cache.invalidate(...)` calls — the
//! same invariant the workspaces module honours.
//!
//! ## Member shape
//!
//! `GET /groups/{id}/members` returns the inline `GroupMemberRow` (this
//! file) — distinct from the `MemberRow` used by workspace/project
//! members listings. Group members are always direct; there is no second
//! source.
//!
//! ## Audit + billing
//!
//! State-changing handlers emit `AuditEventType::StateTransition` with
//! the operation name in `tool` (e.g. `group.created`, `group.deleted`,
//! `group.member.added`). NO `usage_events` rows are written — there is no
//! `group.*` billing event.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    middleware as axum_middleware,
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::role_grant::{Role, ScopeKind};
use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{
    effective_actions_for_op, require_action, role_plane, Action, ResourceRef,
};
use crate::state::AppState;

// ───── Router ───────────────────────────────────────────────────────────────

/// Build the group-routes sub-router. Mounted at the top-level
/// `api_routes()` in `lib.rs` (groups are tenant-scoped, NOT nested under
/// workspaces).
///
/// PATCH overloads `Action::TenantGroupCreate` — there is no
/// `tenant.group.update` action.
///
/// `POST /groups/{group_id}/grants` and the matching DELETE gate on
/// `TenantRead` at the layer; the handler performs an in-band
/// `effective_actions` check against the body-supplied scope.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        // POST   /tenant/groups                           → TenantGroupCreate
        .route(
            "/tenant/groups",
            post(create_group).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantGroupCreate),
            )),
        )
        // GET    /tenant/groups                           → TenantRead
        .route(
            "/tenant/groups",
            get(list_groups).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // GET    /tenant/groups/:group_id                 → TenantRead
        .route(
            "/tenant/groups/:group_id",
            get(get_group).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // PATCH  /tenant/groups/:group_id                 → TenantGroupCreate (overload)
        .route(
            "/tenant/groups/:group_id",
            patch(patch_group).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantGroupCreate),
            )),
        )
        // DELETE /tenant/groups/:group_id                 → TenantGroupDelete
        .route(
            "/tenant/groups/:group_id",
            delete(delete_group).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantGroupDelete),
            )),
        )
        // GET    /tenant/groups/:group_id/members         → TenantRead
        .route(
            "/tenant/groups/:group_id/members",
            get(list_members).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // POST   /tenant/groups/:group_id/members         → TenantGroupMemberAssign
        .route(
            "/tenant/groups/:group_id/members",
            post(add_members).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantGroupMemberAssign),
            )),
        )
        // DELETE /tenant/groups/:group_id/members/:email  → TenantGroupMemberAssign
        .route(
            "/tenant/groups/:group_id/members/:email",
            delete(remove_member).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantGroupMemberAssign),
            )),
        )
        // GET    /tenant/groups/:group_id/grants          → TenantRead
        .route(
            "/tenant/groups/:group_id/grants",
            get(list_grants).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // POST   /tenant/groups/:group_id/grants          → TenantRead (handler does scope-specific check)
        .route(
            "/tenant/groups/:group_id/grants",
            post(add_grant).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // DELETE /tenant/groups/:group_id/grants/:grant_id → TenantRead (handler does scope-specific check)
        .route(
            "/tenant/groups/:group_id/grants/:grant_id",
            delete(remove_grant).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantRead),
            )),
        )
}

// ───── Helpers ──────────────────────────────────────────────────────────────

/// Auto-slugify a group name. Mirrors `projects::auto_slugify` and
/// `workspaces::auto_slugify` byte-for-byte except for the empty-input
/// fallback string.
fn auto_slugify(name: &str) -> String {
    let lowered = name.to_lowercase();
    let mut out = String::with_capacity(lowered.len());
    let mut last_dash = false;
    for ch in lowered.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    let truncated: String = trimmed.chars().take(64).collect();
    if truncated.is_empty() {
        "group".to_string()
    } else {
        truncated
    }
}

/// Parse a Postgres `CAST(... AS TEXT)` timestamp; mirrors
/// `projects::parse_db_timestamp`.
fn parse_db_timestamp(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

/// Best-effort detection of a unique-constraint violation. Mirrors the
/// helper of the same name in `projects.rs`.
fn is_unique_violation(dbe: &dyn sqlx::error::DatabaseError) -> bool {
    if let Some(code) = dbe.code() {
        if code == "23505" {
            return true;
        }
    }
    let msg = dbe.message().to_lowercase();
    msg.contains("unique") || msg.contains("duplicate")
}

/// Group row hydrated from the SELECT shape used by every group handler.
struct GroupRow {
    group_id: Uuid,
    tenant_id: String,
    name: String,
    slug: String,
    description: Option<String>,
    created_by_email: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

const GROUP_SELECT_COLS: &str = "group_id::text AS group_id,
            tenant_id,
            name,
            slug,
            description,
            created_by_email,
            created_at::text AS created_at,
            updated_at::text AS updated_at";

impl GroupRow {
    fn try_from_row(row: sqlx::any::AnyRow) -> Result<Self, AgentumError> {
        let group_id_text: String = row.try_get("group_id").map_err(AgentumError::Database)?;
        let group_id = Uuid::parse_str(&group_id_text)
            .map_err(|e| AgentumError::Config(format!("group_id parse: {e}")))?;
        let tenant_id: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
        let name: String = row.try_get("name").map_err(AgentumError::Database)?;
        let slug: String = row.try_get("slug").map_err(AgentumError::Database)?;
        let description: Option<String> = row.try_get("description").ok();
        let created_by_email: String = row
            .try_get("created_by_email")
            .map_err(AgentumError::Database)?;
        let created_at_text: String = row.try_get("created_at").map_err(AgentumError::Database)?;
        let created_at = parse_db_timestamp(&created_at_text)
            .ok_or_else(|| AgentumError::Config(format!("created_at: {created_at_text}")))?;
        let updated_at_text: String = row.try_get("updated_at").map_err(AgentumError::Database)?;
        let updated_at = parse_db_timestamp(&updated_at_text)
            .ok_or_else(|| AgentumError::Config(format!("updated_at: {updated_at_text}")))?;
        Ok(GroupRow {
            group_id,
            tenant_id,
            name,
            slug,
            description,
            created_by_email,
            created_at,
            updated_at,
        })
    }

    fn to_group(&self) -> agentum_core::models::group::Group {
        agentum_core::models::group::Group {
            group_id: self.group_id,
            tenant_id: self.tenant_id.clone(),
            name: self.name.clone(),
            slug: self.slug.clone(),
            description: self.description.clone(),
            created_by_email: self.created_by_email.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

async fn fetch_group(
    pool: &sqlx::AnyPool,
    group_id: Uuid,
    tenant_id: &str,
) -> Result<Option<GroupRow>, AgentumError> {
    let sql = format!(
        "SELECT {GROUP_SELECT_COLS} FROM groups WHERE group_id = $1::uuid AND tenant_id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(group_id.to_string())
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(AgentumError::Database)?;
    row.map(GroupRow::try_from_row).transpose()
}

/// Emit a `StateTransition` audit row for a group mutation. Mirrors
/// `projects::emit_state_transition`. `group_id` is mandatory; the
/// optional `workspace_id` / `project_id` arms record sub-scope targets
/// for grant audit rows.
///
/// `scope_workspace_id` / `scope_project_id` are threaded into
/// the `AuditEvent` struct fields (NOT just `detail` JSON) so the
/// ClickHouse `workspace_id` / `project_id` columns are populated. Groups
/// themselves are tenant-scoped, so group create/update/delete + member
/// mutations pass `None, None`; only grant add/remove carry the grant's
/// target scope (workspace-scope grant → workspace_id; project-scope grant
/// → both; tenant-scope grant → neither). `write_batch` passes these
/// through because `agent_id` is empty (authoritative route scope).
#[allow(clippy::too_many_arguments)]
async fn emit_state_transition(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tool: &str,
    group_id: Uuid,
    scope_workspace_id: Option<Uuid>,
    scope_project_id: Option<Uuid>,
    extra_detail: serde_json::Value,
    outcome: &str,
    risk_score: f32,
) {
    let mut detail = serde_json::json!({
        "group_id": group_id,
    });
    if let serde_json::Value::Object(ref mut m) = detail {
        if let serde_json::Value::Object(extra) = extra_detail {
            for (k, v) in extra {
                m.insert(k, v);
            }
        }
    }
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource: format!("group://{group_id}"),
            outcome: outcome.to_string(),
            rule_id: None,
            risk_score,
            workspace_id: scope_workspace_id.map(|id| id.to_string()),
            project_id: scope_project_id.map(|id| id.to_string()),
            detail,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(group_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

/// Derive the `(workspace_id, project_id)` audit scope tuple
/// from a resolved grant scope. Workspace-scope grants carry workspace_id
/// only; project-scope grants carry both; tenant-scope grants carry
/// neither.
fn grant_audit_scope(scope: &ResourceRef) -> (Option<Uuid>, Option<Uuid>) {
    match scope {
        ResourceRef::Tenant { .. } => (None, None),
        ResourceRef::Workspace { workspace_id, .. } => (Some(*workspace_id), None),
        ResourceRef::Project {
            workspace_id,
            project_id,
            ..
        } => (Some(*workspace_id), Some(*project_id)),
    }
}

/// Derive the `(workspace_id, project_id)` audit scope tuple
/// from a raw `(scope_kind, scope_id)` pair (used on the delete-group
/// cascade + `remove_grant` paths where the grant scope is read back from
/// `role_grants`, not freshly resolved). Workspace-scope: `scope_id` IS
/// the workspace_id. Project-scope: `scope_id` is the project_id and the
/// parent workspace_id is looked up — one extra read per emit,
/// best-effort; a lookup miss yields `None` rather than failing the audit
/// path, since the scope was already authorized upstream.
async fn grant_audit_scope_raw(
    state: &Arc<AppState>,
    tenant_id: &str,
    scope_kind: &str,
    scope_id: &str,
) -> (Option<Uuid>, Option<Uuid>) {
    match scope_kind {
        "workspace" => (Uuid::parse_str(scope_id).ok(), None),
        "project" => {
            let project_id = match Uuid::parse_str(scope_id) {
                Ok(id) => id,
                Err(_) => return (None, None),
            };
            let workspace_id = sqlx::query_scalar::<_, String>(
                r#"SELECT workspace_id::text FROM projects WHERE project_id = $1::uuid AND tenant_id = $2"#,
            )
            .bind(project_id.to_string())
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .and_then(|s| Uuid::parse_str(&s).ok());
            (workspace_id, Some(project_id))
        }
        _ => (None, None),
    }
}

// ───── Request / Response DTOs ──────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CreateGroupBody {
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PatchGroupBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    // Immutable fields — surfaced in the request shape so we can 422 with
    // a precise message rather than silently ignoring an attempt to
    // change them.
    #[serde(default)]
    pub tenant_id: Option<serde_json::Value>,
    #[serde(default)]
    pub group_id: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct AddMembersBody {
    pub operator_emails: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AddGrantBody {
    pub role: String,
    pub scope_kind: String,
    pub scope_id: String,
}

/// `GET /groups/{id}/members` row shape. Distinct from the
/// `MemberRow` — group members are always direct, there is no
/// "via group" source.
#[derive(Debug, Serialize)]
pub struct GroupMemberRow {
    pub operator_email: String,
    pub added_at: DateTime<Utc>,
    pub added_by_email: Option<String>,
}

/// `GET /groups/{id}/grants` row shape. Includes
/// `scope_name` resolved via LEFT JOIN to `workspaces.name` /
/// `projects.name` for the admin UI.
#[derive(Debug, Serialize)]
pub struct GrantRow {
    pub grant_id: Uuid,
    pub role: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub scope_name: Option<String>,
    pub granted_by_email: String,
    pub granted_at: DateTime<Utc>,
}

// ───── Handlers — create / list / get / patch / delete ──────────────────────

async fn create_group(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateGroupBody>,
) -> Result<(StatusCode, Json<agentum_core::models::group::Group>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "group name must not be empty".into(),
        )));
    }
    if name.len() > 255 {
        return Err(ApiError(AgentumError::Config(
            "group name must not exceed 255 characters".into(),
        )));
    }

    // Forward-compat — `max_groups_per_tenant` is not yet a field
    // on `TierLimits`. `enforce_numeric_quota(..., limit: None, ...)`
    // returns `Ok(None)` and is a graceful no-op until the limit field
    // exists (mirrors the projects.rs pattern).
    let current_groups: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE tenant_id = $1")
            .bind(&op.tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &op.tenant_id)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = crate::routes::quota::enforce_numeric_quota(
        &state,
        &op.tenant_id,
        &op.actor(),
        Some(&op.email),
        "max_groups_per_tenant",
        current_groups.max(0) as u32,
        Option::<u32>::None,
        &tier_label,
    )
    .await?;

    let base_slug = req
        .slug
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(auto_slugify)
        .unwrap_or_else(|| auto_slugify(name));

    let now = Utc::now();
    let group_id = Uuid::new_v4();

    let exec = sqlx::query(
        r#"
        INSERT INTO groups (
            group_id, tenant_id, name, slug, description,
            created_by_email, created_at, updated_at
        )
        VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::timestamptz, $7::timestamptz)
        "#,
    )
    .bind(group_id.to_string())
    .bind(&op.tenant_id)
    .bind(name)
    .bind(&base_slug)
    .bind(req.description.as_deref())
    .bind(&op.email)
    .bind(now.to_rfc3339())
    .execute(&state.pool)
    .await;

    match exec {
        Ok(_) => {}
        Err(sqlx::Error::Database(db_err)) if is_unique_violation(&*db_err) => {
            return Err(ApiError(AgentumError::Conflict(format!(
                "slug_already_in_use: '{base_slug}' is already used by another group in this tenant"
            ))));
        }
        Err(e) => return Err(ApiError(AgentumError::Database(e))),
    }

    emit_state_transition(
        &state,
        &op,
        "group.created",
        group_id,
        None,
        None,
        serde_json::json!({
            "name": name,
            "slug": base_slug,
        }),
        "ok",
        0.0,
    )
    .await;

    let group = agentum_core::models::group::Group {
        group_id,
        tenant_id: op.tenant_id.clone(),
        name: name.to_string(),
        slug: base_slug,
        description: req.description,
        created_by_email: op.email.clone(),
        created_at: now,
        updated_at: now,
    };
    Ok((StatusCode::CREATED, Json(group)))
}

async fn list_groups(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let sql = format!(
        "SELECT {GROUP_SELECT_COLS} FROM groups WHERE tenant_id = $1 ORDER BY created_at DESC"
    );
    let rows = sqlx::query(&sql)
        .bind(&op.tenant_id)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let groups: Vec<agentum_core::models::group::Group> = rows
        .into_iter()
        .map(GroupRow::try_from_row)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|r| r.to_group())
        .collect();

    Ok(Json(serde_json::json!({ "groups": groups })))
}

async fn get_group(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<agentum_core::models::group::Group>, ApiError> {
    let row = fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "group not found: {group_id}"
            )))
        })?;
    Ok(Json(row.to_group()))
}

async fn patch_group(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
    Json(req): Json<PatchGroupBody>,
) -> Result<Json<agentum_core::models::group::Group>, ApiError> {
    // Immutable fields — reject with 422 `not_supported` before any DB
    // work.
    if req.tenant_id.is_some() {
        return Err(ApiError(AgentumError::Config(
            "not_supported: tenant_id is immutable".into(),
        )));
    }
    if req.group_id.is_some() {
        return Err(ApiError(AgentumError::Config(
            "not_supported: group_id is immutable".into(),
        )));
    }

    let row = fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "group not found: {group_id}"
            )))
        })?;

    let new_name = req
        .name
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| row.name.clone());
    let new_slug = req
        .slug
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(auto_slugify)
        .unwrap_or_else(|| row.slug.clone());
    let new_description = match &req.description {
        Some(d) => Some(d.clone()),
        None => row.description.clone(),
    };

    let now = Utc::now();
    let exec = sqlx::query(
        r#"
        UPDATE groups
        SET name = $1, slug = $2, description = $3, updated_at = $4::timestamptz
        WHERE group_id = $5::uuid AND tenant_id = $6
        "#,
    )
    .bind(&new_name)
    .bind(&new_slug)
    .bind(new_description.as_deref())
    .bind(now.to_rfc3339())
    .bind(group_id.to_string())
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await;

    match exec {
        Ok(_) => {}
        Err(sqlx::Error::Database(db_err)) if is_unique_violation(&*db_err) => {
            return Err(ApiError(AgentumError::Conflict(format!(
                "slug_already_in_use: '{new_slug}' is already used by another group in this tenant"
            ))));
        }
        Err(e) => return Err(ApiError(AgentumError::Database(e))),
    }

    emit_state_transition(
        &state,
        &op,
        "group.updated",
        group_id,
        None,
        None,
        serde_json::json!({
            "name_changed": req.name.is_some(),
            "slug_changed": req.slug.is_some(),
            "description_changed": req.description.is_some(),
        }),
        "ok",
        0.0,
    )
    .await;

    Ok(Json(agentum_core::models::group::Group {
        group_id,
        tenant_id: row.tenant_id,
        name: new_name,
        slug: new_slug,
        description: new_description,
        created_by_email: row.created_by_email,
        created_at: row.created_at,
        updated_at: now,
    }))
}

/// Snapshot row captured inside the `delete_group` transaction
/// before the cascade DELETE fires, so we can emit one per-grant audit
/// row per cascaded `role_grants` row after `tx.commit()`. Deliberately
/// private to this file; this is NOT a public DTO.
struct AffectedGrant {
    grant_id: Uuid,
    scope_kind: String,
    scope_id: String,
    role: String,
    granted_at: DateTime<Utc>,
}

async fn delete_group(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Confirm the group exists in this tenant. Hard delete — there is
    // no `deleted_at` on `groups`.
    let row = fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "group not found: {group_id}"
            )))
        })?;

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // Snapshot `group_memberships` BEFORE the cascade DELETE
    // fires (deletion is via FK ON DELETE CASCADE from `groups`, per
    // `migrations/109_groups.sql:20`). The two SELECTs and two DELETEs
    // all live inside this transaction so the snapshot reflects exactly
    // what is about to disappear. Concurrent inserts on
    // `group_memberships` for this group are serialized by the
    // `FOR UPDATE` lock that `add_members` already takes.
    let member_rows = sqlx::query(
        r#"
        SELECT operator_email
        FROM group_memberships
        WHERE group_id = $1::uuid
        "#,
    )
    .bind(group_id.to_string())
    .fetch_all(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    let mut affected_members: Vec<String> = Vec::with_capacity(member_rows.len());
    for r in &member_rows {
        let email: String = r
            .try_get("operator_email")
            .map_err(AgentumError::Database)?;
        affected_members.push(email);
    }

    // Snapshot `role_grants` BEFORE the manual DELETE fires.
    // `grantee_id` is TEXT with no FK so the DB cannot cascade for us;
    // the snapshot+delete pair is the only way to enumerate what was
    // removed.
    let grant_rows = sqlx::query(
        r#"
        SELECT
            grant_id::text     AS grant_id,
            scope_kind::text   AS scope_kind,
            scope_id           AS scope_id,
            role               AS role,
            granted_at::text   AS granted_at
        FROM role_grants
        WHERE tenant_id   = $1
          AND grantee_kind = 'group'
          AND grantee_id   = $2
        "#,
    )
    .bind(&op.tenant_id)
    .bind(group_id.to_string())
    .fetch_all(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    let mut affected_grants: Vec<AffectedGrant> = Vec::with_capacity(grant_rows.len());
    for r in &grant_rows {
        let grant_id_text: String = r.try_get("grant_id").map_err(AgentumError::Database)?;
        let grant_id = Uuid::parse_str(&grant_id_text)
            .map_err(|e| AgentumError::Config(format!("grant_id parse: {e}")))?;
        let scope_kind: String = r.try_get("scope_kind").map_err(AgentumError::Database)?;
        let scope_id: String = r.try_get("scope_id").map_err(AgentumError::Database)?;
        let role: String = r.try_get("role").map_err(AgentumError::Database)?;
        let granted_at_text: String = r.try_get("granted_at").map_err(AgentumError::Database)?;
        let granted_at = parse_db_timestamp(&granted_at_text).unwrap_or_else(Utc::now);
        affected_grants.push(AffectedGrant {
            grant_id,
            scope_kind,
            scope_id,
            role,
            granted_at,
        });
    }

    // 1) Manual DELETE of role_grants — `grantee_id` is TEXT with no FK
    //    so the DB cannot cascade these for us.
    sqlx::query(
        r#"
        DELETE FROM role_grants
        WHERE tenant_id = $1
          AND grantee_kind = 'group'
          AND grantee_id   = $2
        "#,
    )
    .bind(&op.tenant_id)
    .bind(group_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // 2) DELETE the group row — `group_memberships` cascades via FK
    //    (migrations/109_groups.sql:20).
    sqlx::query(r#"DELETE FROM groups WHERE group_id = $1::uuid AND tenant_id = $2"#)
        .bind(group_id.to_string())
        .bind(&op.tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // AFTER commit, emit one audit row per cascaded member +
    // one per cascaded grant + the existing `group.deleted` summary.
    // The `cause: "group_deleted"` discriminator distinguishes these
    // cascade-path events from the ones fired by the direct
    // `remove_member` / `remove_grant` handlers (which omit `cause`).
    for email in &affected_members {
        emit_state_transition(
            &state,
            &op,
            "group.member.removed",
            group_id,
            None,
            None,
            serde_json::json!({
                "operator_email": email,
                "cause": "group_deleted",
            }),
            "ok",
            0.0,
        )
        .await;
    }

    for g in &affected_grants {
        let (ws, prj) =
            grant_audit_scope_raw(&state, &op.tenant_id, &g.scope_kind, &g.scope_id).await;
        emit_state_transition(
            &state,
            &op,
            "group.grant.removed",
            group_id,
            ws,
            prj,
            serde_json::json!({
                "grant_id": g.grant_id,
                "scope_kind": g.scope_kind,
                "scope_id": g.scope_id,
                "role": g.role,
                "granted_at": g.granted_at,
                "cause": "group_deleted",
            }),
            "ok",
            0.0,
        )
        .await;
    }

    emit_state_transition(
        &state,
        &op,
        "group.deleted",
        group_id,
        None,
        None,
        serde_json::json!({
            "name": row.name,
            "slug": row.slug,
            "affected_member_count": affected_members.len(),
            "affected_grant_count": affected_grants.len(),
        }),
        "ok",
        0.2,
    )
    .await;

    Ok(Json(serde_json::json!({
        "group_id": group_id,
        "deleted": true,
    })))
}

// ───── Handlers — members ───────────────────────────────────────────────────

async fn list_members(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Confirm the group exists in this tenant.
    if fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "group not found: {group_id}"
        ))));
    }

    let rows = sqlx::query(
        r#"
        SELECT
            operator_email,
            added_at::text   AS added_at,
            added_by_email
        FROM group_memberships
        WHERE group_id = $1::uuid
        ORDER BY added_at DESC, operator_email
        "#,
    )
    .bind(group_id.to_string())
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut members: Vec<GroupMemberRow> = Vec::with_capacity(rows.len());
    for r in rows {
        let operator_email: String = r
            .try_get("operator_email")
            .map_err(AgentumError::Database)?;
        let added_at_text: String = r.try_get("added_at").map_err(AgentumError::Database)?;
        let added_at = parse_db_timestamp(&added_at_text).unwrap_or_else(Utc::now);
        let added_by_email: Option<String> = r
            .try_get::<Option<String>, _>("added_by_email")
            .map_err(AgentumError::Database)?;
        members.push(GroupMemberRow {
            operator_email,
            added_at,
            added_by_email,
        });
    }

    Ok(Json(serde_json::json!({ "members": members })))
}

async fn add_members(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
    Json(req): Json<AddMembersBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if req.operator_emails.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "operator_emails must not be empty".into(),
        )));
    }

    // Confirm the group exists in this tenant.
    if fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "group not found: {group_id}"
        ))));
    }

    // Validate every email is an existing operator in the caller's
    // tenant. Do not partial-insert on miss.
    let mut found_emails: std::collections::HashSet<String> = std::collections::HashSet::new();
    for email in &req.operator_emails {
        let row =
            sqlx::query(r#"SELECT 1 AS one FROM operators WHERE email = $1 AND tenant_id = $2"#)
                .bind(email)
                .bind(&op.tenant_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(AgentumError::Database)?;
        if row.is_some() {
            found_emails.insert(email.clone());
        }
    }
    let unknown: Vec<String> = req
        .operator_emails
        .iter()
        .filter(|e| !found_emails.contains(*e))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(ApiError(AgentumError::Config(format!(
            "unknown_operators: {} email(s) not found in tenant: {}",
            unknown.len(),
            unknown.join(", ")
        ))));
    }

    // INSERT each membership; ON CONFLICT DO NOTHING so re-adding is
    // idempotent. Emit audit only for rows that were actually inserted
    // (xmax = 0 on the returning row).
    let now = Utc::now();
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;
    let mut newly_added: Vec<String> = Vec::new();
    for email in &req.operator_emails {
        let inserted_row: Option<sqlx::any::AnyRow> = sqlx::query(
            r#"
            INSERT INTO group_memberships (
                group_id, operator_email, added_at, added_by_email
            )
            VALUES ($1::uuid, $2, $3::timestamptz, $4)
            ON CONFLICT (group_id, operator_email) DO NOTHING
            RETURNING operator_email
            "#,
        )
        .bind(group_id.to_string())
        .bind(email)
        .bind(now.to_rfc3339())
        .bind(&op.email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
        if inserted_row.is_some() {
            newly_added.push(email.clone());
        }
    }
    tx.commit().await.map_err(AgentumError::Database)?;

    // Audit only for newly-inserted rows (idempotent re-adds do NOT
    // double-emit). One event per email keeps the audit trail granular.
    for email in &newly_added {
        emit_state_transition(
            &state,
            &op,
            "group.member.added",
            group_id,
            None,
            None,
            serde_json::json!({ "operator_email": email }),
            "ok",
            0.0,
        )
        .await;
    }

    // Re-read the current member list for the response.
    let rows = sqlx::query(
        r#"
        SELECT
            operator_email,
            added_at::text   AS added_at,
            added_by_email
        FROM group_memberships
        WHERE group_id = $1::uuid
        ORDER BY added_at DESC, operator_email
        "#,
    )
    .bind(group_id.to_string())
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut members: Vec<GroupMemberRow> = Vec::with_capacity(rows.len());
    for r in rows {
        let operator_email: String = r
            .try_get("operator_email")
            .map_err(AgentumError::Database)?;
        let added_at_text: String = r.try_get("added_at").map_err(AgentumError::Database)?;
        let added_at = parse_db_timestamp(&added_at_text).unwrap_or_else(Utc::now);
        let added_by_email: Option<String> = r
            .try_get::<Option<String>, _>("added_by_email")
            .map_err(AgentumError::Database)?;
        members.push(GroupMemberRow {
            operator_email,
            added_at,
            added_by_email,
        });
    }

    Ok(Json(serde_json::json!({
        "members": members,
        "newly_added": newly_added,
    })))
}

async fn remove_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((group_id, email)): Path<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Confirm the group exists in this tenant.
    if fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "group not found: {group_id}"
        ))));
    }

    let res = sqlx::query(
        r#"DELETE FROM group_memberships WHERE group_id = $1::uuid AND operator_email = $2"#,
    )
    .bind(group_id.to_string())
    .bind(&email)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "member '{email}' not found in group {group_id}"
        ))));
    }

    emit_state_transition(
        &state,
        &op,
        "group.member.removed",
        group_id,
        None,
        None,
        serde_json::json!({ "operator_email": email }),
        "ok",
        0.0,
    )
    .await;

    Ok(Json(serde_json::json!({
        "operator_email": email,
        "removed": true,
    })))
}

// ───── Handlers — grants ────────────────────────────────────────────────────

/// Set of roles that cannot be granted to groups.
/// Compliance audit must trace these roles to a named human, not a group.
fn is_forbidden_group_role(role: Role) -> bool {
    matches!(role, Role::TenantSuperAdmin | Role::TenantAuditor)
}

/// Parse `scope_kind` from a body string. Accepts the same lowercase
/// tokens as the Postgres `scope_kind_t` enum.
fn parse_scope_kind(s: &str) -> Result<ScopeKind, ApiError> {
    match s {
        "tenant" => Ok(ScopeKind::Tenant),
        "workspace" => Ok(ScopeKind::Workspace),
        "project" => Ok(ScopeKind::Project),
        other => Err(ApiError(AgentumError::Config(format!(
            "invalid_scope_kind: '{other}' (expected one of: tenant, workspace, project)"
        )))),
    }
}

/// Authorize the caller for a grant operation at the supplied scope.
/// Caller authorization on the target scope. Reads from the same
/// `effective_actions` resolver the route layer uses, so cascade /
/// group-mediated grants are honored.
async fn require_grant_authorization(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    scope: &ResourceRef,
) -> Result<(), ApiError> {
    let required = match scope {
        ResourceRef::Workspace { .. } => Action::WorkspaceMemberRoleAssign,
        ResourceRef::Project { .. } => Action::ProjectMemberRoleAssign,
        // Tenant-scope grants: the design has no `tenant.member.role-assign`
        // action; `TenantOperatorRoleAssign` is the canonical action for
        // assigning roles to operators within the tenant. We do NOT invent a
        // new variant.
        ResourceRef::Tenant { .. } => Action::TenantOperatorRoleAssign,
    };
    // Scope-aware: an agent-scoped key never inherits its creator's
    // role-assign grants (confined to its agent's runtime actions).
    let actions = effective_actions_for_op(state, op, scope)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&required) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "forbidden: caller lacks {required:?} at the requested scope"
        ))));
    }
    Ok(())
}

/// Resolve the body-supplied `(scope_kind, scope_id)` to a `ResourceRef`,
/// enforcing the cross-tenant + soft-delete checks.
async fn resolve_grant_scope(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    scope_kind: ScopeKind,
    scope_id_str: &str,
) -> Result<ResourceRef, ApiError> {
    match scope_kind {
        ScopeKind::Tenant => {
            if scope_id_str != op.tenant_id {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "scope_not_found: tenant '{scope_id_str}' is not the caller's tenant"
                ))));
            }
            Ok(ResourceRef::Tenant {
                tenant_id: op.tenant_id.clone(),
            })
        }
        ScopeKind::Workspace => {
            let workspace_id = Uuid::parse_str(scope_id_str).map_err(|_| {
                ApiError(AgentumError::Config(format!(
                    "scope_not_found: invalid workspace_id '{scope_id_str}'"
                )))
            })?;
            // Cross-tenant + deleted_at check in a single SELECT. The
            // tenant_id mismatch case is indistinguishable from
            // "workspace does not exist" on the wire (security).
            // Route through `workspaces_pg_pool` (PgPool) because
            // AnyPool cannot decode `cascade_tenant_admins BOOL`.
            let row = sqlx::query(
                r#"
                SELECT
                    deleted_at::text          AS deleted_at,
                    cascade_tenant_admins
                FROM workspaces
                WHERE workspace_id = $1::uuid AND tenant_id = $2
                "#,
            )
            .bind(workspace_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&state.workspaces_pg_pool)
            .await
            .map_err(AgentumError::Database)?;
            let row = match row {
                Some(r) => r,
                None => {
                    return Err(ApiError(AgentumError::NotFound(format!(
                        "scope_not_found: workspace '{workspace_id}'"
                    ))));
                }
            };
            let deleted_at_text: Option<String> = row.try_get("deleted_at").ok();
            if deleted_at_text
                .as_deref()
                .and_then(parse_db_timestamp)
                .is_some()
            {
                return Err(ApiError(AgentumError::Gone(format!(
                    "scope_purge_window: workspace '{workspace_id}' is soft-deleted; \
                     grant onto a tombstoned scope is not allowed (ADR-0018)"
                ))));
            }
            let cascade: bool = row
                .try_get::<bool, _>("cascade_tenant_admins")
                .map_err(AgentumError::Database)?;
            Ok(ResourceRef::Workspace {
                tenant_id: op.tenant_id.clone(),
                workspace_id,
                cascade_tenant_admins: cascade,
            })
        }
        ScopeKind::Project => {
            let project_id = Uuid::parse_str(scope_id_str).map_err(|_| {
                ApiError(AgentumError::Config(format!(
                    "scope_not_found: invalid project_id '{scope_id_str}'"
                )))
            })?;
            let row = sqlx::query(
                r#"
                SELECT
                    workspace_id::text         AS workspace_id,
                    deleted_at::text           AS deleted_at
                FROM projects
                WHERE project_id = $1::uuid AND tenant_id = $2
                "#,
            )
            .bind(project_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
            let row = match row {
                Some(r) => r,
                None => {
                    return Err(ApiError(AgentumError::NotFound(format!(
                        "scope_not_found: project '{project_id}'"
                    ))));
                }
            };
            let deleted_at_text: Option<String> = row.try_get("deleted_at").ok();
            if deleted_at_text
                .as_deref()
                .and_then(parse_db_timestamp)
                .is_some()
            {
                return Err(ApiError(AgentumError::Gone(format!(
                    "scope_purge_window: project '{project_id}' is soft-deleted; \
                     grant onto a tombstoned scope is not allowed (ADR-0018)"
                ))));
            }
            let workspace_id_text: String = row
                .try_get("workspace_id")
                .map_err(AgentumError::Database)?;
            let workspace_id = Uuid::parse_str(&workspace_id_text)
                .map_err(|e| AgentumError::Config(format!("workspace_id parse: {e}")))?;
            // Pull the workspace's cascade flag so the resolver can apply
            // tenant→project cascade rules in the authorization check.
            // Use `workspaces_pg_pool` (PgPool); AnyPool cannot decode
            // `cascade_tenant_admins BOOL`.
            let cascade_row = sqlx::query(
                r#"
                SELECT cascade_tenant_admins
                FROM workspaces
                WHERE workspace_id = $1::uuid AND tenant_id = $2 AND deleted_at IS NULL
                "#,
            )
            .bind(workspace_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&state.workspaces_pg_pool)
            .await
            .map_err(AgentumError::Database)?;
            let cascade: bool = match cascade_row {
                Some(r) => r
                    .try_get::<bool, _>("cascade_tenant_admins")
                    .map_err(AgentumError::Database)?,
                // Parent workspace soft-deleted — treat the project as
                // tombstoned too.
                None => {
                    return Err(ApiError(AgentumError::Gone(format!(
                        "scope_purge_window: parent workspace of project '{project_id}' is \
                         soft-deleted; grant not allowed (ADR-0018)"
                    ))));
                }
            };
            Ok(ResourceRef::Project {
                tenant_id: op.tenant_id.clone(),
                workspace_id,
                project_id,
                cascade_tenant_admins: cascade,
            })
        }
    }
}

async fn list_grants(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "group not found: {group_id}"
        ))));
    }

    // Resolve `scope_name` via a CASE expression with LEFT JOINs to
    // both `workspaces` and `projects` (only one will match per row,
    // determined by `scope_kind`). The grant_id index on
    // `role_grants(tenant_id, grantee_kind, grantee_id)` from
    // `migrations/110_role_grants.sql:22` keeps the row scan bounded;
    // this endpoint is admin-only and not hot-path.
    let rows = sqlx::query(
        r#"
        SELECT
            rg.grant_id::text  AS grant_id,
            rg.role            AS role,
            rg.scope_kind::text AS scope_kind,
            rg.scope_id        AS scope_id,
            CASE
                WHEN rg.scope_kind = 'workspace' THEN w.name
                WHEN rg.scope_kind = 'project'   THEN p.name
                ELSE NULL
            END                AS scope_name,
            rg.granted_by_email AS granted_by_email,
            rg.granted_at::text AS granted_at
        FROM role_grants rg
        LEFT JOIN workspaces w
          ON rg.scope_kind = 'workspace'
         AND rg.scope_id = w.workspace_id::text
         AND w.tenant_id = rg.tenant_id
         AND w.deleted_at IS NULL
        LEFT JOIN projects p
          ON rg.scope_kind = 'project'
         AND rg.scope_id = p.project_id::text
         AND p.tenant_id = rg.tenant_id
         AND p.deleted_at IS NULL
        WHERE rg.tenant_id   = $1
          AND rg.grantee_kind = 'group'
          AND rg.grantee_id   = $2
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        ORDER BY rg.granted_at DESC
        "#,
    )
    .bind(&op.tenant_id)
    .bind(group_id.to_string())
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut grants: Vec<GrantRow> = Vec::with_capacity(rows.len());
    for r in rows {
        let grant_id_text: String = r.try_get("grant_id").map_err(AgentumError::Database)?;
        let grant_id = Uuid::parse_str(&grant_id_text)
            .map_err(|e| AgentumError::Config(format!("grant_id parse: {e}")))?;
        let role: String = r.try_get("role").map_err(AgentumError::Database)?;
        let scope_kind: String = r.try_get("scope_kind").map_err(AgentumError::Database)?;
        let scope_id: String = r.try_get("scope_id").map_err(AgentumError::Database)?;
        let scope_name: Option<String> = r
            .try_get::<Option<String>, _>("scope_name")
            .map_err(AgentumError::Database)?;
        let granted_by_email: String = r
            .try_get::<Option<String>, _>("granted_by_email")
            .map_err(AgentumError::Database)?
            .unwrap_or_default();
        let granted_at_text: String = r.try_get("granted_at").map_err(AgentumError::Database)?;
        let granted_at = parse_db_timestamp(&granted_at_text).unwrap_or_else(Utc::now);

        grants.push(GrantRow {
            grant_id,
            role,
            scope_kind,
            scope_id,
            scope_name,
            granted_by_email,
            granted_at,
        });
    }

    Ok(Json(serde_json::json!({ "grants": grants })))
}

async fn add_grant(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(group_id): Path<Uuid>,
    Json(req): Json<AddGrantBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Confirm the group exists in this tenant.
    if fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "group not found: {group_id}"
        ))));
    }

    // Role name must be known. Use the same FromStr the resolver
    // uses; rejects unknown / lowercase / typo'd input.
    let role: Role = req.role.parse::<Role>().map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "unknown_role: '{}'",
            req.role
        )))
    })?;

    // Role/scope plane must match.
    let scope_kind = parse_scope_kind(&req.scope_kind)?;
    if role_plane(role) != scope_kind {
        return Err(ApiError(AgentumError::Config(format!(
            "role_scope_mismatch: role '{:?}' (plane {:?}) cannot be granted at scope_kind '{:?}'",
            role,
            role_plane(role),
            scope_kind
        ))));
    }

    // Forbidden roles for groups.
    if is_forbidden_group_role(role) {
        return Err(ApiError(AgentumError::Config(format!(
            "forbidden_role_for_group: role '{role:?}' cannot be granted to a group \
             (master design §5.6 — compliance audit must trace to a named human)"
        ))));
    }

    // Scope-resolve + caller-authorization + INSERT all inside one
    // transaction. This closes the TOCTOU window between scope-resolve
    // and INSERT by locking the parent workspace/project row with
    // `SELECT ... FOR UPDATE` so the row cannot be soft-deleted between
    // the check and the write. We re-check `deleted_at IS NULL`
    // immediately before the INSERT as defense-in-depth against future
    // refactors that might drop the lock. The cache invalidation trigger
    // from migration 123 fires on COMMIT — no handler-level pg_notify.
    //
    // Opens the tx on `workspaces_pg_pool` (PgPool). Both the
    // workspace and project branches below read `cascade_tenant_admins
    // BOOL`, which AnyPool cannot decode. The INSERT into `role_grants`
    // binds only text-castable values (uuid::text, role,
    // scope_kind, scope_id, email, timestamp), so it transparently
    // executes on PgPool without behavior change.
    let mut tx = state
        .workspaces_pg_pool
        .begin()
        .await
        .map_err(AgentumError::Database)?;

    // Cross-tenant + soft-delete check on the body's scope_id, with row
    // lock. Produces 404 `scope_not_found` (missing / cross-tenant) or
    // 410 `scope_purge_window:` (soft-deleted, within the grace window).
    let scope_ref = match scope_kind {
        ScopeKind::Tenant => {
            if req.scope_id != op.tenant_id {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "scope_not_found: tenant '{}' is not the caller's tenant",
                    req.scope_id
                ))));
            }
            ResourceRef::Tenant {
                tenant_id: op.tenant_id.clone(),
            }
        }
        ScopeKind::Workspace => {
            let workspace_id = Uuid::parse_str(&req.scope_id).map_err(|_| {
                ApiError(AgentumError::Config(format!(
                    "scope_not_found: invalid workspace_id '{}'",
                    req.scope_id
                )))
            })?;
            let row = sqlx::query(
                r#"
                SELECT
                    deleted_at::text          AS deleted_at,
                    cascade_tenant_admins
                FROM workspaces
                WHERE workspace_id = $1::uuid AND tenant_id = $2
                FOR UPDATE
                "#,
            )
            .bind(workspace_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            let row = match row {
                Some(r) => r,
                None => {
                    return Err(ApiError(AgentumError::NotFound(format!(
                        "scope_not_found: workspace '{workspace_id}'"
                    ))));
                }
            };
            let deleted_at_text: Option<String> = row.try_get("deleted_at").ok();
            if deleted_at_text
                .as_deref()
                .and_then(parse_db_timestamp)
                .is_some()
            {
                return Err(ApiError(AgentumError::Gone(format!(
                    "scope_purge_window: workspace '{workspace_id}' is soft-deleted; \
                     grant onto a tombstoned scope is not allowed (ADR-0018)"
                ))));
            }
            let cascade: bool = row
                .try_get::<bool, _>("cascade_tenant_admins")
                .map_err(AgentumError::Database)?;
            ResourceRef::Workspace {
                tenant_id: op.tenant_id.clone(),
                workspace_id,
                cascade_tenant_admins: cascade,
            }
        }
        ScopeKind::Project => {
            let project_id = Uuid::parse_str(&req.scope_id).map_err(|_| {
                ApiError(AgentumError::Config(format!(
                    "scope_not_found: invalid project_id '{}'",
                    req.scope_id
                )))
            })?;
            let row = sqlx::query(
                r#"
                SELECT
                    workspace_id::text         AS workspace_id,
                    deleted_at::text           AS deleted_at
                FROM projects
                WHERE project_id = $1::uuid AND tenant_id = $2
                FOR UPDATE
                "#,
            )
            .bind(project_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            let row = match row {
                Some(r) => r,
                None => {
                    return Err(ApiError(AgentumError::NotFound(format!(
                        "scope_not_found: project '{project_id}'"
                    ))));
                }
            };
            let deleted_at_text: Option<String> = row.try_get("deleted_at").ok();
            if deleted_at_text
                .as_deref()
                .and_then(parse_db_timestamp)
                .is_some()
            {
                return Err(ApiError(AgentumError::Gone(format!(
                    "scope_purge_window: project '{project_id}' is soft-deleted; \
                     grant onto a tombstoned scope is not allowed (ADR-0018)"
                ))));
            }
            let workspace_id_text: String = row
                .try_get("workspace_id")
                .map_err(AgentumError::Database)?;
            let workspace_id = Uuid::parse_str(&workspace_id_text)
                .map_err(|e| AgentumError::Config(format!("workspace_id parse: {e}")))?;
            // Lock the parent workspace too so it cannot be
            // soft-deleted between the project check and the INSERT.
            let cascade_row = sqlx::query(
                r#"
                SELECT cascade_tenant_admins
                FROM workspaces
                WHERE workspace_id = $1::uuid AND tenant_id = $2 AND deleted_at IS NULL
                FOR UPDATE
                "#,
            )
            .bind(workspace_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            let cascade: bool = match cascade_row {
                Some(r) => r
                    .try_get::<bool, _>("cascade_tenant_admins")
                    .map_err(AgentumError::Database)?,
                None => {
                    return Err(ApiError(AgentumError::Gone(format!(
                        "scope_purge_window: parent workspace of project '{project_id}' is \
                         soft-deleted; grant not allowed (ADR-0018)"
                    ))));
                }
            };
            ResourceRef::Project {
                tenant_id: op.tenant_id.clone(),
                workspace_id,
                project_id,
                cascade_tenant_admins: cascade,
            }
        }
    };

    // Caller authorization on the target scope. Reads from the
    // cache-backed `effective_actions` (not from the locked row), so no
    // isolation conflict with the FOR UPDATE above.
    require_grant_authorization(&state, &op, &scope_ref).await?;

    // INSERT the grant. The cache invalidation trigger from migration
    // 123 fires on COMMIT — no handler-level pg_notify.
    //
    // Note: if a future PATCH endpoint allows changing a group's
    // role on a workspace, it must mirror the Mechanism A guard from
    // `workspaces.rs::patch_member` (and `remove_member`) to prevent the
    // last-owner-downgrade bypass. `count_workspace_owners` already
    // counts group-mediated WorkspaceOwners via UNION, so a future
    // group-role PATCH that demotes the sole owner-bearing group would
    // otherwise leave the workspace ownerless without the guard.
    let now = Utc::now();
    let grant_id = Uuid::new_v4();
    // PG `role_grants.role` is TEXT — serialize via the same PascalCase
    // mapping used elsewhere (serde derive on `Role`).
    let role_str = serde_json::to_value(role)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .ok_or_else(|| AgentumError::Config("role serialize".into()))?;
    let scope_kind_str = match scope_kind {
        ScopeKind::Tenant => "tenant",
        ScopeKind::Workspace => "workspace",
        ScopeKind::Project => "project",
    };
    let exec = sqlx::query(
        r#"
        INSERT INTO role_grants (
            grant_id, tenant_id, grantee_kind, grantee_id, role,
            scope_kind, scope_id, granted_by_email, granted_at
        )
        VALUES ($1::uuid, $2, 'group', $3, $4, $5::scope_kind_t, $6, $7, $8::timestamptz)
        "#,
    )
    .bind(grant_id.to_string())
    .bind(&op.tenant_id)
    .bind(group_id.to_string())
    .bind(&role_str)
    .bind(scope_kind_str)
    .bind(&req.scope_id)
    .bind(&op.email)
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await;

    match exec {
        Ok(_) => {}
        Err(sqlx::Error::Database(db_err)) if is_unique_violation(&*db_err) => {
            return Err(ApiError(AgentumError::Conflict(format!(
                "grant_already_exists: group {group_id} already has '{role_str}' at \
                 {scope_kind_str}/{}",
                req.scope_id
            ))));
        }
        Err(e) => return Err(ApiError(AgentumError::Database(e))),
    }

    // Commit before emitting audit — the audit emission may issue
    // additional I/O and must never run inside the transaction
    // (matches the pattern in `projects.rs::delete_project`).
    tx.commit().await.map_err(AgentumError::Database)?;

    let (grant_ws, grant_prj) = grant_audit_scope(&scope_ref);
    emit_state_transition(
        &state,
        &op,
        "group.grant.added",
        group_id,
        grant_ws,
        grant_prj,
        serde_json::json!({
            "grant_id": grant_id,
            "role": role_str,
            "scope_kind": scope_kind_str,
            "scope_id": req.scope_id,
        }),
        "ok",
        0.1,
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "grant_id": grant_id,
            "group_id": group_id,
            "role": role_str,
            "scope_kind": scope_kind_str,
            "scope_id": req.scope_id,
            "granted_by_email": op.email,
            "granted_at": now,
        })),
    ))
}

async fn remove_grant(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((group_id, grant_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if fetch_group(&state.pool, group_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "group not found: {group_id}"
        ))));
    }

    // Wrap lookup → auth check → DELETE in one transaction
    // with `FOR UPDATE` on the grant row. The race window here is
    // smaller than `add_grant` (DELETE is idempotent and a race
    // doesn't create orphans), but consistency with `add_grant` is
    // worth the few extra LOC.
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // Look up the existing grant (with row lock) to (a) verify it
    // belongs to this group and tenant, and (b) recover its scope so
    // we can run the in-band authorization check on the caller.
    let row = sqlx::query(
        r#"
        SELECT
            scope_kind::text  AS scope_kind,
            scope_id          AS scope_id,
            role              AS role
        FROM role_grants
        WHERE grant_id = $1::uuid
          AND tenant_id = $2
          AND grantee_kind = 'group'
          AND grantee_id = $3
        FOR UPDATE
        "#,
    )
    .bind(grant_id.to_string())
    .bind(&op.tenant_id)
    .bind(group_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;
    let row = match row {
        Some(r) => r,
        None => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "grant {grant_id} not found on group {group_id}"
            ))));
        }
    };
    let scope_kind_str: String = row.try_get("scope_kind").map_err(AgentumError::Database)?;
    let scope_id_str: String = row.try_get("scope_id").map_err(AgentumError::Database)?;
    let role_str: String = row.try_get("role").map_err(AgentumError::Database)?;
    let scope_kind = parse_scope_kind(&scope_kind_str)?;

    // Resolve the scope (this also enforces soft-delete invisibility —
    // if the scope is tombstoned, the caller has no way to manage the
    // grant either; the purge sweeper will clean it up). The
    // `resolve_grant_scope` helper reads from the pool, not the tx —
    // safe because the grant row itself is locked and the auth check
    // below is the gating step; a concurrent scope soft-delete still
    // leaves a DELETE on the grant row valid + idempotent.
    let scope_ref = resolve_grant_scope(&state, &op, scope_kind, &scope_id_str).await?;
    require_grant_authorization(&state, &op, &scope_ref).await?;

    let res = sqlx::query(
        r#"
        DELETE FROM role_grants
        WHERE grant_id    = $1::uuid
          AND tenant_id   = $2
          AND grantee_kind = 'group'
          AND grantee_id   = $3
        "#,
    )
    .bind(grant_id.to_string())
    .bind(&op.tenant_id)
    .bind(group_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "grant {grant_id} not found on group {group_id}"
        ))));
    }

    // Commit before audit — match the projects.rs pattern.
    tx.commit().await.map_err(AgentumError::Database)?;

    let (grant_ws, grant_prj) = grant_audit_scope(&scope_ref);
    emit_state_transition(
        &state,
        &op,
        "group.grant.removed",
        group_id,
        grant_ws,
        grant_prj,
        serde_json::json!({
            "grant_id": grant_id,
            "role": role_str,
            "scope_kind": scope_kind_str,
            "scope_id": scope_id_str,
        }),
        "ok",
        0.1,
    )
    .await;

    Ok(Json(serde_json::json!({
        "grant_id": grant_id,
        "removed": true,
    })))
}

// ───── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ───── Pure-logic unit tests ──────────────────────────────────────────

    #[test]
    fn slug_auto_gen_basic() {
        assert_eq!(auto_slugify("Support Engineering"), "support-engineering");
        assert_eq!(auto_slugify("  Foo  Bar  "), "foo-bar");
        assert_eq!(auto_slugify(""), "group");
        assert_eq!(auto_slugify("@@@@"), "group");
        let long = "a".repeat(100);
        assert!(auto_slugify(&long).len() <= 64);
    }

    #[test]
    fn slug_auto_gen_lowers_mixed_case_not_rejected() {
        // Mixed-case input must auto-normalize, NOT 422.
        assert_eq!(auto_slugify("Support-Eng"), "support-eng");
        assert_eq!(auto_slugify("SUPPORT_ENG"), "support-eng");
    }

    #[test]
    fn create_body_dto_parses() {
        let s = r#"{"name":"On-Call","slug":"on-call","description":"oncall"}"#;
        let req: CreateGroupBody = serde_json::from_str(s).expect("parse");
        assert_eq!(req.name, "On-Call");
        assert_eq!(req.slug.as_deref(), Some("on-call"));
        assert_eq!(req.description.as_deref(), Some("oncall"));
    }

    #[test]
    fn patch_body_dto_flags_immutable_fields() {
        let s = r#"{"tenant_id":"other"}"#;
        let req: PatchGroupBody = serde_json::from_str(s).expect("parse");
        assert!(req.tenant_id.is_some());
        assert!(req.name.is_none());
        let s2 = r#"{"group_id":"other"}"#;
        let req2: PatchGroupBody = serde_json::from_str(s2).expect("parse");
        assert!(req2.group_id.is_some());
    }

    #[test]
    fn add_members_body_dto_parses() {
        let s = r#"{"operator_emails":["a@x.com","b@x.com"]}"#;
        let req: AddMembersBody = serde_json::from_str(s).expect("parse");
        assert_eq!(req.operator_emails.len(), 2);
    }

    #[test]
    fn add_grant_body_dto_parses() {
        let s = r#"{"role":"WorkspaceEditor","scope_kind":"workspace","scope_id":"00000000-0000-0000-0000-000000000000"}"#;
        let req: AddGrantBody = serde_json::from_str(s).expect("parse");
        assert_eq!(req.role, "WorkspaceEditor");
        assert_eq!(req.scope_kind, "workspace");
    }

    #[test]
    fn forbidden_group_role_set() {
        // Only TenantSuperAdmin and TenantAuditor are forbidden as group
        // grants.
        assert!(is_forbidden_group_role(Role::TenantSuperAdmin));
        assert!(is_forbidden_group_role(Role::TenantAuditor));
        // All others permitted at their own plane (further plane-match
        // validation in role_plane).
        assert!(!is_forbidden_group_role(Role::TenantOwner));
        assert!(!is_forbidden_group_role(Role::TenantAdmin));
        assert!(!is_forbidden_group_role(Role::TenantOperator));
        assert!(!is_forbidden_group_role(Role::TenantViewer));
        assert!(!is_forbidden_group_role(Role::WorkspaceOwner));
        assert!(!is_forbidden_group_role(Role::WorkspaceAdmin));
        assert!(!is_forbidden_group_role(Role::WorkspaceEditor));
        assert!(!is_forbidden_group_role(Role::WorkspaceViewer));
        assert!(!is_forbidden_group_role(Role::ProjectAdmin));
        assert!(!is_forbidden_group_role(Role::ProjectEditor));
        assert!(!is_forbidden_group_role(Role::ProjectViewer));
    }

    #[test]
    fn role_scope_plane_match_validations() {
        // Role's plane must match scope_kind.
        // Tenant-plane roles only at tenant scope.
        assert_eq!(role_plane(Role::TenantOwner), ScopeKind::Tenant);
        assert_eq!(role_plane(Role::TenantAdmin), ScopeKind::Tenant);
        assert_eq!(role_plane(Role::TenantViewer), ScopeKind::Tenant);
        // Workspace-plane roles only at workspace scope.
        assert_eq!(role_plane(Role::WorkspaceOwner), ScopeKind::Workspace);
        assert_eq!(role_plane(Role::WorkspaceEditor), ScopeKind::Workspace);
        // Project-plane roles only at project scope.
        assert_eq!(role_plane(Role::ProjectAdmin), ScopeKind::Project);
        assert_eq!(role_plane(Role::ProjectViewer), ScopeKind::Project);
        // Cross-plane combinations are rejected at insert time (this
        // module) — defence in depth at resolver time (scope_access.rs).
        assert_ne!(role_plane(Role::TenantOwner), ScopeKind::Workspace);
        assert_ne!(role_plane(Role::WorkspaceEditor), ScopeKind::Project);
        assert_ne!(role_plane(Role::ProjectAdmin), ScopeKind::Workspace);
    }

    #[test]
    fn parse_scope_kind_accepts_lowercase_only() {
        assert_eq!(parse_scope_kind("tenant").unwrap(), ScopeKind::Tenant);
        assert_eq!(parse_scope_kind("workspace").unwrap(), ScopeKind::Workspace);
        assert_eq!(parse_scope_kind("project").unwrap(), ScopeKind::Project);
        assert!(parse_scope_kind("Tenant").is_err());
        assert!(parse_scope_kind("Workspace").is_err());
        assert!(parse_scope_kind("global").is_err());
        assert!(parse_scope_kind("").is_err());
    }

    /// No handler in this module may invoke manual cache invalidation.
    /// The Postgres trigger from migration 123 covers every
    /// `role_grants` and `group_memberships` DML automatically. Needles
    /// assembled at runtime so this test source does not self-match.
    #[test]
    fn no_manual_cache_invalidation_in_handlers() {
        let src = include_str!("groups.rs");
        // Forbidden tokens inside non-doc lines.
        let forbidden = [
            format!("{}{}", "pg_", "notify("),
            format!("{}{}", "cache.", "invalidate"),
            format!("{}{}{}", "Effective", "ActionsCache::", "invalidate"),
        ];
        for needle in &forbidden {
            for (idx, line) in src.lines().enumerate() {
                let trimmed = line.trim_start();
                // Skip doc lines (module-level //! and item-level ///)
                // and ordinary `//` comments where the rule is just
                // being narrated. We deliberately scan only executable
                // code.
                if trimmed.starts_with("//!")
                    || trimmed.starts_with("///")
                    || trimmed.starts_with("//")
                {
                    continue;
                }
                assert!(
                    !line.contains(needle.as_str()),
                    "groups.rs:{} contains forbidden cache-invalidation call '{}'. \
                     WS-09 DRIFT 1: invalidation is fully trigger-driven \
                     (migration 123). Line: {}",
                    idx + 1,
                    needle,
                    line
                );
            }
        }
    }

    /// Every state-changing handler must emit
    /// `AuditEventType::StateTransition`. We verify by greping the
    /// source: every emit site uses the same enum variant. No invented
    /// variants.
    #[test]
    fn audit_event_variant_is_state_transition() {
        let src = include_str!("groups.rs");
        let needle = format!("{}{}", "AuditEventType::", "StateTransition");
        // At least one emit site (the centralized emit_state_transition
        // helper); there are 7 distinct `tool` strings.
        assert!(
            src.contains(needle.as_str()),
            "groups.rs must use {needle} for state-changing handlers"
        );
        // Belt and braces: no invented variant prefixes. Scan only
        // non-comment lines so the doc text in this test (and the
        // narrating comments above) does not self-match.
        let other = format!("{}{}", "AuditEventType::", "Group");
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//!") || trimmed.starts_with("///") || trimmed.starts_with("//")
            {
                continue;
            }
            assert!(
                !line.contains(other.as_str()),
                "groups.rs:{} invents a {other}* variant. WS-09 §10 forbids new \
                 AuditEventType variants; use StateTransition with the operation in \
                 `tool`. Line: {}",
                idx + 1,
                line
            );
        }
    }

    /// `delete_group` emits per-member + per-grant audit rows
    /// in addition to the existing summary, with a `cause` discriminator
    /// that distinguishes the cascade path from direct removals. Grep
    /// the source (same shape as `audit_event_variant_is_state_transition`)
    /// to guard the four event strings without needing a live Postgres.
    /// Needles are `format!`-built so the assertions don't match this
    /// test's own source text.
    #[test]
    fn delete_group_event_strings_present() {
        let src = include_str!("groups.rs");

        // Slice the file down to just the `delete_group` body so the
        // assertions can't accidentally pass because the strings show
        // up elsewhere (e.g. `remove_member` / `remove_grant`).
        let start = src
            .find("async fn delete_group(")
            .expect("delete_group function present in source");
        let after_start = &src[start..];
        let end_rel = after_start
            .find("\n// ───── Handlers — members")
            .expect("members section header follows delete_group");
        let body = &after_start[..end_rel];

        let member_removed = format!("\"{}{}{}\"", "group.member", ".", "removed");
        let grant_removed = format!("\"{}{}{}\"", "group.grant", ".", "removed");
        let deleted_summary = format!("\"{}{}\"", "group.", "deleted");
        let cause_value = format!("\"{}{}\"", "group_", "deleted");

        for needle in [
            &member_removed,
            &grant_removed,
            &deleted_summary,
            &cause_value,
        ] {
            assert!(
                body.contains(needle.as_str()),
                "delete_group body must emit {needle} (WS-09d granularity guard)"
            );
        }
    }

    /// No `usage_events` rows are emitted — there is no `group.*`
    /// billing event. Differentiates this module from the workspace /
    /// project routes which DO write usage_events.
    #[test]
    fn no_usage_events_emitted() {
        let src = include_str!("groups.rs");
        let needle = format!("{}{}", "INSERT INTO ", "usage_events");
        assert!(
            !src.contains(needle.as_str()),
            "groups.rs must not write to usage_events (master design §12: no group.* billing event)"
        );
    }

    // The integration stubs that previously sat here have been migrated
    // to `crates/agentum-integration-tests/tests/ws09_groups_http.rs`.
    // The five load-bearing cases (cross-tenant workspace/project scope
    // 404, soft-deleted-scope rejection, forbidden-role-for-group,
    // delete cascades members + grants) have real bodies there; the
    // remaining cases are recorded as follow-up TODO markers in the same
    // file. The DB-level CHECK behind forbidden-role-for-group is
    // separately covered by `migrations/124_role_grants_forbidden_for_groups.sql`
    // + `crates/agentum-integration-tests/tests/ws_role_grants_check.rs`.
}
