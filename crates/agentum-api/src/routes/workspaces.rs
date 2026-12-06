//! Workspace CRUD + member-management routes.
//!
//! ## Permission gating
//!
//! Every mutating route is wrapped with [`require_action(Action::*)`]
//! via `.route_layer(...)` — Axum semantic: route-matched layers only run
//! when a route matches (so 404s stay 404, not 403). `GET /workspaces`
//! has no `require_action` layer because it is per-row scoped inside the
//! handler; instead it carries a thin `require_authenticated` extractor
//! that 401s when the `OperatorIdentity` extension is missing.
//!
//! ## Cache invalidation
//!
//! There are **no manual `pg_notify` calls** in this module. The DB
//! triggers (`migrations/123_role_grants_notify_trigger.sql:39-50`)
//! fire `pg_notify('agentum_role_grants_reload', '')` on every
//! `INSERT/UPDATE/DELETE` of `role_grants`, `group_memberships`, and on
//! `UPDATE OF cascade_tenant_admins ON workspaces`. The
//! `policy_reload_bridge` consumes the notify and invalidates the
//! resolver cache for every replica.
//!
//! ## Agent cascade on workspace soft-delete
//!
//! Workspace soft-delete cascades to `projects.deleted_at`; it does NOT
//! touch `agents.status`. Agent visibility under a soft-deleted workspace
//! is filtered at query time via `projects.deleted_at IS NULL`.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    middleware as axum_middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::access::{AccessRow, AccessSource, WorkspaceAccessResponse};
use agentum_core::models::role_grant::{Role, ScopeKind};
use agentum_core::models::workspace::{CreateWorkspaceRequest, UpdateWorkspaceRequest, Workspace};
use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{effective_actions_for_op, Action, ResourceRef};
use crate::state::AppState;

// ───── Constants ─────────────────────────────────────────────────────────────

/// Sentinel value stored in `role_grants.granted_by_email` to mark a
/// row as issued by the break-glass flow. This single marker keys (a) the
/// partial UNIQUE index in `migrations/130_break_glass_marker.sql` that
/// gates the re-extension ON CONFLICT clause, (b) the list-active query
/// in `routes/tenant_break_glass.rs`, (c) the re-extension detection in
/// this module's `break_glass` handler, and (d) the grant sweeper.
/// Keeping it as a single `pub(crate)` constant avoids four-site
/// magic-literal drift.
pub(crate) const BREAK_GLASS_MARKER: &str = "system_break_glass";

// ───── Router ────────────────────────────────────────────────────────────────

/// Build the workspace-routes sub-router.
///
/// Each `route_layer(...)` carries an `Action` gate and is bound to
/// `state` at build time via `from_fn_with_state`. The outer
/// `api_routes()` calls this with the shared `Arc<AppState>`.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        // POST /workspaces  →  TenantWorkspaceCreate
        .route(
            "/workspaces",
            post(create_workspace).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::TenantWorkspaceCreate),
                enforce_action_layer,
            )),
        )
        // GET /workspaces  →  require_authenticated; per-row scope inside handler
        .route(
            "/workspaces",
            get(list_workspaces).route_layer(axum_middleware::from_fn(require_authenticated)),
        )
        // GET    /workspaces/:ws_id   →  WorkspaceRead
        // PATCH  /workspaces/:ws_id   →  WorkspaceSettingsWrite (+ field-level policy check)
        // DELETE /workspaces/:ws_id   →  TenantWorkspaceDelete
        .route(
            "/workspaces/:workspace_id",
            get(get_workspace).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceRead),
                enforce_action_layer,
            )),
        )
        .route(
            "/workspaces/:workspace_id",
            patch(patch_workspace).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceSettingsWrite),
                enforce_action_layer,
            )),
        )
        .route(
            "/workspaces/:workspace_id",
            delete(delete_workspace).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::TenantWorkspaceDelete),
                enforce_action_layer,
            )),
        )
        // POST /workspaces/:ws_id/restore  →  TenantWorkspaceRestore
        .route(
            "/workspaces/:workspace_id/restore",
            post(restore_workspace).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::TenantWorkspaceRestore),
                enforce_action_layer,
            )),
        )
        // POST /workspaces/:ws_id/break-glass  →  TenantWorkspaceBreakGlass
        .route(
            "/workspaces/:workspace_id/break-glass",
            post(break_glass).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::TenantWorkspaceBreakGlass),
                enforce_action_layer,
            )),
        )
        // GET  /workspaces/:ws_id/members          →  WorkspaceRead
        // POST /workspaces/:ws_id/members          →  WorkspaceMemberInvite
        .route(
            "/workspaces/:workspace_id/members",
            get(list_members).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceRead),
                enforce_action_layer,
            )),
        )
        .route(
            "/workspaces/:workspace_id/members",
            post(invite_member).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceMemberInvite),
                enforce_action_layer,
            )),
        )
        // GET /workspaces/:ws_id/access  →  WorkspaceAccessRead
        .route(
            "/workspaces/:workspace_id/access",
            get(get_workspace_access).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceAccessRead),
                enforce_action_layer,
            )),
        )
        // PATCH  /workspaces/:ws_id/members/:email  →  WorkspaceMemberRoleAssign
        // DELETE /workspaces/:ws_id/members/:email  →  WorkspaceMemberRemove
        .route(
            "/workspaces/:workspace_id/members/:email",
            patch(patch_member).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceMemberRoleAssign),
                enforce_action_layer,
            )),
        )
        .route(
            "/workspaces/:workspace_id/members/:email",
            delete(remove_member).route_layer(axum_middleware::from_fn_with_state(
                (state.clone(), Action::WorkspaceMemberRemove),
                enforce_action_layer,
            )),
        )
        // Nest the project sub-router under the workspace path so
        // `/workspaces/:workspace_id/projects/...` lives next to the
        // workspace routes. The project router carries its own
        // `require_action(Action::Project*)` layers per route.
        .merge(crate::routes::projects::router(state))
}

// ───── Layer adapters ────────────────────────────────────────────────────────
//
// `enforce_action_layer` is the per-route `route_layer` middleware. The
// `State<(Arc<AppState>, Action)>` carries the gate (the bound `Action`)
// as well as access to the DB pool + resolver cache. We rely on the
// outer `api_key_middleware` having already populated `OperatorIdentity`
// into the request extensions before this layer runs.

use axum::body::Body;
use axum::http::Request;
use axum::middleware::Next;

async fn enforce_action_layer(
    State((state, action)): State<(Arc<AppState>, Action)>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let op = match req.extensions().get::<OperatorIdentity>() {
        Some(o) => o.clone(),
        None => return unauthorized_no_identity(),
    };

    // Pull workspace_id from the URL path. Routes that don't capture a
    // workspace (POST /workspaces) only call this layer for the
    // `TenantWorkspaceCreate` gate, where workspace_id is legitimately
    // absent → tenant-scope resolution.
    let workspace_id = extract_workspace_id_from_uri(req.uri().path());

    let resource = match workspace_id {
        Some(ws_id) => {
            match lookup_workspace_cascade(&state.workspaces_pg_pool, ws_id, &op.tenant_id).await {
                Ok(Some(cascade)) => ResourceRef::Workspace {
                    tenant_id: op.tenant_id.clone(),
                    workspace_id: ws_id,
                    cascade_tenant_admins: cascade,
                },
                Ok(None) => return workspace_not_found(),
                Err(e) => {
                    tracing::error!(error = ?e, "workspace cascade lookup failed");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "internal"})),
                    )
                        .into_response();
                }
            }
        }
        None => ResourceRef::Tenant {
            tenant_id: op.tenant_id.clone(),
        },
    };

    // Scope-aware: an agent-scoped key is confined to its agent's runtime
    // actions on its own project, so it holds no workspace/tenant action here
    // (it never acts with its creator's workspace grants).
    let actions = match effective_actions_for_op(&state, &op, &resource).await {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = ?e, "effective_actions resolver failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal"})),
            )
                .into_response();
        }
    };

    if !actions.contains(&action) {
        return permission_denied(action);
    }

    next.run(req).await
}

/// Thin authenticated-only middleware. 401s when `OperatorIdentity` is
/// absent from the request extensions; otherwise hands off to the next
/// layer with no permission check (the handler will do per-row scoping).
async fn require_authenticated(req: Request<Body>, next: Next) -> Response {
    if req.extensions().get::<OperatorIdentity>().is_none() {
        return unauthorized_no_identity();
    }
    next.run(req).await
}

fn unauthorized_no_identity() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "missing operator identity",
            "code": "missing_operator"
        })),
    )
        .into_response()
}

fn workspace_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "workspace not found",
            "code": "workspace_not_found"
        })),
    )
        .into_response()
}

fn permission_denied(action: Action) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "permission denied",
            "code": "permission_denied",
            "action": format!("{:?}", action),
        })),
    )
        .into_response()
}

/// Extract a `{workspace_id}` UUID from a URI path like
/// `/workspaces/<uuid>/members/...`. Returns `None` when the path does
/// not match. This is intentionally string-based — running axum's `Path`
/// extractor inside a `from_fn` layer is awkward because the path-pattern
/// is unknown at this layer, and the resolver only needs the workspace
/// UUID for cascade-flag lookup.
fn extract_workspace_id_from_uri(path: &str) -> Option<Uuid> {
    let mut segments = path.split('/').filter(|s| !s.is_empty());
    // First segment may be `api` (versioned mount) or `workspaces`.
    let first = segments.next()?;
    let segments_after_workspaces: Vec<&str> = if first == "workspaces" {
        segments.collect()
    } else if first == "api" {
        // /api/v1/workspaces/...
        let _ = segments.next()?; // v1
        let head = segments.next()?;
        if head != "workspaces" {
            return None;
        }
        segments.collect()
    } else {
        return None;
    };

    let candidate = segments_after_workspaces.first()?;
    Uuid::parse_str(candidate).ok()
}

// ───── Workspace lookup helpers ──────────────────────────────────────────────

async fn lookup_workspace_cascade(
    // Uses `&PgPool`. AnyPool cannot decode the
    // `cascade_tenant_admins BOOL` column at runtime. The `$1::uuid` cast
    // and `.bind(workspace_id.to_string())` are harmless
    // redundancy on PgPool.
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<Option<bool>, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT cascade_tenant_admins
        FROM workspaces
        WHERE workspace_id = $1::uuid
          AND tenant_id    = $2
        -- Intentionally NO `deleted_at IS NULL` filter: soft-deleted workspaces
        -- must remain resolvable through the route layer so RESTORE can
        -- authorize against the cascade flag of the tombstoned row. Handlers
        -- downstream (GET / restore / delete) decide what the soft-deleted
        -- state means for their response.
        "#,
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    match row {
        Some(r) => Ok(Some(
            r.try_get::<bool, _>("cascade_tenant_admins")
                .map_err(AgentumError::Database)?,
        )),
        None => Ok(None),
    }
}

/// Fetch a workspace row, ignoring soft-delete. Returns `None` for cross-tenant
/// or missing rows. Used by `restore` (which must read deleted rows) and
/// `delete` (idempotency check).
///
/// Uses `&PgPool` because `WorkspaceRow::try_from_row`
/// decodes `cascade_tenant_admins BOOL` which AnyPool cannot handle.
async fn fetch_workspace_any(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<Option<WorkspaceRow>, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT
            workspace_id::text       AS workspace_id,
            tenant_id,
            name,
            slug,
            description,
            cascade_tenant_admins,
            template_id,
            created_by_email,
            created_at::text         AS created_at,
            updated_at::text         AS updated_at,
            deleted_at::text         AS deleted_at,
            delete_purge_after::text AS delete_purge_after
        FROM workspaces
        WHERE workspace_id = $1::uuid
          AND tenant_id    = $2
        "#,
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    row.map(WorkspaceRow::try_from_row).transpose()
}

struct WorkspaceRow {
    workspace_id: Uuid,
    tenant_id: String,
    name: String,
    slug: String,
    description: Option<String>,
    cascade_tenant_admins: bool,
    template_id: Option<String>,
    created_by_email: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    deleted_at: Option<DateTime<Utc>>,
    delete_purge_after: Option<DateTime<Utc>>,
}

impl WorkspaceRow {
    // `PgRow` (not `AnyRow`) because `fetch_workspace_any`
    // uses `PgPool` to decode `cascade_tenant_admins BOOL`.
    fn try_from_row(row: sqlx::postgres::PgRow) -> Result<Self, AgentumError> {
        let workspace_id_text: String = row
            .try_get("workspace_id")
            .map_err(AgentumError::Database)?;
        let workspace_id = Uuid::parse_str(&workspace_id_text)
            .map_err(|e| AgentumError::Config(format!("workspace_id parse: {e}")))?;
        let tenant_id: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
        let name: String = row.try_get("name").map_err(AgentumError::Database)?;
        let slug: String = row.try_get("slug").map_err(AgentumError::Database)?;
        let description: Option<String> = row.try_get("description").ok();
        let cascade_tenant_admins: bool = row
            .try_get("cascade_tenant_admins")
            .map_err(AgentumError::Database)?;
        let template_id: Option<String> = row.try_get("template_id").ok();
        let created_by_email: String = row
            .try_get("created_by_email")
            .map_err(AgentumError::Database)?;

        let created_at_text: String = row.try_get("created_at").map_err(AgentumError::Database)?;
        let created_at = parse_db_timestamp(&created_at_text)
            .ok_or_else(|| AgentumError::Config(format!("created_at: {created_at_text}")))?;
        let updated_at_text: String = row.try_get("updated_at").map_err(AgentumError::Database)?;
        let updated_at = parse_db_timestamp(&updated_at_text)
            .ok_or_else(|| AgentumError::Config(format!("updated_at: {updated_at_text}")))?;
        let deleted_at_text: Option<String> = row.try_get("deleted_at").ok();
        let deleted_at = deleted_at_text.as_deref().and_then(parse_db_timestamp);
        let purge_text: Option<String> = row.try_get("delete_purge_after").ok();
        let delete_purge_after = purge_text.as_deref().and_then(parse_db_timestamp);

        Ok(WorkspaceRow {
            workspace_id,
            tenant_id,
            name,
            slug,
            description,
            cascade_tenant_admins,
            template_id,
            created_by_email,
            created_at,
            updated_at,
            deleted_at,
            delete_purge_after,
        })
    }

    fn to_workspace(&self) -> Workspace {
        Workspace {
            workspace_id: self.workspace_id,
            tenant_id: self.tenant_id.clone(),
            name: self.name.clone(),
            slug: self.slug.clone(),
            description: self.description.clone(),
            cascade_tenant_admins: self.cascade_tenant_admins,
            template_id: self.template_id.clone(),
            created_by_email: self.created_by_email.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
            delete_purge_after: self.delete_purge_after,
        }
    }
}

/// Postgres `CAST(... AS TEXT)` of a `TIMESTAMPTZ` renders as
/// `YYYY-MM-DD HH:MM:SS[.ffffff]±HH[:MM]`, which `DateTime::parse_from_rfc3339`
/// rejects. SQLite stores RFC 3339 directly. Try RFC 3339 first, then
/// PG's `CAST AS TEXT` format. Mirrors `parse_db_timestamp` in
/// `middleware/auth.rs:172`.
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

// ───── Slug auto-generation ──────────────────────────────────────────────────

/// Build a URL-safe slug from a workspace name.
///
/// Rules:
/// - lowercase
/// - non-alphanumeric → `-`
/// - collapse consecutive `-`
/// - trim leading/trailing `-`
/// - truncate to 64 chars
/// - if result is empty, fall back to `workspace`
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
        "workspace".to_string()
    } else {
        truncated
    }
}

/// Append a short random suffix to a base slug on collision retry.
fn slug_with_suffix(base: &str) -> String {
    let suffix: u32 = rand::random::<u32>() & 0xFFFF;
    let candidate = format!("{base}-{suffix:04x}");
    candidate.chars().take(64).collect()
}

// ───── Status enum (computed server-side) ────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceStatus {
    Healthy,
    Orphaned,
    SoftDeleted,
}

fn derive_status(deleted_at: Option<DateTime<Utc>>, direct_owner_count: u64) -> WorkspaceStatus {
    if deleted_at.is_some() {
        WorkspaceStatus::SoftDeleted
    } else if direct_owner_count == 0 {
        WorkspaceStatus::Orphaned
    } else {
        WorkspaceStatus::Healthy
    }
}

// ───── Owner counting helper ─────────────────────────────────────────────────

/// Count distinct operator emails that hold a `WorkspaceOwner` grant on
/// `workspace_id`, either directly or via group membership. Does NOT
/// count cascaded tenant Owners (tenant suspension is the orphan
/// trigger). Sharable with the workspace-scoped owner-recovery path.
async fn count_workspace_owners(
    pool: &sqlx::AnyPool,
    workspace_id: Uuid,
) -> Result<u64, AgentumError> {
    // Two arms unioned:
    //   1) direct operator grants of WorkspaceOwner at scope (workspace, $1)
    //   2) operators in groups where the group itself holds WorkspaceOwner
    //      at scope (workspace, $1)
    // DISTINCT over the union catches operators counted twice.
    let sql = r#"
        SELECT COUNT(*) AS owner_count FROM (
            SELECT rg.grantee_id AS operator_email
            FROM role_grants rg
            WHERE rg.role = 'WorkspaceOwner'
              AND rg.scope_kind = 'workspace'
              AND rg.scope_id   = $1
              AND rg.grantee_kind = 'operator'
              AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
            UNION
            SELECT gm.operator_email
            FROM role_grants rg
            JOIN group_memberships gm
              ON gm.group_id::text = rg.grantee_id
            JOIN groups g
              ON g.group_id = gm.group_id AND g.tenant_id = rg.tenant_id
            WHERE rg.role = 'WorkspaceOwner'
              AND rg.scope_kind = 'workspace'
              AND rg.scope_id   = $1
              AND rg.grantee_kind = 'group'
              AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        ) AS owners
    "#;

    let row = sqlx::query(sql)
        .bind(workspace_id.to_string())
        .fetch_one(pool)
        .await
        .map_err(AgentumError::Database)?;
    let n: i64 = row
        .try_get::<i64, _>("owner_count")
        .map_err(AgentumError::Database)?;
    Ok(n.max(0) as u64)
}

/// Direct (operator-only, non-group, non-expired) WorkspaceOwner count at
/// `workspace_id`. Used to compute the `status` enum so a workspace whose
/// only owners are group-mediated still reads as `healthy` (orphan = "zero
/// direct WorkspaceOwner grants").
async fn count_direct_workspace_owners(
    pool: &sqlx::AnyPool,
    workspace_id: Uuid,
) -> Result<u64, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT COUNT(*) AS direct_count
        FROM role_grants
        WHERE role = 'WorkspaceOwner'
          AND scope_kind = 'workspace'
          AND scope_id   = $1
          AND grantee_kind = 'operator'
          AND (expires_at IS NULL OR expires_at > NOW())
        "#,
    )
    .bind(workspace_id.to_string())
    .fetch_one(pool)
    .await
    .map_err(AgentumError::Database)?;
    let n: i64 = row
        .try_get::<i64, _>("direct_count")
        .map_err(AgentumError::Database)?;
    Ok(n.max(0) as u64)
}

// ───── Request DTOs ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct InviteMemberRequest {
    operator_email: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct PatchMemberRequest {
    role: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct ListWorkspacesQuery {
    /// `member` (default) or `all`.
    include: Option<String>,
    /// `false` (default) or `only`.
    deleted: Option<String>,
    /// Case-insensitive substring filter on workspace name or slug.
    /// Absent or blank = no filter.
    q: Option<String>,
    /// Page size. **Absent = return every visible row** — the workspace
    /// switcher and grant-role dialog rely on the full list. When present,
    /// clamped to 1..=100.
    limit: Option<u32>,
    /// Rows to skip after the per-row RBAC filter. Default 0.
    offset: Option<u32>,
}

// ───── Response DTOs ─────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct WorkspaceMemberWire {
    operator_email: String,
    role: String,
    granted_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct WorkspaceMemberPayload {
    #[serde(flatten)]
    workspace: Workspace,
    members: Vec<WorkspaceMemberWire>,
}

/// `?include=all` admin payload: 9-field set. **Excludes** `description`,
/// `tenant_id`, `template_id`, `my_role`, `updated_at`, raw
/// `deleted_at`/`delete_purge_after`.
#[derive(Debug, Serialize)]
struct WorkspaceAdminWire {
    workspace_id: Uuid,
    name: String,
    slug: String,
    created_by_email: String,
    created_at: DateTime<Utc>,
    project_count: u64,
    member_count: u64,
    cascade_tenant_admins: bool,
    status: WorkspaceStatus,
}

#[derive(Debug, Serialize)]
struct WorkspaceMemberWirePerRow {
    #[serde(flatten)]
    workspace: Workspace,
    project_count: u64,
    member_count: u64,
    status: WorkspaceStatus,
    my_role: Option<String>,
}

// ───── Handlers — create / read / list ───────────────────────────────────────

async fn create_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateWorkspaceRequest>,
) -> Result<Response, ApiError> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "workspace name must not be empty".into(),
        )));
    }

    let cascade = req.cascade_tenant_admins.unwrap_or(false);
    let template_id = req.template_id.clone();

    let user_provided_slug = req
        .slug
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(auto_slugify);
    let slug_was_explicit = user_provided_slug.is_some();
    let base_slug = user_provided_slug.unwrap_or_else(|| auto_slugify(name));

    // Tier quota gate.
    //
    // Workspaces are tenant-scoped; the count filters
    // `WHERE tenant_id = $1 AND deleted_at IS NULL` so soft-deleted
    // workspaces free a quota slot (mirrors `create_project`'s soft-delete
    // semantics at projects.rs). The race window between count and INSERT
    // is the same as `register_agent_internal` (no advisory lock, no
    // SERIALIZABLE wrap); tightening can follow if monetization requires it.
    //
    // Use `state.pool` (AnyPool) so the count and the INSERT share a pool;
    // `state.workspaces_pg_pool` is the typed PgPool used by resolver
    // paths, not the right pool here.
    let limits = crate::routes::tenant_settings::effective_limits(&state, &op.tenant_id).await?;
    let current_workspaces: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workspaces WHERE tenant_id = $1 AND deleted_at IS NULL",
    )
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
        "max_workspaces",
        current_workspaces.max(0) as u32,
        limits.max_workspaces,
        &tier_label,
    )
    .await?;

    // For auto-derived slugs we allow ONE suffix retry on collision (concurrent
    // creates from the same name). For explicit user-provided slugs we 409
    // immediately — silently mangling a user's chosen slug is worse than the
    // error. SAVEPOINTs are required because PG aborts the transaction on
    // unique violation; without them the retry hits 25P02.
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;
    let workspace_id = Uuid::new_v4();
    let now = Utc::now();

    let mut effective_slug = base_slug.clone();
    let mut attempt: u8 = 0;
    let inserted = loop {
        sqlx::query("SAVEPOINT slug_attempt")
            .execute(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
        let res = sqlx::query(
            r#"
            INSERT INTO workspaces (
                workspace_id, tenant_id, name, slug, description,
                cascade_tenant_admins, template_id, created_by_email,
                created_at, updated_at
            )
            VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $9::timestamptz)
            "#,
        )
        .bind(workspace_id.to_string())
        .bind(&op.tenant_id)
        .bind(name)
        .bind(&effective_slug)
        .bind(req.description.clone())
        .bind(cascade)
        .bind(template_id.clone())
        .bind(&op.email)
        .bind(now.to_rfc3339())
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                sqlx::query("RELEASE SAVEPOINT slug_attempt")
                    .execute(&mut *tx)
                    .await
                    .map_err(AgentumError::Database)?;
                break true;
            }
            Err(sqlx::Error::Database(dbe)) if is_unique_violation(&*dbe) => {
                sqlx::query("ROLLBACK TO SAVEPOINT slug_attempt")
                    .execute(&mut *tx)
                    .await
                    .map_err(AgentumError::Database)?;
                if slug_was_explicit || attempt >= 1 {
                    return Err(ApiError(AgentumError::Conflict(format!(
                        "slug '{}' already in use",
                        effective_slug
                    ))));
                }
                effective_slug = slug_with_suffix(&base_slug);
                attempt += 1;
                continue;
            }
            Err(e) => return Err(ApiError(AgentumError::Database(e))),
        }
    };
    debug_assert!(inserted);

    // Auto-grant WorkspaceOwner to the creator. The trigger from
    // migrations/123_role_grants_notify_trigger.sql fires `agentum_role_grants_reload`
    // on this INSERT — no manual pg_notify here.
    sqlx::query(
        r#"
        INSERT INTO role_grants (
            grant_id, tenant_id, grantee_kind, grantee_id, role,
            scope_kind, scope_id, granted_by_email, granted_at
        )
        VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', 'workspace', $4, $3, $5::timestamptz)
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&op.tenant_id)
    .bind(&op.email)
    .bind(workspace_id.to_string())
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Usage event written via `state.usage_emitter.emit(...)`.
    // The row is written AFTER `tx.commit()` instead of inside the
    // transaction; the emit path tolerates gaps. If a Postgres outage
    // drops between commit and emit, the workspace is created but the
    // usage row is missing — a billing-side gap, not a correctness failure.
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            None,
            "workspace.created",
            1,
            serde_json::json!({
                "created_by_email": op.email,
                "template_id": template_id,
            }),
        )
        .await?;

    // Audit event (outside the tx — emit is best-effort and shouldn't gate the commit).
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.created".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            // Authoritative route scope (this is a workspace-scope
            // administrative event). `write_batch` passes these through
            // because `agent_id` is empty.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({
                "slug": effective_slug,
                "cascade_tenant_admins": cascade,
                "template_id": template_id,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    let workspace = Workspace {
        workspace_id,
        tenant_id: op.tenant_id.clone(),
        name: name.to_string(),
        slug: effective_slug,
        description: req.description,
        cascade_tenant_admins: cascade,
        template_id: template_id.clone(),
        created_by_email: op.email.clone(),
        created_at: now,
        updated_at: now,
        deleted_at: None,
        delete_purge_after: None,
    };

    let payload = WorkspaceMemberPayload {
        workspace,
        members: vec![WorkspaceMemberWire {
            operator_email: op.email.clone(),
            role: "WorkspaceOwner".to_string(),
            granted_at: now,
        }],
    };

    let mut response = (StatusCode::CREATED, Json(payload)).into_response();

    // Apply workspace template (if any) AFTER the INSERT commit /
    // response build. The apply runs against the freshly-inserted
    // `workspace_id`; on database failure we propagate the error so the
    // operator sees a real 5xx rather than a silent partial-create. The
    // `enforce_numeric_quota` check above already short-circuited, so no
    // apply work runs if the workspace itself was rejected.
    if let Some(tid) = template_id.as_deref() {
        use agentum_core::templates;
        let outcome = templates::apply_to_workspace(
            &state.workspaces_pg_pool,
            tid,
            workspace_id,
            templates::TEMPLATE_MARKER,
        )
        .await
        .map_err(AgentumError::Database)?;

        if !outcome.template_known {
            if let Ok(v) = format!(
                "299 - \"template_id {tid} unknown; workspace created without seeded add-ons\""
            )
            .parse()
            {
                response.headers_mut().insert("warning", v);
            }
        } else if !outcome.skipped_scope.is_empty() || !outcome.skipped_missing.is_empty() {
            let skipped: Vec<&str> = outcome
                .skipped_scope
                .iter()
                .chain(outcome.skipped_missing.iter())
                .copied()
                .collect();
            if let Ok(v) = format!(
                "299 - \"template {tid} applied; skipped at workspace scope: {}\"",
                skipped.join(",")
            )
            .parse()
            {
                response.headers_mut().insert("warning", v);
            }
        }
    }
    Ok(response)
}

/// If an admin-detail-view UX emerges, dual-gate this handler to accept
/// `Action::TenantWorkspaceList` with a limited payload shape. Today every
/// non-member admin workflow (break-glass, cross-WS audit) is served from
/// the list endpoint at `?include=all`.
async fn get_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<WorkspaceMemberWirePerRow>, ApiError> {
    let row = fetch_workspace_any(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "workspace not found: {workspace_id}"
            )))
        })?;

    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    let project_count = count_projects(&state.pool, workspace_id).await?;
    let member_count = count_members(&state.pool, workspace_id).await?;
    let direct_owners = count_direct_workspace_owners(&state.pool, workspace_id).await?;
    let status = derive_status(row.deleted_at, direct_owners);
    let my_role = my_workspace_role(&state.pool, &op.email, workspace_id).await?;

    Ok(Json(WorkspaceMemberWirePerRow {
        workspace: row.to_workspace(),
        project_count,
        member_count,
        status,
        my_role,
    }))
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ListResponse {
    Member {
        workspaces: Vec<WorkspaceMemberWirePerRow>,
        /// Total rows visible to the operator after the `q` + RBAC filter,
        /// before pagination — drives the client's page math.
        total: usize,
        /// Effective page size applied (equals `total` when unpaginated).
        limit: u32,
        /// Rows skipped before this page.
        offset: u32,
    },
    Admin {
        workspaces: Vec<WorkspaceAdminWire>,
        total: usize,
        limit: u32,
        offset: u32,
    },
}

async fn list_workspaces(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListWorkspacesQuery>,
) -> Result<Json<ListResponse>, ApiError> {
    let include = q.include.as_deref().unwrap_or("member");
    let deleted = q.deleted.as_deref().unwrap_or("false");

    let want_admin = include == "all";
    let want_deleted = deleted == "only";

    // ?include=all requires Action::TenantWorkspaceList at tenant scope.
    if want_admin {
        let allowed = effective_actions_for_op(
            &state,
            &op,
            &ResourceRef::Tenant {
                tenant_id: op.tenant_id.clone(),
            },
        )
        .await?
        .contains(&Action::TenantWorkspaceList);
        if !allowed {
            return Err(ApiError(AgentumError::PermissionDenied(
                "include=all requires tenant.workspace.list".into(),
            )));
        }
    }

    // ?deleted=only requires TenantWorkspaceRestore at tenant scope.
    if want_deleted {
        let allowed = effective_actions_for_op(
            &state,
            &op,
            &ResourceRef::Tenant {
                tenant_id: op.tenant_id.clone(),
            },
        )
        .await?
        .contains(&Action::TenantWorkspaceRestore);
        if !allowed {
            return Err(ApiError(AgentumError::PermissionDenied(
                "deleted=only requires tenant.workspace.restore".into(),
            )));
        }
    }

    // Pagination + search params. `q` is pushed into SQL (cheap); pagination
    // is applied AFTER the per-row RBAC filter so page sizes stay stable and
    // `total` is accurate (the visible set can't be expressed in SQL — it
    // depends on Cedar). The expensive per-row counts run ONLY for the page
    // slice, so a tenant with hundreds of workspaces pays O(limit) count
    // queries, not O(N).
    let q_norm = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let offset = q.offset.unwrap_or(0) as usize;
    let limit_opt = q.limit.map(|l| l.clamp(1, 100) as usize);

    // List workspaces in the tenant (subject to deleted + search filters),
    // then per-row gate on whether the operator can see each one.
    let deleted_clause = if want_deleted {
        "AND deleted_at IS NOT NULL"
    } else {
        "AND deleted_at IS NULL"
    };
    let search_clause = if q_norm.is_some() {
        "AND (name ILIKE $2 OR slug ILIKE $2)"
    } else {
        ""
    };
    let sql = format!(
        r#"
        SELECT
            workspace_id::text       AS workspace_id,
            tenant_id,
            name,
            slug,
            description,
            cascade_tenant_admins,
            template_id,
            created_by_email,
            created_at::text         AS created_at,
            updated_at::text         AS updated_at,
            deleted_at::text         AS deleted_at,
            delete_purge_after::text AS delete_purge_after
        FROM workspaces
        WHERE tenant_id = $1
          {deleted_clause}
          {search_clause}
        ORDER BY created_at DESC
        "#
    );
    // Uses `workspaces_pg_pool` (PgPool); the SELECT reads
    // `cascade_tenant_admins BOOL` which AnyPool cannot decode.
    let mut query = sqlx::query(&sql).bind(&op.tenant_id);
    if let Some(needle) = q_norm {
        query = query.bind(format!("%{needle}%"));
    }
    let rows = query
        .fetch_all(&state.workspaces_pg_pool)
        .await
        .map_err(AgentumError::Database)?;

    let workspaces: Vec<WorkspaceRow> = rows
        .into_iter()
        .map(WorkspaceRow::try_from_row)
        .collect::<Result<_, _>>()?;

    if want_admin {
        // Admin sees every row in the tenant; the search filter already ran
        // in SQL, so the whole set is the visible total.
        let total = workspaces.len();
        let start = offset.min(total);
        let take_n = limit_opt.unwrap_or(total.saturating_sub(start));
        let mut out = Vec::with_capacity(take_n.min(total.saturating_sub(start)));
        for w in workspaces.into_iter().skip(start).take(take_n) {
            let project_count = count_projects(&state.pool, w.workspace_id).await?;
            let member_count = count_members(&state.pool, w.workspace_id).await?;
            let direct_owners = count_direct_workspace_owners(&state.pool, w.workspace_id).await?;
            let status = derive_status(w.deleted_at, direct_owners);
            out.push(WorkspaceAdminWire {
                workspace_id: w.workspace_id,
                name: w.name,
                slug: w.slug,
                created_by_email: w.created_by_email,
                created_at: w.created_at,
                project_count,
                member_count,
                cascade_tenant_admins: w.cascade_tenant_admins,
                status,
            });
        }
        return Ok(Json(ListResponse::Admin {
            workspaces: out,
            total,
            limit: limit_opt.map(|l| l as u32).unwrap_or(total as u32),
            offset: start as u32,
        }));
    }

    // Member view: filter per-row by whether the operator has any effective
    // action on the workspace. The RBAC check is cache-backed and cheap; the
    // per-row counts (below) are not, so they are deferred to the page slice.
    let mut visible: Vec<WorkspaceRow> = Vec::new();
    for w in workspaces {
        let resource = ResourceRef::Workspace {
            tenant_id: op.tenant_id.clone(),
            workspace_id: w.workspace_id,
            cascade_tenant_admins: w.cascade_tenant_admins,
        };
        let actions = effective_actions_for_op(&state, &op, &resource).await?;
        if actions.contains(&Action::WorkspaceRead) {
            visible.push(w);
        }
    }

    let total = visible.len();
    let start = offset.min(total);
    let take_n = limit_opt.unwrap_or(total.saturating_sub(start));
    let mut out: Vec<WorkspaceMemberWirePerRow> =
        Vec::with_capacity(take_n.min(total.saturating_sub(start)));
    for w in visible.into_iter().skip(start).take(take_n) {
        let project_count = count_projects(&state.pool, w.workspace_id).await?;
        let member_count = count_members(&state.pool, w.workspace_id).await?;
        let direct_owners = count_direct_workspace_owners(&state.pool, w.workspace_id).await?;
        let status = derive_status(w.deleted_at, direct_owners);
        let my_role = my_workspace_role(&state.pool, &op.email, w.workspace_id).await?;
        out.push(WorkspaceMemberWirePerRow {
            workspace: w.to_workspace(),
            project_count,
            member_count,
            status,
            my_role,
        });
    }
    Ok(Json(ListResponse::Member {
        workspaces: out,
        total,
        limit: limit_opt.map(|l| l as u32).unwrap_or(total as u32),
        offset: start as u32,
    }))
}

async fn count_projects(pool: &sqlx::AnyPool, workspace_id: Uuid) -> Result<u64, AgentumError> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS c FROM projects WHERE workspace_id = $1::uuid AND deleted_at IS NULL",
    )
    .bind(workspace_id.to_string())
    .fetch_one(pool)
    .await
    .map_err(AgentumError::Database)?;
    let n: i64 = row.try_get("c").map_err(AgentumError::Database)?;
    Ok(n.max(0) as u64)
}

async fn count_members(pool: &sqlx::AnyPool, workspace_id: Uuid) -> Result<u64, AgentumError> {
    // Direct operator grants + group-mediated operator emails at this workspace.
    let row = sqlx::query(
        r#"
        SELECT COUNT(*) AS c FROM (
            SELECT rg.grantee_id AS operator_email
            FROM role_grants rg
            WHERE rg.scope_kind = 'workspace'
              AND rg.scope_id   = $1
              AND rg.grantee_kind = 'operator'
              AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
            UNION
            SELECT gm.operator_email
            FROM role_grants rg
            JOIN group_memberships gm
              ON gm.group_id::text = rg.grantee_id
            JOIN groups g
              ON g.group_id = gm.group_id AND g.tenant_id = rg.tenant_id
            WHERE rg.scope_kind = 'workspace'
              AND rg.scope_id   = $1
              AND rg.grantee_kind = 'group'
              AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        ) AS members
        "#,
    )
    .bind(workspace_id.to_string())
    .fetch_one(pool)
    .await
    .map_err(AgentumError::Database)?;
    let n: i64 = row.try_get("c").map_err(AgentumError::Database)?;
    Ok(n.max(0) as u64)
}

/// Best-effort lookup of the caller's direct workspace-plane role on the
/// workspace. Returns the highest direct role string the resolver would
/// consider, or `None` when the caller has no direct grant (group-mediated
/// or cascaded callers don't have a single named role for `my_role`).
async fn my_workspace_role(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    workspace_id: Uuid,
) -> Result<Option<String>, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT role
        FROM role_grants
        WHERE grantee_kind = 'operator'
          AND grantee_id   = $1
          AND scope_kind   = 'workspace'
          AND scope_id     = $2
          AND (expires_at IS NULL OR expires_at > NOW())
        ORDER BY granted_at ASC
        LIMIT 1
        "#,
    )
    .bind(operator_email)
    .bind(workspace_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(row.and_then(|r| r.try_get::<String, _>("role").ok()))
}

// ───── Handlers — patch ──────────────────────────────────────────────────────

async fn patch_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Json(req): Json<UpdateWorkspaceRequest>,
) -> Result<Json<Workspace>, ApiError> {
    let row = fetch_workspace_any(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "workspace not found: {workspace_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    // Field-level check: cascade_tenant_admins requires WorkspacePolicyWrite
    // even though WorkspaceSettingsWrite passed the layer. WorkspaceAdmin
    // has WorkspaceSettingsWrite but NOT WorkspacePolicyWrite.
    if req.cascade_tenant_admins.is_some() {
        let resource = ResourceRef::Workspace {
            tenant_id: op.tenant_id.clone(),
            workspace_id,
            cascade_tenant_admins: row.cascade_tenant_admins,
        };
        let actions = effective_actions_for_op(&state, &op, &resource).await?;
        if !actions.contains(&Action::WorkspacePolicyWrite) {
            return Err(ApiError(AgentumError::PermissionDenied(
                "workspace.policy.write required to edit cascade_tenant_admins".into(),
            )));
        }
    }

    let new_name = req.name.clone().unwrap_or_else(|| row.name.clone());
    let new_description = req.description.clone().or_else(|| row.description.clone());
    let new_cascade = req
        .cascade_tenant_admins
        .unwrap_or(row.cascade_tenant_admins);

    // ── F-40: RISK-KEY the two-person gate for cascade_tenant_admins ──────────
    //
    // `cascade_tenant_admins` is an authority lever — flipping it ON grants
    // every tenant role into the workspace's projects. Previously workspace
    // settings applied DIRECTLY while child-project settings queued, so the
    // broader-blast-radius change was the LESS gated. Route a real flip through
    // the Revisions orchestrator (`EnforcementCriticalSetting`, always-queue).
    if req.cascade_tenant_admins.is_some() && new_cascade != row.cascade_tenant_admins {
        // Reject mixing the authority flip with metadata edits in the same PUT —
        // the queued replay re-executes ONLY the cascade flip, so a mixed
        // request would silently drop the name/description edits.
        if req.name.is_some() || req.description.is_some() {
            return Err(ApiError(AgentumError::Config(
                "this PATCH changes cascade_tenant_admins (an authority lever), which requires \
                 two-person approval; submit the name/description edits in a separate request"
                    .into(),
            )));
        }
        // `None` => agentless tenant (no revision carrier); fall through to the
        // direct UPDATE below. `Some(_)` => routed through Revisions; return the
        // live row (unchanged on the queued path, updated on a self-approval).
        if propose_cascade_tenant_admins_change(&state, &op, workspace_id, new_cascade)
            .await?
            .is_some()
        {
            let post = fetch_workspace_any(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
                .await?
                .ok_or_else(|| {
                    ApiError(AgentumError::NotFound(format!(
                        "workspace not found after update: {workspace_id}"
                    )))
                })?;
            return Ok(Json(Workspace {
                workspace_id,
                tenant_id: post.tenant_id,
                name: post.name,
                slug: post.slug,
                description: post.description,
                cascade_tenant_admins: post.cascade_tenant_admins,
                template_id: post.template_id,
                created_by_email: post.created_by_email,
                created_at: post.created_at,
                updated_at: post.updated_at,
                deleted_at: None,
                delete_purge_after: None,
            }));
        }
    }

    let now = Utc::now();
    sqlx::query(
        r#"
        UPDATE workspaces
        SET name = $1,
            description = $2,
            cascade_tenant_admins = $3,
            updated_at = $4::timestamptz
        WHERE workspace_id = $5::uuid
          AND tenant_id    = $6
          AND deleted_at IS NULL
        "#,
    )
    .bind(&new_name)
    .bind(new_description.clone())
    .bind(new_cascade)
    .bind(now.to_rfc3339())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.updated".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            // Authoritative workspace-scope route scope.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({
                "name_changed": req.name.is_some(),
                "description_changed": req.description.is_some(),
                "cascade_changed": req.cascade_tenant_admins.is_some(),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    let updated = Workspace {
        workspace_id,
        tenant_id: row.tenant_id,
        name: new_name,
        slug: row.slug,
        description: new_description,
        cascade_tenant_admins: new_cascade,
        template_id: row.template_id,
        created_by_email: row.created_by_email,
        created_at: row.created_at,
        updated_at: now,
        deleted_at: None,
        delete_purge_after: None,
    };
    Ok(Json(updated))
}

/// F-40: shared writer for a `cascade_tenant_admins` flip. Targeted single-
/// column UPDATE so it never clobbers `name`/`description`. The migration-123
/// trigger fires `pg_notify` on this column's UPDATE, flushing the effective-
/// actions cache so the cascade takes effect. Idempotent — a re-apply is a
/// no-op SET. Called by both the fast-path `ApplyStep` and the queued replay.
pub async fn apply_cascade_tenant_admins_change(
    state: &Arc<AppState>,
    workspace_id: Uuid,
    cascade: bool,
) -> Result<(), AgentumError> {
    sqlx::query(
        r#"
        UPDATE workspaces
        SET cascade_tenant_admins = $1,
            updated_at = $2::timestamptz
        WHERE workspace_id = $3::uuid
          AND deleted_at IS NULL
        "#,
    )
    .bind(cascade)
    .bind(Utc::now().to_rfc3339())
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(())
}

/// Fast-path `ApplyStep` for a workspace `cascade_tenant_admins` flip. The
/// class is always-queue, so this runs only when the cascade-SOD threshold
/// permits a self-approval; the queued path replays the same writer.
struct CascadeTenantAdminsApply {
    state: Arc<AppState>,
    workspace_id: Uuid,
    cascade: bool,
}

#[async_trait::async_trait]
impl agentum_revisions::ApplyStep for CascadeTenantAdminsApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_cascade_tenant_admins_change(&self.state, self.workspace_id, self.cascade).await
    }
}

/// F-40: route a `cascade_tenant_admins` flip through the Revisions
/// orchestrator (`EnforcementCriticalSetting`, always-queue). Picks the
/// workspace's earliest agent as the revision carrier; falls back to the
/// tenant's earliest project-scoped agent when the workspace has none yet.
///
/// Returns `Ok(None)` when the tenant has NO project-scoped agent to carry the
/// revision — an agentless tenant has no live enforcement surface, so the
/// caller applies the flip directly (preserves agentless onboarding).
async fn propose_cascade_tenant_admins_change(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    cascade: bool,
) -> Result<Option<agentum_revisions::ProposalOutcome>, ApiError> {
    let tenant_uuid = Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })?;
    // Revision carrier: any project-scoped agent in this workspace, else the
    // tenant's earliest project-scoped agent.
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT a.agent_id::uuid, a.project_id FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE p.workspace_id = $1 AND a.tenant_id = $2::text AND a.project_id IS NOT NULL \
         ORDER BY a.created_at ASC LIMIT 1",
    )
    .bind(workspace_id)
    .bind(tenant_uuid.to_string())
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;
    let (rep_agent, rep_project) = match row {
        Some(pair) => pair,
        None => {
            let fallback: Option<(Uuid, Uuid)> = sqlx::query_as(
                "SELECT agent_id::uuid, project_id FROM agents \
                  WHERE tenant_id = $1::text AND project_id IS NOT NULL \
                  ORDER BY created_at ASC LIMIT 1",
            )
            .bind(tenant_uuid.to_string())
            .fetch_optional(&state.workspaces_pg_pool)
            .await
            .map_err(AgentumError::Database)?;
            match fallback {
                Some(pair) => pair,
                None => return Ok(None),
            }
        }
    };

    let pseudonyms_dao = Arc::new(
        agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao::new(
            state.workspaces_pg_pool.clone(),
            state.revisions_cipher.clone(),
        ),
    );
    let actor_pseudonym_id = crate::orchestrator_glue::resolve_actor_pseudonym(
        &pseudonyms_dao,
        tenant_uuid,
        &op.email,
        Some(&op.email),
        None,
    )
    .await?;

    let input = agentum_revisions::ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: crate::orchestrator_glue::cascade_role_from_operator(&op.role),
        diff_class: agentum_revisions::ProposedDiffClass::EnforcementCriticalSetting,
        diff_payload: serde_json::json!({
            "scope": "workspace",
            "workspace_id": workspace_id.to_string(),
            "cascade_tenant_admins": cascade,
        }),
        title: format!("Set workspace cascade_tenant_admins = {cascade}"),
    };

    let apply_step = CascadeTenantAdminsApply {
        state: state.clone(),
        workspace_id,
        cascade,
    };

    agentum_revisions::propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(state),
        input,
        apply_step,
    )
    .await
    .map(Some)
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))
}

// ───── Handlers — delete / restore ───────────────────────────────────────────

#[derive(Debug, Serialize)]
struct DeleteWorkspaceResponse {
    workspace: Workspace,
    cascaded_project_count: u64,
}

async fn delete_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<DeleteWorkspaceResponse>, ApiError> {
    let row = fetch_workspace_any(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "workspace not found: {workspace_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::Conflict(format!(
            "workspace already deleted: {workspace_id}"
        ))));
    }

    let now = Utc::now();
    let purge_after = now + chrono::Duration::days(30);

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;
    sqlx::query(
        r#"
        UPDATE workspaces
        SET deleted_at = $1::timestamptz, delete_purge_after = $2::timestamptz, updated_at = $1::timestamptz
        WHERE workspace_id = $3::uuid AND tenant_id = $4
        "#,
    )
    .bind(now.to_rfc3339())
    .bind(purge_after.to_rfc3339())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Cascade to projects. `agents.status` is intentionally NOT touched.
    let cascade_result = sqlx::query(
        r#"
        UPDATE projects
        SET deleted_at = $1::timestamptz, delete_purge_after = $2::timestamptz, updated_at = $1::timestamptz
        WHERE workspace_id = $3::uuid AND deleted_at IS NULL
        "#,
    )
    .bind(now.to_rfc3339())
    .bind(purge_after.to_rfc3339())
    .bind(workspace_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;
    let cascaded_project_count = cascade_result.rows_affected();

    // Enumerate cascaded agents BEFORE commit so we can refresh
    // their cached `workspace_archived_at` flag after the tx lands. The
    // JOIN keys off `projects.workspace_id` because the cascade UPDATE
    // above just stamped `projects.deleted_at` for every project in this
    // workspace. `agents.agent_id` is TEXT (not UUID) per the existing
    // schema; we parse on the way into `registry.invalidate()`.
    let cascaded_agent_ids: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT a.agent_id FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE p.workspace_id = $1::uuid AND p.deleted_at IS NOT NULL",
    )
    .bind(workspace_id.to_string())
    .fetch_all(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Usage emit via post-commit helper (see the
    // matching note in `create_workspace`). `cascaded_project_count` is
    // captured inside the tx and bound into the metadata after commit.
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            None,
            "workspace.deleted",
            1,
            serde_json::json!({
                "cascaded_project_count": cascaded_project_count,
            }),
        )
        .await?;

    // Invalidate the registry cache AFTER commit so the next
    // `lookup()` rebuilds `workspace_archived_at = Some(deleted_at)` for
    // every cascaded agent. Mirrors `policy_reload_bridge.rs:296+`
    // (also after-commit). Best-effort: the microsecond window between
    // commit and this loop may serve stale `None` to concurrent lookups.
    //
    // Cache invalidation MUST run AFTER tx.commit() so the next lookup sees the
    // committed projects.deleted_at change. Moving audit emit INSIDE the tx
    // would silently break this ordering — keep invalidation here (after commit).
    for agent_id_str in &cascaded_agent_ids {
        match Uuid::parse_str(agent_id_str) {
            Ok(agent_id) => state.registry.invalidate(&agent_id).await,
            Err(e) => tracing::warn!(
                agent_id = %agent_id_str,
                error = %e,
                "WS-07b: non-UUID agent_id in workspace cascade — cache not invalidated",
            ),
        }
    }

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.deleted".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.2,
            // Authoritative workspace-scope route scope.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({
                "cascaded_project_count": cascaded_project_count,
                "delete_purge_after": purge_after,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(DeleteWorkspaceResponse {
        workspace: Workspace {
            workspace_id,
            tenant_id: row.tenant_id,
            name: row.name,
            slug: row.slug,
            description: row.description,
            cascade_tenant_admins: row.cascade_tenant_admins,
            template_id: row.template_id,
            created_by_email: row.created_by_email,
            created_at: row.created_at,
            updated_at: now,
            deleted_at: Some(now),
            delete_purge_after: Some(purge_after),
        },
        cascaded_project_count,
    }))
}

async fn restore_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<Workspace>, ApiError> {
    let row = fetch_workspace_any(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "workspace not found: {workspace_id}"
            )))
        })?;
    let deleted_at = match row.deleted_at {
        Some(dt) => dt,
        None => {
            return Err(ApiError(AgentumError::Conflict(format!(
                "workspace not in soft-deleted state: {workspace_id}"
            ))))
        }
    };
    let purge_after = row.delete_purge_after.unwrap_or(deleted_at);
    if purge_after <= Utc::now() {
        return Err(ApiError(AgentumError::Config(format!(
            "workspace {workspace_id} purge window expired at {purge_after}"
        ))));
    }

    // Slug-collision check — a new workspace may have claimed the slug
    // while this row was soft-deleted (partial unique index in
    // migrations/107_workspaces.sql:21 lets the slug become reusable).
    let collision: Option<sqlx::any::AnyRow> = sqlx::query(
        r#"
        SELECT workspace_id::text AS workspace_id
        FROM workspaces
        WHERE tenant_id = $1
          AND slug      = $2
          AND deleted_at IS NULL
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&row.slug)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if let Some(c) = collision {
        let conflicting: String = c.try_get("workspace_id").map_err(AgentumError::Database)?;
        return Err(ApiError(AgentumError::Conflict(format!(
            "slug_collision: workspace {conflicting} already owns slug '{}'",
            row.slug
        ))));
    }

    let now = Utc::now();
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;
    match sqlx::query(
        r#"
        UPDATE workspaces
        SET deleted_at = NULL, delete_purge_after = NULL, updated_at = $1::timestamptz
        WHERE workspace_id = $2::uuid AND tenant_id = $3
        "#,
    )
    .bind(now.to_rfc3339())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .execute(&mut *tx)
    .await
    {
        Ok(_) => {}
        Err(sqlx::Error::Database(db_err)) if is_unique_violation(&*db_err) => {
            // Race lost — another writer claimed the slug between our pre-check
            // and this UPDATE. Look up the conflicting workspace_id INSIDE the tx
            // for a consistent view, then return the friendly 409.
            let conflicting: Option<String> = sqlx::query_scalar(
                "SELECT workspace_id::text FROM workspaces \
                 WHERE tenant_id = $1 AND slug = $2 AND deleted_at IS NULL",
            )
            .bind(&op.tenant_id)
            .bind(&row.slug)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            // tx implicitly rolls back on Drop when we return Err.
            return Err(ApiError(AgentumError::Conflict(format!(
                "slug_collision: workspace {} already owns slug '{}'",
                conflicting.as_deref().unwrap_or("<unknown>"),
                row.slug
            ))));
        }
        Err(e) => return Err(ApiError(AgentumError::Database(e))),
    }

    sqlx::query(
        r#"
        UPDATE projects
        SET deleted_at = NULL, delete_purge_after = NULL, updated_at = $1::timestamptz
        WHERE workspace_id = $2::uuid AND deleted_at IS NOT NULL
        "#,
    )
    .bind(now.to_rfc3339())
    .bind(workspace_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Enumerate every agent in this workspace so we can refresh
    // their cached `workspace_archived_at` AFTER commit. Cannot key off
    // `p.deleted_at IS NOT NULL` because the restore UPDATE above just
    // cleared it; instead key off `p.workspace_id` to capture all
    // affected agents.
    let affected_agent_ids: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT a.agent_id FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE p.workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .fetch_all(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Usage emit via post-commit helper.
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            None,
            "workspace.restored",
            1,
            serde_json::json!({}),
        )
        .await?;

    // Invalidate so the next `lookup()` rebuilds
    // `workspace_archived_at = None` for every restored agent.
    //
    // Cache invalidation MUST run AFTER tx.commit() so the next lookup sees the
    // committed projects.deleted_at change. Moving audit emit INSIDE the tx
    // would silently break this ordering — keep invalidation here (after commit).
    for agent_id_str in &affected_agent_ids {
        match Uuid::parse_str(agent_id_str) {
            Ok(agent_id) => state.registry.invalidate(&agent_id).await,
            Err(e) => tracing::warn!(
                agent_id = %agent_id_str,
                error = %e,
                "WS-07b: non-UUID agent_id in workspace restore — cache not invalidated",
            ),
        }
    }

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.restored".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            // Authoritative workspace-scope route scope.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({}),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    let restored = Workspace {
        workspace_id,
        tenant_id: row.tenant_id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        cascade_tenant_admins: row.cascade_tenant_admins,
        template_id: row.template_id,
        created_by_email: row.created_by_email,
        created_at: row.created_at,
        updated_at: now,
        deleted_at: None,
        delete_purge_after: None,
    };
    Ok(Json(restored))
}

// ───── Handlers — members ───────────────────────────────────────────────────

async fn list_members(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Confirm the workspace exists + belongs to caller tenant (the route
    // layer already enforced WorkspaceRead, which means the workspace
    // existed for cascade lookup — re-check defensively to catch races).
    if lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    // UNION ALL of direct-operator grants + group-mediated
    // members. Response field names match the frontend `Member`
    // type byte-for-byte: `source: "direct" | "group"`, `group_id`,
    // `group_name`. The group-JOIN tenant-isolation defence
    // (`AND g.tenant_id = rg.tenant_id`) is repeated here.
    //
    // UNION ALL (not UNION) is intentional: an operator who holds BOTH
    // a direct grant AND a group-mediated grant appears as two rows,
    // one per provenance. The frontend keys rows by `operator_email + role`
    // and renders the distinct edges.
    let rows = sqlx::query(
        r#"
        SELECT
            rg.grantee_id    AS operator_email,
            rg.role          AS role,
            rg.granted_at::text AS granted_at,
            rg.granted_by_email AS granted_by_email,
            'direct'::text   AS source,
            NULL::text       AS group_id,
            NULL::text       AS group_name
        FROM role_grants rg
        WHERE rg.scope_kind = 'workspace'
          AND rg.scope_id   = $1
          AND rg.grantee_kind = 'operator'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())

        UNION ALL

        SELECT
            gm.operator_email AS operator_email,
            rg.role           AS role,
            GREATEST(rg.granted_at, gm.added_at)::text AS granted_at,
            rg.granted_by_email AS granted_by_email,
            'group'::text     AS source,
            g.group_id::text  AS group_id,
            g.name            AS group_name
        FROM role_grants rg
        JOIN group_memberships gm
          ON gm.group_id::text = rg.grantee_id
        JOIN groups g
          ON g.group_id = gm.group_id AND g.tenant_id = rg.tenant_id
        WHERE rg.scope_kind = 'workspace'
          AND rg.scope_id   = $1
          AND rg.grantee_kind = 'group'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())

        ORDER BY operator_email, granted_at DESC
        "#,
    )
    .bind(workspace_id.to_string())
    // PgPool (not AnyPool): the members UNION emits NULL::text literals in
    // the direct-grant branch which the Any driver mis-types as SQL `NULL`,
    // breaking Option<String> decode. PgPool types them as text correctly.
    // Aligns with the fetch_workspace_any reads above.
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut members: Vec<MemberRow> = Vec::with_capacity(rows.len());
    for row in rows {
        let operator_email: String = row
            .try_get("operator_email")
            .map_err(AgentumError::Database)?;
        let role_str: String = row.try_get("role").map_err(AgentumError::Database)?;
        let role: Role = role_str.parse::<Role>().map_err(|e| {
            ApiError(AgentumError::Database(sqlx::Error::Decode(
                format!("invalid role '{role_str}' in role_grants: {e}").into(),
            )))
        })?;
        let granted_at_text: String = row.try_get("granted_at").map_err(AgentumError::Database)?;
        let granted_at = parse_db_timestamp(&granted_at_text).unwrap_or_else(Utc::now);
        let granted_by_email: String = row
            .try_get::<Option<String>, _>("granted_by_email")
            .map_err(AgentumError::Database)?
            .unwrap_or_default();
        let source_str: String = row.try_get("source").map_err(AgentumError::Database)?;
        let source = match source_str.as_str() {
            "direct" => MemberSource::Direct,
            "group" => MemberSource::Group,
            other => {
                return Err(ApiError(AgentumError::Database(sqlx::Error::Decode(
                    format!("unexpected source discriminator '{other}'").into(),
                ))));
            }
        };
        let group_id: Option<Uuid> = row
            .try_get::<Option<String>, _>("group_id")
            .map_err(AgentumError::Database)?
            .and_then(|s| Uuid::parse_str(&s).ok());
        let group_name: Option<String> = row
            .try_get::<Option<String>, _>("group_name")
            .map_err(AgentumError::Database)?;

        members.push(MemberRow {
            operator_email,
            role,
            granted_at,
            granted_by_email,
            source,
            group_id,
            group_name,
        });
    }
    Ok(Json(serde_json::json!({ "members": members })))
}

/// Decode one access-panel row from a UNION-ALL result row.
/// Shared by `get_workspace_access` here and `get_project_access` in
/// `routes/projects.rs` (same column shape). The `source` discriminator
/// is a `::text` literal (`'direct'`/`'group'`/`'cascade'`); the
/// timestamp columns are all `::text`-cast for AnyPool/PgPool compat.
pub(crate) fn decode_access_row(row: &sqlx::postgres::PgRow) -> Result<AccessRow, ApiError> {
    let email: String = row.try_get("email").map_err(AgentumError::Database)?;
    let role: String = row.try_get("role").map_err(AgentumError::Database)?;
    let source_str: String = row.try_get("source").map_err(AgentumError::Database)?;
    let source = match source_str.as_str() {
        "direct" => AccessSource::Direct,
        "group" => AccessSource::Group,
        "cascade" => AccessSource::Cascade,
        other => {
            return Err(ApiError(AgentumError::Database(sqlx::Error::Decode(
                format!("unexpected access source discriminator '{other}'").into(),
            ))));
        }
    };
    let group_id: Option<String> = row
        .try_get::<Option<String>, _>("group_id")
        .map_err(AgentumError::Database)?;
    let group_name: Option<String> = row
        .try_get::<Option<String>, _>("group_name")
        .map_err(AgentumError::Database)?;
    let granted_at: String = row.try_get("granted_at").map_err(AgentumError::Database)?;
    Ok(AccessRow {
        email,
        role,
        source,
        group_id,
        group_name,
        granted_at,
    })
}

/// `GET /workspaces/{ws}/access`. Every operator with a role
/// on the workspace, with the provenance (direct / group / cascade)
/// annotated. Read-only informational panel.
///
/// **Parity contract.** Arm 3 (tenant cascade) must stay faithful to
/// `scope_access.rs::effective_actions` + `cascade_allowed` — ALL tenant
/// roles cascade when `cascade_tenant_admins = TRUE` (the resolver does
/// NOT filter the tenant cascade by role). The
/// `cascade_matches_resolver` property test guards this.
///
/// Uses `state.workspaces_pg_pool` (typed PgPool): AnyPool cannot decode
/// the BOOL (`cascade_tenant_admins`) / TIMESTAMPTZ (`granted_at`) values
/// touched here. `::text` casts mirror `list_members`.
async fn get_workspace_access(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<WorkspaceAccessResponse>, ApiError> {
    // Confirm the workspace exists + belongs to caller tenant (route layer
    // already enforced WorkspaceAccessRead, which means the workspace
    // existed for cascade lookup — re-check defensively to catch races).
    if lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    let rows = sqlx::query(
        r#"
        -- Arm 1: direct workspace grants
        SELECT rg.grantee_id AS email, rg.role, 'direct' AS source,
               NULL::text AS group_id, NULL::text AS group_name, rg.granted_at::text AS granted_at
        FROM role_grants rg
        WHERE rg.scope_kind = 'workspace' AND rg.scope_id = $1 AND rg.grantee_kind = 'operator'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        UNION ALL
        -- Arm 2: group-mediated workspace grants. The membership JOIN is
        -- listed first and the groups JOIN carries the tenant-isolation
        -- guard (`g.tenant_id = rg.tenant_id`) — same shape as
        -- `list_members`, enforced by the
        -- `every_group_memberships_join_carries_tenant_isolation` test.
        SELECT gm.operator_email AS email, rg.role, 'group' AS source,
               g.group_id::text AS group_id, g.name AS group_name,
               GREATEST(rg.granted_at, gm.added_at)::text AS granted_at
        FROM role_grants rg
        JOIN group_memberships gm ON gm.group_id::text = rg.grantee_id
        JOIN groups g ON g.group_id = gm.group_id AND g.tenant_id = rg.tenant_id
        WHERE rg.scope_kind = 'workspace' AND rg.scope_id = $1 AND rg.grantee_kind = 'group'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        UNION ALL
        -- Arm 3: tenant cascade — ALL tenant roles cascade when cascade_tenant_admins=TRUE
        --   (matches cascade_allowed in scope_access.rs, which does NOT filter by role).
        SELECT rg.grantee_id AS email, rg.role, 'cascade' AS source,
               NULL::text, NULL::text, rg.granted_at::text
        FROM role_grants rg
        JOIN workspaces w ON w.workspace_id = $1::uuid
        WHERE rg.scope_kind = 'tenant' AND rg.tenant_id = w.tenant_id AND rg.grantee_kind = 'operator'
          AND w.cascade_tenant_admins = TRUE
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        ORDER BY email, source, granted_at DESC
        "#,
    )
    .bind(workspace_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut access_rows: Vec<AccessRow> = Vec::with_capacity(rows.len());
    for row in &rows {
        access_rows.push(decode_access_row(row)?);
    }

    Ok(Json(WorkspaceAccessResponse { rows: access_rows }))
}

/// A single row in the `GET /workspaces/{ws}/members` response.
/// Field names match the frontend `Member` type. Operators
/// with both direct and group-mediated grants appear in multiple rows
/// (one per provenance edge); the frontend keys rows by
/// `operator_email + role` and renders the `via {group_name}`
/// badge for group-mediated rows.
#[derive(Debug, Serialize)]
pub struct MemberRow {
    pub operator_email: String,
    pub role: Role,
    pub granted_at: DateTime<Utc>,
    pub granted_by_email: String,
    pub source: MemberSource,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
}

/// Discriminator for the provenance of a workspace membership
/// grant. Lowercase wire format matches the frontend's
/// `source: "direct" | "group"`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberSource {
    Direct,
    Group,
}

async fn invite_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Json(req): Json<InviteMemberRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // 1) workspace exists in this tenant?
    if lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    // 2) role string parses + lives in the workspace plane.
    let role = validate_workspace_plane_role(&req.role)?;

    // 3) target operator exists in this tenant.
    let exists_row =
        sqlx::query(r#"SELECT 1 AS one FROM operators WHERE email = $1 AND tenant_id = $2"#)
            .bind(&req.operator_email)
            .bind(&op.tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if exists_row.is_none() {
        return Err(ApiError(AgentumError::Config(format!(
            "operator '{}' not found in tenant",
            req.operator_email
        ))));
    }

    // 4) Already a member? 409 — promotion goes through PATCH.
    let dup = sqlx::query(
        r#"
        SELECT 1 AS one FROM role_grants
        WHERE tenant_id  = $1
          AND grantee_kind = 'operator'
          AND grantee_id  = $2
          AND scope_kind  = 'workspace'
          AND scope_id    = $3
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&req.operator_email)
    .bind(workspace_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if dup.is_some() {
        return Err(ApiError(AgentumError::Conflict(format!(
            "operator '{}' is already a member; use PATCH /workspaces/{}/members/{} to change role",
            req.operator_email, workspace_id, req.operator_email
        ))));
    }

    let now = Utc::now();
    let grant_id = Uuid::new_v4();

    // No manual pg_notify — the trigger in migrations/123 handles cache invalidation.
    sqlx::query(
        r#"
        INSERT INTO role_grants (
            grant_id, tenant_id, grantee_kind, grantee_id, role,
            scope_kind, scope_id, granted_by_email, granted_at
        )
        VALUES ($1::uuid, $2, 'operator', $3, $4, 'workspace', $5, $6, $7::timestamptz)
        "#,
    )
    .bind(grant_id.to_string())
    .bind(&op.tenant_id)
    .bind(&req.operator_email)
    .bind(format!("{role:?}"))
    .bind(workspace_id.to_string())
    .bind(&op.email)
    .bind(now.to_rfc3339())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Usage emit. Non-transactional (`&state.pool`).
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            None,
            "workspace.member.invited",
            1,
            serde_json::json!({
                "operator_email": req.operator_email,
                "role": format!("{role:?}"),
            }),
        )
        .await?;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.member.added".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            // Authoritative workspace-scope route scope.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({
                "operator_email": req.operator_email,
                "role": format!("{role:?}"),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "grant_id": grant_id,
            "operator_email": req.operator_email,
            "role": format!("{role:?}"),
            "granted_at": now,
        })),
    ))
}

async fn patch_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, email)): Path<(Uuid, String)>,
    Json(req): Json<PatchMemberRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }
    let role = validate_workspace_plane_role(&req.role)?;

    // Last-owner guard on the PATCH path. Without this guard, an operator
    // with WorkspaceMemberRoleAssign can downgrade the only WorkspaceOwner
    // to WorkspaceAdmin/Editor/Viewer, leaving the workspace ownerless.
    // Mirrors the guard in `remove_member` (which only fires on
    // the DELETE path). Last-owner removal must be blocked regardless of
    // mechanism.
    //
    // Fetch the current role so we can detect a WorkspaceOwner→other
    // downgrade specifically. The patch_member endpoint allows arbitrary
    // role transitions (e.g., Editor→Viewer), so we only guard the
    // owner-departure case. Use the operator-scoped grant lookup keyed on
    // (tenant_id, grantee_email, workspace_id).
    //
    // Residual race: two concurrent PATCHes could each pass the
    // `owners_before <= 1` check before either commits. Same pre-existing
    // race exists in `remove_member` (SELECT-then-DELETE, no transaction);
    // this guard mirrors that pattern and does not make it worse.
    let current_role: Option<String> = sqlx::query(
        r#"
        SELECT role FROM role_grants
        WHERE tenant_id = $1
          AND grantee_kind = 'operator'
          AND grantee_id = $2
          AND scope_kind = 'workspace'
          AND scope_id   = $3
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&email)
    .bind(workspace_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .and_then(|r| r.try_get::<String, _>("role").ok());

    if current_role.as_deref() == Some("WorkspaceOwner") && role != Role::WorkspaceOwner {
        let owners_before = count_workspace_owners(&state.pool, workspace_id).await?;
        if owners_before <= 1 {
            return Err(ApiError(AgentumError::Conflict(
                format!(
                    "last_owner: Cannot remove last WorkspaceOwner. Promote another member to Owner first, or use POST /workspaces/{workspace_id}/break-glass."
                ),
            )));
        }
    }

    let now = Utc::now();
    let res = sqlx::query(
        r#"
        UPDATE role_grants
        SET role = $1, granted_at = $2::timestamptz, granted_by_email = $3
        WHERE tenant_id  = $4
          AND grantee_kind = 'operator'
          AND grantee_id  = $5
          AND scope_kind  = 'workspace'
          AND scope_id    = $6
        "#,
    )
    .bind(format!("{role:?}"))
    .bind(now.to_rfc3339())
    .bind(&op.email)
    .bind(&op.tenant_id)
    .bind(&email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "member '{email}' not found in workspace {workspace_id}"
        ))));
    }

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.member.role_changed".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            // Authoritative workspace-scope route scope.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({
                "operator_email": email,
                "new_role": format!("{role:?}"),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "operator_email": email,
        "role": format!("{role:?}"),
        "granted_at": now,
    })))
}

async fn remove_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, email)): Path<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    // Last-owner guard: if removing this grant would leave the workspace
    // with zero direct + group-mediated WorkspaceOwners, 409.
    let about_to_remove_role: Option<String> = sqlx::query(
        r#"
        SELECT role FROM role_grants
        WHERE tenant_id = $1
          AND grantee_kind = 'operator'
          AND grantee_id = $2
          AND scope_kind = 'workspace'
          AND scope_id   = $3
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&email)
    .bind(workspace_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .and_then(|r| r.try_get::<String, _>("role").ok());

    if about_to_remove_role.as_deref() == Some("WorkspaceOwner") {
        let owners_before = count_workspace_owners(&state.pool, workspace_id).await?;
        if owners_before <= 1 {
            return Err(ApiError(AgentumError::Conflict(
                format!(
                    "last_owner: Cannot remove last WorkspaceOwner. Promote another member to Owner first, or use POST /workspaces/{workspace_id}/break-glass."
                ),
            )));
        }
    }

    let now = Utc::now();
    let res = sqlx::query(
        r#"
        DELETE FROM role_grants
        WHERE tenant_id  = $1
          AND grantee_kind = 'operator'
          AND grantee_id   = $2
          AND scope_kind   = 'workspace'
          AND scope_id     = $3
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "member '{email}' not found in workspace {workspace_id}"
        ))));
    }

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "workspace.member.removed".to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.0,
            // Authoritative workspace-scope route scope.
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({ "operator_email": email }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "operator_email": email,
        "removed": true,
    })))
}

// ───── Break-glass handler ──────────────────────────────────────────────────

/// Request body for `POST /workspaces/:ws_id/break-glass`.
///
/// Both fields are required. `reason` must be ≥10 trimmed chars (matches
/// the frontend hint); `duration_hours` is bounded
/// `[1, 168]` (1 hour → 7 days).
#[derive(Debug, Deserialize)]
struct BreakGlassRequest {
    reason: String,
    duration_hours: i64,
}

#[derive(Debug, Serialize)]
struct BreakGlassResponse {
    grant_id: Uuid,
    workspace_id: Uuid,
    expires_at: DateTime<Utc>,
    reason: String,
    extended: bool,
    /// Distinct operator emails who hold `WorkspaceOwner` or
    /// `WorkspaceAdmin` grants on this workspace, excluding `WorkspaceViewer`.
    /// Used by the UI to render "N members notified" and by the
    /// audit detail payload as the recipient set for the alerts feed.
    affected_operators: Vec<String>,
    /// `EffectiveActionsCache::invalidate_all()` is called sub-second by
    /// the policy-reload bridge after the DB trigger fires, but
    /// the cache's 30s TTL is the worst-case visibility. Surfacing this
    /// lets the UI show a "permissions propagating…" hint.
    effective_within_seconds: u32,
}

/// `POST /workspaces/:workspace_id/break-glass`
///
/// SuperAdmin emergency recovery for an orphaned workspace. Inserts a
/// time-boxed `WorkspaceOwner` grant for the calling operator, marked
/// with `granted_by_email = BREAK_GLASS_MARKER`. Re-extension semantics:
/// a second invocation on the same workspace by the same operator UPDATEs
/// the existing break-glass row's `expires_at` rather than inserting a
/// duplicate (the partial UNIQUE index in migration 130 keys the ON
/// CONFLICT clause).
///
/// Action gate: `Action::TenantWorkspaceBreakGlass`, enforced by the
/// route-layer's `enforce_action_layer`. `TenantSuperAdmin` resolves to
/// the tenant-plane wildcard (`scope_access.rs:311`) which covers this
/// action; no other role does.
///
/// Side effects (all in one Postgres transaction):
///   1. UPSERT into `role_grants` (partial-unique-keyed by the marker).
///   2. INSERT into `usage_events` with `event_type =
///      'workspace.break_glass.invoked'` (file-namespace-consistent).
///
/// After commit (best-effort, non-blocking):
///   3. `state.audit_emitter.emit(...)` with
///      `tool = "workspace.break_glass"` (initial) or
///      `"workspace.break_glass.extended"` (re-extension).
///   4. `state.notifier.insert_with_dedup(...)` — ONE call per invocation
///      (tenant-scoped, not per recipient). Re-extensions within the
///      dedup window increment `occurrence_count` on the existing alert
///      row rather than creating a second alert.
///
/// **No manual `pg_notify`.** The trigger from
/// `migrations/123_role_grants_notify_trigger.sql` fires
/// `agentum_role_grants_reload` automatically on every `role_grants`
/// INSERT/UPDATE/DELETE — a manual call here would double-fire.
///
/// **No `workspaces.status` write.** Orphan/healthy is computed by
/// `derive_status()` from the count of active `WorkspaceOwner`
/// grants; inserting the time-boxed grant flips the computed status
/// automatically.
async fn break_glass(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Json(req): Json<BreakGlassRequest>,
) -> Result<Json<BreakGlassResponse>, ApiError> {
    // ─── Validations ───────────────────────────────────────────────────
    let reason = req.reason.trim().to_string();
    if reason.len() < 10 {
        return Err(ApiError(AgentumError::Config(
            "field 'reason' must be at least 10 characters".into(),
        )));
    }
    if req.duration_hours < 1 || req.duration_hours > 168 {
        return Err(ApiError(AgentumError::Config(format!(
            "field 'duration_hours' must be in [1, 168]; got {}",
            req.duration_hours
        ))));
    }

    // Cross-tenant guard. `fetch_workspace_any` returns `None` for
    // foreign-tenant or missing workspaces. Use the typed PG pool — the
    // helper decodes `cascade_tenant_admins BOOL` which AnyPool cannot.
    let workspace_row = fetch_workspace_any(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "workspace not found: {workspace_id}"
            )))
        })?;

    // ─── Transaction: role_grants upsert + usage_events insert ────────
    let now = Utc::now();
    let expires_at = now + chrono::Duration::hours(req.duration_hours);

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // ON CONFLICT requires the partial UNIQUE index from migration 130 —
    // the conflict-target columns AND WHERE predicate must match the
    // index exactly. Existing `uq_role_grants_unique` (mig 110:20) cannot
    // be reused because it's a wider key with no marker filter and would
    // clobber pre-existing non-break-glass grants for the same operator.
    //
    // `RETURNING (xmax = 0)` is the canonical Postgres trick to detect
    // INSERT vs UPDATE inside an upsert (xmax is zero for a fresh row).
    #[derive(sqlx::FromRow)]
    struct UpsertRow {
        grant_id: String,
        inserted: bool,
    }
    let upsert: UpsertRow = sqlx::query_as(
        r#"
        INSERT INTO role_grants (
            grant_id, tenant_id, grantee_kind, grantee_id, role,
            scope_kind, scope_id, granted_by_email, granted_at, expires_at
        )
        VALUES (
            gen_random_uuid(), $1, 'operator', $2, 'WorkspaceOwner',
            'workspace', $3, $4, NOW(), $5::timestamptz
        )
        ON CONFLICT (tenant_id, grantee_id, scope_kind, scope_id)
            WHERE granted_by_email = 'system_break_glass'
            DO UPDATE SET expires_at = EXCLUDED.expires_at
        RETURNING grant_id::text AS grant_id, (xmax = 0) AS inserted
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&op.email)
    .bind(workspace_id.to_string())
    .bind(BREAK_GLASS_MARKER)
    .bind(expires_at.to_rfc3339())
    .fetch_one(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    let grant_id = Uuid::parse_str(&upsert.grant_id)
        .map_err(|e| AgentumError::Config(format!("grant_id parse: {e}")))?;
    let extended = !upsert.inserted;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Usage_events emit via post-commit helper.
    // Namespace consistent with the rest of this file
    // (`workspace.created` / `.deleted` / `.restored` /
    // `.member.invited`) rather than a bare `break_glass.invoked`.
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            None,
            "workspace.break_glass.invoked",
            1,
            serde_json::json!({
                "workspace_id": workspace_id,
                "duration_hours": req.duration_hours,
                "expires_at": expires_at,
                "extended": extended,
                "grant_id": grant_id,
            }),
        )
        .await?;

    // ─── After-commit best-effort side effects ────────────────────────

    // Recipient set: every operator holding WorkspaceOwner or
    // WorkspaceAdmin (NOT WorkspaceViewer) directly on this workspace
    // with a non-expired grant. Used in the audit detail + response +
    // notifier payload. We query AFTER commit so the new break-glass
    // grant is included; that matches the "X members notified"
    // semantics the UI expects.
    let affected_operators: Vec<String> = sqlx::query_scalar::<_, String>(
        r#"
        SELECT DISTINCT grantee_id
        FROM role_grants
        WHERE tenant_id = $1
          AND scope_kind = 'workspace'
          AND scope_id   = $2
          AND grantee_kind = 'operator'
          AND role IN ('WorkspaceOwner', 'WorkspaceAdmin')
          AND (expires_at IS NULL OR expires_at > NOW())
        "#,
    )
    .bind(&op.tenant_id)
    .bind(workspace_id.to_string())
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let tool = if extended {
        "workspace.break_glass.extended"
    } else {
        "workspace.break_glass"
    };

    // Audit event (outside the tx — emit is best-effort and shouldn't
    // gate the commit). FlightRecorder::emit is non-blocking (in-process
    // ring buffer), so this is safe.
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: now,
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource: format!("workspace://{workspace_id}"),
            outcome: "permit".to_string(),
            rule_id: None,
            risk_score: 0.7,
            // Authoritative workspace-scope route scope (covers
            // both `workspace.break_glass` and `.extended`).
            workspace_id: Some(workspace_id.to_string()),
            project_id: None,
            detail: serde_json::json!({
                "workspace_name": workspace_row.name,
                "duration_hours": req.duration_hours,
                "expires_at": expires_at,
                "reason": reason,
                "extended": extended,
                "grant_id": grant_id,
                "affected_operators": affected_operators,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(workspace_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    // Notifier — ONE call per break-glass invocation. `insert_with_dedup`
    // is tenant-scoped (not per recipient); the alerts feed is filtered
    // by tenant_id downstream. Dedup keys off `(tenant_id, alert_type,
    // agent_id, resource)` so re-extensions within the dedup window
    // increment `occurrence_count` on the same row rather than creating
    // a second alert.
    //
    // We fire-and-forget via tokio::spawn so notifier failures cannot
    // gate the response (not blocking). The
    // returned alert_id is discarded.
    let notifier = state.notifier.clone();
    let notifier_tenant_id = op.tenant_id.clone();
    let notifier_workspace_id = workspace_id.to_string();
    // 2026-06-03 plan Task 1.3 — break-glass fires at workspace scope so
    // the first-class `workspace_id` column gets populated; no rule or
    // project context (this is a tenant/workspace administrative event).
    let notifier_workspace_uuid: uuid::Uuid = workspace_id;
    let notifier_detail = serde_json::json!({
        "workspace_id": workspace_id,
        "workspace_name": workspace_row.name,
        "actor_email": op.email,
        "reason": reason,
        "expires_at": expires_at,
        "grant_id": grant_id,
        "extended": extended,
        "affected_operators": affected_operators,
    });
    let notifier_title = format!("Break-glass invoked: {}", workspace_row.name);
    tokio::spawn(async move {
        if let Err(e) = notifier
            .insert_with_dedup(
                "critical",
                &notifier_title,
                "workspace.break_glass",
                None,
                Some(&notifier_tenant_id),
                &notifier_workspace_id,
                notifier_detail,
                None,
                Some(notifier_workspace_uuid),
                None,
                // R50 — break-glass is workspace-scoped, no device dimension.
                None,
            )
            .await
        {
            tracing::warn!(
                error = ?e,
                tenant_id = %notifier_tenant_id,
                workspace_id = %notifier_workspace_id,
                "WS-19: break-glass notifier insert_with_dedup failed (non-blocking)"
            );
        }
    });

    Ok(Json(BreakGlassResponse {
        grant_id,
        workspace_id,
        expires_at,
        reason,
        extended,
        affected_operators,
        // EffectiveActionsCache TTL is 30s — that's the worst-case
        // visibility before the new grant is recognized. The DB
        // trigger + policy_reload_bridge fire sub-second on a healthy
        // node, so most invocations are effective much faster.
        effective_within_seconds: 30,
    }))
}

// ───── Validation helpers ───────────────────────────────────────────────────

fn validate_workspace_plane_role(role_str: &str) -> Result<Role, ApiError> {
    let parsed = role_str.parse::<Role>().map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "invalid role '{role_str}': {e}"
        )))
    })?;
    use crate::middleware::scope_access::role_plane;
    if role_plane(parsed) != ScopeKind::Workspace {
        return Err(ApiError(AgentumError::Config(format!(
            "wrong_plane: role '{role_str}' is not a workspace-plane role"
        ))));
    }
    Ok(parsed)
}

fn is_unique_violation(dbe: &dyn sqlx::error::DatabaseError) -> bool {
    // Postgres unique_violation = '23505'; SQLite reports SQLITE_CONSTRAINT_UNIQUE.
    if let Some(code) = dbe.code() {
        if code == "23505" {
            return true;
        }
    }
    let msg = dbe.message().to_lowercase();
    msg.contains("unique") || msg.contains("duplicate")
}

// ───── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_auto_gen_lowercases_and_collapses_dashes() {
        assert_eq!(auto_slugify("Customer Support"), "customer-support");
        assert_eq!(auto_slugify("  Acme  Pilot  "), "acme-pilot");
        assert_eq!(auto_slugify("Foo/Bar/Baz"), "foo-bar-baz");
        assert_eq!(auto_slugify("___Foo___Bar___"), "foo-bar");
    }

    #[test]
    fn slug_auto_gen_truncates_to_64() {
        let long = "a".repeat(100);
        let slug = auto_slugify(&long);
        assert!(slug.len() <= 64);
    }

    #[test]
    fn slug_auto_gen_empty_falls_back_to_workspace() {
        assert_eq!(auto_slugify(""), "workspace");
        assert_eq!(auto_slugify("@@@@"), "workspace");
    }

    #[test]
    fn slug_with_suffix_stays_within_64() {
        let s = slug_with_suffix(&"a".repeat(70));
        assert!(s.len() <= 64);
    }

    #[test]
    fn status_enum_derivation_paths() {
        let some_dt = Some(Utc::now());
        assert_eq!(derive_status(some_dt, 5), WorkspaceStatus::SoftDeleted);
        assert_eq!(derive_status(some_dt, 0), WorkspaceStatus::SoftDeleted);
        assert_eq!(derive_status(None, 0), WorkspaceStatus::Orphaned);
        assert_eq!(derive_status(None, 1), WorkspaceStatus::Healthy);
        assert_eq!(derive_status(None, 100), WorkspaceStatus::Healthy);
    }

    #[test]
    fn status_serializes_snake_case() {
        let v = serde_json::to_string(&WorkspaceStatus::SoftDeleted).expect("ser");
        assert_eq!(v, "\"soft_deleted\"");
        let v = serde_json::to_string(&WorkspaceStatus::Orphaned).expect("ser");
        assert_eq!(v, "\"orphaned\"");
        let v = serde_json::to_string(&WorkspaceStatus::Healthy).expect("ser");
        assert_eq!(v, "\"healthy\"");
    }

    #[test]
    fn role_plane_validation_accepts_only_workspace_plane() {
        assert!(validate_workspace_plane_role("WorkspaceOwner").is_ok());
        assert!(validate_workspace_plane_role("WorkspaceAdmin").is_ok());
        assert!(validate_workspace_plane_role("WorkspaceEditor").is_ok());
        assert!(validate_workspace_plane_role("WorkspaceViewer").is_ok());

        // Tenant-plane role at workspace scope: 422 wrong_plane.
        assert!(validate_workspace_plane_role("TenantOwner").is_err());
        assert!(validate_workspace_plane_role("TenantAuditor").is_err());

        // Project-plane role: 422 wrong_plane.
        assert!(validate_workspace_plane_role("ProjectAdmin").is_err());

        // Unknown role: 422.
        assert!(validate_workspace_plane_role("WokspaceAdmin").is_err());
        assert!(validate_workspace_plane_role("").is_err());
    }

    #[test]
    fn extract_workspace_id_from_uri_paths() {
        let id = Uuid::new_v4();
        let s = id.to_string();
        assert_eq!(
            extract_workspace_id_from_uri(&format!("/workspaces/{s}")),
            Some(id)
        );
        assert_eq!(
            extract_workspace_id_from_uri(&format!("/workspaces/{s}/members")),
            Some(id)
        );
        assert_eq!(
            extract_workspace_id_from_uri(&format!("/api/v1/workspaces/{s}/members/x@y.z")),
            Some(id)
        );
        assert_eq!(extract_workspace_id_from_uri("/workspaces"), None);
        assert_eq!(extract_workspace_id_from_uri("/agents/abc"), None);
        assert_eq!(
            extract_workspace_id_from_uri("/workspaces/not-a-uuid"),
            None
        );
    }

    // ───── Break-glass unit tests ────────────────────────────────────────────
    //
    // HTTP-level verification (the 14 cases) lives at
    // `crates/agentum-integration-tests/tests/ws19_break_glass_http.rs`
    // because every one of them needs a live Postgres + ClickHouse +
    // Scylla harness (`workspaces.rs` keeps
    // pure/parse-level tests, `ws07_workspaces_http.rs` keeps the
    // route-level cases). What stays here are the parse + DTO + marker
    // invariants that catch drift without needing the harness.

    #[test]
    fn break_glass_marker_is_stable() {
        // Load-bearing string: the partial UNIQUE index in
        // `migrations/130_break_glass_marker.sql` and the
        // `granted_by_email = 'system_break_glass'` filter in
        // `routes/tenant_break_glass.rs` both key on this constant. Any
        // rename here must move in lockstep with the migration WHERE
        // predicate; this assertion fails fast on drift.
        assert_eq!(BREAK_GLASS_MARKER, "system_break_glass");
    }

    #[test]
    fn break_glass_request_parses_minimal_body() {
        let s = r#"{"reason":"Owner left company; ticket OPS-1234","duration_hours":24}"#;
        let req: BreakGlassRequest = serde_json::from_str(s).expect("parse");
        assert_eq!(req.duration_hours, 24);
        assert!(req.reason.contains("OPS-1234"));
    }

    #[test]
    fn break_glass_request_rejects_missing_fields() {
        // Body without `duration_hours` must fail to deserialize.
        let s = r#"{"reason":"only reason here, no hours"}"#;
        assert!(serde_json::from_str::<BreakGlassRequest>(s).is_err());
        // Body without `reason` must fail to deserialize.
        let s = r#"{"duration_hours":24}"#;
        assert!(serde_json::from_str::<BreakGlassRequest>(s).is_err());
    }

    #[test]
    fn break_glass_response_carries_extended_flag_and_recipients() {
        let resp = BreakGlassResponse {
            grant_id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            expires_at: Utc::now(),
            reason: "valid recovery reason here".into(),
            extended: true,
            affected_operators: vec!["alice@ex.com".into(), "bob@ex.com".into()],
            effective_within_seconds: 30,
        };
        let v = serde_json::to_value(&resp).expect("ser");
        let obj = v.as_object().expect("object");
        assert!(obj.contains_key("extended"));
        assert!(obj.contains_key("affected_operators"));
        assert!(obj.contains_key("effective_within_seconds"));
        assert!(obj.contains_key("grant_id"));
        assert!(obj.contains_key("workspace_id"));
        assert!(obj.contains_key("expires_at"));
        assert!(obj.contains_key("reason"));
        // Wire shape must match the response example — no extra fields.
        assert_eq!(obj.len(), 7, "unexpected fields in response: {obj:?}");
    }

    #[test]
    fn invite_member_dto_parses() {
        let s = r#"{"operator_email":"bob@ex.com","role":"WorkspaceEditor"}"#;
        let req: InviteMemberRequest = serde_json::from_str(s).expect("parse");
        assert_eq!(req.operator_email, "bob@ex.com");
        assert_eq!(req.role, "WorkspaceEditor");
    }

    /// Assert the module never invokes the SQL
    /// notify function from a real query. The triggers in
    /// `migrations/123_role_grants_notify_trigger.sql` fire the notify
    /// automatically on every role-grants mutation; calling it from
    /// route handlers would be redundant and a footgun.
    ///
    /// The sentinel is built at runtime by concatenating two halves so
    /// the test source itself never carries the full token literally —
    /// otherwise this very assertion would self-match.
    #[test]
    fn no_pg_notify_in_module_source() {
        let src = include_str!("workspaces.rs");
        // "pg_" + "notify(" — assembled at runtime so this test's own
        // source never carries the full token literally (or the test
        // would self-match).
        let needle: String = format!("{}{}", "pg_", "notify(");
        let offending: Vec<&str> = src
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                // Skip module-level doc comments and inline comments;
                // they describe the invariant but contain the token.
                if trimmed.starts_with("//!")
                    || trimmed.starts_with("///")
                    || trimmed.starts_with("//")
                {
                    return false;
                }
                line.contains(&needle)
            })
            .collect();
        assert!(
            offending.is_empty(),
            "workspaces.rs must not call the SQL notify function; WS-06a trigger handles it"
        );
    }

    /// Every SQL JOIN against the membership table in this module
    /// must be followed within 300 chars by the canonical tenant-isolation
    /// clause that joins through `groups.tenant_id`. `group_memberships`
    /// has no `tenant_id` column (see `migrations/109_groups.sql:19-25`);
    /// tenant isolation has to come through `groups.tenant_id`. Catches
    /// future drift if a new group JOIN is added without the
    /// tenant-isolation filter. The needle and canonical sentinel are
    /// assembled at runtime so this test's own source text never carries
    /// the full token literally — otherwise the test would self-match.
    #[test]
    fn every_group_memberships_join_carries_tenant_isolation() {
        let src = include_str!("workspaces.rs");
        // "JOIN " + "group_" + "memberships" — assembled at runtime so the
        // test's own source never carries the full token.
        let needle: String = format!("{}{}{}", "JOIN ", "group_", "memberships");
        // Canonical clause (compact, whitespace-collapsed) — also assembled
        // at runtime for the same reason. Sites use a 4-line shape with SQL
        // indentation; we compare on a whitespace-collapsed form so SQL
        // formatting drift does not defeat the assertion.
        let canonical_compact: String = format!(
            "{}{}{}",
            "JOIN ", "groups g ON g.group_id = gm.group_id", " AND g.tenant_id = rg.tenant_id",
        );

        let mut search_from = 0usize;
        let mut hits = 0usize;
        while let Some(rel) = src[search_from..].find(needle.as_str()) {
            let start = search_from + rel;
            hits += 1;
            // Skip occurrences inside comments or this test itself by
            // requiring the surrounding line to NOT be a doc/line comment.
            let line_start = src[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let line_prefix = src[line_start..start].trim_start();
            if line_prefix.starts_with("//!")
                || line_prefix.starts_with("///")
                || line_prefix.starts_with("//")
            {
                search_from = start + needle.len();
                continue;
            }
            let end = (start + needle.len() + 300).min(src.len());
            let window = &src[start..end];
            // Compact the window (collapse runs of whitespace into single
            // spaces) before checking for the canonical clause so SQL
            // indentation does not defeat the assertion.
            let compact: String = window.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                compact.contains(canonical_compact.as_str()),
                "JOIN against the membership table at byte offset {start} is not followed \
                 within 300 chars by the canonical tenant-isolation clause through \
                 groups.tenant_id. Window (compact): {compact}"
            );
            search_from = start + needle.len();
        }
        assert!(
            hits >= 2,
            "expected at least two membership-table JOIN sites (count_workspace_owners \
             and count_members); found {hits}"
        );
    }

    #[test]
    fn admin_payload_field_set_matches_spec() {
        // 9-field set, with NO `description` / `tenant_id` /
        // `template_id` / `my_role` / `updated_at`.
        let wire = WorkspaceAdminWire {
            workspace_id: Uuid::nil(),
            name: "n".into(),
            slug: "s".into(),
            created_by_email: "a@b.c".into(),
            created_at: Utc::now(),
            project_count: 3,
            member_count: 4,
            cascade_tenant_admins: false,
            status: WorkspaceStatus::Healthy,
        };
        let v = serde_json::to_value(&wire).expect("ser");
        let obj = v.as_object().expect("object");
        let keys: std::collections::BTreeSet<&str> = obj.keys().map(|k| k.as_str()).collect();
        let expected: std::collections::BTreeSet<&str> = [
            "workspace_id",
            "name",
            "slug",
            "created_by_email",
            "created_at",
            "project_count",
            "member_count",
            "cascade_tenant_admins",
            "status",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected, "admin payload field set mismatch");
        // Negative — sovereignty exclusions.
        assert!(!obj.contains_key("description"));
        assert!(!obj.contains_key("tenant_id"));
        assert!(!obj.contains_key("template_id"));
        assert!(!obj.contains_key("my_role"));
        assert!(!obj.contains_key("updated_at"));
        assert!(!obj.contains_key("deleted_at"));
        assert!(!obj.contains_key("delete_purge_after"));
    }

    // The HTTP-level cases live in
    // `crates/agentum-integration-tests/tests/ws07_workspaces_http.rs`.
    // The six load-bearing cases (slug collision, last-owner block, cascade
    // policy gate, project soft-delete cascade, grace-period visibility,
    // soft-deleted-slug reclaim) have real bodies there; the remaining
    // cases are recorded as TODO markers in the same file so they can be
    // re-instated later.

    // ───── Comments + agent_stats archive consistency + members UNION ─────────

    /// Both `delete_workspace` and `restore_workspace` must carry
    /// the louder ordering-invariant comment above their cache
    /// invalidation loops. Catches drift if a future refactor strips the
    /// explanation and someone subsequently moves the invalidation into
    /// the transaction.
    #[test]
    fn cache_invalidation_ordering_comment_present_twice() {
        let src = include_str!("workspaces.rs");
        // Assemble the needle at runtime so this test's own source text
        // doesn't self-match. The canonical comment sentinel is
        // "MUST" + " run AFTER tx.commit()".
        let needle: String = format!("{}{}", "MUST", " run AFTER tx.commit()");
        let hits = src.matches(needle.as_str()).count();
        assert_eq!(
            hits, 2,
            "expected exactly two cache-invalidation ordering comment sentinels \
             ({needle:?}) (delete_workspace + restore_workspace); found {hits}",
        );
    }

    // Three more HTTP-level cases from this block
    // (`agent_stats_excludes_archived_from_status_buckets`,
    // `list_members_returns_group_mediated_with_ws28_fields`,
    // `list_members_union_all_double_grant_paths`) live in
    // `ws07_workspaces_http.rs` as TODO markers.
}
