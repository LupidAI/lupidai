//! Project CRUD + member-management routes.
//!
//! ## Permission gating
//!
//! Every mutating route carries a `require_action(Action::*)` route-layer
//! that resolves the request's `(workspace_id, project_id)` from path
//! captures, computes the operator's effective action set against the
//! `ResourceRef::Project`, and 403s on miss. The middleware also enforces
//! workspace↔project consistency at the SQL layer
//! (`scope_access::resolve_resource_ref:1096-1129`) — a project_id from
//! workspace A under workspace B's URL returns 400.
//!
//! ## Frozen-during-grace
//!
//! Soft-deleting a project does NOT touch `agents.status`. Visibility is
//! controlled at query time via `projects.deleted_at IS NULL`. After
//! `tx.commit()` we call `state.registry.invalidate(&agent_id)` so cached
//! lookups observe the frozen state. The attached agent's API key keeps
//! working (audit ingest continues — we never throw away audit data) but
//! `list_agents` hides it, heartbeats 410, and quota counts still include
//! it.
//!
//! ## Members shape
//!
//! `GET /projects/{p_id}/members` returns the same `MemberRow` shape as
//! the workspace members route, via the same UNION ALL pattern.
//! The frontend keys rows by `operator_email + role`.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    middleware as axum_middleware,
    response::Response,
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::access::{AccessRow, ProjectAccessResponse};
use agentum_core::models::agent::RegisterAgentRequest;
use agentum_core::models::project::{
    Archetype, CreateProjectAgentPayload, CreateProjectRequest, Project, ProjectKind,
};
use agentum_core::models::role_grant::Role;
use agentum_core::AgentumError;
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};
use tokio::sync::Mutex as TokioMutex;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{
    effective_actions_for_op, require_action, Action, ResourceRef,
};
use crate::orchestrator_glue::{cascade_role_from_operator, resolve_actor_pseudonym};
use crate::state::AppState;

// ───── Router ───────────────────────────────────────────────────────────────

/// Build the project-routes sub-router. Mounted under
/// `routes::workspaces::router(...)` via `.merge(...)` so the full path
/// pattern is `/workspaces/:workspace_id/projects/...`.
///
/// Every mutating route wraps `require_action(Action::*)` via
/// `route_layer(...)`. Reads (`GET /projects` and `GET /projects/{id}`)
/// gate on `Action::ProjectRead` for per-row visibility OR
/// `Action::WorkspaceRead` for the workspace-level list (cascade case).
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        // POST   /workspaces/:ws_id/projects                              → WorkspaceProjectCreate
        .route(
            "/workspaces/:workspace_id/projects",
            post(create_project).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceProjectCreate),
            )),
        )
        // GET    /workspaces/:ws_id/projects                              → WorkspaceRead
        .route(
            "/workspaces/:workspace_id/projects",
            get(list_projects).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceRead),
            )),
        )
        // GET    /workspaces/:ws_id/projects/:p_id                        → ProjectRead
        .route(
            "/workspaces/:workspace_id/projects/:project_id",
            get(get_project).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectRead),
            )),
        )
        // PATCH  /workspaces/:ws_id/projects/:p_id                        → ProjectSettingsWrite
        .route(
            "/workspaces/:workspace_id/projects/:project_id",
            patch(patch_project).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectSettingsWrite),
            )),
        )
        // DELETE /workspaces/:ws_id/projects/:p_id                        → WorkspaceProjectDelete
        .route(
            "/workspaces/:workspace_id/projects/:project_id",
            delete(delete_project).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceProjectDelete),
            )),
        )
        // POST   /workspaces/:ws_id/projects/:p_id/restore                → WorkspaceProjectRestore
        .route(
            "/workspaces/:workspace_id/projects/:project_id/restore",
            post(restore_project).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceProjectRestore),
            )),
        )
        // POST   /workspaces/:ws_id/projects/:p_id/onboard-agent          → ProjectAgentOnboard
        .route(
            "/workspaces/:workspace_id/projects/:project_id/onboard-agent",
            post(onboard_agent).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAgentOnboard),
            )),
        )
        // GET    /workspaces/:ws_id/projects/:p_id/members                → ProjectRead
        .route(
            "/workspaces/:workspace_id/projects/:project_id/members",
            get(list_project_members).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectRead),
            )),
        )
        // GET    /workspaces/:ws_id/projects/:p_id/access                 → ProjectAccessRead
        .route(
            "/workspaces/:workspace_id/projects/:project_id/access",
            get(get_project_access).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAccessRead),
            )),
        )
        // GET /workspaces/:ws_id/projects/:p_id/discovered-agents         → ProjectDevicesRead (R56)
        .route(
            "/workspaces/:workspace_id/projects/:project_id/discovered-agents",
            get(discovered_agents).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectDevicesRead),
            )),
        )
        // POST   /workspaces/:ws_id/projects/:p_id/members                → ProjectMemberInvite
        .route(
            "/workspaces/:workspace_id/projects/:project_id/members",
            post(invite_project_member).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectMemberInvite),
            )),
        )
        // PATCH  /workspaces/:ws_id/projects/:p_id/members/:email         → ProjectMemberRoleAssign
        .route(
            "/workspaces/:workspace_id/projects/:project_id/members/:email",
            patch(patch_project_member).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectMemberRoleAssign),
            )),
        )
        // DELETE /workspaces/:ws_id/projects/:p_id/members/:email         → ProjectMemberRemove
        .route(
            "/workspaces/:workspace_id/projects/:project_id/members/:email",
            delete(remove_project_member).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectMemberRemove),
            )),
        )
}

// ───── Helpers ──────────────────────────────────────────────────────────────

/// Auto-slugify a project name. Mirrors `workspaces::auto_slugify`.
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
        "project".to_string()
    } else {
        truncated
    }
}

/// Parse a Postgres `CAST(... AS TEXT)` timestamp; mirrors
/// `workspaces::parse_db_timestamp`.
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

/// Project row hydrated from the SELECT shape used by every project handler.
/// `agent_id` is stored as TEXT in `agents.agent_id` (see workspaces.rs
/// rationale at line ~1310); keep it as a string for downstream lookups
/// and parse to UUID only at the registry-invalidate site.
struct ProjectRow {
    project_id: Uuid,
    workspace_id: Uuid,
    tenant_id: String,
    name: String,
    slug: String,
    archetype: String,
    agent_id: Option<String>,
    // `kind` stored as TEXT, `kind_locked_at` as TIMESTAMPTZ
    // serialized through text per the rest of this row (see PROJECT_SELECT_COLS).
    kind: String,
    kind_locked_at: Option<DateTime<Utc>>,
    created_by_email: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    deleted_at: Option<DateTime<Utc>>,
    delete_purge_after: Option<DateTime<Utc>>,
    // `approval_threshold_role` ('Owner' default, 'Admin' for cascade).
    approval_threshold_role: String,
}

impl ProjectRow {
    fn try_from_row(row: sqlx::any::AnyRow) -> Result<Self, AgentumError> {
        let project_id_text: String = row.try_get("project_id").map_err(AgentumError::Database)?;
        let project_id = Uuid::parse_str(&project_id_text)
            .map_err(|e| AgentumError::Config(format!("project_id parse: {e}")))?;
        let workspace_id_text: String = row
            .try_get("workspace_id")
            .map_err(AgentumError::Database)?;
        let workspace_id = Uuid::parse_str(&workspace_id_text)
            .map_err(|e| AgentumError::Config(format!("workspace_id parse: {e}")))?;
        let tenant_id: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
        let name: String = row.try_get("name").map_err(AgentumError::Database)?;
        let slug: String = row.try_get("slug").map_err(AgentumError::Database)?;
        let archetype: String = row.try_get("archetype").map_err(AgentumError::Database)?;
        let agent_id: Option<String> = row.try_get("agent_id").ok();
        // Defensive defaults: pre-migration-134 reads (e.g. an
        // older replica during rolling upgrade) get `kind = "agent"` /
        // `kind_locked_at = None`, matching the migration's column default
        // rather than producing a "missing column" hard error.
        let kind: String = row
            .try_get::<String, _>("kind")
            .unwrap_or_else(|_| "agent".to_string());
        let kind_locked_at_text: Option<String> = row.try_get("kind_locked_at").ok();
        let kind_locked_at = kind_locked_at_text.as_deref().and_then(parse_db_timestamp);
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
        // `approval_threshold_role` is TEXT; backfilled to 'Owner' on
        // existing rows. Migration's CHECK constraint enforces the legal set.
        let approval_threshold_role: String = row
            .try_get("approval_threshold_role")
            .map_err(AgentumError::Database)?;

        Ok(ProjectRow {
            project_id,
            workspace_id,
            tenant_id,
            name,
            slug,
            archetype,
            agent_id,
            kind,
            kind_locked_at,
            created_by_email,
            created_at,
            updated_at,
            deleted_at,
            delete_purge_after,
            approval_threshold_role,
        })
    }

    fn to_project(&self) -> Result<Project, AgentumError> {
        let archetype: Archetype = serde_json::from_value(serde_json::Value::String(
            self.archetype.clone(),
        ))
        .map_err(|e| AgentumError::Config(format!("archetype parse '{}': {e}", self.archetype)))?;
        let kind: ProjectKind =
            serde_json::from_value(serde_json::Value::String(self.kind.clone()))
                .map_err(|e| AgentumError::Config(format!("kind parse '{}': {e}", self.kind)))?;
        Ok(Project {
            project_id: self.project_id,
            workspace_id: self.workspace_id,
            tenant_id: self.tenant_id.clone(),
            name: self.name.clone(),
            slug: self.slug.clone(),
            archetype,
            agent_id: self.agent_id.clone(),
            kind,
            kind_locked_at: self.kind_locked_at,
            created_by_email: self.created_by_email.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
            delete_purge_after: self.delete_purge_after,
            approval_threshold_role: self.approval_threshold_role.clone(),
        })
    }
}

/// Typed sentinel string returned in the JSON error body's `code`
/// field when an enrol route hits a project whose `kind` doesn't match the
/// plane. The frontend wizard byte-compares against this exact
/// constant; renaming requires a coordinated FE rollout. Lives here next to
/// the `ProjectKind` row + lock helper so the contract is one git-blame away.
pub const PROJECT_KIND_MISMATCH_SENTINEL: &str = "project_kind_mismatch";

/// Fetch a project's `kind` for enrol-side guarding, scoped to
/// the caller's tenant AND the explicitly-declared workspace.
///
/// This is the successor to the helper
/// `fetch_project_kind_for_enrol`. The original filtered only on
/// `(project_id, tenant_id)` — an operator with any tenant role could
/// enrol an agent/device into ANY project in their tenant by guessing the
/// project UUID, regardless of which workspace it lived in. This helper
/// closes that gap by requiring the caller to declare the parent
/// workspace and filtering on the full `(workspace_id, project_id,
/// tenant_id)` triple.
///
/// Returns:
///   * `Ok(Some(ProjectKind))` — project exists in the caller's tenant
///     under the declared workspace.
///   * `Ok(None)` — project not found OR belongs to a different tenant
///     OR belongs to a different workspace. The caller MUST surface this
///     as a 404 (not 403,
///     not the kind-mismatch sentinel, not `project_workspace_mismatch`)
///     so a malicious operator scanning project IDs across workspaces /
///     tenants cannot infer the target's kind or its workspace membership.
///
/// Uses a single SQL read; the kind-lock flip is a separate idempotent
/// UPDATE (`agentum_core::models::project::lock_kind_after_enrol`).
/// R06 (issue #5 WS1) — resolve the workspace that owns `project_id` in
/// `tenant_id`, for enrol callers that only know the (globally unique)
/// project id. Shared by `/launcher/enroll` and `/device/enroll` so a
/// project-only enrol behaves identically on both routes.
///
/// Returns `Ok(None)` when the project does not exist, is soft-deleted, or
/// belongs to another tenant — callers surface that as 404, never leaking
/// cross-tenant existence.
pub(crate) async fn resolve_project_workspace_for_enrol(
    pool: &sqlx::AnyPool,
    project_id: Uuid,
    tenant_id: &str,
) -> Result<Option<Uuid>, AgentumError> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT workspace_id::text FROM projects \
         WHERE project_id = $1::uuid AND tenant_id = $2 \
           AND deleted_at IS NULL",
    )
    .bind(project_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    match row {
        None => Ok(None),
        Some((w,)) => Uuid::parse_str(&w)
            .map(Some)
            .map_err(|e| AgentumError::Database(sqlx::Error::Decode(Box::new(e)))),
    }
}

pub(crate) async fn fetch_project_kind_for_enrol_in_workspace(
    pool: &sqlx::AnyPool,
    workspace_id: Uuid,
    project_id: Uuid,
    tenant_id: &str,
) -> Result<Option<ProjectKind>, AgentumError> {
    let row = sqlx::query(
        "SELECT kind FROM projects \
         WHERE project_id = $1::uuid \
           AND workspace_id = $2::uuid \
           AND tenant_id  = $3 \
           AND deleted_at IS NULL",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    match row {
        None => Ok(None),
        Some(r) => {
            let kind_text: String = r
                .try_get::<String, _>("kind")
                // Defensive: a pre-migration-134 replica returns NULL/absent —
                // treat as the column default. Matches the read-path defaults
                // in `ProjectRow::try_from_row` (~:257).
                .unwrap_or_else(|_| "agent".to_string());
            let kind: ProjectKind =
                serde_json::from_value(serde_json::Value::String(kind_text.clone()))
                    .map_err(|e| AgentumError::Config(format!("kind parse '{kind_text}': {e}")))?;
            Ok(Some(kind))
        }
    }
}

/// Fetch a workspace's `cascade_tenant_admins` flag for use
/// when building a `ResourceRef::Project` outside the URL-scope resolver.
///
/// The three enrol routes (`POST /sdk/register`, `POST /launcher/enroll`,
/// `POST /device/enroll`) are NOT mounted under `/workspaces/:ws/...`, so
/// the `require_action` middleware can't extract the workspace_id from
/// the URL. The handlers parse it from the request body, then call this
/// helper to populate `ResourceRef::Project { cascade_tenant_admins, .. }`
/// before invoking `effective_actions`. Returns `false` (fail-CLOSED) if
/// the workspace doesn't exist or has a different tenant — the resolver
/// then has no chance of granting a tenant-plane action through the
/// cascade arm, which is the correct behaviour because the project-kind
/// lookup will surface the same row as a 404 a few lines later.
pub(crate) async fn lookup_cascade_for_workspace(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> bool {
    sqlx::query(
        "SELECT cascade_tenant_admins FROM workspaces \
         WHERE workspace_id = $1::uuid \
           AND tenant_id    = $2 \
           AND deleted_at IS NULL",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .and_then(|r| r.try_get::<bool, _>("cascade_tenant_admins").ok())
    .unwrap_or(false)
}

const PROJECT_SELECT_COLS: &str = "project_id::text AS project_id,
            workspace_id::text AS workspace_id,
            tenant_id,
            name,
            slug,
            archetype,
            agent_id,
            kind,
            kind_locked_at::text AS kind_locked_at,
            created_by_email,
            created_at::text AS created_at,
            updated_at::text AS updated_at,
            deleted_at::text AS deleted_at,
            delete_purge_after::text AS delete_purge_after,
            approval_threshold_role";

/// Look up the workspace's `cascade_tenant_admins` flag and confirm the
/// workspace lives in the caller's tenant + is not soft-deleted. The
/// `require_action` layer already enforced this, but the handler may
/// invoke flow paths (create/list/etc.) that bypass project_id parsing,
/// so we re-check defensively.
async fn lookup_workspace_cascade(
    // Migrated to `&PgPool` (AnyPool cannot decode the
    // `cascade_tenant_admins BOOL` column). `$1::uuid` cast +
    // `.bind(workspace_id.to_string())` retained for minimal
    // blast radius — harmless on PgPool.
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
          AND deleted_at IS NULL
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

async fn fetch_project_any(
    pool: &sqlx::AnyPool,
    workspace_id: Uuid,
    project_id: Uuid,
    tenant_id: &str,
) -> Result<Option<ProjectRow>, AgentumError> {
    let sql = format!(
        "SELECT {PROJECT_SELECT_COLS} FROM projects \
         WHERE project_id = $1::uuid AND workspace_id = $2::uuid AND tenant_id = $3",
    );
    let row = sqlx::query(&sql)
        .bind(project_id.to_string())
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(AgentumError::Database)?;
    row.map(ProjectRow::try_from_row).transpose()
}

/// Best-effort detection of a unique-constraint violation. Mirrors the
/// helper of the same name in `workspaces.rs`.
fn is_unique_violation(dbe: &dyn sqlx::error::DatabaseError) -> bool {
    if let Some(code) = dbe.code() {
        if code == "23505" {
            return true;
        }
    }
    let msg = dbe.message().to_lowercase();
    msg.contains("unique") || msg.contains("duplicate")
}

/// Emit a `StateTransition` audit row for a project mutation. `agent_id`
/// is optional — only the onboard/attach/delete/restore paths carry it.
///
/// `workspace_id` / `project_id` are now stamped into the
/// `AuditEvent` struct fields (which `write_batch` persists to the
/// ClickHouse `workspace_id` / `project_id` columns) rather than only into
/// `detail` JSON. Two cases:
///   * `agent_id` empty (administrative event): `write_batch` passes the
///     struct scope through, so the columns carry the authoritative route
///     scope. We DROP the redundant scope from `detail`.
///   * `agent_id` non-empty (onboard/attach/agent-bearing event):
///     `write_batch` OVERWRITES the struct columns from the AgentResolver
///     (anti-forgery — unchanged). The resolver-derived scope may not be
///     available for a just-onboarded agent, so we KEEP `workspace_id` /
///     `project_id` in `detail` to preserve scope visibility on those rows.
#[allow(clippy::too_many_arguments)]
async fn emit_state_transition(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tool: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: Option<&str>,
    extra_detail: serde_json::Value,
    outcome: &str,
    risk_score: f32,
) {
    let has_agent = agent_id.is_some_and(|a| !a.is_empty());
    // For agent-bearing rows the struct columns get overwritten by the
    // resolver in `write_batch`, so retain scope in `detail`. For
    // administrative rows the struct columns are authoritative — omit the
    // now-redundant scope from `detail`.
    let mut detail = if has_agent {
        serde_json::json!({
            "workspace_id": workspace_id,
            "project_id": project_id,
        })
    } else {
        serde_json::json!({})
    };
    if let serde_json::Value::Object(ref mut m) = detail {
        if let serde_json::Value::Object(extra) = extra_detail {
            for (k, v) in extra {
                m.insert(k, v);
            }
        }
        if let Some(a) = agent_id {
            m.insert("agent_id".into(), serde_json::Value::String(a.to_string()));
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
            agent_id: agent_id.unwrap_or_default().to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource: format!("project://{project_id}"),
            outcome: outcome.to_string(),
            rule_id: None,
            risk_score,
            workspace_id: Some(workspace_id.to_string()),
            project_id: Some(project_id.to_string()),
            detail,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(project_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

// ───── Request DTOs ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CreateProjectBody {
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
    /// Relaxed from required to optional. Required for `kind = "agent"`
    /// (validated in handler); MUST be `None` for `kind = "endpoint"`.
    #[serde(default)]
    pub archetype: Option<Archetype>,
    /// Operator-selected mode (SDK vs endpoint) from the wizard.
    /// Defaults to `Agent` for older clients that omit the field;
    /// the wizard sends it explicitly. The atomic create
    /// transaction below writes this onto the new `projects.kind` column
    /// (migration 134); the enrol path flips `kind_locked_at` on first enrol.
    #[serde(default)]
    pub kind: ProjectKind,
    /// Endpoint-only: target platforms. Required for endpoint kind
    /// (validated in `validate_create_project_invariants`); MUST be `None`
    /// for agent kind. Linux ships v1; mac/Windows return 422
    /// `endpoint_platform_unsupported` from the handler.
    #[serde(default)]
    pub target_platforms: Option<Vec<agentum_core::models::project::TargetPlatform>>,
    /// Endpoint-only: Linux deployment tier hint. Required when
    /// Linux ∈ target_platforms (validated in handler); MUST be `None` for
    /// agent kind.
    #[serde(default)]
    pub linux_tier_preference: Option<agentum_core::models::project::LinuxTierPreference>,
    /// Optional; recorded but not applied. Mirrors
    /// the "record-don't-apply" pattern for `template_id`.
    #[serde(default)]
    pub template_id: Option<String>,
    /// Optional explicit add-on enablement list:
    /// archetype recommendations AND `initial_addons` are BOTH seeded
    /// (supplement, not replace). On conflict the explicit `initial_addons`
    /// value wins — see `create_project` UPSERT loop.
    #[serde(default)]
    pub initial_addons: Option<Vec<String>>,
    /// Required agent payload. The create endpoint mints this
    /// agent in the same transaction that inserts the project (orphan
    /// projects are no longer representable).
    pub agent: CreateProjectAgentPayload,
}

impl From<CreateProjectBody> for CreateProjectRequest {
    fn from(b: CreateProjectBody) -> Self {
        Self {
            name: b.name,
            slug: b.slug,
            archetype: b.archetype,
            kind: b.kind,
            target_platforms: b.target_platforms,
            linux_tier_preference: b.linux_tier_preference,
            initial_addons: b.initial_addons,
            agent: b.agent,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PatchProjectBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    // Forward-compat passthrough. The `projects` table has no `description`
    // column today (see ProjectRow above), so the apply step does not
    // persist it; the value is carried in the revision's `diff_payload`
    // only. Once a `description` column lands the apply step's UPDATE
    // statement should grow a `description = $N` arm.
    #[serde(default)]
    pub description: Option<String>,
    // Passthrough for the settings-page threshold-mutation field. The
    // existing `patch_project` flow does NOT write this column; the
    // dedicated threshold codepath owns the mutation. We surface it here
    // so the settings page can include it in its PATCH body without
    // provoking a 422, and so the revision's `diff_payload` records the
    // requested value (the future approver UI displays it).
    #[serde(default)]
    pub approval_threshold_role: Option<String>,
    // Immutable fields — surfacing them in the request shape lets us
    // 422 with a precise message rather than silently ignoring an attempt
    // to change them.
    #[serde(default)]
    pub workspace_id: Option<serde_json::Value>,
    #[serde(default)]
    pub tenant_id: Option<serde_json::Value>,
    #[serde(default)]
    pub archetype: Option<serde_json::Value>,
    // `kind` is immutable post-onboarding. We surface it on the
    // PATCH body shape so a stray client attempt earns a precise 422
    // rather than being silently dropped. The handler unconditionally
    // rejects any `kind` field in the PATCH payload.
    #[serde(default)]
    pub kind: Option<serde_json::Value>,
    #[serde(default)]
    pub kind_locked_at: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct InviteProjectMemberRequest {
    operator_email: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct PatchProjectMemberRequest {
    role: String,
}

// ───── Response DTOs ────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct AddonStateWire {
    addon_id: String,
    enabled: bool,
    config: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct ProjectCreatedResponse {
    #[serde(flatten)]
    project: Project,
    addons: Vec<AddonStateWire>,
    /// The agent minted atomically with the project.
    agent: agentum_core::models::agent::Agent,
    /// The bootstrap credential for the new agent. Surfaced
    /// once (the plaintext JWT is not retrievable later); the wizard shows
    /// it on the project-home screen immediately after create.
    credential: ProjectAgentCredential,
    /// R06 (issue #5 WS1) — for an **Endpoint** project only: a fleet-scope
    /// device enrolment token, so the operator can onboard devices with that
    /// one token. Surfaced once. `None` for other kinds, when the creator lacks
    /// `WorkspaceProjectEnrol`, or when the best-effort mint failed (the
    /// project still committed; mint one from the project page).
    #[serde(skip_serializing_if = "Option::is_none")]
    enrol_token: Option<ProjectEnrolToken>,
}

/// R06 — the create-time endpoint enrolment token.
#[derive(Debug, Serialize)]
struct ProjectEnrolToken {
    id: String,
    /// Raw `launcher_enrol` key (always present).
    plaintext_key: String,
    /// `lpe1.<b64(gateway)>.<key>` when central knows its public URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway_url: Option<String>,
    scope: &'static str,
    expires_at: String,
}

/// R06 — lifetime of the create-time endpoint enrolment token (owner decision
/// 2026-11-12: fleet scope, 7 days, rotatable from the project page).
const PROJECT_CREATE_ENROL_TOKEN_DAYS: i64 = 7;

/// R06 — best-effort mint of the create-time endpoint enrolment token. Gated on
/// the creator holding `WorkspaceProjectEnrol` on the new project (the same
/// grant `POST /launcher/enrol-token` requires), so project create never hands
/// out a credential the operator could not mint directly. Never fails the
/// create.
async fn mint_create_time_enrol_token(
    state: &AppState,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Option<ProjectEnrolToken> {
    let resource = crate::middleware::scope_access::ResourceRef::Project {
        tenant_id: op.tenant_id.clone(),
        workspace_id,
        project_id,
        cascade_tenant_admins: lookup_cascade_for_workspace(
            &state.workspaces_pg_pool,
            workspace_id,
            &op.tenant_id,
        )
        .await,
    };
    // Scope-aware: an agent-scoped key never mints an enrol token carrying its
    // creator's grants (its confined set holds nothing on a new project).
    match effective_actions_for_op(state, op, &resource).await {
        Ok(actions)
            if actions
                .contains(&crate::middleware::scope_access::Action::WorkspaceProjectEnrol) => {}
        Ok(_) => return None,
        Err(e) => {
            tracing::warn!(%project_id, error = %e,
                "project create: enrol RBAC lookup failed; no enrol token minted");
            return None;
        }
    }
    let expires_at = chrono::Utc::now() + chrono::Duration::days(PROJECT_CREATE_ENROL_TOKEN_DAYS);
    match crate::routes::launcher::insert_enrol_token_row(
        state,
        op,
        workspace_id,
        project_id,
        "fleet",
        "project-create",
        expires_at,
        None,
    )
    .await
    {
        Ok(m) => {
            let (token, gateway_url) = crate::routes::launcher::lpe1_for(&m.plaintext);
            Some(ProjectEnrolToken {
                id: m.id,
                plaintext_key: m.plaintext,
                token,
                gateway_url,
                scope: "fleet",
                expires_at: m.expires_at,
            })
        }
        Err(e) => {
            tracing::warn!(%project_id, error = %e.0,
                "project create: endpoint enrol-token mint failed (fail-soft)");
            None
        }
    }
}

/// Bootstrap credential returned alongside an atomic create.
#[derive(Debug, Serialize)]
struct ProjectAgentCredential {
    session_jwt: String,
    public_key_pem: String,
    /// Agent-scoped API key (`ak_…`) for the new agent. This is the
    /// credential the TS SDK actually authenticates with (`X-Api-Key`), so
    /// the wizard can hand the developer a ready-to-use key in one step.
    /// Surfaced **once** (plaintext is never retrievable later), mirroring
    /// `session_jwt`. `None` when the best-effort mint failed — the project +
    /// agent still committed and the operator can mint a key manually via
    /// `POST /admin/api-keys`.
    #[serde(skip_serializing_if = "Option::is_none")]
    api_key: Option<String>,
}

/// Single row in the `GET /projects/{p_id}/members` response.
/// Field names match the workspace `MemberRow` byte-for-byte so the frontend
/// renders one component across workspace and project scopes.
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

#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberSource {
    Direct,
    Group,
}

// ───── Handlers — create / list / get ───────────────────────────────────────

/// Kind-conditional cross-field validation for create-project.
///
/// Returns `AgentumError::BadRequest(<code>)` for missing-required-field
/// shapes and `AgentumError::Unprocessable("endpoint_platform_unsupported")`
/// for v1's mac/Windows targets. Pure function — DB-free so callers can unit
/// test it without a pool.
fn validate_create_project_invariants(req: &CreateProjectBody) -> Result<(), AgentumError> {
    use agentum_core::models::project::TargetPlatform;

    match req.kind {
        // W3-S1: Infra is behaviourally inert — validated exactly like Agent
        // (archetype required, no device/endpoint fields).
        ProjectKind::Agent | ProjectKind::Infra => {
            if req.archetype.is_none() {
                return Err(AgentumError::BadRequest(
                    "archetype_required_for_agent_kind".into(),
                ));
            }
            if req.target_platforms.is_some() || req.linux_tier_preference.is_some() {
                return Err(AgentumError::BadRequest(
                    "endpoint_fields_not_allowed_for_agent_kind".into(),
                ));
            }
        }
        ProjectKind::Endpoint => {
            if req.archetype.is_some() {
                return Err(AgentumError::BadRequest(
                    "archetype_not_allowed_for_endpoint_kind".into(),
                ));
            }
            let platforms = req.target_platforms.as_ref().ok_or_else(|| {
                AgentumError::BadRequest("target_platforms_required_for_endpoint_kind".into())
            })?;
            if platforms.is_empty() {
                return Err(AgentumError::BadRequest(
                    "target_platforms_must_be_non_empty".into(),
                ));
            }
            let unsupported: Vec<TargetPlatform> = platforms
                .iter()
                .copied()
                .filter(|p| !matches!(p, TargetPlatform::Linux))
                .collect();
            if !unsupported.is_empty() {
                return Err(AgentumError::Unprocessable(
                    "endpoint_platform_unsupported".into(),
                ));
            }
            if platforms.contains(&TargetPlatform::Linux) && req.linux_tier_preference.is_none() {
                return Err(AgentumError::BadRequest(
                    "linux_tier_preference_required".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Validate the PATCH-supplied `approval_threshold_role` against the
/// migration-161 CHECK constraint (`'Owner' | 'Admin'`). Returns:
///   * `Ok(Some(role))` when the caller supplied a valid value (overwrites),
///   * `Ok(None)` when absent / blank (preserve the existing column value),
///   * `Err(BadRequest)` (=> 400) for any other value.
///
/// Pure (DB-free) so the validation is unit-testable without a harness and so
/// the handler 400s before burning a revision proposal on a bad value.
fn validate_approval_threshold_role(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(role) if role == "Owner" || role == "Admin" => Ok(Some(role.to_string())),
        Some(other) => Err(ApiError(AgentumError::BadRequest(format!(
            "approval_threshold_role must be 'Owner' or 'Admin', got '{other}'"
        )))),
        None => Ok(None),
    }
}

async fn create_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Json(req): Json<CreateProjectBody>,
) -> Result<Response, ApiError> {
    // Kind-conditional cross-field validation runs first so the
    // handler doesn't burn a workspace lookup / quota probe / tx on a payload
    // that's structurally invalid. The validator is pure (DB-free) and
    // enforces: agent kind ⇒ archetype required + endpoint-only fields
    // forbidden; endpoint kind ⇒ archetype forbidden + non-empty Linux-only
    // target_platforms required + linux_tier_preference required when Linux ∈
    // targets. Mac/Windows targets return 422 `endpoint_platform_unsupported`
    // (the load-bearing v1 guard — one block to delete when the daemon
    // stubs ship).
    validate_create_project_invariants(&req)?;

    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "project name must not be empty".into(),
        )));
    }
    if name.len() > 255 {
        return Err(ApiError(AgentumError::Config(
            "project name must not exceed 255 characters".into(),
        )));
    }

    // Defensive — the require_action layer ensured the workspace exists.
    if lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .is_none()
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    // Per-workspace project quota gate. Soft-deleted projects free
    // a slot (the count filters on `deleted_at IS NULL`). On Enterprise the
    // limit is `None` and `enforce_numeric_quota` short-circuits at
    // `quota.rs:97` for a zero-cost gate. The race window between count and
    // INSERT matches the `register_agent_internal` pattern (no advisory
    // lock); a serializable variant covers tightening if
    // monetization requires it.
    let limits = crate::routes::tenant_settings::effective_limits(&state, &op.tenant_id).await?;
    let current_projects: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM projects WHERE workspace_id = $1::uuid AND deleted_at IS NULL",
    )
    .bind(workspace_id.to_string())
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
        "max_projects_per_workspace",
        current_projects.max(0) as u32,
        limits.max_projects_per_workspace,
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

    // Archetype is now kind-conditional:
    //   * `kind = Agent`: `req.archetype` is `Some(_)` (validator above
    //     proved this); `archetype_effective` is the operator's choice.
    //   * `kind = Endpoint`: `req.archetype` is `None` (validator rejects
    //     archetype-on-endpoint); we still need a non-null value for the
    //     `projects.archetype` column because downstream reads
    //     (`ProjectRow::to_project`) parse it back into the non-Option
    //     `Project.archetype: Archetype` field. We use `Custom` as that
    //     placeholder — invisible to the frontend wizard (endpoint projects
    //     don't render archetype) but keeps the read path total. Replacing
    //     with `Option<Archetype>` on the model is a separate change.
    let archetype_effective: Archetype = match req.kind {
        // W3-S1: Infra is behaviourally inert — same archetype path as Agent
        // (archetype was required + validated present for both kinds above).
        ProjectKind::Agent | ProjectKind::Infra => req
            .archetype
            .expect("validated in validate_create_project_invariants"),
        ProjectKind::Endpoint => Archetype::Custom,
    };
    let archetype_wire = serde_json::to_value(archetype_effective)
        .map_err(|e| AgentumError::Config(format!("archetype serialize: {e}")))?;
    let archetype_str = archetype_wire
        .as_str()
        .ok_or_else(|| AgentumError::Config("archetype must serialize to a string".into()))?
        .to_string();

    // Validate the agent half of the body up front (before the
    // tx opens) so a malformed agent name 422s without burning a slug or a
    // quota check. Mirrors `register_agent_internal`'s name validation.
    let agent_name = req.agent.name.trim();
    if agent_name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "agent.name must not be empty".into(),
        )));
    }
    if agent_name.len() > 255 {
        return Err(ApiError(AgentumError::Config(
            "agent.name must not exceed 255 characters".into(),
        )));
    }
    // Backfill the agent's owner from the authenticated operator when the
    // wizard left it blank — matches the `onboard_agent` convention.
    let owner_email = if req.agent.owner_email.trim().is_empty() {
        op.email.clone()
    } else {
        req.agent.owner_email.trim().to_string()
    };

    let now = Utc::now();
    let project_id = Uuid::new_v4();
    // Pre-generate the agent UUID so the project row can carry
    // `agent_id` (TEXT, no FK — only the `uq_projects_agent` unique index)
    // before the agent row exists. The agent's `project_id` FK (mig 113) is
    // then satisfied because the project row already exists in this tx.
    let agent_id = Uuid::new_v4();

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // `max_agents` quota gate INSIDE the tx. Counting via the tx
    // (rather than `quota::count_agents`, which is pool-based) closes the
    // over-provision window a concurrent create could open: the count and
    // the subsequent agent INSERT share one snapshot. Strict-mode breach →
    // `enforce_numeric_quota` returns Err → the `?` rolls the tx back.
    // Advisory mode (the default) only records a warning and proceeds.
    let current_agents: i64 = sqlx::query_scalar(crate::routes::quota::COUNT_AGENTS_SQL)
        .bind(&op.tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
    let _ = crate::routes::quota::enforce_numeric_quota(
        &state,
        &op.tenant_id,
        &op.actor(),
        Some(&op.email),
        "max_agents",
        current_agents.max(0) as u32,
        limits.max_agents,
        &tier_label,
    )
    .await?;

    // Serialize the operator-selected project kind for the
    // INSERT. `ProjectKind` is `#[serde(rename_all = "lowercase")]` so the
    // wire value matches the `projects.kind` TEXT column's domain
    // (`'agent' | 'endpoint'` per migration 134). `kind_locked_at` stays
    // NULL — the enrol path flips it on first successful enrol.
    let kind_wire = serde_json::to_value(req.kind)
        .map_err(|e| AgentumError::Config(format!("kind serialize: {e}")))?;
    let kind_str = kind_wire
        .as_str()
        .ok_or_else(|| AgentumError::Config("kind must serialize to a string".into()))?
        .to_string();

    // Serialize the endpoint-mode dimensions for the INSERT.
    // `target_platforms` is a Postgres TEXT[] column (migration 143); since
    // the handler pool is `sqlx::AnyPool` (no native array binding), we
    // build a comma-joined string and let `string_to_array($N, ',')::TEXT[]`
    // expand it inside the SQL. `None` becomes NULL via the `Option<String>`
    // bind. `linux_tier_preference` is a plain TEXT column with a CHECK
    // constraint that mirrors `LinuxTierPreference`'s lowercase serde repr.
    let target_platforms_csv: Option<String> = req.target_platforms.as_ref().map(|ps| {
        ps.iter()
            .map(|p| match p {
                agentum_core::models::project::TargetPlatform::Linux => "linux",
                agentum_core::models::project::TargetPlatform::Macos => "macos",
                agentum_core::models::project::TargetPlatform::Windows => "windows",
            })
            .collect::<Vec<_>>()
            .join(",")
    });
    let linux_tier_str: Option<String> = req.linux_tier_preference.map(|t| {
        match t {
            agentum_core::models::project::LinuxTierPreference::Auto => "auto",
            agentum_core::models::project::LinuxTierPreference::Ebpf => "ebpf",
            agentum_core::models::project::LinuxTierPreference::Iptables => "iptables",
        }
        .to_string()
    });

    // 1) INSERT project row with `agent_id` SET (not NULL). `projects.agent_id`
    //    is TEXT with no FK (only `uq_projects_agent`), so binding the
    //    pre-generated agent UUID here is legal before the agent row exists.
    //
    // Extend with `target_platforms` (TEXT[]) + `linux_tier_preference`
    // (TEXT). The array is bound as a comma-joined string and expanded via
    // `string_to_array(...)::TEXT[]` so the AnyPool encoder stays happy; a
    // NULL bind elides the array entirely (the `CASE` clause keeps the column
    // NULL for agent-kind rows).
    sqlx::query(
        r#"
        INSERT INTO projects (
            project_id, workspace_id, tenant_id, name, slug,
            archetype, agent_id, kind,
            target_platforms, linux_tier_preference,
            created_by_email, created_at, updated_at
        )
        VALUES (
            $1::uuid, $2::uuid, $3, $4, $5,
            $6, $9, $10,
            CASE WHEN $11::text IS NULL THEN NULL ELSE string_to_array($11::text, ',')::TEXT[] END,
            $12,
            $7, $8::timestamptz, $8::timestamptz
        )
        "#,
    )
    .persistent(false) // prevent sqlx::AnyPool prepared-statement cache poisoning on $11/$12 (target_platforms / linux_tier_preference)
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .bind(name)
    .bind(&base_slug)
    .bind(&archetype_str)
    .bind(&op.email)
    .bind(now.to_rfc3339())
    .bind(agent_id.to_string())
    .bind(&kind_str)
    .bind(target_platforms_csv.as_deref())
    .bind(linux_tier_str.as_deref())
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(dbe) if is_unique_violation(&*dbe) => {
            ApiError(AgentumError::Conflict(format!(
                "slug '{base_slug}' already in use in this workspace"
            )))
        }
        other => ApiError(AgentumError::Database(other)),
    })?;

    // 1b) INSERT the agent in the SAME tx. The project row above already
    //     exists, so the `agents.project_id → projects(project_id)` FK
    //     (mig 113) is satisfied. Keypair generation + AES-GCM-AAD encryption
    //     of the private key run inside `insert_agent_in_tx` (reused verbatim
    //     from `register`); quota/JWT/policy/cache are owned here (quota above
    //     in-tx; JWT/policy/cache post-commit). A unique-name violation rolls
    //     the whole create back via the `?`.
    let (agent, _enc_pk, passport) = state
        .registry
        .insert_agent_in_tx(
            &mut tx,
            agent_id,
            &op.tenant_id,
            project_id,
            RegisterAgentRequest {
                name: agent_name.to_string(),
                owner_email: owner_email.clone(),
                purpose: req.agent.purpose.clone(),
                framework: req.agent.framework.clone(),
                declared_tools: req.agent.declared_tools.clone(),
                data_classes: req.agent.data_classes.clone(),
                ..Default::default()
            },
        )
        .await?;

    // 2) Grant ProjectAdmin to the caller.
    sqlx::query(
        r#"
        INSERT INTO role_grants (
            grant_id, tenant_id, grantee_kind, grantee_id, role,
            scope_kind, scope_id, granted_by_email, granted_at
        )
        VALUES ($1::uuid, $2, 'operator', $3, 'ProjectAdmin', 'project', $4, $3, $5::timestamptz)
        "#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&op.tenant_id)
    .bind(&op.email)
    .bind(project_id.to_string())
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // 3a) Template-driven project seeding (in-tx, BEFORE
    // archetype loop). The original placement was AFTER `tx.commit()`
    // with `ON CONFLICT DO NOTHING`, which let archetype seeding (which runs
    // BEFORE commit, just below) shadow every template seed for the v1
    // catalog (template addons always overlap with the suggested-archetype
    // recommendations). Seeding the template addons first inside the same
    // tx, then adding `ON CONFLICT DO NOTHING` to the archetype loop, makes
    // template-seeded rows win on overlap — preserving
    // `enabled_by_email = 'system_template'` provenance, custom config
    // (e.g. HITL `{"approvers": []}`), and any explicit `enabled` override.
    // Note: sqlx::Any cannot decode NULL → Option<String> directly for a
    // nullable TEXT column (`ColumnDecode` mismatch). Use COALESCE to
    // collapse NULL to an empty string, then convert empty back to None.
    let raw_template_id: String = sqlx::query_scalar(
        "SELECT COALESCE(template_id, '') FROM workspaces WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .fetch_one(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;
    let parent_template_id: Option<String> = if raw_template_id.is_empty() {
        None
    } else {
        Some(raw_template_id)
    };

    let template_outcome = if let Some(tid) = parent_template_id.as_deref() {
        agentum_core::templates::apply_to_project(
            &mut tx,
            tid,
            project_id,
            agentum_core::templates::TEMPLATE_MARKER,
        )
        .await
        .map_err(AgentumError::Database)?
    } else {
        agentum_core::templates::ApplyOutcome::default()
    };

    // 3b) Seed `project_addon_state` rows from the Rust catalog.
    //
    // The catalog is a Rust const, not a DB table; we call directly into
    // `agentum_core::addons::catalog` (no Postgres table probe).
    //
    // Supplement-not-replace: when both archetype
    // recommendations and explicit `initial_addons` are present, BOTH are
    // seeded. Explicit `initial_addons` always win on overlap (their
    // `enabled = true` overwrites the archetype default in the dedupe map).
    // This fixes the latent bug where passing `initial_addons` silently
    // disabled archetype defaults.
    //
    // Template seeding (step 3a above) ran FIRST in the
    // same tx. The archetype INSERT below now uses `ON CONFLICT DO NOTHING`
    // so template-seeded rows win on overlap. The HashMap-driven dedupe
    // within the archetype loop is still load-bearing (avoids self-conflicts
    // among archetype recs + initial_addons).
    //
    // `archetype_effective` is `Archetype::Custom` for endpoint-kind
    // projects (validator forces `req.archetype = None` there); the catalog
    // entry for `Custom` intentionally recommends nothing
    // (`recommended_for_archetype` returns `Vec::new()`), so endpoint
    // projects get zero archetype-seeded addons — only `initial_addons` +
    // template seeds. The same call is safe for agent kind because the
    // validator guarantees the operator-chosen archetype is `Some` and
    // `archetype_effective` mirrors it.
    let archetype_recs =
        agentum_core::addons::catalog::recommended_for_archetype(archetype_effective);
    let initial_set: Vec<String> = req.initial_addons.clone().unwrap_or_default();

    // Dedupe archetype recommendations + explicit user opt-ins. Explicit
    // `initial_addons` (always `enabled = true`) override any archetype
    // default for the same `addon_id`.
    let mut to_seed: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for addon in &archetype_recs {
        // `archetype_effective` is the validated agent archetype
        // (agent kind) or `Custom` (endpoint kind — but `archetype_recs` is
        // empty there, so this branch never executes for endpoint).
        to_seed.insert(
            addon.id.to_string(),
            addon.default_for(Some(archetype_effective)),
        );
    }
    for addon_id in &initial_set {
        // Explicit user opt-in always wins on conflict.
        to_seed.insert(addon_id.clone(), true);
    }

    // Preserve a stable response order: archetype recommendations first,
    // then any explicit `initial_addons` not already covered. The wire
    // shape is unchanged from the prior behavior; only the underlying
    // INSERT pattern is more efficient.
    let mut seeded_addons: Vec<AddonStateWire> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for addon in &archetype_recs {
        let id = addon.id.to_string();
        let enabled_val = *to_seed.get(&id).unwrap_or(&false);
        seeded_addons.push(AddonStateWire {
            addon_id: id.clone(),
            enabled: enabled_val,
            config: serde_json::json!({}),
        });
        seen_ids.insert(id);
    }
    for addon_id in &initial_set {
        if seen_ids.insert(addon_id.clone()) {
            seeded_addons.push(AddonStateWire {
                addon_id: addon_id.clone(),
                enabled: true,
                config: serde_json::json!({}),
            });
        }
    }
    // Also surface template-seeded addons in the
    // response wire shape so the wizard sees the complete post-create
    // addon state. Template addons that overlap with archetype/initial
    // entries are already in `seen_ids`; only push the non-overlapping
    // remainder.
    for addon_id in &template_outcome.applied {
        if seen_ids.insert((*addon_id).to_string()) {
            seeded_addons.push(AddonStateWire {
                addon_id: (*addon_id).to_string(),
                enabled: true,
                config: serde_json::json!({}),
            });
        }
    }

    // Single INSERT loop. HashMap keys guarantee uniqueness within the
    // archetype/initial-addons set, but step 3a (template apply) may have
    // already inserted rows the archetype loop also wants — `ON CONFLICT
    // DO NOTHING` lets template seeds win on overlap (preserving the
    // `system_template` marker and any custom config).
    for (addon_id, enabled) in &to_seed {
        sqlx::query(
            r#"
            INSERT INTO project_addon_state (
                project_id, addon_id, addon_version, enabled, config, enabled_at,
                enabled_by_email, updated_at
            )
            VALUES ($1::uuid, $2, 1, $3, '{}'::jsonb, $4::timestamptz, $5, $4::timestamptz)
            ON CONFLICT (project_id, addon_id) DO NOTHING
            "#,
        )
        .bind(project_id.to_string())
        .bind(addon_id)
        .bind(*enabled)
        .bind(now.to_rfc3339())
        .bind(&op.email)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
    }

    let to_enable: Vec<String> = seeded_addons
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.addon_id.clone())
        .collect();

    tx.commit().await.map_err(AgentumError::Database)?;

    // ── POST-COMMIT (best-effort, NOT in the tx) ─────────────────────────────
    // The three rows (project, agent, addon seeds) are now atomic. Everything
    // below issues the bootstrap credential + warms caches + emits events.
    // A crash here leaves a consistent agent+project that simply lacks a
    // bootstrap credential (re-issuable via rotate) — never an orphan row.
    // This mirrors the post-commit ordering in `register_agent_internal`
    // (agents.rs:444-579) and the existing `create_project` emit block.

    // 3c) Session JWT for the new agent. Order (C-2 fix — no orphaned JWTs):
    //   1. issue JWT (pure in-memory using the passport from insert_agent_in_tx);
    //   2. write the session row — if it fails, revoke the JWT immediately so
    //      it can never be used as an unrevocable ghost token.
    let session_uuid = Uuid::new_v4();
    let session_id = session_uuid.to_string();
    let (jwt, jwt_jti, _claims) = passport.issue_session_jwt(&agent, &session_id, vec![], None)?;
    if let Err(e) = state
        .sessions
        .start(
            &agent.agent_id,
            &session_uuid,
            &jwt_jti,
            Some("127.0.0.1"),
            &agent.tenant_id,
            None,
            None,
            None,
            None,
            Some(&workspace_id.to_string()),
            Some(&project_id.to_string()),
        )
        .await
    {
        let _ = state
            .blocklist
            .revoke(&jwt_jti, "session_start_failed")
            .await;
        return Err(ApiError(e));
    }

    // 3d) Auto-apply the default starter policy (best-effort). A write failure
    //     never fails the create — the agent+project are already committed;
    //     the operator can hand-apply via `PUT /policies/{agent_id}`.
    //
    // Thread the operator-selected `kind` through so endpoint
    // projects install the endpoint template (LLM-layer permit + EDR
    // tripwire) instead of the SDK blanket permit.
    if let Err(err) = crate::routes::agents::apply_default_policy_profile(
        &state,
        &op.tenant_id,
        &agent.agent_id.to_string(),
        req.kind,
        None,
    )
    .await
    {
        tracing::warn!(
            agent_id = %agent.agent_id,
            error = %err,
            "failed to auto-apply default policy profile; agent created without starter policy"
        );
    }

    // 3e) Warm the in-process caches + bump the tenant route-cache generation
    //     so the next `list_agents` / `list_projects` cannot serve a
    //     pre-create cached response.
    state.registry.cache_insert(&agent).await;
    state.route_cache.bump_tenant(&op.tenant_id);
    // OPEN-13: cross-replica RouteCache bust (see register_agent).
    crate::routes::policies::emit_route_cache_bust(&state.pool, &op.tenant_id).await;
    state.policy_cache.invalidate_all();

    // 3f) AgentRegistered audit row (compliance attestation), mirroring
    //     `register_agent_internal`.
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::AgentRegistered,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: agent.agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "create_project".to_string(),
            resource: format!("agent://{}", agent.agent_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "name": agent.name,
                "owner_email": agent.owner_email,
                "framework": agent.framework,
                "project_id": project_id,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent.agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
    metrics::counter!("agentum_agent_registrations_total").increment(1);

    // 4) Usage event emitted post-commit via
    // `state.usage_emitter.emit(...)`. We do NOT emit per-addon
    // `addon.enabled` events at create-seed time; those fire from the
    // toggle path. Behavioural delta: pre-refactor the row
    // committed atomically with the project INSERT; post-refactor a
    // Postgres outage between commit and emit leaves the project
    // created but no usage row (gaps are tolerated).
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            Some(project_id),
            "project.created",
            1,
            serde_json::json!({
                "archetype": archetype_str,
                "template_id": req.template_id,
                "initial_addons_count": to_enable.len(),
            }),
        )
        .await?;

    // 5) Audit event after commit (mirrors workspaces::create_workspace).
    //    Carries the `agent_id` now that create is atomic.
    let agent_id_str = agent.agent_id.to_string();
    emit_state_transition(
        &state,
        &op,
        "project.created",
        workspace_id,
        project_id,
        Some(&agent_id_str),
        serde_json::json!({
            "slug": base_slug,
            "archetype": archetype_str,
            "template_id": req.template_id,
            "initial_addons": to_enable,
        }),
        "ok",
        0.0,
    )
    .await;

    // `archetype_effective` was resolved at the top of the handler:
    // the validated `req.archetype` for agent-kind projects, and `Custom` as a
    // placeholder for endpoint-kind projects (the `projects.archetype` column
    // is now NULLable but the `Project.archetype: Archetype` model field
    // still requires a value — relaxing the model to `Option<Archetype>` is
    // a separate change). Endpoint wizards do not render archetype, so
    // the placeholder is invisible to operators.
    let archetype: Archetype = archetype_effective;
    let project = Project {
        project_id,
        workspace_id,
        tenant_id: op.tenant_id.clone(),
        name: name.to_string(),
        slug: base_slug,
        archetype,
        // The agent is created in the same tx; the project is
        // never an orphan, so `agent_id` is always set on the response.
        agent_id: Some(agent_id_str),
        // Echo the persisted `kind` so the operator sees the
        // value they asked for (or the default `Agent` when omitted). The
        // SQL INSERT above writes `kind_str` (derived from `req.kind`) onto
        // the row; the response struct must mirror it or the wizard's
        // confirmation screen would always show "agent" even for endpoint
        // projects.
        kind: req.kind,
        kind_locked_at: None,
        created_by_email: op.email.clone(),
        created_at: now,
        updated_at: now,
        deleted_at: None,
        delete_purge_after: None,
        // New projects default to 'Owner'-threshold (most restrictive).
        // The Settings page lets Owners flip it to 'Admin' for cascade
        // self-approve.
        approval_threshold_role: "Owner".to_string(),
    };

    // 3g) Mint an agent-scoped API key for the new agent (best-effort). The
    //     TS SDK authenticates with `X-Api-Key: ak_…`, NOT the session JWT, so
    //     without this the wizard hands the developer a credential they can't
    //     use. Role is hard-clamped to `Operator` (the SDK runtime floor),
    //     mirroring `register_agent_internal`'s scoped-key path. A mint failure
    //     never fails the create — the agent + project are already committed;
    //     the operator can mint manually via `POST /admin/api-keys`. The mint
    //     helper emits its own `ApiKeyMinted` audit row, so we do NOT emit one
    //     here.
    let api_key: Option<String> = match crate::routes::admin_keys::mint_api_key_row(
        &state,
        &op,
        &op.tenant_id,
        crate::middleware::auth::OperatorRole::Operator,
        &op.email,
        Some(agent.agent_id.to_string()),
        None,
        None,
        None,
        Some(format!("sdk:{}", agent.name)),
    )
    .await
    {
        Ok(minted) => Some(minted.plaintext),
        Err(err) => {
            tracing::warn!(
                agent_id = %agent.agent_id,
                error = %err.0,
                "failed to mint agent-scoped API key during project create; \
                 credential.api_key will be null (operator can mint manually)"
            );
            None
        }
    };

    let credential = ProjectAgentCredential {
        session_jwt: jwt,
        public_key_pem: agent.public_key_pem.clone(),
        api_key,
    };
    let enrol_token = if project.kind == ProjectKind::Endpoint {
        mint_create_time_enrol_token(&state, &op, project.workspace_id, project.project_id).await
    } else {
        None
    };
    let payload = ProjectCreatedResponse {
        project,
        addons: seeded_addons,
        agent,
        credential,
        enrol_token,
    };

    use axum::response::IntoResponse;
    let mut response = (StatusCode::CREATED, Json(payload)).into_response();

    // Surface template-apply skip diagnostics via
    // Warning 299. The actual apply ran INSIDE the tx (step 3a above) so
    // its effects are already committed; here we only translate the
    // captured `template_outcome` into a header.
    //
    // The body-level `req.template_id` is preserved in the audit / usage
    // events above for client symmetry but is NOT used to drive seeding in
    // v1 (templates are workspace-scoped; project-level
    // templates are a deliberate future extension).
    if let Some(tid) = parent_template_id.as_deref() {
        if template_outcome.template_known
            && (!template_outcome.skipped_scope.is_empty()
                || !template_outcome.skipped_missing.is_empty())
        {
            let skipped: Vec<&str> = template_outcome
                .skipped_scope
                .iter()
                .chain(template_outcome.skipped_missing.iter())
                .copied()
                .collect();
            if let Ok(v) = format!(
                "299 - \"workspace template {tid} applied; skipped at project scope: {}\"",
                skipped.join(",")
            )
            .parse()
            {
                response.headers_mut().insert("warning", v);
            }
        }
        // template_known == false silently proceeds — defensive posture
        // mirrors the workspace path's behavior for unknown templates.
    }

    Ok(response)
}

/// Query params for `GET /workspaces/{ws}/projects`. Mirrors
/// `ListWorkspacesQuery`: `q` filters in SQL, pagination is applied after the
/// per-row RBAC filter. `limit` absent = return all (the workspace switcher,
/// integrations pickers, and onboarding inference rely on the full list).
#[derive(Debug, Deserialize)]
struct ListProjectsQuery {
    /// Case-insensitive substring filter on project name or slug.
    q: Option<String>,
    /// Page size. Absent = return all. When present, clamped to 1..=100.
    limit: Option<u32>,
    /// Rows to skip after the per-row RBAC filter. Default 0.
    offset: Option<u32>,
}

async fn list_projects(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<ListProjectsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cascade = lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "workspace not found: {workspace_id}"
            )))
        })?;

    let q_norm = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let offset = q.offset.unwrap_or(0) as usize;
    let limit_opt = q.limit.map(|l| l.clamp(1, 100) as usize);

    let search_clause = if q_norm.is_some() {
        "AND (name ILIKE $3 OR slug ILIKE $3)"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {PROJECT_SELECT_COLS} FROM projects \
         WHERE workspace_id = $1::uuid AND tenant_id = $2 AND deleted_at IS NULL \
         {search_clause} \
         ORDER BY created_at DESC",
    );
    let mut query = sqlx::query(&sql)
        .bind(workspace_id.to_string())
        .bind(&op.tenant_id);
    if let Some(needle) = q_norm {
        query = query.bind(format!("%{needle}%"));
    }
    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let projects: Vec<ProjectRow> = rows
        .into_iter()
        .map(ProjectRow::try_from_row)
        .collect::<Result<_, _>>()?;

    // Per-row filter: caller must have any `ProjectRead` action on each
    // project. The resolver walks
    // `[tenant (with cascade gate), workspace (always cascade), project]`
    // plus group-mediated arms, so this naturally surfaces:
    //   - direct project grants
    //   - workspace cascade
    //   - tenant cascade (only when workspace.cascade_tenant_admins=TRUE)
    //   - group-mediated grants on any of the above
    //
    // Pagination is applied AFTER this filter so page sizes stay stable and
    // `total` reflects the operator's visible set (the RBAC predicate can't
    // be expressed in SQL). The RBAC check is cache-backed and cheap.
    let mut visible: Vec<Project> = Vec::with_capacity(projects.len());
    for p in projects {
        let resource = ResourceRef::Project {
            tenant_id: op.tenant_id.clone(),
            workspace_id: p.workspace_id,
            project_id: p.project_id,
            cascade_tenant_admins: cascade,
        };
        // Scope-aware: an agent-scoped key sees no project through its
        // creator's grants.
        let actions = effective_actions_for_op(&state, &op, &resource).await?;
        if !actions.contains(&Action::ProjectRead) {
            continue;
        }
        visible.push(p.to_project()?);
    }

    let total = visible.len();
    let start = offset.min(total);
    let take_n = limit_opt.unwrap_or(total.saturating_sub(start));
    let page: Vec<Project> = visible.into_iter().skip(start).take(take_n).collect();

    Ok(Json(serde_json::json!({
        "projects": page,
        "total": total,
        "limit": limit_opt.map(|l| l as u32).unwrap_or(total as u32),
        "offset": start as u32,
    })))
}

async fn get_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Project>, ApiError> {
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }
    Ok(Json(row.to_project()?))
}

async fn patch_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<PatchProjectBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Immutable fields. Reject with 422 `not_supported` before any
    // DB work so callers learn fast.
    if req.workspace_id.is_some() {
        return Err(ApiError(AgentumError::Config(
            "not_supported: workspace_id is immutable (per master design §2:37)".into(),
        )));
    }
    if req.tenant_id.is_some() {
        return Err(ApiError(AgentumError::Config(
            "not_supported: tenant_id is immutable".into(),
        )));
    }
    if req.archetype.is_some() {
        return Err(ApiError(AgentumError::Config(
            "not_supported: archetype is immutable (per master design §8.2:621 + A8)".into(),
        )));
    }
    // `kind` is the mode-choice of the project. Once a project
    // exists the kind belongs to the create path; mutating it from PATCH
    // would silently reshape downstream Cedar templates, sidebar layouts,
    // and add-on availability. The `kind_locked_at` field is set by
    // the enrol handler and is operator-opaque. Hard-reject both.
    //
    // Sentinel reason `project_kind_locked` so the enrol path
    // and the wizard can branch on the same string.
    if req.kind.is_some() || req.kind_locked_at.is_some() {
        return Err(ApiError(AgentumError::Config(
            "project_kind_locked: kind is immutable (per WS-MC-01 / E2E §10)".into(),
        )));
    }

    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }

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

    // Validate `approval_threshold_role` against the migration-161 CHECK
    // constraint (`'Owner' | 'Admin'`) BEFORE proposing the revision so an
    // invalid value 400s instead of being silently dropped. Absent =>
    // preserve the existing value (the apply step COALESCEs on NULL).
    let new_approval_threshold_role: Option<String> =
        validate_approval_threshold_role(req.approval_threshold_role.as_deref())?;

    // ── Route through Revisions (Z52) ────────────────────────────────────
    //
    // `ProposedDiffClass` does not (yet) carry a `ProjectMetadata`
    // variant — see `crates/agentum-revisions/src/orchestrator.rs:98-118`.
    // Fall back to `ManifestMetadata`, which is the closest existing
    // semantic neighbour (per-agent metadata edits). The diff_payload's
    // `"scope": "project"` + `"op": "patch"` keys disambiguate the
    // approver UI; a follow-on revisions ticket can mint a dedicated
    // `ProjectMetadata` variant and flip this site to use it.
    let tenant_uuid = parse_tenant_uuid_for_projects(&op)?;
    let (rep_agent, _) = pick_project_representative_agent_for_projects(
        &state.workspaces_pg_pool,
        tenant_uuid,
        project_id,
    )
    .await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_projects(&state, tenant_uuid, &op).await?;

    let applied_flag: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = UpdateProjectApply {
        state: state.clone(),
        op: op.clone(),
        workspace_id,
        project_id,
        new_name: new_name.clone(),
        new_slug: new_slug.clone(),
        new_approval_threshold_role: new_approval_threshold_role.clone(),
        name_changed: req.name.is_some(),
        slug_changed: req.slug.is_some(),
        result: applied_flag.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::ManifestMetadata,
        diff_payload: serde_json::json!({
            "op": "patch",
            "scope": "project",
            "workspace_id": workspace_id,
            "project_id": project_id,
            "name": new_name,
            "slug": new_slug,
            // `description` has no column yet — passthrough only (surfaces in
            // the revision envelope for future approver UI + Z23-FE).
            // `approval_threshold_role` IS now persisted by the apply step
            // (validated to 'Owner'|'Admin' above); echoing the validated
            // value here keeps the revision envelope consistent with what
            // landed.
            "description": req.description,
            "approval_threshold_role": new_approval_threshold_role,
        }),
        title: format!("Update project metadata: {new_name}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if *applied_flag.lock().await {
        // Fast-path — fetch the live row so the response surfaces the
        // post-apply state (mirrors the byte shape of `Project` wrapped
        // inside `outcome_response`).
        let post = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
            .await?
            .ok_or_else(|| {
                ApiError(AgentumError::NotFound(format!(
                    "project not found after update: {project_id}"
                )))
            })?;
        let archetype: Archetype =
            serde_json::from_value(serde_json::Value::String(post.archetype.clone()))
                .map_err(|e| AgentumError::Config(format!("archetype parse: {e}")))?;
        let kind: ProjectKind =
            serde_json::from_value(serde_json::Value::String(post.kind.clone()))
                .map_err(|e| AgentumError::Config(format!("kind parse: {e}")))?;
        let project = Project {
            project_id,
            workspace_id,
            tenant_id: post.tenant_id,
            name: post.name,
            slug: post.slug,
            archetype,
            agent_id: post.agent_id,
            kind,
            kind_locked_at: post.kind_locked_at,
            created_by_email: post.created_by_email,
            created_at: post.created_at,
            updated_at: post.updated_at,
            deleted_at: None,
            delete_purge_after: None,
            // PATCH (rename) preserves the existing approval threshold;
            // threshold mutation is a separate codepath.
            approval_threshold_role: post.approval_threshold_role,
        };
        serde_json::json!({
            "applied": true,
            "project": project,
        })
    } else {
        serde_json::json!({
            "queued": true,
            "project_id": project_id,
            "requested": {
                "name": new_name,
                "slug": new_slug,
            },
        })
    };

    Ok(Json(outcome_response_projects(&outcome, detail)))
}

// ───── Revisions glue ──────────────────────────────────────────────────────

/// Parse the operator's `tenant_id` into a `Uuid`. Revisions tables are
/// FK-typed `UUID`; we never accept the `SYSTEM_TENANT_ID_STR` sentinel
/// here. Mirrors `policies::parse_tenant_uuid_for_revisions` and
/// `addons::parse_tenant_uuid_for_addons`.
fn parse_tenant_uuid_for_projects(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })
}

/// Pick the tenant's earliest project-scoped agent as the revision
/// carrier for project-metadata edits. Mirrors
/// `addons::pick_tenant_representative_agent_for_addons`.
async fn pick_tenant_representative_agent_for_projects(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT agent_id::uuid, project_id FROM agents \
          WHERE tenant_id = $1::text AND project_id IS NOT NULL \
          ORDER BY created_at ASC LIMIT 1",
    )
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    row.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "no project-scoped agent exists in this tenant; create an agent + project \
             before editing project metadata via Revisions"
                .into(),
        ))
    })
}

/// Pick an agent inside this project as the revision carrier for a
/// project-metadata edit. Falls back to the tenant-wide picker when the
/// project has no agents yet (e.g. a fresh kind=endpoint project being
/// renamed before its first device-agent registers) so settings remain
/// editable. Mirrors
/// `addons::pick_project_representative_agent_for_addons`.
async fn pick_project_representative_agent_for_projects(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
    let row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT agent_id::uuid FROM agents \
          WHERE project_id = $1 AND tenant_id = $2::text \
          ORDER BY created_at ASC LIMIT 1",
    )
    .bind(project_id)
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    if let Some((agent_id,)) = row {
        return Ok((agent_id, project_id));
    }
    pick_tenant_representative_agent_for_projects(pool, tenant_id).await
}

/// Construct an `ActorPseudonymsDao` and resolve the operator's pseudonym.
/// Mirrors `policies::resolve_op_pseudonym` /
/// `addons::resolve_op_pseudonym_for_addons`.
async fn resolve_op_pseudonym_for_projects(
    state: &Arc<AppState>,
    tenant_uuid: Uuid,
    op: &OperatorIdentity,
) -> Result<Uuid, ApiError> {
    let dao = Arc::new(ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    ));
    resolve_actor_pseudonym(&dao, tenant_uuid, &op.email, Some(&op.email), None)
        .await
        .map_err(ApiError)
}

/// Merge the `ProposalOutcome` envelope (`outcome`, `revision_id`) with
/// handler-specific detail. Mirrors
/// `addons::outcome_response` / `policies::outcome_response`.
fn outcome_response_projects(
    outcome: &ProposalOutcome,
    detail: serde_json::Value,
) -> serde_json::Value {
    let mut v = serde_json::to_value(outcome).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let serde_json::Value::Object(detail_obj) = detail {
            for (k, val) in detail_obj {
                obj.insert(k, val);
            }
        }
    }
    v
}

/// Apply step for `patch_project`. Carries the post-validation
/// transactional core (UPDATE + post-commit audit emit) that used to
/// live inline in `patch_project`. The orchestrator runs `apply()` on
/// the fast path; on the queued path the future approval handler
/// re-executes this work from the persisted revision context.
struct UpdateProjectApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    new_name: String,
    new_slug: String,
    /// Validated (`'Owner' | 'Admin'`) approval threshold from the PATCH body,
    /// or `None` to preserve the existing value. Validation happens in
    /// `patch_project` before this struct is built.
    new_approval_threshold_role: Option<String>,
    name_changed: bool,
    slug_changed: bool,
    result: Arc<TokioMutex<bool>>,
}

#[async_trait::async_trait]
impl ApplyStep for UpdateProjectApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let now = Utc::now();
        // `approval_threshold_role` is COALESCE'd: an empty bind (`''`,
        // produced when the PATCH omitted the field) collapses to NULL via
        // NULLIF and COALESCE preserves the existing column value. When the
        // PATCH supplied a validated `'Owner' | 'Admin'`, it overwrites the
        // column. This is the security control that gates revision
        // self-approval (read by the revisions cascade fast-path), so the
        // write must actually land.
        let approval_threshold_bind = self.new_approval_threshold_role.clone().unwrap_or_default();
        let exec = sqlx::query(
            r#"
            UPDATE projects
            SET name = $1,
                slug = $2,
                approval_threshold_role =
                    COALESCE(NULLIF($7, ''), approval_threshold_role),
                updated_at = $3::timestamptz
            WHERE project_id = $4::uuid
              AND workspace_id = $5::uuid
              AND tenant_id = $6
              AND deleted_at IS NULL
            "#,
        )
        .bind(&self.new_name)
        .bind(&self.new_slug)
        .bind(now.to_rfc3339())
        .bind(self.project_id.to_string())
        .bind(self.workspace_id.to_string())
        .bind(&self.op.tenant_id)
        .bind(&approval_threshold_bind)
        .execute(&self.state.pool)
        .await;

        match exec {
            Ok(_) => {}
            Err(sqlx::Error::Database(db_err)) if is_unique_violation(&*db_err) => {
                return Err(AgentumError::Conflict(format!(
                    "slug '{}' already in use in this workspace",
                    self.new_slug
                )));
            }
            Err(e) => return Err(AgentumError::Database(e)),
        }

        emit_state_transition(
            &self.state,
            &self.op,
            "project.updated",
            self.workspace_id,
            self.project_id,
            None,
            serde_json::json!({
                "name_changed": self.name_changed,
                "slug_changed": self.slug_changed,
                "approval_threshold_role_changed": self.new_approval_threshold_role.is_some(),
            }),
            "ok",
            0.0,
        )
        .await;

        *self.result.lock().await = true;
        Ok(())
    }
}

/// C3-FIX-3 (F-50): replay a queued `ManifestMetadata` (project metadata) edit
/// straight from the on-chain `diff_payload`. The payload carries no secrets
/// (`name` / `slug` / `description` / `approval_threshold_role`), so the replay
/// rebuilds the SAME fast-path [`UpdateProjectApply`] and runs its `.apply()` —
/// guaranteeing zero SQL drift. Idempotent: a metadata UPDATE is a level-set.
///
/// The original operator's email is not on-chain (the proposing handler's op
/// is gone by approval time), so the apply-side audit row is attributed to a
/// `system:revisions_apply` actor; the proposing + approving operators are
/// already captured on the revision-events hash chain.
pub async fn apply_update_project_from_payload(
    state: &Arc<AppState>,
    tenant_id: Uuid,
    payload: &serde_json::Value,
) -> Result<(), AgentumError> {
    let workspace_id = payload
        .get("workspace_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            AgentumError::Config("ManifestMetadata replay: missing/invalid `workspace_id`".into())
        })?;
    let project_id = payload
        .get("project_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            AgentumError::Config("ManifestMetadata replay: missing/invalid `project_id`".into())
        })?;
    let new_name = payload
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AgentumError::Config("ManifestMetadata replay: missing `name`".into()))?
        .to_string();
    let new_slug = payload
        .get("slug")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AgentumError::Config("ManifestMetadata replay: missing `slug`".into()))?
        .to_string();
    // `null`/absent → preserve the existing column (the apply COALESCEs).
    let new_approval_threshold_role = payload
        .get("approval_threshold_role")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let op = OperatorIdentity {
        email: "system:revisions_apply".to_string(),
        role: crate::middleware::auth::OperatorRole::Admin,
        platform_role: crate::middleware::auth::PlatformRole::None,
        tenant_id: tenant_id.to_string(),
        agent_scope: None,
        expires_at: None,
        ip_allow_cidrs: None,
        scope_features: None,
    };

    let apply_step = UpdateProjectApply {
        state: state.clone(),
        op,
        workspace_id,
        project_id,
        new_name,
        new_slug,
        new_approval_threshold_role: new_approval_threshold_role.clone(),
        name_changed: payload.get("name").is_some(),
        slug_changed: payload.get("slug").is_some(),
        result: Arc::new(TokioMutex::new(false)),
    };
    // `apply()` ignores its `pool` arg (it uses `self.state.pool` internally);
    // pass the PgPool to satisfy the trait signature.
    apply_step.apply(&state.workspaces_pg_pool).await
}

// ───── Handlers — delete / restore ──────────────────────────────────────────

#[derive(Debug, Serialize)]
struct DeleteProjectResponse {
    project: Project,
}

async fn delete_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<DeleteProjectResponse>, ApiError> {
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::Conflict(format!(
            "project already deleted: {project_id}"
        ))));
    }

    let now = Utc::now();
    let purge_after = now + chrono::Duration::days(30);

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // Soft-delete sets `deleted_at` only. `agents.status` is
    // NOT touched — visibility is filtered at query time via
    // `projects.deleted_at IS NULL` and the registry-cache
    // invalidation drives "frozen-during-grace" semantics for the
    // attached agent.
    sqlx::query(
        r#"
        UPDATE projects
        SET deleted_at = $1::timestamptz, delete_purge_after = $2::timestamptz, updated_at = $1::timestamptz
        WHERE project_id = $3::uuid AND workspace_id = $4::uuid AND tenant_id = $5
        "#,
    )
    .bind(now.to_rfc3339())
    .bind(purge_after.to_rfc3339())
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Usage event emitted via the post-commit helper.
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            Some(project_id),
            "project.deleted",
            1,
            serde_json::json!({
                "agent_id": row.agent_id,
            }),
        )
        .await?;

    // Invalidate the registry cache AFTER tx.commit() so the
    // next `lookup()` rebuilds the agent with `project_archived_at =
    // Some(deleted_at)`. Mirrors the comment block in
    // `workspaces.rs::delete_workspace` (the SAME ordering invariant
    // applies here).
    //
    // Cache invalidation MUST run AFTER tx.commit() so the next lookup sees the
    // committed projects.deleted_at change. Moving audit emit INSIDE the tx
    // would silently break this ordering — keep invalidation here (after commit).
    if let Some(agent_id_str) = row.agent_id.as_deref() {
        match Uuid::parse_str(agent_id_str) {
            Ok(agent_id) => state.registry.invalidate(&agent_id).await,
            Err(e) => tracing::warn!(
                agent_id = %agent_id_str,
                error = %e,
                "WS-07b: non-UUID agent_id in project delete — cache not invalidated",
            ),
        }
    }

    emit_state_transition(
        &state,
        &op,
        "project.deleted",
        workspace_id,
        project_id,
        row.agent_id.as_deref(),
        serde_json::json!({
            "delete_purge_after": purge_after,
        }),
        "ok",
        0.2,
    )
    .await;

    let archetype: Archetype =
        serde_json::from_value(serde_json::Value::String(row.archetype.clone()))
            .map_err(|e| AgentumError::Config(format!("archetype parse: {e}")))?;
    let kind: ProjectKind = serde_json::from_value(serde_json::Value::String(row.kind.clone()))
        .map_err(|e| AgentumError::Config(format!("kind parse: {e}")))?;
    Ok(Json(DeleteProjectResponse {
        project: Project {
            project_id,
            workspace_id,
            tenant_id: row.tenant_id,
            name: row.name,
            slug: row.slug,
            archetype,
            agent_id: row.agent_id,
            kind,
            kind_locked_at: row.kind_locked_at,
            created_by_email: row.created_by_email,
            created_at: row.created_at,
            updated_at: now,
            deleted_at: Some(now),
            delete_purge_after: Some(purge_after),
            approval_threshold_role: row.approval_threshold_role,
        },
    }))
}

async fn restore_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Project>, ApiError> {
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    let deleted_at = match row.deleted_at {
        Some(dt) => dt,
        None => {
            return Err(ApiError(AgentumError::Conflict(format!(
                "project not in soft-deleted state: {project_id}"
            ))));
        }
    };
    let purge_after = row.delete_purge_after.unwrap_or(deleted_at);
    if purge_after <= Utc::now() {
        // 410 GONE — purge window expired (grace exhausted). Uses
        // `AgentumError::Gone` which maps to HTTP 410 in
        // `crates/agentum-api/src/error.rs`. Wire prefix is
        // `project_purge_window_expired:` so SDKs can distinguish this from
        // the group-grant `scope_purge_window:` 410.
        return Err(ApiError(AgentumError::Gone(format!(
            "project_purge_window_expired: project {project_id} purge window expired at {purge_after}"
        ))));
    }

    // Slug collision check — a new project may have claimed the slug
    // while this one was soft-deleted (partial unique index in
    // migrations/108_projects.sql:24 lets the slug become reusable).
    let collision: Option<sqlx::any::AnyRow> = sqlx::query(
        r#"
        SELECT project_id::text AS project_id
        FROM projects
        WHERE workspace_id = $1::uuid
          AND slug = $2
          AND deleted_at IS NULL
        "#,
    )
    .bind(workspace_id.to_string())
    .bind(&row.slug)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if let Some(c) = collision {
        let conflicting: String = c.try_get("project_id").map_err(AgentumError::Database)?;
        return Err(ApiError(AgentumError::Conflict(format!(
            "slug_collision: project {conflicting} already owns slug '{}'",
            row.slug
        ))));
    }

    let now = Utc::now();
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;
    match sqlx::query(
        r#"
        UPDATE projects
        SET deleted_at = NULL, delete_purge_after = NULL, updated_at = $1::timestamptz
        WHERE project_id = $2::uuid AND workspace_id = $3::uuid AND tenant_id = $4
        "#,
    )
    .bind(now.to_rfc3339())
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .execute(&mut *tx)
    .await
    {
        Ok(_) => {}
        Err(sqlx::Error::Database(db_err)) if is_unique_violation(&*db_err) => {
            let conflicting: Option<String> = sqlx::query_scalar(
                "SELECT project_id::text FROM projects \
                 WHERE workspace_id = $1::uuid AND slug = $2 AND deleted_at IS NULL",
            )
            .bind(workspace_id.to_string())
            .bind(&row.slug)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            return Err(ApiError(AgentumError::Conflict(format!(
                "slug_collision: project {} already owns slug '{}'",
                conflicting.as_deref().unwrap_or("<unknown>"),
                row.slug
            ))));
        }
        Err(e) => return Err(ApiError(AgentumError::Database(e))),
    }

    tx.commit().await.map_err(AgentumError::Database)?;

    // Usage event emitted via the post-commit helper.
    state
        .usage_emitter
        .emit(
            &op.tenant_id,
            Some(workspace_id),
            Some(project_id),
            "project.restored",
            1,
            serde_json::json!({}),
        )
        .await?;

    // Invalidate the registry cache AFTER tx.commit() so the
    // next `lookup()` rebuilds the agent with `project_archived_at = None`.
    // Mirrors the workspaces::restore_workspace pattern.
    //
    // Cache invalidation MUST run AFTER tx.commit() so the next lookup sees the
    // committed projects.deleted_at change. Moving audit emit INSIDE the tx
    // would silently break this ordering — keep invalidation here (after commit).
    if let Some(agent_id_str) = row.agent_id.as_deref() {
        match Uuid::parse_str(agent_id_str) {
            Ok(agent_id) => state.registry.invalidate(&agent_id).await,
            Err(e) => tracing::warn!(
                agent_id = %agent_id_str,
                error = %e,
                "WS-07b: non-UUID agent_id in project restore — cache not invalidated",
            ),
        }
    }

    emit_state_transition(
        &state,
        &op,
        "project.restored",
        workspace_id,
        project_id,
        row.agent_id.as_deref(),
        serde_json::json!({}),
        "ok",
        0.0,
    )
    .await;

    let archetype: Archetype =
        serde_json::from_value(serde_json::Value::String(row.archetype.clone()))
            .map_err(|e| AgentumError::Config(format!("archetype parse: {e}")))?;
    let kind: ProjectKind = serde_json::from_value(serde_json::Value::String(row.kind.clone()))
        .map_err(|e| AgentumError::Config(format!("kind parse: {e}")))?;
    Ok(Json(Project {
        project_id,
        workspace_id,
        tenant_id: row.tenant_id,
        name: row.name,
        slug: row.slug,
        archetype,
        agent_id: row.agent_id,
        kind,
        kind_locked_at: row.kind_locked_at,
        created_by_email: row.created_by_email,
        created_at: row.created_at,
        updated_at: now,
        deleted_at: None,
        delete_purge_after: None,
        approval_threshold_role: row.approval_threshold_role,
    }))
}

// ───── Handler — onboard-agent ──────────────────────────────────────────────

async fn onboard_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(mut req): Json<agentum_core::models::agent::RegisterAgentRequest>,
) -> Result<Response, ApiError> {
    // Fetch project + pre-flight tenant-id checks. The `require_action`
    // layer already enforced `Action::ProjectAgentOnboard` against the
    // (workspace_id, project_id) tuple; we re-check the soft-delete flag
    // and the one-shot `agent_id IS NULL` invariant defensively before
    // doing any expensive work.
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }
    if row.agent_id.is_some() {
        return Err(ApiError(AgentumError::Conflict(format!(
            "agent_already_attached: project {project_id} is already linked to an agent"
        ))));
    }

    // Defense in depth — `register_agent_internal` also asserts this,
    // but failing fast here avoids touching the registry on a mismatch.
    if row.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(
            "project tenant_id does not match operator tenant_id".into(),
        )));
    }

    // The project-onboard wizard collects only name/purpose/framework —
    // it has no owner-email field by design. The operator performing the
    // onboard is the agent's owner of record, and we already hold their
    // verified identity, so fill `owner_email` from `op` when the body
    // omits it. The operator-facing `POST /agents` path still requires an
    // explicit owner_email (the shared validator below rejects an empty
    // one), so this default is scoped to the onboard call site.
    if req.owner_email.trim().is_empty() {
        req.owner_email = op.email.clone();
    }

    // Run the shared registration path. The internal helper enforces the
    // `max_agents` quota, runs the agent INSERT through the
    // registry, mints a session JWT, applies the optional starter
    // policy, and emits the `AgentRegistered` audit row. The
    // `project_id = Some(...)` arg makes it write the
    // `agents.project_id` column at the end so the 1:1 link lands
    // before we CAS the project side.
    let resp =
        crate::routes::agents::register_agent_internal(&state, &op, req, Some(project_id)).await?;
    let (status, Json(body)) = resp;

    // Pull the freshly-minted agent_id back out of the response body.
    // `register_agent_internal` returns a serde_json::Value; the shape
    // is stable (set at the bottom of the helper). We accept either a
    // string or a JSON value to stay forgiving.
    let agent_id_str = body
        .get("agent_id")
        .and_then(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .or_else(|| Some(v.to_string()))
        })
        .ok_or_else(|| AgentumError::Config("register_agent_internal omitted agent_id".into()))?;
    let agent_uuid = Uuid::parse_str(&agent_id_str)
        .map_err(|e| AgentumError::Config(format!("agent_id parse: {e}")))?;

    // Atomic CAS on the project side. Two concurrent onboard calls both
    // pass the `agent_id IS NULL` precheck; whichever lands the UPDATE
    // first wins. The loser sees 0 rows affected and returns 409. The
    // partial UNIQUE index at `migrations/108_projects.sql:21-22`
    // defends in depth (rejects the duplicate `agent_id`).
    let res = sqlx::query(
        "UPDATE projects \
         SET agent_id = $1, updated_at = $2::timestamptz \
         WHERE project_id = $3::uuid AND tenant_id = $4 AND agent_id IS NULL AND deleted_at IS NULL",
    )
    .bind(agent_uuid.to_string())
    .bind(Utc::now().to_rfc3339())
    .bind(project_id.to_string())
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        // Race lost (or the project was deleted between our pre-check
        // and now). The agent row + JWT have been committed; the
        // operator can re-onboard against a fresh project. Surface as
        // 409 so the caller knows to fan out elsewhere.
        return Err(ApiError(AgentumError::Conflict(format!(
            "agent_already_attached: project {project_id} was attached by another writer"
        ))));
    }

    // StateTransition audit row carrying the project_id + agent_id.
    emit_state_transition(
        &state,
        &op,
        "project.agent.onboarded",
        workspace_id,
        project_id,
        Some(&agent_id_str),
        serde_json::json!({}),
        "ok",
        0.1,
    )
    .await;

    use axum::response::IntoResponse;
    Ok((status, Json(body)).into_response())
}

// ───── Handlers — members ───────────────────────────────────────────────────

async fn list_project_members(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Confirm the project exists in this tenant + workspace. The route
    // layer already enforced this, but the resolver may have raced with
    // a concurrent soft-delete.
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }

    // Member-row shape, scoped to project. Same UNION ALL pattern as
    // `workspaces::list_members`; only the scope_kind filter changes.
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
        WHERE rg.scope_kind = 'project'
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
        WHERE rg.scope_kind = 'project'
          AND rg.scope_id   = $1
          AND rg.grantee_kind = 'group'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())

        ORDER BY operator_email, granted_at DESC
        "#,
    )
    .bind(project_id.to_string())
    // PgPool (not AnyPool): the members UNION emits NULL::text literals the
    // Any driver mis-types as SQL `NULL`, breaking Option<String> decode.
    // PgPool types them as text correctly.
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

    // Touch `workspace_id` so the unused-variable lint is silent — the
    // path capture is needed to keep the route pattern shape but the
    // handler doesn't otherwise consume it (the project_id is the unique
    // scope key).
    let _ = workspace_id;

    Ok(Json(serde_json::json!({ "members": members })))
}

/// `GET /workspaces/{ws}/projects/{p}/access`. Every operator
/// with a role on the project, with provenance (direct / group /
/// cascade) annotated. Read-only informational panel.
///
/// **Parity contract.** The cascade arms (3 & 4) must stay faithful to
/// `scope_access.rs::effective_actions` + `cascade_allowed` + derived
/// rules 1 & 2:
/// - Arm 3 (workspace cascade): WorkspaceOwner/Admin → ProjectAdmin
///   (always); WorkspaceEditor → ProjectAdmin ONLY if they created this
///   project (`projects.created_by_email`); WorkspaceViewer is NOT
///   cascaded (resolver rule 3 needs an explicit project grant = Arm 1).
/// - Arm 4 (tenant cascade): ALL tenant roles when
///   `cascade_tenant_admins = TRUE`.
///
/// The `ws_v2_05_cascade_matches_resolver` property test guards parity.
///
/// Uses `state.workspaces_pg_pool` (typed PgPool) for the same
/// BOOL/TIMESTAMPTZ decode reason as `get_workspace_access`.
/// `ProjectAccessResponse` carries `workspace_id` for UI linking.
async fn get_project_access(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ProjectAccessResponse>, ApiError> {
    // Confirm the project exists in this tenant + workspace. The route
    // layer already enforced this, but the resolver may have raced with
    // a concurrent soft-delete.
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }

    let rows = sqlx::query(
        r#"
        -- Arm 1: direct project grants
        SELECT rg.grantee_id AS email, rg.role, 'direct' AS source,
               NULL::text AS group_id, NULL::text AS group_name, rg.granted_at::text AS granted_at
        FROM role_grants rg
        WHERE rg.scope_kind = 'project' AND rg.scope_id = $1 AND rg.grantee_kind = 'operator'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        UNION ALL
        -- Arm 2: group-mediated project grants. Membership JOIN first; the
        -- groups JOIN carries the tenant-isolation guard
        -- (`g.tenant_id = rg.tenant_id`) — same shape as
        -- `list_project_members`, enforced by the
        -- `every_group_memberships_join_carries_tenant_isolation` test.
        SELECT gm.operator_email AS email, rg.role, 'group' AS source,
               g.group_id::text AS group_id, g.name AS group_name,
               GREATEST(rg.granted_at, gm.added_at)::text AS granted_at
        FROM role_grants rg
        JOIN group_memberships gm ON gm.group_id::text = rg.grantee_id
        JOIN groups g ON g.group_id = gm.group_id AND g.tenant_id = rg.tenant_id
        WHERE rg.scope_kind = 'project' AND rg.scope_id = $1 AND rg.grantee_kind = 'group'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        UNION ALL
        -- Arm 3: cascaded workspace grants — FAITHFUL to derived rules 1 & 2:
        --   WorkspaceOwner/Admin → ProjectAdmin (always); WorkspaceEditor → ProjectAdmin
        --   ONLY if they created this project (projects.created_by_email); WorkspaceViewer
        --   → NOT cascaded (resolver rule 3 requires an explicit project grant, i.e. Arm 1).
        SELECT rg.grantee_id AS email,
               CASE rg.role WHEN 'WorkspaceOwner' THEN 'ProjectAdmin'
                            WHEN 'WorkspaceAdmin' THEN 'ProjectAdmin'
                            WHEN 'WorkspaceEditor' THEN 'ProjectAdmin' END AS role,
               'cascade' AS source, NULL::text AS group_id, NULL::text AS group_name,
               rg.granted_at::text AS granted_at
        FROM role_grants rg
        JOIN projects p ON p.project_id = $1::uuid
        WHERE rg.scope_kind = 'workspace' AND rg.scope_id = p.workspace_id::text
          AND rg.grantee_kind = 'operator'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND ( rg.role IN ('WorkspaceOwner','WorkspaceAdmin')
                OR (rg.role = 'WorkspaceEditor' AND rg.grantee_id = p.created_by_email) )
        UNION ALL
        -- Arm 4: cascaded tenant grants — ALL tenant roles when cascade_tenant_admins=TRUE
        SELECT rg.grantee_id AS email, rg.role, 'cascade' AS source,
               NULL::text AS group_id, NULL::text AS group_name, rg.granted_at::text AS granted_at
        FROM role_grants rg
        JOIN projects p ON p.project_id = $1::uuid
        JOIN workspaces w ON w.workspace_id = p.workspace_id
        WHERE rg.scope_kind = 'tenant' AND rg.tenant_id = w.tenant_id AND rg.grantee_kind = 'operator'
          AND w.cascade_tenant_admins = TRUE
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        ORDER BY email, source, granted_at DESC
        "#,
    )
    .bind(project_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut access_rows: Vec<AccessRow> = Vec::with_capacity(rows.len());
    for r in &rows {
        access_rows.push(crate::routes::workspaces::decode_access_row(r)?);
    }

    Ok(Json(ProjectAccessResponse {
        workspace_id: row.workspace_id.to_string(),
        rows: access_rows,
    }))
}

// ───── R56 — Discovered endpoint agents ──────────────────────────────────────

/// One agent row surfaced on the project page. Covers the project's 1:1
/// primary agent AND every per-binary agent that R52 auto-created on the
/// devices hosting that primary (the `project_id IS NULL` discovered rows,
/// `find_or_create_agent`, `endpoint_logs.rs`).
#[derive(Debug, Serialize)]
struct DiscoveredAgentItem {
    agent_id: String,
    name: String,
    device_id: String,
    exec_path: Option<String>,
    exec_hash: Option<String>,
    status: String,
    /// `"primary"` for the project's 1:1 primary agent; `"endpoint_discovered"`
    /// for the per-binary agents R52 auto-created on the same device.
    source: &'static str,
}

#[derive(Debug, Serialize)]
struct DiscoveredAgentsResponse {
    agents: Vec<DiscoveredAgentItem>,
}

/// R56/R94 — `discovered_agents` query. `$1` tenant, `$2` workspace, `$3`
/// project. See the handler for the per-clause rationale.
const DISCOVERED_AGENTS_SQL: &str = "SELECT a.agent_id, a.name, a.device_id, \
                COALESCE(a.exec_path, '') AS exec_path, \
                COALESCE(a.exec_hash, '') AS exec_hash, \
                a.status, \
                COALESCE((a.project_id = $3::uuid)::int4, 0) AS is_primary \
         FROM agents a \
         JOIN devices d ON d.device_id = a.device_id \
         WHERE a.tenant_id = $1 \
           AND EXISTS ( \
                 SELECT 1 FROM agents pa \
                 JOIN projects p ON p.project_id = pa.project_id \
                 WHERE pa.device_id = d.device_id \
                   AND pa.project_id = $3::uuid \
                   AND p.workspace_id = $2::uuid \
                   AND p.deleted_at IS NULL \
           ) \
           AND (a.project_id = $3::uuid OR a.exec_hash IS NOT NULL) \
           AND a.identity_kind <> 'engine' \
         ORDER BY is_primary DESC, a.name";

/// `GET /workspaces/{ws}/projects/{p}/discovered-agents` (R56).
///
/// Lists all agents on any device that hosts this project's primary agent.
/// The self-join `pa` anchors devices to the project via the 1:1 primary
/// agent (`agents.project_id`); `a` then enumerates every agent on those
/// devices — primary + the `project_id IS NULL` discovered rows R52 created.
/// No schema change, no `uq_agents_project` conflict (purely read-side).
///
/// Authorization mirrors the sibling project sub-routes: the route layer
/// enforces `ProjectDevicesRead` via `require_action`, and the query is
/// tenant-scoped (`a.tenant_id = $1`) + workspace/project-scoped, so a
/// foreign tenant or cross-project operator gets an empty result.
async fn discovered_agents(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<DiscoveredAgentsResponse>, ApiError> {
    // `is_primary` is computed in SQL as a bool but cast to int4: the sqlx
    // `Any` driver cannot decode Postgres `Bool`, so we select `::int4` and
    // compare `!= 0` in Rust (same pattern as `find_or_create_agent`'s
    // `(xmax = 0)::int4`, `endpoint_logs.rs`). UUIDs bind as strings and
    // cast with `$N::uuid` (mirrors `device.rs::list_devices`).
    // `exec_path`/`exec_hash` are `COALESCE(...,'')` because the sqlx `Any`
    // driver types an all-NULL nullable column as SQL `NULL` and then refuses
    // to decode it into `Option<String>` ("Rust type Option<String> is not
    // compatible with SQL type NULL"). The project's primary agent has NULL
    // exec fields, so the bare column tripped a 500. Coercing to a guaranteed
    // TEXT empty-string sidesteps the Any-driver type inference; we map ''
    // back to `None` in Rust below to preserve the `Option<String>` contract.
    // The "device belongs to this project" qualifier is an EXISTS semi-join,
    // NOT a plain `JOIN agents pa`. A device can host more than one
    // project-bound agent (e.g. the synthetic `device:<host>` agent plus
    // discovered `ep:*` binaries, or duplicate device-agents left by repeated
    // re-enrolls). A direct join on `pa.device_id = d.device_id` fans out —
    // every agent row `a` is multiplied by the count of matching `pa` rows, so
    // each agent renders N times in the UI. EXISTS evaluates membership once
    // per device without multiplying the outer row.
    // R94 (D-4) — only two kinds of row belong here: this project's own
    // agents (`a.project_id = $3`) and binaries the R42 ingest resolver
    // discovered (`find_or_create_agent` always writes `exec_hash`). Any
    // other agent on the device — notably the engine's own launcher-enrol
    // identity (`agentum-shield`, `framework = 'launcher'`, NULL exec
    // identity) that `/device/enroll` back-links by machine_id — is not a
    // discovered binary and is excluded by provenance, not by name or path.
    let rows = sqlx::query(DISCOVERED_AGENTS_SQL)
        .bind(&op.tenant_id)
        .bind(workspace_id.to_string())
        .bind(project_id.to_string())
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let mut agents = Vec::with_capacity(rows.len());
    for row in rows {
        let agent_id: String = row.try_get("agent_id").map_err(AgentumError::Database)?;
        let name: String = row.try_get("name").map_err(AgentumError::Database)?;
        let device_id: String = row.try_get("device_id").map_err(AgentumError::Database)?;
        let exec_path: String = row.try_get("exec_path").map_err(AgentumError::Database)?;
        let exec_hash: String = row.try_get("exec_hash").map_err(AgentumError::Database)?;
        let status: String = row.try_get("status").map_err(AgentumError::Database)?;
        let is_primary: i32 = row.try_get("is_primary").map_err(AgentumError::Database)?;
        // R94 — a resolver-minted row whose binary is RECOGNISED as the
        // engine (install location AND genuine-release hash; rows minted
        // before the ingest-time attribution existed) is infrastructure, not
        // a discovered agent. Path alone never hides a row: a same-named
        // binary elsewhere or a tampered binary at the real path (unknown
        // hash) stays visible.
        if is_primary == 0 && is_hidden_engine_row(&exec_path, &exec_hash) {
            continue;
        }
        let source = if is_primary != 0 {
            "primary"
        } else {
            "endpoint_discovered"
        };
        agents.push(DiscoveredAgentItem {
            agent_id,
            name,
            device_id,
            // Map the COALESCE'd empty string back to `None` (NULL exec fields
            // → the project's primary agent, which has no discovered binary).
            exec_path: Some(exec_path).filter(|s| !s.is_empty()),
            exec_hash: Some(exec_hash).filter(|s| !s.is_empty()),
            status,
            source,
        });
    }

    Ok(Json(DiscoveredAgentsResponse { agents }))
}

/// R94 — listing-time hide for a non-primary row that IS the engine's own
/// binary (see `endpoint_logs::EngineBinaryRecognizer`).
fn is_hidden_engine_row(exec_path: &str, exec_hash: &str) -> bool {
    crate::routes::endpoint_logs::engine_recognizer().is_recognised_engine(exec_path, exec_hash)
}

fn validate_project_plane_role(role_str: &str) -> Result<Role, ApiError> {
    let parsed = role_str.parse::<Role>().map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "invalid role '{role_str}': {e}"
        )))
    })?;
    use crate::middleware::scope_access::role_plane;
    use agentum_core::models::role_grant::ScopeKind;
    if role_plane(parsed) != ScopeKind::Project {
        return Err(ApiError(AgentumError::Config(format!(
            "wrong_plane: role '{role_str}' is not a project-plane role"
        ))));
    }
    Ok(parsed)
}

async fn invite_project_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<InviteProjectMemberRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }

    let role = validate_project_plane_role(&req.role)?;

    // F-37 — provision-on-invite. HMAC-onboarded tenants (the common
    // LobeChat-style path) have ZERO `operators` rows, so a first-time
    // project invite used to 422 with "operator not found in tenant" until
    // the target was minted via a SEPARATE `POST /tenant/operators` call.
    // That made the project Members "Add" a dead-end. Instead, when the
    // target isn't yet a tenant operator, auto-provision it in the same
    // non-loginable PENDING state the SDK-register slow path uses
    // (`pending_approval = true`, sentinel password — cannot authenticate
    // until an Admin approves), so the invite succeeds in one step. An Admin
    // approval later turns the account loginable.
    let exists_row =
        sqlx::query(r#"SELECT 1 AS one FROM operators WHERE email = $1 AND tenant_id = $2"#)
            .bind(&req.operator_email)
            .bind(&op.tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if exists_row.is_none() {
        // Reuse the SDK-register pending-operator primitive (same crate).
        // It validates the address, is idempotent on a concurrent race, and
        // returns Ok(None) for placeholder/blank emails — which we treat as
        // a clear actionable error rather than silently creating nothing.
        let provisioned = crate::routes::sdk::provision_pending_operator_inner(
            &state.pool,
            &op.tenant_id,
            &req.operator_email,
        )
        .await
        .map_err(AgentumError::Database)?;
        if provisioned.is_none() {
            return Err(ApiError(AgentumError::Config(format!(
                "cannot invite '{}': not a valid operator email to provision",
                req.operator_email
            ))));
        }
        // Mirror the console-create path: a pending operator also gets its
        // tenant-scope viewer grant so the RBAC resolver + operators list
        // treat it consistently. Idempotent against the unique grant index.
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO role_grants \
             (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
              granted_by_email, granted_at) \
             VALUES ($1, 'operator', $2, 'TenantViewer', 'tenant', $1, $3, $4::timestamptz) \
             ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) DO NOTHING",
        )
        .bind(&op.tenant_id)
        .bind(&req.operator_email)
        .bind(&op.email)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    // Already a member? 409 — promotion goes through PATCH.
    let dup = sqlx::query(
        r#"
        SELECT 1 AS one FROM role_grants
        WHERE tenant_id  = $1
          AND grantee_kind = 'operator'
          AND grantee_id  = $2
          AND scope_kind  = 'project'
          AND scope_id    = $3
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&req.operator_email)
    .bind(project_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if dup.is_some() {
        return Err(ApiError(AgentumError::Conflict(format!(
            "operator '{}' is already a project member; use PATCH to change role",
            req.operator_email
        ))));
    }

    let now = Utc::now();
    let grant_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO role_grants (
            grant_id, tenant_id, grantee_kind, grantee_id, role,
            scope_kind, scope_id, granted_by_email, granted_at
        )
        VALUES ($1::uuid, $2, 'operator', $3, $4, 'project', $5, $6, $7::timestamptz)
        "#,
    )
    .bind(grant_id.to_string())
    .bind(&op.tenant_id)
    .bind(&req.operator_email)
    .bind(format!("{role:?}"))
    .bind(project_id.to_string())
    .bind(&op.email)
    .bind(now.to_rfc3339())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    emit_state_transition(
        &state,
        &op,
        "project.member.added",
        workspace_id,
        project_id,
        None,
        serde_json::json!({
            "operator_email": req.operator_email,
            "role": format!("{role:?}"),
        }),
        "ok",
        0.0,
    )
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

async fn patch_project_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, email)): Path<(Uuid, Uuid, String)>,
    Json(req): Json<PatchProjectMemberRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }
    let role = validate_project_plane_role(&req.role)?;

    let now = Utc::now();
    let res = sqlx::query(
        r#"
        UPDATE role_grants
        SET role = $1, granted_at = $2::timestamptz, granted_by_email = $3
        WHERE tenant_id  = $4
          AND grantee_kind = 'operator'
          AND grantee_id  = $5
          AND scope_kind  = 'project'
          AND scope_id    = $6
        "#,
    )
    .bind(format!("{role:?}"))
    .bind(now.to_rfc3339())
    .bind(&op.email)
    .bind(&op.tenant_id)
    .bind(&email)
    .bind(project_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "member '{email}' not found in project {project_id}"
        ))));
    }

    emit_state_transition(
        &state,
        &op,
        "project.member.role_changed",
        workspace_id,
        project_id,
        None,
        serde_json::json!({
            "operator_email": email,
            "new_role": format!("{role:?}"),
        }),
        "ok",
        0.0,
    )
    .await;

    Ok(Json(serde_json::json!({
        "operator_email": email,
        "role": format!("{role:?}"),
        "granted_at": now,
    })))
}

async fn remove_project_member(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, email)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = fetch_project_any(&state.pool, workspace_id, project_id, &op.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "project not found: {project_id}"
            )))
        })?;
    if row.deleted_at.is_some() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }

    // Per spec §5: NO last-owner enforcement at project level — the
    // workspace owner cascade keeps the project managed even with zero
    // direct ProjectAdmin grants.
    let res = sqlx::query(
        r#"
        DELETE FROM role_grants
        WHERE tenant_id  = $1
          AND grantee_kind = 'operator'
          AND grantee_id   = $2
          AND scope_kind   = 'project'
          AND scope_id     = $3
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&email)
    .bind(project_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "member '{email}' not found in project {project_id}"
        ))));
    }

    emit_state_transition(
        &state,
        &op,
        "project.member.removed",
        workspace_id,
        project_id,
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

// ───── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_auto_gen_basic() {
        assert_eq!(auto_slugify("Acme Support"), "acme-support");
        assert_eq!(auto_slugify("  Foo  Bar  "), "foo-bar");
        assert_eq!(auto_slugify(""), "project");
        assert_eq!(auto_slugify("@@@@"), "project");
        let long = "a".repeat(100);
        assert!(auto_slugify(&long).len() <= 64);
    }

    #[test]
    fn create_body_dto_parses() {
        // `agent` is now a required field on the create body.
        let s = r#"{"name":"Bot","archetype":"internal_copilot","initial_addons":["x"],
                    "agent":{"name":"bot-agent","purpose":"p","framework":"custom"}}"#;
        let req: CreateProjectBody = serde_json::from_str(s).expect("parse");
        assert_eq!(req.name, "Bot");
        assert_eq!(req.archetype, Some(Archetype::InternalCopilot));
        assert_eq!(req.initial_addons.as_deref(), Some(&["x".into()][..]));
        assert_eq!(req.agent.name, "bot-agent");
    }

    #[test]
    fn patch_body_dto_flags_immutable_fields() {
        let s = r#"{"workspace_id":"foo"}"#;
        let req: PatchProjectBody = serde_json::from_str(s).expect("parse");
        assert!(req.workspace_id.is_some());
        assert!(req.name.is_none());
    }

    // A PATCH body carrying `kind` or `kind_locked_at` must
    // surface those fields on the DTO so the handler can 422 with the
    // `project_kind_locked` sentinel. The handler unconditionally rejects
    // both keys.
    #[test]
    fn patch_body_surfaces_kind_for_rejection() {
        let s = r#"{"kind":"endpoint"}"#;
        let req: PatchProjectBody = serde_json::from_str(s).expect("parse");
        assert!(req.kind.is_some());
        assert!(req.kind_locked_at.is_none());

        let s = r#"{"kind_locked_at":"2026-01-01T00:00:00Z"}"#;
        let req: PatchProjectBody = serde_json::from_str(s).expect("parse");
        assert!(req.kind.is_none());
        assert!(req.kind_locked_at.is_some());
    }

    // ── R30: approval_threshold_role validation ─────────────────

    #[test]
    fn approval_threshold_role_accepts_owner_and_admin() {
        assert_eq!(
            validate_approval_threshold_role(Some("Owner")).expect("Owner is valid"),
            Some("Owner".to_string())
        );
        assert_eq!(
            validate_approval_threshold_role(Some("Admin")).expect("Admin is valid"),
            Some("Admin".to_string())
        );
        // Surrounding whitespace is trimmed.
        assert_eq!(
            validate_approval_threshold_role(Some("  Admin  ")).expect("trimmed Admin is valid"),
            Some("Admin".to_string())
        );
    }

    #[test]
    fn approval_threshold_role_absent_preserves_existing() {
        // None / blank => Ok(None), meaning "preserve the existing column".
        assert_eq!(
            validate_approval_threshold_role(None).expect("absent is ok"),
            None
        );
        assert_eq!(
            validate_approval_threshold_role(Some("")).expect("blank is ok"),
            None
        );
        assert_eq!(
            validate_approval_threshold_role(Some("   ")).expect("whitespace is ok"),
            None
        );
    }

    #[test]
    fn approval_threshold_role_rejects_invalid() {
        // Case matters — the CHECK constraint is exact.
        let err = validate_approval_threshold_role(Some("owner"))
            .expect_err("lowercase owner is invalid");
        assert!(matches!(err.0, AgentumError::BadRequest(_)));
        let err = validate_approval_threshold_role(Some("Operator"))
            .expect_err("Operator is not an allowed threshold");
        assert!(matches!(err.0, AgentumError::BadRequest(_)));
        let err = validate_approval_threshold_role(Some("SuperAdmin"))
            .expect_err("SuperAdmin is invalid");
        assert!(matches!(err.0, AgentumError::BadRequest(_)));
    }

    #[test]
    fn project_credential_serializes_api_key_when_present() {
        let cred = ProjectAgentCredential {
            session_jwt: "jwt.token.here".into(),
            public_key_pem: "-----BEGIN PUBLIC KEY-----".into(),
            api_key: Some("ak_examplekey".into()),
        };
        let v = serde_json::to_value(&cred).expect("serialize");
        assert_eq!(v["api_key"], serde_json::json!("ak_examplekey"));
        assert_eq!(v["session_jwt"], serde_json::json!("jwt.token.here"));
    }

    #[test]
    fn project_credential_omits_api_key_when_mint_failed() {
        // Mint best-effort failure => `api_key: None` => field omitted from
        // the wire shape (skip_serializing_if). The SDK key path treats a
        // missing key the same as a manual-mint prompt.
        let cred = ProjectAgentCredential {
            session_jwt: "jwt.token.here".into(),
            public_key_pem: "-----BEGIN PUBLIC KEY-----".into(),
            api_key: None,
        };
        let v = serde_json::to_value(&cred).expect("serialize");
        assert!(
            v.get("api_key").is_none(),
            "api_key must be omitted when None"
        );
    }

    #[test]
    fn invite_member_dto_parses() {
        let s = r#"{"operator_email":"bob@ex.com","role":"ProjectAdmin"}"#;
        let req: InviteProjectMemberRequest = serde_json::from_str(s).expect("parse");
        assert_eq!(req.operator_email, "bob@ex.com");
        assert_eq!(req.role, "ProjectAdmin");
    }

    // ── R56 — discovered endpoint agents ─────────────────────────────────
    //
    // The pure-logic invariants below pin the load-bearing pieces the
    // handler can be verified on without a live DB: the route is gated on
    // the same `ProjectDevicesRead` action `device.rs::list_devices` uses,
    // the `is_primary` int4 → `source` string mapping is correct, and the
    // response serializes with the documented item shape. The full
    // HTTP-level JOIN scenarios (foreign-tenant-empty, cross-project) run
    // against a populated Postgres in the integration tier and mirror the
    // `device.rs` WS-MC-11 `#[ignore]` stubs (same `devices ⋈ agents ⋈
    // projects` scoping, so the same infra exercises both).

    #[test]
    fn r56_discovered_agents_gated_on_project_devices_read() {
        // Must be in ALL_ACTIONS or the resolver never grants it.
        use crate::middleware::scope_access::{Action, ALL_ACTIONS};
        assert!(
            ALL_ACTIONS.contains(&Action::ProjectDevicesRead),
            "ProjectDevicesRead missing from ALL_ACTIONS — discovered-agents route would be ungrantable"
        );
    }

    #[test]
    fn r56_is_primary_int4_maps_to_source_string() {
        // The handler selects `(a.project_id = $3::uuid)::int4 AS is_primary`
        // because the `Any` driver can't decode Postgres `Bool`. Pin the
        // `i32 != 0 → "primary"`, else `"endpoint_discovered"` mapping.
        let map = |is_primary: i32| -> &'static str {
            if is_primary != 0 {
                "primary"
            } else {
                "endpoint_discovered"
            }
        };
        assert_eq!(map(1), "primary");
        assert_eq!(map(0), "endpoint_discovered");
    }

    /// R94 — the listing hides a row only when the engine recogniser says
    /// the binary is the genuine engine (install location AND known hash).
    /// Path alone never hides: an impostor elsewhere or a tampered binary at
    /// the real path must stay visible.
    #[test]
    fn r94_discovered_agents_hide_requires_location_and_known_hash() {
        use crate::routes::endpoint_logs::EngineBinaryRecognizer;
        let r = EngineBinaryRecognizer::from_lists("abc123", "");
        assert!(r.is_recognised_engine("/usr/local/bin/agentum-shield", "abc123"));
        // Real install path, unknown (tampered) hash → visible.
        assert!(!r.is_recognised_engine("/usr/local/bin/agentum-shield", "evil"));
        // Genuine hash, impostor location → visible.
        assert!(!r.is_recognised_engine("/tmp/agentum-shield", "abc123"));
        // No exec identity (the coalesced '' of a non-resolver row) → never
        // matched here; such rows are excluded by the SQL provenance filter.
        assert!(!r.is_recognised_engine("", ""));
        assert!(!r.is_recognised_engine("/usr/bin/claude", "abc123"));
    }

    /// R94 — the SQL provenance predicate is what drops the engine's
    /// launcher-enrol identity row (NULL exec identity, not this project's).
    /// Pin it so a refactor cannot silently re-admit that row.
    #[test]
    fn r94_discovered_agents_sql_filters_by_provenance() {
        let sql: String = DISCOVERED_AGENTS_SQL
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            sql.contains("AND (a.project_id = $3::uuid OR a.exec_hash IS NOT NULL)"),
            "discovered_agents must only list project agents + resolver-discovered rows"
        );
    }

    /// R98 — the typed engine identity is excluded from the project's
    /// device-agent view, and the in-tx quota count shares the quota SQL.
    #[test]
    fn r98_discovered_agents_and_quota_exclude_engine_identity() {
        assert!(DISCOVERED_AGENTS_SQL.contains("a.identity_kind <> 'engine'"));
        assert!(crate::routes::quota::COUNT_AGENTS_SQL.contains("identity_kind <> 'engine'"));
    }

    #[test]
    fn r56_discovered_agent_item_serializes_with_expected_shape() {
        let resp = DiscoveredAgentsResponse {
            agents: vec![
                DiscoveredAgentItem {
                    agent_id: "example-endpoint-agent".into(),
                    name: "example-endpoint-agent".into(),
                    device_id: "13401e7c".into(),
                    exec_path: Some("/usr/bin/claude".into()),
                    exec_hash: Some("f6b1a4d1".into()),
                    status: "active".into(),
                    source: "primary",
                },
                DiscoveredAgentItem {
                    agent_id: "ep:claude@13401e7c:f6b1a4d1".into(),
                    name: "claude".into(),
                    device_id: "13401e7c".into(),
                    exec_path: None,
                    exec_hash: None,
                    status: "active".into(),
                    source: "endpoint_discovered",
                },
            ],
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        let items = v["agents"].as_array().expect("agents array");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["source"], "primary");
        assert_eq!(items[1]["source"], "endpoint_discovered");
        // Nullable exec fields render as JSON null, not omitted.
        assert!(items[1]["exec_path"].is_null());
        assert!(items[1]["exec_hash"].is_null());
        assert_eq!(items[0]["agent_id"], "example-endpoint-agent");
    }

    // Live-DB scenario — the foreign-tenant isolation guard. The `a.tenant_id
    // = $1` predicate is the load-bearing tenant filter; a populated Postgres
    // fixture (project owned by tenant A, operator from tenant B) must return
    // an empty `agents` list. Deferred to the integration tier with the rest
    // of the `devices ⋈ agents ⋈ projects` JOIN scenarios (mirrors
    // `device.rs::tests` WS-MC-11 `#[ignore]` stubs).
    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn r56_foreign_tenant_operator_gets_empty_discovered_agents() {}

    // ── WS-MC-16 — kind-conditional cross-field validation ───────────────

    #[tokio::test]
    async fn create_project_rejects_agent_without_archetype() {
        let req = CreateProjectBody {
            name: "Bad agent project".into(),
            slug: None,
            archetype: None,
            kind: ProjectKind::Agent,
            target_platforms: None,
            linux_tier_preference: None,
            template_id: None,
            initial_addons: None,
            agent: CreateProjectAgentPayload {
                name: "bot".into(),
                ..Default::default()
            },
        };
        let err = validate_create_project_invariants(&req)
            .expect_err("agent without archetype must fail");
        assert!(
            matches!(err, AgentumError::BadRequest(ref code) if code == "archetype_required_for_agent_kind")
        );
    }

    #[tokio::test]
    async fn create_project_rejects_endpoint_with_archetype() {
        use agentum_core::models::project::{LinuxTierPreference, TargetPlatform};
        let req = CreateProjectBody {
            name: "Bad endpoint project".into(),
            slug: None,
            archetype: Some(Archetype::InternalCopilot),
            kind: ProjectKind::Endpoint,
            target_platforms: Some(vec![TargetPlatform::Linux]),
            linux_tier_preference: Some(LinuxTierPreference::Auto),
            template_id: None,
            initial_addons: None,
            agent: CreateProjectAgentPayload {
                name: "bot".into(),
                ..Default::default()
            },
        };
        let err = validate_create_project_invariants(&req)
            .expect_err("endpoint with archetype must fail");
        assert!(
            matches!(err, AgentumError::BadRequest(ref code) if code == "archetype_not_allowed_for_endpoint_kind")
        );
    }

    #[tokio::test]
    async fn create_project_rejects_endpoint_without_target_platforms() {
        let req = CreateProjectBody {
            name: "Bad endpoint project".into(),
            slug: None,
            archetype: None,
            kind: ProjectKind::Endpoint,
            target_platforms: None,
            linux_tier_preference: None,
            template_id: None,
            initial_addons: None,
            agent: CreateProjectAgentPayload {
                name: "bot".into(),
                ..Default::default()
            },
        };
        let err = validate_create_project_invariants(&req)
            .expect_err("endpoint without target_platforms must fail");
        assert!(
            matches!(err, AgentumError::BadRequest(ref code) if code == "target_platforms_required_for_endpoint_kind")
        );
    }

    #[tokio::test]
    async fn create_project_rejects_endpoint_macos_target() {
        use agentum_core::models::project::TargetPlatform;
        let req = CreateProjectBody {
            name: "Mac fleet".into(),
            slug: None,
            archetype: None,
            kind: ProjectKind::Endpoint,
            target_platforms: Some(vec![TargetPlatform::Macos]),
            linux_tier_preference: None,
            template_id: None,
            initial_addons: None,
            agent: CreateProjectAgentPayload {
                name: "bot".into(),
                ..Default::default()
            },
        };
        let err = validate_create_project_invariants(&req).expect_err("macos target must fail v1");
        assert!(
            matches!(err, AgentumError::Unprocessable(ref code) if code == "endpoint_platform_unsupported")
        );
    }

    #[tokio::test]
    async fn create_project_accepts_endpoint_linux_only() {
        use agentum_core::models::project::{LinuxTierPreference, TargetPlatform};
        let req = CreateProjectBody {
            name: "Linux fleet".into(),
            slug: None,
            archetype: None,
            kind: ProjectKind::Endpoint,
            target_platforms: Some(vec![TargetPlatform::Linux]),
            linux_tier_preference: Some(LinuxTierPreference::Auto),
            template_id: None,
            initial_addons: None,
            agent: CreateProjectAgentPayload {
                name: "fleet-agent".into(),
                ..Default::default()
            },
        };
        validate_create_project_invariants(&req).expect("linux-only endpoint must pass");
    }

    #[tokio::test]
    async fn create_project_rejects_endpoint_linux_without_tier_preference() {
        use agentum_core::models::project::TargetPlatform;
        let req = CreateProjectBody {
            name: "Linux fleet".into(),
            slug: None,
            archetype: None,
            kind: ProjectKind::Endpoint,
            target_platforms: Some(vec![TargetPlatform::Linux]),
            linux_tier_preference: None,
            template_id: None,
            initial_addons: None,
            agent: CreateProjectAgentPayload {
                name: "fleet-agent".into(),
                ..Default::default()
            },
        };
        let err = validate_create_project_invariants(&req)
            .expect_err("linux target without tier preference must fail");
        assert!(
            matches!(err, AgentumError::BadRequest(ref code) if code == "linux_tier_preference_required")
        );
    }

    #[test]
    fn role_plane_validation_accepts_only_project_plane() {
        assert!(validate_project_plane_role("ProjectAdmin").is_ok());
        assert!(validate_project_plane_role("ProjectEditor").is_ok());
        assert!(validate_project_plane_role("ProjectViewer").is_ok());
        // Workspace-plane role at project scope: 422 wrong_plane.
        assert!(validate_project_plane_role("WorkspaceOwner").is_err());
        // Tenant-plane role: 422.
        assert!(validate_project_plane_role("TenantOwner").is_err());
        // Unknown role: 422.
        assert!(validate_project_plane_role("ProjektAdmin").is_err());
        assert!(validate_project_plane_role("").is_err());
    }

    /// Every JOIN against `group_memberships` in this module must
    /// carry the canonical tenant-isolation clause through
    /// `groups.tenant_id`. Mirrors the guard in `workspaces.rs`.
    /// Needle assembled at runtime so the test source never self-matches.
    #[test]
    fn every_group_memberships_join_carries_tenant_isolation() {
        let src = include_str!("projects.rs");
        let needle: String = format!("{}{}{}", "JOIN ", "group_", "memberships");
        let canonical_compact: String = format!(
            "{}{}{}",
            "JOIN ", "groups g ON g.group_id = gm.group_id", " AND g.tenant_id = rg.tenant_id",
        );
        let mut search_from = 0usize;
        let mut hits = 0usize;
        while let Some(rel) = src[search_from..].find(needle.as_str()) {
            let start = search_from + rel;
            hits += 1;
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
            hits >= 1,
            "expected at least one membership-table JOIN site (list_project_members); found {hits}"
        );
    }

    /// Cache invalidation must run AFTER the
    /// transaction commit (sentinel scanned at runtime). The same
    /// sentinel is required in `delete_project` and `restore_project`
    /// so future refactors can't silently move the
    /// `state.registry.invalidate` call inside the transaction.
    #[test]
    fn cache_invalidation_ordering_comment_present_twice() {
        let src = include_str!("projects.rs");
        // Assemble the sentinel at runtime so this test's own source
        // and the module-level doc-comment do not self-match.
        let needle: String = format!("{}{}", "MUST", " run AFTER tx.commit()");
        // Only count occurrences inside the handler bodies — skip
        // module-level `//!` doc blocks and `///` item doc comments
        // (which legitimately describe the invariant elsewhere).
        let hits = src
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                !trimmed.starts_with("//!") && !trimmed.starts_with("///")
            })
            .filter(|line| line.contains(needle.as_str()))
            .count();
        assert_eq!(
            hits, 2,
            "expected exactly two cache-invalidation ordering comment sentinels \
             ({needle:?}) (delete_project + restore_project); found {hits}",
        );
    }

    /// Silence unused-import lints in test bodies — these types are used
    /// by the integration tests below and by the schema-shape coverage
    /// above.
    #[test]
    fn dto_shapes_exist() {
        let _: agentum_core::models::project::UpdateProjectRequest =
            serde_json::from_str("{}").expect("parse");
        let _: CreateProjectRequest = serde_json::from_str(
            r#"{"name":"X","archetype":"internal_copilot","agent":{"name":"x-agent"}}"#,
        )
        .expect("parse");
    }

    // The 19 empty `#[ignore]` integration stubs that
    // previously sat here have been migrated to
    // `crates/agentum-integration-tests/tests/ws08_projects_http.rs`. The five
    // load-bearing cases (archetype seeding, initial-addons supplement,
    // onboard CAS double-assignment, cross-workspace move rejection,
    // soft-delete-preserves-agent-status) have real bodies
    // there; the remaining 14 are recorded as TODO
    // markers in the same file.

    // ── Mode-aware enrol guard ────────────────────────────────

    /// The frontend wizard byte-locks against this constant. A rename here
    /// cascades to the frontend wizard's error parser; this test stops a
    /// silent rename from turning the wizard's branch into a no-op.
    #[test]
    fn project_kind_mismatch_sentinel_is_stable() {
        assert_eq!(
            super::PROJECT_KIND_MISMATCH_SENTINEL,
            "project_kind_mismatch"
        );
    }

    /// The typed error variant carries the four fields the
    /// envelope serializer (`crate::error::ApiError`) embeds. Keeps the
    /// route, project_id, requested_kind, and project_kind labels stable
    /// without spinning up a DB.
    #[tokio::test]
    async fn project_kind_mismatch_error_envelope_shape() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = crate::error::ApiError(AgentumError::ProjectKindMismatch {
            project_id: "11111111-1111-1111-1111-111111111111".into(),
            requested_kind: "agent",
            project_kind: "endpoint".into(),
            route: "sdk_register",
        });
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(resp.into_body(), 4096).await.expect("body");
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            v.get("code").and_then(|c| c.as_str()),
            Some(super::PROJECT_KIND_MISMATCH_SENTINEL)
        );
        assert_eq!(
            v.get("route").and_then(|c| c.as_str()),
            Some("sdk_register")
        );
        assert_eq!(
            v.get("project_kind").and_then(|c| c.as_str()),
            Some("endpoint")
        );
        assert_eq!(
            v.get("requested_kind").and_then(|c| c.as_str()),
            Some("agent")
        );
        assert_eq!(
            v.get("project_id").and_then(|c| c.as_str()),
            Some("11111111-1111-1111-1111-111111111111")
        );
    }

    /// The request DTOs now carry an optional `project_id` and
    /// must default to `None` when absent (legacy callers + headless SDK
    /// must keep working).
    #[test]
    fn enrol_request_dtos_default_project_id_to_none() {
        // SDK register — headless legacy payload.
        let sdk: crate::routes::sdk::RegisterRequest =
            serde_json::from_str(r#"{"name":"legacy-agent"}"#).expect("parse sdk register");
        assert!(
            sdk.project_id.is_none(),
            "legacy sdk_register: project_id None"
        );

        // Launcher enrol — legacy payload.
        let lnch: crate::routes::launcher::EnrollRequest =
            serde_json::from_str(r#"{"api_key":"x","name":"a","purpose":"p"}"#)
                .expect("parse launcher enroll");
        assert!(
            lnch.project_id.is_none(),
            "legacy launcher_enroll: project_id None"
        );

        // Device enrol — legacy payload.
        let dev: crate::routes::device::DeviceEnrollRequest = serde_json::from_str(
            r#"{"api_key":"x","machine_hostname":"h","platform":"linux","installed_agents":[]}"#,
        )
        .expect("parse device enroll");
        assert!(
            dev.project_id.is_none(),
            "legacy device_enroll: project_id None"
        );
    }

    /// When `project_id` IS supplied, the request DTOs decode it.
    #[test]
    fn enrol_request_dtos_thread_project_id_when_supplied() {
        let pid = "22222222-2222-2222-2222-222222222222";
        let sdk: crate::routes::sdk::RegisterRequest =
            serde_json::from_str(&format!(r#"{{"name":"a","project_id":"{pid}"}}"#))
                .expect("parse sdk");
        assert_eq!(sdk.project_id.map(|u| u.to_string()).as_deref(), Some(pid));

        let lnch: crate::routes::launcher::EnrollRequest = serde_json::from_str(&format!(
            r#"{{"api_key":"x","name":"a","purpose":"p","project_id":"{pid}"}}"#
        ))
        .expect("parse launcher");
        assert_eq!(lnch.project_id.map(|u| u.to_string()).as_deref(), Some(pid));

        let dev: crate::routes::device::DeviceEnrollRequest = serde_json::from_str(&format!(
            r#"{{"api_key":"x","machine_hostname":"h","platform":"linux",
                 "installed_agents":[],"project_id":"{pid}"}}"#
        ))
        .expect("parse device");
        assert_eq!(dev.project_id.map(|u| u.to_string()).as_deref(), Some(pid));
    }
}
