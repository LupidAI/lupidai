//! R23 §4.4 — tool descriptors: CRUD, MCP `tools/list` import, and the
//! policy schema the console authors against.
//!
//! | Route | RBAC |
//! |---|---|
//! | `GET /tool-descriptors/builtin` | Viewer |
//! | `GET /tenants/:tid/tool-descriptors?agent_id=` | Viewer, own tenant |
//! | `PUT /tenants/:tid/tool-descriptors/:id?scope_kind=&scope_id=` | Admin, own tenant |
//! | `DELETE /tenants/:tid/tool-descriptors/:id` | Admin, own tenant |
//! | `POST /tenants/:tid/tool-descriptors/import-mcp` | Admin, own tenant |
//! | `GET /policy-schema?agent_id=` | Viewer |
//!
//! A descriptor describes, it never decides: it says which argument of a
//! tool is a shell command, a path, a URL, a secret. Because it types
//! `context.arguments` for the schema validator, a write re-validates the
//! stored policies of every agent it applies to with the overlay as it
//! will be after the write. In `enforce` a write that would put an error
//! into a live policy is refused with those diagnostics; otherwise they
//! are returned. A write drops central's descriptor cache and reloads the
//! tenant's policies (the reload NOTIFY makes bundles re-sync).
//!
//! Rows are keyed `<tenant_id>:<descriptor id>` so two tenants can use the
//! same descriptor id without seeing each other.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use agentum_authz::schema::{has_errors, PolicyDiagnostic, PolicySchema, SchemaOverlay};
use agentum_core::AgentumError;
use agentum_policy_model::descriptor::{
    builtin_descriptors, import_mcp_tools, validate_set, DescriptorError, DescriptorSet,
    DescriptorSource, ToolDescriptor,
};

use crate::error::ApiError;
use crate::middleware::auth::{
    reject_read_only_for_mutation, require_role, OperatorIdentity, OperatorRole,
};
use crate::state::AppState;

/// Scopes a descriptor can be stored at, lowest precedence first.
pub const SCOPES: &[&str] = &["tenant", "project", "agent"];

/// The storage key of a tenant's descriptor id.
pub fn storage_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}:{id}")
}

fn rank(scope_kind: &str) -> u8 {
    match scope_kind {
        "project" => 1,
        "agent" => 2,
        _ => 0,
    }
}

/// One stored descriptor.
#[derive(Debug, Clone, Serialize)]
pub struct StoredDescriptor {
    pub scope_kind: String,
    pub scope_id: String,
    pub enabled: bool,
    pub descriptor: ToolDescriptor,
}

fn ensure_tenant(op: &OperatorIdentity, tid: &str) -> Result<(), ApiError> {
    if op.tenant_id == tid || op.role.is_super_admin() {
        return Ok(());
    }
    Err(ApiError(AgentumError::PermissionDenied(format!(
        "operator tenant {} cannot access tool descriptors of tenant {tid}",
        op.tenant_id
    ))))
}

/// 422 with pointer-addressed descriptor errors.
fn invalid(errors: Vec<DescriptorError>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "error": "invalid tool descriptor",
            "code": "invalid_descriptor",
            "errors": errors,
        })),
    )
        .into_response()
}

fn derr(pointer: &str, message: impl Into<String>) -> DescriptorError {
    DescriptorError {
        pointer: pointer.to_string(),
        message: message.into(),
    }
}

/// Every stored descriptor of a tenant (enabled or not), in a stable
/// order. A body that does not parse is skipped and logged.
pub async fn load_tenant_rows(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<StoredDescriptor>, AgentumError> {
    let rows = sqlx::query(
        "SELECT scope_kind, scope_id, enabled, body FROM tool_descriptors \
         WHERE tenant_id = $1 ORDER BY descriptor_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let body: String = r.try_get("body").unwrap_or_default();
        match serde_json::from_str::<ToolDescriptor>(&body) {
            Ok(descriptor) => out.push(StoredDescriptor {
                scope_kind: r.try_get("scope_kind").unwrap_or_default(),
                scope_id: r.try_get("scope_id").unwrap_or_default(),
                enabled: r.try_get::<i32, _>("enabled").unwrap_or(1) != 0,
                descriptor,
            }),
            Err(e) => {
                tracing::warn!(tenant_id, error = %e, "tool descriptor row does not parse — skipped")
            }
        }
    }
    Ok(out)
}

/// `(agent_id, project_id)` of every agent of a tenant.
async fn tenant_agents(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<(String, String)>, AgentumError> {
    let rows = sqlx::query(
        "SELECT agent_id, COALESCE(CAST(project_id AS TEXT), '') AS project_id \
         FROM agents WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.try_get::<String, _>("agent_id").unwrap_or_default(),
                r.try_get::<String, _>("project_id").unwrap_or_default(),
            )
        })
        .collect())
}

/// The stored descriptors that apply to an agent, in precedence order
/// (tenant, project, agent; the last match wins in a `DescriptorSet`).
pub fn applicable<'a>(
    rows: &'a [StoredDescriptor],
    agent_id: &str,
    project_id: &str,
) -> Vec<&'a StoredDescriptor> {
    let mut out: Vec<&StoredDescriptor> = rows
        .iter()
        .filter(|r| r.enabled)
        .filter(|r| match r.scope_kind.as_str() {
            "tenant" => true,
            "project" => !project_id.is_empty() && r.scope_id == project_id,
            "agent" => r.scope_id == agent_id,
            _ => false,
        })
        .collect();
    out.sort_by_key(|r| rank(&r.scope_kind));
    out
}

/// One agent whose stored policy a descriptor change puts an error or a
/// warning into.
#[derive(Debug, Serialize)]
pub struct AgentDiagnostics {
    pub agent_id: String,
    pub diagnostics: Vec<PolicyDiagnostic>,
}

/// One stored policy to re-validate, with what its overlay is built from.
struct PolicyUnderTest {
    agent_id: String,
    project_id: String,
    dimensions: Vec<agentum_authz::schema::OverlayDim>,
    cedar_source: String,
}

/// Load the tenant's stored policies with their agents' projects and
/// identity dimensions.
async fn tenant_policies(
    state: &AppState,
    tenant_id: &str,
) -> Result<Vec<PolicyUnderTest>, AgentumError> {
    let policies = state
        .policy
        .store()
        .list_tenant_policies(tenant_id)
        .await
        .map_err(|e| AgentumError::Gateway(format!("list policies: {e}")))?;
    if policies.is_empty() {
        return Ok(Vec::new());
    }
    let agents: BTreeMap<String, String> = tenant_agents(&state.pool, tenant_id)
        .await?
        .into_iter()
        .collect();
    let mut out = Vec::with_capacity(policies.len());
    for p in policies {
        let dimensions =
            agentum_authz::storage::agent_dimensions(&state.pool, tenant_id, &p.agent_id)
                .await
                .map_err(|e| AgentumError::Gateway(format!("policy schema overlay: {e}")))?;
        out.push(PolicyUnderTest {
            project_id: agents.get(&p.agent_id).cloned().unwrap_or_default(),
            agent_id: p.agent_id,
            dimensions,
            cedar_source: p.cedar_source,
        });
    }
    Ok(out)
}

fn overlay_of(
    p: &PolicyUnderTest,
    rows: &[StoredDescriptor],
) -> (Vec<ToolDescriptor>, SchemaOverlay) {
    let descriptors: Vec<ToolDescriptor> = applicable(rows, &p.agent_id, &p.project_id)
        .into_iter()
        .map(|r| r.descriptor.clone())
        .collect();
    let overlay = SchemaOverlay {
        dimensions: p.dimensions.clone(),
        descriptors: descriptors.clone(),
    };
    (descriptors, overlay)
}

/// The diagnostics of each policy against `next` (the tenant's rows as
/// they will be after a change). With `current` (a descriptor write), only
/// the agents whose applicable descriptors change are re-validated, and
/// only the diagnostics the change introduces are returned: a policy that
/// was already invalid (saved in `warn`, or written by a path that skips
/// the gate) never blocks an unrelated descriptor write. Without
/// `current` (the validation report), every diagnostic of every policy.
fn revalidate_policies(
    policies: &[PolicyUnderTest],
    current: Option<&[StoredDescriptor]>,
    next: &[StoredDescriptor],
) -> Result<Vec<AgentDiagnostics>, AgentumError> {
    let mut out = Vec::new();
    for p in policies {
        let (next_set, next_overlay) = overlay_of(p, next);
        let before = match current {
            None => Vec::new(),
            Some(current) => {
                let (current_set, current_overlay) = overlay_of(p, current);
                if current_set == next_set {
                    continue;
                }
                crate::policy_validation::diagnostics_for(&p.cedar_source, &current_overlay, false)?
            }
        };
        let diagnostics: Vec<PolicyDiagnostic> =
            crate::policy_validation::diagnostics_for(&p.cedar_source, &next_overlay, false)?
                .into_iter()
                .filter(|d| !before.contains(d))
                .collect();
        if !diagnostics.is_empty() {
            out.push(AgentDiagnostics {
                agent_id: p.agent_id.clone(),
                diagnostics,
            });
        }
    }
    Ok(out)
}

/// The agents whose effective stored descriptor set (tenant + project +
/// agent, what their bundle ships) would exceed the §4.1 limits under
/// `next`, as 422 errors. Duplicates across scopes are overrides, not
/// errors: only the set-wide limits are checked here.
async fn effective_limit_errors(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    next: &[StoredDescriptor],
) -> Result<Vec<DescriptorError>, AgentumError> {
    let agents = tenant_agents(pool, tenant_id).await?;
    Ok(limit_errors(&agents, next))
}

fn limit_errors(agents: &[(String, String)], next: &[StoredDescriptor]) -> Vec<DescriptorError> {
    let mut out = Vec::new();
    // An agent-less tenant still has its tenant scope: check it alone too.
    let tenant_only = (String::new(), String::new());
    for (agent_id, project_id) in agents.iter().chain(std::iter::once(&tenant_only)) {
        let set: Vec<ToolDescriptor> = applicable(next, agent_id, project_id)
            .into_iter()
            .map(|r| r.descriptor.clone())
            .collect();
        for e in validate_set(&set) {
            if e.pointer.is_empty() {
                let who = if agent_id.is_empty() {
                    "the tenant scope".to_string()
                } else {
                    format!("agent {agent_id}")
                };
                out.push(derr("", format!("{}: {who}'s effective set", e.message)));
            }
        }
    }
    out
}

/// [`revalidate_policies`] over the tenant's stored policies.
async fn revalidate(
    state: &AppState,
    tenant_id: &str,
    current: Option<&[StoredDescriptor]>,
    next: &[StoredDescriptor],
) -> Result<Vec<AgentDiagnostics>, AgentumError> {
    let policies = tenant_policies(state, tenant_id).await?;
    revalidate_policies(&policies, current, next)
}

/// Outcome of a descriptor write.
enum WriteOutcome {
    /// Written; diagnostics of the affected policies (may be empty).
    Written(Vec<AgentDiagnostics>),
    /// Refused in `enforce`: the policies it would break.
    Refused(Vec<AgentDiagnostics>),
}

/// The write path shared by PUT, DELETE and the MCP import: compute the
/// tenant's rows after the change, re-validate, then (unless refused)
/// apply `write` and reload.
async fn write_with_revalidation<F, Fut>(
    state: &Arc<AppState>,
    tenant_id: &str,
    current: &[StoredDescriptor],
    next: Vec<StoredDescriptor>,
    write: F,
) -> Result<WriteOutcome, AgentumError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AgentumError>>,
{
    let mode = crate::policy_validation::tenant_mode(&state.pool, tenant_id).await?;
    let affected = if mode == agentum_authz::schema::ValidationMode::Off {
        Vec::new()
    } else {
        revalidate(state, tenant_id, Some(current), &next).await?
    };
    if mode == agentum_authz::schema::ValidationMode::Enforce
        && affected.iter().any(|a| has_errors(&a.diagnostics))
    {
        return Ok(WriteOutcome::Refused(affected));
    }
    write().await?;
    crate::policy_validation::invalidate_descriptor_cache();
    crate::routes::policies::run_post_write_reload(state, tenant_id).await?;
    Ok(WriteOutcome::Written(affected))
}

fn outcome_response(outcome: WriteOutcome, mut ok_body: Value) -> Response {
    match outcome {
        WriteOutcome::Refused(affected) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "the descriptor change would invalidate stored policies",
                "code": "schema_incompatible_with_policy",
                "affected_policies": affected,
            })),
        )
            .into_response(),
        WriteOutcome::Written(affected) => {
            if !affected.is_empty() {
                ok_body["affected_policies"] =
                    serde_json::to_value(&affected).unwrap_or(Value::Null);
            }
            Json(ok_body).into_response()
        }
    }
}

/// Check where a descriptor may be stored: the scope exists in the tenant.
async fn check_scope(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    scope_kind: &str,
    scope_id: &str,
) -> Result<(), DescriptorError> {
    match scope_kind {
        "tenant" if scope_id.is_empty() => Ok(()),
        "tenant" => Err(derr(
            "/scope_id",
            "a tenant-scoped descriptor has no scope_id",
        )),
        "agent" => {
            let owner: Option<String> =
                sqlx::query_scalar("SELECT tenant_id FROM agents WHERE agent_id = $1")
                    .bind(scope_id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            match owner {
                Some(t) if t == tenant_id => Ok(()),
                _ => Err(derr("/scope_id", "no such agent in this tenant")),
            }
        }
        "project" => {
            if uuid::Uuid::parse_str(scope_id).is_err() {
                return Err(derr("/scope_id", "a project id is a UUID"));
            }
            let owner: Option<String> =
                sqlx::query_scalar("SELECT tenant_id FROM projects WHERE project_id = $1::uuid")
                    .bind(scope_id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            match owner {
                Some(t) if t == tenant_id => Ok(()),
                _ => Err(derr("/scope_id", "no such project in this tenant")),
            }
        }
        _ => Err(derr(
            "/scope_kind",
            "scope_kind is one of tenant, project, agent",
        )),
    }
}

/// Validate one descriptor for storing: its own rules, the source, and the
/// set it joins at its scope (limits, no second descriptor for the same
/// tool). Pointers are into the descriptor.
fn validate_for_store(
    descriptor: &ToolDescriptor,
    same_scope: &[ToolDescriptor],
) -> Vec<DescriptorError> {
    let mut errors = descriptor.validate();
    if matches!(
        descriptor.source,
        DescriptorSource::Builtin | DescriptorSource::Env
    ) {
        errors.push(derr(
            "/source",
            "a stored descriptor's source is operator or mcp_import",
        ));
    }
    if let Some(m) = &descriptor.matcher.mcp {
        if m.server.starts_with('~') {
            errors.push(derr(
                "/match/mcp/server",
                "a descriptor names a registered server; `~` marks an unregistered one",
            ));
        }
    }
    let mut set: Vec<ToolDescriptor> = same_scope
        .iter()
        .filter(|d| d.id != descriptor.id)
        .cloned()
        .collect();
    set.push(descriptor.clone());
    let last = set.len() - 1;
    for e in validate_set(&set) {
        // Report set-level findings that involve the new descriptor (or
        // the whole set: limits).
        let about_new = e.pointer.is_empty()
            || e.pointer.starts_with(&format!("/{last}/"))
            || e.pointer == format!("/{last}");
        if about_new {
            let pointer = e
                .pointer
                .strip_prefix(&format!("/{last}"))
                .unwrap_or(&e.pointer)
                .to_string();
            if !errors
                .iter()
                .any(|x| x.pointer == pointer && x.message == e.message)
            {
                errors.push(DescriptorError {
                    pointer,
                    message: e.message,
                });
            }
        }
    }
    errors
}

async fn upsert_row(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    scope_kind: &str,
    scope_id: &str,
    descriptor: &ToolDescriptor,
    created_by: &str,
) -> Result<(), AgentumError> {
    let body = serde_json::to_string(descriptor).map_err(AgentumError::Serialization)?;
    let match_name = (!descriptor.matcher.names.is_empty()).then(|| {
        let mut names = descriptor.matcher.names.clone();
        names.sort();
        names.join(",")
    });
    let (mcp_server, mcp_tool) = match &descriptor.matcher.mcp {
        Some(m) => (Some(m.server.to_ascii_lowercase()), Some(m.tool.clone())),
        None => (None, None),
    };
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO tool_descriptors \
             (descriptor_id, tenant_id, scope_kind, scope_id, match_name, mcp_server, mcp_tool, \
              kind, body, source, roles_confirmed, enabled, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1, $12, $13, $13) \
         ON CONFLICT (descriptor_id) DO UPDATE SET \
             scope_kind = EXCLUDED.scope_kind, scope_id = EXCLUDED.scope_id, \
             match_name = EXCLUDED.match_name, mcp_server = EXCLUDED.mcp_server, \
             mcp_tool = EXCLUDED.mcp_tool, kind = EXCLUDED.kind, body = EXCLUDED.body, \
             source = EXCLUDED.source, roles_confirmed = EXCLUDED.roles_confirmed, \
             enabled = 1, updated_at = EXCLUDED.updated_at",
    )
    .bind(storage_key(tenant_id, &descriptor.id))
    .bind(tenant_id)
    .bind(scope_kind)
    .bind(scope_id)
    .bind(match_name)
    .bind(mcp_server)
    .bind(mcp_tool)
    .bind(descriptor.kind.as_str())
    .bind(body)
    .bind(descriptor.source.as_str())
    .bind(i32::from(descriptor.roles_confirmed))
    .bind(created_by)
    .bind(now)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(())
}

// ─── Handlers ───────────────────────────────────────────────────────────

/// `GET /tool-descriptors/builtin`
async fn list_builtin(Extension(op): Extension<OperatorIdentity>) -> Result<Json<Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let descriptors = builtin_descriptors()
        .map_err(|e| ApiError(AgentumError::Config(format!("built-in descriptors: {e}"))))?;
    Ok(Json(json!({ "descriptors": descriptors })))
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    agent_id: Option<String>,
}

/// `GET /tenants/:tid/tool-descriptors?agent_id=`
async fn list_descriptors(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tid): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    ensure_tenant(&op, &tid)?;
    let rows = load_tenant_rows(&state.pool, &tid).await?;
    let Some(agent_id) = q.agent_id.filter(|a| !a.is_empty()) else {
        return Ok(Json(json!({ "descriptors": rows })));
    };
    let agents = tenant_agents(&state.pool, &tid).await?;
    let Some((_, project)) = agents.iter().find(|(a, _)| *a == agent_id) else {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    };
    let applied = applicable(&rows, &agent_id, project);
    let stored: Vec<ToolDescriptor> = applied.iter().map(|r| r.descriptor.clone()).collect();
    let set = DescriptorSet::with_overrides(&stored);
    let effective: Vec<Value> = set
        .iter()
        .map(|d| {
            let scope = applied
                .iter()
                .rev()
                .find(|r| r.descriptor.id == d.id)
                .map_or("builtin", |r| r.scope_kind.as_str());
            json!({ "scope": scope, "source": d.source.as_str(), "descriptor": d })
        })
        .collect();
    Ok(Json(
        json!({ "agent_id": agent_id, "descriptors": effective }),
    ))
}

#[derive(Debug, Deserialize)]
struct PutQuery {
    #[serde(default)]
    scope_kind: Option<String>,
    #[serde(default)]
    scope_id: Option<String>,
}

/// `PUT /tenants/:tid/tool-descriptors/:id?scope_kind=&scope_id=` — body
/// is the descriptor (§4.1). Its `id` is the path id.
async fn put_descriptor(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tid, id)): Path<(String, String)>,
    Query(q): Query<PutQuery>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;
    ensure_tenant(&op, &tid)?;
    let scope_kind = q.scope_kind.unwrap_or_else(|| "tenant".to_string());
    let scope_id = q.scope_id.unwrap_or_default();

    let mut body = body;
    match body.get("id").and_then(Value::as_str) {
        // The path names the descriptor; a body without an id takes it.
        None | Some("") => {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("id".to_string(), Value::String(id.clone()));
            }
        }
        Some(body_id) if body_id != id => {
            return Ok(invalid(vec![derr(
                "/id",
                "the id differs from the path id",
            )]));
        }
        Some(_) => {}
    }
    let descriptor: ToolDescriptor = match serde_json::from_value(body) {
        Ok(d) => d,
        Err(e) => return Ok(invalid(vec![derr("", e.to_string())])),
    };
    if let Err(e) = check_scope(&state.pool, &tid, &scope_kind, &scope_id).await {
        return Ok(invalid(vec![e]));
    }
    let rows = load_tenant_rows(&state.pool, &tid).await?;
    let same_scope: Vec<ToolDescriptor> = rows
        .iter()
        .filter(|r| r.enabled && r.scope_kind == scope_kind && r.scope_id == scope_id)
        .map(|r| r.descriptor.clone())
        .collect();
    let errors = validate_for_store(&descriptor, &same_scope);
    if !errors.is_empty() {
        return Ok(invalid(errors));
    }

    let mut next: Vec<StoredDescriptor> = rows
        .iter()
        .filter(|r| r.descriptor.id != descriptor.id)
        .cloned()
        .collect();
    next.push(StoredDescriptor {
        scope_kind: scope_kind.clone(),
        scope_id: scope_id.clone(),
        enabled: true,
        descriptor: descriptor.clone(),
    });
    let limit = effective_limit_errors(&state.pool, &tid, &next).await?;
    if !limit.is_empty() {
        return Ok(invalid(limit));
    }
    let pool = state.pool.clone();
    let (t, sk, si, d, by) = (
        tid.clone(),
        scope_kind.clone(),
        scope_id.clone(),
        descriptor.clone(),
        op.email.clone(),
    );
    let outcome = write_with_revalidation(&state, &tid, &rows, next, || async move {
        upsert_row(&pool, &t, &sk, &si, &d, &by).await
    })
    .await?;
    emit_audit(&state, &op, &tid, "tool_descriptor_put", &descriptor.id).await;
    Ok(outcome_response(
        outcome,
        json!({
            "id": descriptor.id,
            "scope_kind": scope_kind,
            "scope_id": scope_id,
            "descriptor": descriptor,
            "stored": true,
        }),
    ))
}

/// `DELETE /tenants/:tid/tool-descriptors/:id`
async fn delete_descriptor(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tid, id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;
    ensure_tenant(&op, &tid)?;
    let rows = load_tenant_rows(&state.pool, &tid).await?;
    if !rows.iter().any(|r| r.descriptor.id == id) {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tool descriptor not found: {id}"
        ))));
    }
    let next: Vec<StoredDescriptor> = rows
        .iter()
        .filter(|r| r.descriptor.id != id)
        .cloned()
        .collect();
    let pool = state.pool.clone();
    let key = storage_key(&tid, &id);
    let t = tid.clone();
    let outcome = write_with_revalidation(&state, &tid, &rows, next, || async move {
        sqlx::query("DELETE FROM tool_descriptors WHERE descriptor_id = $1 AND tenant_id = $2")
            .bind(key)
            .bind(t)
            .execute(&pool)
            .await
            .map_err(AgentumError::Database)?;
        Ok(())
    })
    .await?;
    emit_audit(&state, &op, &tid, "tool_descriptor_delete", &id).await;
    Ok(outcome_response(
        outcome,
        json!({ "id": id, "deleted": true }),
    ))
}

#[derive(Debug, Deserialize)]
struct ImportBody {
    /// Registered MCP server name.
    server: String,
    /// The server's `tools/list` result (`{"tools": [...]}` or the array).
    tools: Value,
    /// Default `true`: only return what would be stored.
    #[serde(default = "default_true")]
    dry_run: bool,
    #[serde(default)]
    scope_kind: Option<String>,
    #[serde(default)]
    scope_id: Option<String>,
}

fn default_true() -> bool {
    true
}

/// `POST /tenants/:tid/tool-descriptors/import-mcp` — descriptors from an
/// MCP `tools/list` result. Suggested roles are stored unconfirmed: they
/// type the arguments but produce no facts until an operator confirms
/// them with a PUT.
async fn import_mcp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tid): Path<String>,
    Json(body): Json<ImportBody>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    ensure_tenant(&op, &tid)?;
    let server = body.server.trim().to_ascii_lowercase();
    if server.is_empty() || server.starts_with('~') {
        return Ok(invalid(vec![derr(
            "/server",
            "the registered server name (not empty, not starting with `~`)",
        )]));
    }
    let descriptors = import_mcp_tools(&server, &body.tools);
    let mut errors = Vec::new();
    for (i, d) in descriptors.iter().enumerate() {
        for e in d.validate() {
            errors.push(derr(&format!("/tools/{i}{}", e.pointer), e.message));
        }
    }
    for e in validate_set(&descriptors) {
        if e.pointer.is_empty() {
            errors.push(e);
        }
    }
    if !errors.is_empty() {
        return Ok(invalid(errors));
    }
    if body.dry_run {
        return Ok(
            Json(json!({ "dry_run": true, "server": server, "descriptors": descriptors }))
                .into_response(),
        );
    }
    reject_read_only_for_mutation(&op)?;
    let scope_kind = body.scope_kind.unwrap_or_else(|| "tenant".to_string());
    let scope_id = body.scope_id.unwrap_or_default();
    if let Err(e) = check_scope(&state.pool, &tid, &scope_kind, &scope_id).await {
        return Ok(invalid(vec![e]));
    }
    let rows = load_tenant_rows(&state.pool, &tid).await?;
    let ids: Vec<&str> = descriptors.iter().map(|d| d.id.as_str()).collect();
    let mut next: Vec<StoredDescriptor> = rows
        .iter()
        .filter(|r| !ids.contains(&r.descriptor.id.as_str()))
        .cloned()
        .collect();
    let same_scope: Vec<ToolDescriptor> = next
        .iter()
        .filter(|r| r.enabled && r.scope_kind == scope_kind && r.scope_id == scope_id)
        .map(|r| r.descriptor.clone())
        .chain(descriptors.iter().cloned())
        .collect();
    let set_errors: Vec<DescriptorError> = validate_set(&same_scope);
    if !set_errors.is_empty() {
        return Ok(invalid(set_errors));
    }
    for d in &descriptors {
        next.push(StoredDescriptor {
            scope_kind: scope_kind.clone(),
            scope_id: scope_id.clone(),
            enabled: true,
            descriptor: d.clone(),
        });
    }
    let limit = effective_limit_errors(&state.pool, &tid, &next).await?;
    if !limit.is_empty() {
        return Ok(invalid(limit));
    }
    let pool = state.pool.clone();
    let (t, sk, si, ds, by) = (
        tid.clone(),
        scope_kind.clone(),
        scope_id.clone(),
        descriptors.clone(),
        op.email.clone(),
    );
    let outcome = write_with_revalidation(&state, &tid, &rows, next, || async move {
        for d in &ds {
            upsert_row(&pool, &t, &sk, &si, d, &by).await?;
        }
        Ok(())
    })
    .await?;
    emit_audit(&state, &op, &tid, "tool_descriptor_import_mcp", &server).await;
    Ok(outcome_response(
        outcome,
        json!({
            "dry_run": false,
            "server": server,
            "stored": descriptors.len(),
            "descriptors": descriptors,
        }),
    ))
}

#[derive(Debug, Deserialize)]
struct SchemaQuery {
    #[serde(default)]
    agent_id: Option<String>,
}

/// `GET /policy-schema?agent_id=` — the schema the console (R24) authors
/// against: the generated base, the agent's overlay, and the meta.
async fn get_policy_schema(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<SchemaQuery>,
) -> Result<Json<Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let overlay = match q.agent_id.as_deref().filter(|a| !a.is_empty()) {
        Some(agent_id) => {
            let owner: Option<String> =
                sqlx::query_scalar("SELECT tenant_id FROM agents WHERE agent_id = $1")
                    .bind(agent_id)
                    .fetch_optional(&state.pool)
                    .await
                    .map_err(AgentumError::Database)?;
            match owner {
                Some(t) if t == op.tenant_id || op.role.is_super_admin() => {
                    crate::policy_validation::agent_overlay(&state.pool, &t, agent_id).await?
                }
                _ => {
                    return Err(ApiError(AgentumError::NotFound(format!(
                        "agent not found: {agent_id}"
                    ))))
                }
            }
        }
        None => SchemaOverlay::default(),
    };
    let base = PolicySchema::base().map_err(|e| ApiError(AgentumError::Config(e.to_string())))?;
    let schema_json = base
        .json_for(&overlay)
        .map_err(|e| ApiError(AgentumError::Config(e.to_string())))?;
    Ok(Json(json!({
        "version": agentum_policy_model::SCHEMA_VERSION,
        "sha256": agentum_policy_model::schema_sha256(),
        "cedarschema": agentum_policy_model::schema_gen::cedarschema(),
        "schema_json": schema_json,
        "meta": agentum_policy_model::schema_gen::meta(),
        "overlay": overlay,
    })))
}

#[derive(Debug, Deserialize)]
struct ValidateBody {
    agent_id: String,
    policy: String,
}

/// `POST /policy-schema/validate` — validate a policy text for an agent
/// (its overlay, the tenant's mode) without saving it. Never 422: the
/// diagnostics ARE the answer (`valid` = no error).
async fn validate_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<ValidateBody>,
) -> Result<Json<Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM agents WHERE agent_id = $1")
            .bind(&body.agent_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    let tenant = match owner {
        Some(t) if t == op.tenant_id || op.role.is_super_admin() => t,
        _ => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "agent not found: {}",
                body.agent_id
            ))))
        }
    };
    let mode = crate::policy_validation::tenant_mode(&state.pool, &tenant).await?;
    let overlay =
        crate::policy_validation::agent_overlay(&state.pool, &tenant, &body.agent_id).await?;
    let options =
        crate::policy_validation::agent_options(&state.pool, &body.agent_id, mode, false).await;
    let diagnostics = agentum_authz::schema::validate_with(&body.policy, &overlay, &options)
        .map_err(|e| AgentumError::Config(format!("policy validator: {e}")))?;
    Ok(Json(json!({
        "agent_id": body.agent_id,
        "mode": mode.as_str(),
        "valid": !has_errors(&diagnostics),
        "diagnostics": diagnostics,
    })))
}

/// `GET /tenants/:tid/policy-validation-report` — every stored policy of
/// the tenant against its agent's overlay (the rollout report: what
/// `enforce` would refuse).
async fn validation_report(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    ensure_tenant(&op, &tid)?;
    let rows = load_tenant_rows(&state.pool, &tid).await?;
    let affected = revalidate(&state, &tid, None, &rows).await?;
    let mode = crate::policy_validation::tenant_mode(&state.pool, &tid).await?;
    let with_errors = affected
        .iter()
        .filter(|a| has_errors(&a.diagnostics))
        .count();
    Ok(Json(json!({
        "tenant_id": tid,
        "mode": mode.as_str(),
        "agents_with_errors": with_errors,
        "agents": affected,
    })))
}

async fn emit_audit(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
    tool: &str,
    id: &str,
) {
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::PolicyUpdated,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource: format!("tool-descriptor://{id}"),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.1,
            detail: json!({ "descriptor": id }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/tool-descriptors/builtin", get(list_builtin))
        .route("/tenants/:tid/tool-descriptors", get(list_descriptors))
        .route(
            "/tenants/:tid/tool-descriptors/import-mcp",
            post(import_mcp),
        )
        .route(
            "/tenants/:tid/tool-descriptors/:id",
            put(put_descriptor).delete(delete_descriptor),
        )
        .route("/policy-schema", get(get_policy_schema))
        .route("/policy-schema/validate", post(validate_policy))
        .route(
            "/tenants/:tid/policy-validation-report",
            get(validation_report),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(scope_kind: &str, scope_id: &str, id: &str, enabled: bool) -> StoredDescriptor {
        StoredDescriptor {
            scope_kind: scope_kind.into(),
            scope_id: scope_id.into(),
            enabled,
            descriptor: serde_json::from_value(json!({
                "id": id, "kind": "tool", "match": { "names": ["deploy"] },
                "args": { id: { "type": "string" } }
            }))
            .expect("descriptor"),
        }
    }

    /// `descriptor_precedence_agent_project_tenant_builtin` (pure part).
    #[test]
    fn applicable_orders_tenant_project_agent() {
        let rows = vec![
            stored("agent", "a1", "from_agent", true),
            stored("project", "p1", "from_project", true),
            stored("tenant", "", "from_tenant", true),
            stored("agent", "a2", "other_agent", true),
            stored("project", "p2", "other_project", true),
            stored("agent", "a1", "disabled", false),
        ];
        let ids: Vec<&str> = applicable(&rows, "a1", "p1")
            .iter()
            .map(|r| r.descriptor.id.as_str())
            .collect();
        assert_eq!(ids, ["from_tenant", "from_project", "from_agent"]);
        let set = DescriptorSet::with_overrides(
            &applicable(&rows, "a1", "p1")
                .iter()
                .map(|r| r.descriptor.clone())
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            set.resolve("deploy", None).map(|d| d.id.as_str()),
            Some("from_agent")
        );
        // An agent outside the project: tenant only.
        let ids: Vec<&str> = applicable(&rows, "a3", "")
            .iter()
            .map(|r| r.descriptor.id.as_str())
            .collect();
        assert_eq!(ids, ["from_tenant"]);
        // Nothing stored: the built-in wins (Bash is a shell).
        assert!(DescriptorSet::with_overrides(&[]).is_shell("Bash"));
    }

    #[test]
    fn store_validation_reports_pointers() {
        let mut d: ToolDescriptor = serde_json::from_value(json!({
            "id": "x", "kind": "shell", "match": { "names": ["mcp"] }
        }))
        .expect("descriptor");
        let errors = validate_for_store(&d, &[]);
        assert!(
            errors.iter().any(|e| e.pointer.starts_with("/match")),
            "{errors:?}"
        );
        d.matcher.names = vec!["run_cmd".into()];
        d.source = DescriptorSource::Builtin;
        let errors = validate_for_store(&d, &[]);
        assert!(errors.iter().any(|e| e.pointer == "/source"), "{errors:?}");
        // A second descriptor for the same tool at the same scope.
        d.source = DescriptorSource::Operator;
        let mut other = d.clone();
        other.id = "y".into();
        let errors = validate_for_store(&d, &[other]);
        assert!(
            errors.iter().any(|e| e.pointer == "/match/names"),
            "{errors:?}"
        );
    }

    fn typed(scope_kind: &str, scope_id: &str, id: &str, tool: &str, ty: &str) -> StoredDescriptor {
        StoredDescriptor {
            scope_kind: scope_kind.into(),
            scope_id: scope_id.into(),
            enabled: true,
            descriptor: serde_json::from_value(json!({
                "id": id, "kind": "tool", "match": { "names": [tool] },
                "args": { "target": { "type": ty } }
            }))
            .expect("descriptor"),
        }
    }

    fn policy(agent_id: &str, cedar: &str) -> PolicyUnderTest {
        PolicyUnderTest {
            agent_id: agent_id.into(),
            project_id: String::new(),
            dimensions: Vec::new(),
            cedar_source: cedar.into(),
        }
    }

    /// A pre-existing error in agent B's policy does not block (or show up
    /// in) a descriptor write that changes only agent A's descriptors; a
    /// change that breaks B's policy still does.
    #[test]
    fn descriptor_write_reports_only_new_errors_of_affected_agents() {
        let broken_b = policy(
            "b",
            "forbid (principal, action, resource)\nwhen { context.remote.targts.contains(\"x\") };",
        );
        let uses_target = policy(
            "a",
            "forbid (principal, action == Agentum::Action::\"tool:deploy\", resource)\nwhen { context.arguments has target && context.arguments.target == \"prod\" };",
        );
        let policies = vec![broken_b, uses_target];
        let current: Vec<StoredDescriptor> = Vec::new();
        // A string `target` for agent A only: compatible with A's policy.
        let next = vec![typed("agent", "a", "deploy-a", "deploy", "string")];
        let affected =
            revalidate_policies(&policies, Some(&current), &next).expect("validator runs");
        assert!(affected.is_empty(), "{affected:#?}");
        // The full report still lists B's standing error.
        let report = revalidate_policies(&policies, None, &next).expect("validator runs");
        assert!(
            report
                .iter()
                .any(|a| a.agent_id == "b" && has_errors(&a.diagnostics)),
            "{report:#?}"
        );
        // A `long` target for A breaks A's policy: reported, B is not.
        let next = vec![typed("agent", "a", "deploy-a", "deploy", "long")];
        let affected =
            revalidate_policies(&policies, Some(&current), &next).expect("validator runs");
        let ids: Vec<&str> = affected.iter().map(|a| a.agent_id.as_str()).collect();
        assert_eq!(ids, ["a"], "{affected:#?}");
        assert!(has_errors(&affected[0].diagnostics));
        // A tenant-wide change re-validates B too, but B's error is not new.
        let next = vec![typed("tenant", "", "deploy-t", "deploy", "long")];
        let affected =
            revalidate_policies(&policies, Some(&current), &next).expect("validator runs");
        let ids: Vec<&str> = affected.iter().map(|a| a.agent_id.as_str()).collect();
        assert_eq!(ids, ["a"], "{affected:#?}");
    }

    /// The §4.1 limits hold for an agent's effective set (tenant + project
    /// + agent), not only within one scope.
    #[test]
    fn effective_set_over_the_limit_is_refused() {
        use agentum_policy_model::descriptor::MAX_DESCRIPTORS;
        let half = MAX_DESCRIPTORS / 2 + 1;
        let mut rows: Vec<StoredDescriptor> = (0..half)
            .map(|i| {
                typed(
                    "tenant",
                    "",
                    &format!("t{i}"),
                    &format!("tool_t{i}"),
                    "string",
                )
            })
            .collect();
        rows.extend((0..half).map(|i| {
            typed(
                "agent",
                "a1",
                &format!("a{i}"),
                &format!("tool_a{i}"),
                "string",
            )
        }));
        // Each scope is within the limit on its own.
        assert!(validate_set(
            &rows[..half]
                .iter()
                .map(|r| r.descriptor.clone())
                .collect::<Vec<_>>()
        )
        .iter()
        .all(|e| !e.pointer.is_empty()));
        let agents = vec![
            ("a1".to_string(), String::new()),
            ("a2".to_string(), String::new()),
        ];
        let errors = limit_errors(&agents, &rows);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].message.contains("agent a1"), "{errors:?}");
        assert!(limit_errors(&agents, &rows[..half]).is_empty());
    }
}
