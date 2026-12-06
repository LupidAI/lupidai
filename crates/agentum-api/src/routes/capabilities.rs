use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_audit::AuditEmitter;
use agentum_capabilities::{
    cache::ScopeKey,
    effective::compute_effective_set,
    registry,
    registry::Capability,
    toggle::{
        reset_override, toggle_capability, toggle_capability_in_tx, Actor, AuditEmit,
        CapabilityToggledEvent, ToggleOutcome, ToggleVia,
    },
    SideEffects,
};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};
use agentum_revisions::orchestrator::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};
use serde_json::{json, Value as JsonValue};

use crate::{
    error::ApiError,
    extractors::ValidJson,
    middleware::{
        require_agent_scope_match, require_role, scope_access, OperatorIdentity, OperatorRole,
    },
    orchestrator_glue::resolve_actor_pseudonym,
    routes::policy_distribution::{policy_store, PolicyStore, UrgentEvent},
    state::AppState,
};
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use axum::extract::Extension;

// ────────────────────────────────────────────────────────────────────────────
// Legacy capability-token surface (issue + verify). Pre-S3 JWT-style "capability
// tokens" gating SDK tool use. Kept here so the operator-facing API surface
// stays in one module; the registry/toggle surface added below (S3-12) is a
// distinct concept that consumes the same module path.
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct IssueCapabilityBody {
    pub agent_id: String,
    pub session_id: String,
    pub allowed_tools: Vec<String>,
    pub data_classes: Vec<String>,
    pub ttl_minutes: Option<i64>,
    pub delegated_from: Option<String>,
    pub delegation_depth: Option<u8>,
}

#[utoipa::path(
    post,
    path = "/capabilities/issue",
    tag = "capabilities",
    responses(
        (status = 201, description = "Capability token issued"),
        (status = 400, description = "Bad request"),
    ),
)]
pub async fn issue_capability(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    ValidJson(body): ValidJson<IssueCapabilityBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_agent_scope_match(&op, &body.agent_id)?;

    // G5 (PASS2-RBAC-02): project-scoped ACL gate. Without this any
    // tenant-Operator could mint capability tokens for any agent-scoped key in
    // their tenant. Reuses the G1 platform-super-admin model (PASS2-RBAC-01):
    //
    //   * Platform SuperAdmin → bypass. Unbound capability-token issuance (an
    //     `agent_id` with no project binding) is a platform-admin operation;
    //     the verified HMAC SuperAdmin identity carries cross-tenant authority
    //     without a per-tenant role grant, matching `super_admin_action_set`.
    //   * Any other operator → must hold `ProjectCapabilityToggle` on the
    //     project the agent is bound to. `require_project_action_for_agent`
    //     resolves the agent's project, enforces the cross-tenant guard, and
    //     403s when the action isn't granted (or the agent has no project).
    if !matches!(
        op.platform_role,
        crate::middleware::auth::PlatformRole::SuperAdmin
    ) {
        scope_access::require_project_action_for_agent(
            &state,
            &op,
            &body.agent_id,
            scope_access::Action::ProjectCapabilityToggle,
        )
        .await
        .map_err(ApiError)?;
    }

    let ttl = body.ttl_minutes.unwrap_or(30);
    if ttl <= 0 {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "ttl_minutes must be greater than 0".into(),
        )));
    }
    let token = state.capability_issuer.issue(
        &body.agent_id,
        &body.session_id,
        body.allowed_tools,
        body.data_classes,
        ttl,
        body.delegated_from,
        body.delegation_depth.unwrap_or(0),
    )?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "token": token,
            "agent_id": body.agent_id,
            "session_id": body.session_id,
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct VerifyCapabilityBody {
    pub token: String,
    pub tool: String,
}

#[utoipa::path(
    post,
    path = "/capabilities/verify",
    tag = "capabilities",
    responses(
        (status = 200, description = "Capability verification result"),
        (status = 400, description = "Bad request"),
    ),
)]
pub async fn verify_capability(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    ValidJson(body): ValidJson<VerifyCapabilityBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let claims = state.capability_issuer.verify(&body.token)?;
    require_agent_scope_match(&op, &claims.sub)?;
    let allowed = agentum_authz::CapabilityTokenIssuer::tool_allowed(&claims, &body.tool);

    Ok(Json(serde_json::json!({
        "allowed": allowed,
        "agent_id": claims.sub,
        "session_id": claims.session_id,
        "delegation_depth": claims.delegation_depth,
    })))
}

// ────────────────────────────────────────────────────────────────────────────
// S3-12 — Capability registry read routes.
//
// Four GETs per `.claude/plan/issues/S3-12-capability-read-routes.md`:
//
//   GET /tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/
//       :scope_value/capabilities/                       — list_for_scope
//   GET .../capabilities/:capability_id                  — get_one
//   GET .../capabilities/:capability_id/history          — list_history
//   GET /tenants/:tenant_id/agents/:agent_name/
//       capabilities/defaults                            — list_defaults
//
// Auth model: handlers gate on `require_role(Viewer)` (the lowest operator
// role) and `op.tenant_id` is the bearer's tenant scope. The path
// `tenant_id` must match. The spec asks for operator-HMAC + the
// `X-On-Behalf-Of-Actor` / `-Role` headers from the host BFF; the
// existing `OperatorIdentity` extension is set by the
// `api_key_middleware` which already covers HMAC + DB API keys. The
// on-behalf-of headers are not yet a separate auth layer in this codebase
// (per spec assumption A3): until a follow-up wires them, audit
// attribution falls back to the operator email/email. Reads are
// read-only so the gap is observability-only, not authorization.
// ────────────────────────────────────────────────────────────────────────────

/// Per Z1 GET response pin: **flat list with `parent_id`** (NOT a nested
/// tree). Frontend assembles the tree from `parent_id` if it needs one.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CapabilityNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub display: Option<String>,
    pub description: Option<String>,
    /// `"low" | "medium" | "high"` — CHECK-enforced in the DB.
    pub risk: String,
    pub customer_visible: bool,
    /// `"enabled" | "disabled"` — the catalog default for this cap.
    pub default: String,
    /// True iff the effective-set resolver (defaults ⊕ overrides ⊕ parent ⊕
    /// requires) yields ON for this cap in the requested scope.
    pub effective: bool,
    /// The explicit operator override, when one exists. `None` means the
    /// customer has not toggled this cap in this scope (default holds).
    pub override_value: Option<bool>,
}

/// Identity of the scope a list/get response is anchored to. Omitted from
/// the `/defaults` response because that endpoint has no scope.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ScopeIdentity {
    pub dimension: String,
    pub value: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CapabilityListResponse {
    pub tenant_id: Uuid,
    pub agent_name: String,
    /// Omitted from `/capabilities/defaults` (no scope context). `skip_serializing_if`
    /// keeps it absent when there is no scope, so it must not be marked required.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub scope: Option<ScopeIdentity>,
    pub capabilities: Vec<CapabilityNode>,
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    #[serde(default = "default_history_limit")]
    pub limit: u32,
    pub before: Option<chrono::DateTime<chrono::Utc>>,
}

fn default_history_limit() -> u32 {
    50
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct HistoryEntry {
    pub id: Uuid,
    pub from_state: String,
    pub to_state: String,
    pub actor_id: String,
    pub actor_role: String,
    pub via: String,
    pub reason: Option<String>,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
}

// ── handlers ─────────────────────────────────────────────────────────────────

/// `GET /tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/:scope_value/capabilities/`
///
/// Returns the catalog of capabilities pinned to the live revision for the
/// agent, each annotated with `effective` (resolver output) and
/// `override_value` (the operator's explicit choice, if any). Z1 contract:
/// **flat list with `parent_id`** — the frontend assembles the tree.
/// F-32 — shared collection read used by BOTH `list_for_scope` (the
/// collection route) and `get_one` (the single-item route), so the two can
/// never diverge: the item GET returns exactly the node the list would have
/// shown for the same `(scope, capability)`. Performs the identical RBAC +
/// scope-dimension validation, reads the live-revision registry, loads the
/// scope overrides, and projects each `Capability` into a `CapabilityNode`.
///
/// Previously `get_one` re-`find`-ed over the raw `Capability` list with its
/// own copy of the read logic; any drift between the two read paths (or a
/// future filter added only to the collection) would make the item route
/// 404 on a capability the list happily returns. Funnelling both through
/// this one helper closes that gap structurally.
async fn read_scope_nodes(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: Uuid,
    agent_name: &str,
    scope_dimension: &str,
    scope_value: &str,
) -> Result<Vec<CapabilityNode>, ApiError> {
    let scope = resolve_project_id(state, tenant_id, agent_name).await?;
    enforce_project_action(
        state,
        op,
        &scope,
        tenant_id,
        scope_access::Action::ProjectCapabilityRead,
    )
    .await?;
    let project_id = scope.project_id;
    validate_scope_dimension(state, tenant_id, scope.agent_id, scope_dimension).await?;

    let caps = registry::list_live(&state.workspaces_pg_pool, tenant_id, project_id)
        .await
        .map_err(map_capability_error)?;
    let overrides =
        load_overrides_for_scope(state, tenant_id, project_id, scope_dimension, scope_value)
            .await?;
    let effective = compute_effective_set(&caps, &overrides);

    Ok(caps
        .into_iter()
        .map(|c| cap_to_node(c, &effective, &overrides))
        .collect())
}

#[utoipa::path(
    get,
    path = "/tenants/{tenant_id}/agents/{agent_name}/scopes/{scope_dimension}/{scope_value}/capabilities/",
    tag = "capabilities",
    params(
        ("tenant_id" = String, Path, description = "Tenant UUID"),
        ("agent_name" = String, Path, description = "Agent name"),
        ("scope_dimension" = String, Path, description = "Scope dimension name"),
        ("scope_value" = String, Path, description = "Scope value"),
    ),
    responses(
        (status = 200, description = "Capability catalog with effective + override state for the scope", body = CapabilityListResponse),
    ),
)]
pub async fn list_for_scope(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name, scope_dimension, scope_value)): Path<(
        Uuid,
        String,
        String,
        String,
    )>,
) -> Result<Json<CapabilityListResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_tenant_match(&op, tenant_id)?;

    let capabilities = read_scope_nodes(
        &state,
        &op,
        tenant_id,
        &agent_name,
        &scope_dimension,
        &scope_value,
    )
    .await?;

    Ok(Json(CapabilityListResponse {
        tenant_id,
        agent_name,
        scope: Some(ScopeIdentity {
            dimension: scope_dimension,
            value: scope_value,
        }),
        capabilities,
    }))
}

/// `GET /tenants/:tenant_id/agents/:agent_name/capabilities/defaults`
///
/// **No scope context.** Returns the live-revision catalog with
/// `effective == default_enabled` for every entry; the Z1 empty-state
/// endpoint that lets the frontend render the capability tree before any
/// scope has been selected.
pub async fn list_defaults(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name)): Path<(Uuid, String)>,
) -> Result<Json<CapabilityListResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_tenant_match(&op, tenant_id)?;

    let scope = resolve_project_id(&state, tenant_id, &agent_name).await?;
    enforce_project_action(
        &state,
        &op,
        &scope,
        tenant_id,
        scope_access::Action::ProjectCapabilityRead,
    )
    .await?;
    let project_id = scope.project_id;
    let caps = registry::list_live(&state.workspaces_pg_pool, tenant_id, project_id)
        .await
        .map_err(map_capability_error)?;

    let capabilities = caps
        .into_iter()
        .map(|c| CapabilityNode {
            effective: c.default_enabled, // no overrides — effective == default
            override_value: None,
            default: default_str(c.default_enabled),
            id: c.capability_id,
            parent_id: c.parent_id,
            display: c.display,
            description: c.description,
            risk: c.risk,
            customer_visible: c.customer_visible,
        })
        .collect();

    Ok(Json(CapabilityListResponse {
        tenant_id,
        agent_name,
        scope: None,
        capabilities,
    }))
}

/// `GET .../scopes/:scope_dimension/:scope_value/capabilities/:capability_id`
///
/// Single-capability view with the same `effective` + `override_value`
/// shape as `list_for_scope`. 404 when the capability id does not exist
/// in the live revision.
pub async fn get_one(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name, scope_dimension, scope_value, capability_id)): Path<(
        Uuid,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Json<CapabilityNode>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_tenant_match(&op, tenant_id)?;

    // F-32 — select from the SAME node list `list_for_scope` returns, so the
    // item GET can never 404 on a capability the collection shows.
    let cap = read_scope_nodes(
        &state,
        &op,
        tenant_id,
        &agent_name,
        &scope_dimension,
        &scope_value,
    )
    .await?
    .into_iter()
    .find(|node| node.id == capability_id)
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "capability {capability_id} not found"
        )))
    })?;

    Ok(Json(cap))
}

/// `GET .../capabilities/:capability_id/history?limit=&before=`
///
/// Paginated history of toggle events for `(scope, capability)`. Ordered
/// `occurred_at DESC`; `before=<RFC3339 ts>` returns rows strictly older
/// than the cursor. `limit` is capped at 200 on the server side.
pub async fn list_history(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name, scope_dimension, scope_value, capability_id)): Path<(
        Uuid,
        String,
        String,
        String,
        String,
    )>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Vec<HistoryEntry>>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_tenant_match(&op, tenant_id)?;

    let scope = resolve_project_id(&state, tenant_id, &agent_name).await?;
    enforce_project_action(
        &state,
        &op,
        &scope,
        tenant_id,
        scope_access::Action::ProjectCapabilityRead,
    )
    .await?;
    validate_scope_dimension(&state, tenant_id, scope.agent_id, &scope_dimension).await?;

    let limit = q.limit.min(200) as i64;

    let rows: Vec<HistoryEntry> = sqlx::query_as::<_, HistoryEntry>(
        "SELECT id, from_state, to_state, actor_id, actor_role, via, reason, occurred_at \
         FROM capability_toggle_history \
         WHERE tenant_id = $1 AND agent_name = $2 AND scope_dimension = $3 \
               AND scope_value = $4 AND capability_id = $5 \
               AND ($6::TIMESTAMPTZ IS NULL OR occurred_at < $6) \
         ORDER BY occurred_at DESC LIMIT $7",
    )
    .bind(tenant_id)
    .bind(&agent_name)
    .bind(&scope_dimension)
    .bind(&scope_value)
    .bind(&capability_id)
    .bind(q.before)
    .bind(limit)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    Ok(Json(rows))
}

// ── helpers ──────────────────────────────────────────────────────────────────

fn default_str(enabled: bool) -> String {
    if enabled { "enabled" } else { "disabled" }.to_string()
}

fn cap_to_node(
    c: Capability,
    effective: &std::collections::BTreeSet<String>,
    overrides: &HashMap<String, bool>,
) -> CapabilityNode {
    CapabilityNode {
        effective: effective.contains(&c.capability_id),
        override_value: overrides.get(&c.capability_id).copied(),
        default: default_str(c.default_enabled),
        id: c.capability_id,
        parent_id: c.parent_id,
        display: c.display,
        description: c.description,
        risk: c.risk,
        customer_visible: c.customer_visible,
    }
}

/// Operator's `tenant_id` is `String` (legacy HMAC keys carry it as a
/// stringified UUID). Match against the path `tenant_id`; mismatch is a
/// 403 since the operator authenticated but isn't scoped to this tenant.
fn require_tenant_match(op: &OperatorIdentity, path_tenant: Uuid) -> Result<(), ApiError> {
    // Empty operator tenant_id means a deployment-wide HMAC key (no
    // tenant binding). Allow — those keys are admin-scoped.
    if op.tenant_id.is_empty() {
        return Ok(());
    }
    let op_tenant = Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "operator tenant_id is not a valid UUID".into(),
        ))
    })?;
    if op_tenant != path_tenant {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "operator tenant {op_tenant} does not match path tenant {path_tenant}"
        ))));
    }
    Ok(())
}

/// Resolved location of an agent within the workspace→project hierarchy,
/// plus the parent workspace's `cascade_tenant_admins` flag. Returned by
/// [`resolve_project_id`] so callers can both run the capability queries
/// (which key on `project_id`) and build a [`ResourceRef::Project`] for
/// the project-scoped ACL check (R53) without a second round trip.
struct ResolvedAgentScope {
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: Uuid,
    cascade_tenant_admins: bool,
}

/// Map an `agent_name` to its workspace/project/agent ids via the
/// `agents` table, joined to `projects`/`workspaces` so the parent
/// `workspace_id` and the workspace `cascade_tenant_admins` flag come
/// back in one query. `agents.tenant_id` and `agents.agent_id` are `TEXT`
/// (migration 001); `agents.project_id` is `UUID` (migration 113).
///
/// The join to `projects`/`workspaces` is what closes the R53 ACL hole:
/// the resulting `workspace_id` is required to build a
/// `ResourceRef::Project` for [`enforce_project_action`], which checks the
/// caller actually holds a role grant on *this* project (not merely
/// somewhere in the tenant). The workspace join intentionally omits a
/// `deleted_at` filter on `workspaces` to mirror the resolver's
/// `lookup_workspace_cascade` (soft-deleted workspaces stay resolvable).
///
/// Returns 404 when the agent doesn't exist (or doesn't yet have a
/// `project_id` — WS-13 attached `project_id` post-onboarding; pre-WS-13
/// rows would lack it and read as not-found, which is the correct
/// behaviour for the capability surface), or when the project's parent
/// workspace can't be resolved under the same tenant.
async fn resolve_project_id(
    state: &AppState,
    tenant_id: Uuid,
    agent_name: &str,
) -> Result<ResolvedAgentScope, ApiError> {
    let row: Option<(Uuid, String, String, bool)> = sqlx::query_as(
        "SELECT a.project_id, a.agent_id, p.workspace_id::text, w.cascade_tenant_admins \
         FROM agents a \
         JOIN projects p \
           ON p.project_id = a.project_id \
          AND p.tenant_id  = a.tenant_id \
          AND p.deleted_at IS NULL \
         JOIN workspaces w \
           ON w.workspace_id = p.workspace_id \
          AND w.tenant_id    = p.tenant_id \
         WHERE a.tenant_id = $1::text AND a.name = $2 AND a.project_id IS NOT NULL \
         LIMIT 1",
    )
    .bind(tenant_id.to_string())
    .bind(agent_name)
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let (project_id, agent_id_text, workspace_id_text, cascade_tenant_admins) =
        row.ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent '{agent_name}' not found in tenant {tenant_id}"
            )))
        })?;

    let agent_id = Uuid::parse_str(&agent_id_text).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "agents.agent_id is not a UUID for agent '{agent_name}': {e}"
        )))
    })?;

    let workspace_id = Uuid::parse_str(&workspace_id_text).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "projects.workspace_id is not a UUID for agent '{agent_name}': {e}"
        )))
    })?;

    Ok(ResolvedAgentScope {
        workspace_id,
        project_id,
        agent_id,
        cascade_tenant_admins,
    })
}

/// Enforce that the operator holds `action` on the resolved project (R53).
///
/// The capability routes are tenant-pathed, so the `require_action` route
/// layer (which extracts `workspace_id`/`project_id` from the URL) can't be
/// used — the project is only known *after* `resolve_project_id`. This
/// mirrors that middleware inline: build a `ResourceRef::Project` from the
/// resolved scope and run the same `scope_access::effective_actions`
/// resolver (cascade rules included), then 403 if `action` isn't granted.
///
/// `tenant_id` is the operator's own tenant (already proven equal to the
/// path tenant by `require_tenant_match`, the cross-tenant guard kept as
/// defence in depth). Grants live in `state.pool` (the `AnyPool`), matching
/// the `require_action` resolver's grant source. Authorization is keyed on
/// `op.email` — the resolver looks up grants by operator email.
///
/// Deployment-wide HMAC keys carry an empty `tenant_id` (admin-scoped) and
/// are allowed past `require_tenant_match` without a tenant binding. They
/// have no project-grant identity to resolve against, so — consistent with
/// `require_tenant_match`'s admin-key carve-out — they bypass the
/// project-action check too. The cross-tenant guard (`require_tenant_match`)
/// has already run by the time we get here; this check only *adds* a
/// project-scope gate for tenant-bound operators (the R53 fix).
async fn enforce_project_action(
    state: &AppState,
    op: &OperatorIdentity,
    scope: &ResolvedAgentScope,
    tenant_id: Uuid,
    action: scope_access::Action,
) -> Result<(), ApiError> {
    // Admin-wide HMAC key (no tenant binding) — same carve-out as
    // `require_tenant_match`. Tenant-bound operators fall through to the
    // project-scoped grant check below.
    if op.tenant_id.is_empty() {
        return Ok(());
    }

    let resource = scope_access::ResourceRef::Project {
        tenant_id: tenant_id.to_string(),
        workspace_id: scope.workspace_id,
        project_id: scope.project_id,
        cascade_tenant_admins: scope.cascade_tenant_admins,
    };

    // Scope-aware resolver: grants are looked up in `op.tenant_id`, which
    // `require_tenant_match` has already proven equal to the path tenant (the
    // empty-tenant HMAC carve-out returned above). An agent-scoped key is
    // confined to its agent's runtime actions, so it can never read or toggle
    // capabilities with its creator's grants.
    let actions = scope_access::effective_actions_for_op(state, op, &resource)
        .await
        .map_err(ApiError)?;

    if !actions.contains(&action) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "operator lacks {action:?} on project {}",
            scope.project_id
        ))));
    }
    Ok(())
}

/// Look up the agent's declared `scoping_dimension` on the live
/// `agent_schemas` row (the one with `retired_at IS NULL AND applied_at
/// IS NOT NULL`) and compare against the path dimension.
///
/// Three outcomes:
///   * Equal → `Ok(())`.
///   * Different → 400 `scope_dimension_mismatch` (Z1 contract).
///   * Agent has no live schema *or* the column is NULL → M4/G13 fallback:
///     when the identity model has its `cedar` thread on and a `primary_key`
///     equal to the path dim, accept it (the unified customer-dimension —
///     `primary_key` doubles as the scoping dimension). Otherwise 400
///     `no_scoping_dimension_declared`. The PDP runtime can fall back to
///     legacy flat capabilities, but the toggle API has nowhere to *store*
///     a per-scope override without a dim.
async fn validate_scope_dimension(
    state: &AppState,
    tenant_id: Uuid,
    agent_id: Uuid,
    path_dim: &str,
) -> Result<(), ApiError> {
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT scoping_dimension FROM agent_schemas \
         WHERE tenant_id = $1 AND agent_id = $2 \
               AND retired_at IS NULL AND applied_at IS NOT NULL \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    match row {
        Some((Some(d),)) if d == path_dim => Ok(()),
        Some((Some(d),)) => Err(ApiError(AgentumError::BadRequest(format!(
            "scope_dimension_mismatch: path has '{path_dim}', agent declared '{d}'"
        )))),
        // M4/G13: no explicit `agent_schemas.scoping_dimension` — fall back to
        // the identity-model `primary_key` (cedar thread on) so an operator who
        // configured only the primary_key can still write per-scope overrides.
        // Explicit `scoping_dimension` (handled above) always wins; this branch
        // only fires when it is NULL / absent.
        _ => {
            // M4/G13: the identity-model fallback is advisory — a lookup
            // failure (e.g. the table is unavailable) must degrade to "no
            // fallback dimension", which yields the original
            // `no_scoping_dimension_declared` 400, NOT a 500.
            let effective_dim = crate::routes::identity_models::load_identity_model_for_agent(
                state, tenant_id, agent_id,
            )
            .await
            .ok()
            .flatten()
            .filter(|model| model.thread_on("cedar"))
            .and_then(|model| model.primary_key);
            match effective_dim {
                Some(pk) if pk == path_dim => Ok(()),
                _ => Err(ApiError(AgentumError::BadRequest(
                    "no_scoping_dimension_declared".into(),
                ))),
            }
        }
    }
}

/// Load the sparse `customer_capability_state` overrides for the given
/// scope into a `HashMap<capability_id, enabled>`.
async fn load_overrides_for_scope(
    state: &AppState,
    tenant_id: Uuid,
    project_id: Uuid,
    scope_dim: &str,
    scope_val: &str,
) -> Result<HashMap<String, bool>, ApiError> {
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT capability_id, enabled FROM customer_capability_state \
         WHERE tenant_id = $1 AND project_id = $2 \
               AND scope_dimension = $3 AND scope_value = $4",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(scope_dim)
    .bind(scope_val)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    Ok(rows.into_iter().collect())
}

/// Translate the typed `CapabilityError` into an `ApiError`.
///
/// Stable response codes per the S3-13 spec contract:
///
/// * `NotCustomerVisible` → 422 `not_customer_visible`
/// * `RequiresNotSatisfied` → 422 `requires_not_satisfied`
/// * `IrreversiblyDisabled` → 422 `irreversibly_disabled`
/// * `ScopeDimensionMismatch` → 400 `scope_dimension_mismatch` (Z1 pin)
/// * `NotFound` → 404 (passthrough)
/// * `Database` → 500 (passthrough)
///
/// The API validates the scope dimension via [`validate_scope_dimension`]
/// before reaching the registry, so [`CapabilityError::ScopeDimensionMismatch`]
/// arriving here is defence-in-depth.
fn map_capability_error(e: agentum_capabilities::CapabilityError) -> ApiError {
    use agentum_capabilities::CapabilityError as C;
    match e {
        C::Database(err) => ApiError(AgentumError::Database(err)),
        C::NotFound(msg) => ApiError(AgentumError::NotFound(msg)),
        C::ScopeDimensionMismatch { .. } => {
            ApiError(AgentumError::BadRequest("scope_dimension_mismatch".into()))
        }
        C::NotCustomerVisible(_) => {
            ApiError(AgentumError::Unprocessable("not_customer_visible".into()))
        }
        C::RequiresNotSatisfied { .. } => {
            ApiError(AgentumError::Unprocessable("requires_not_satisfied".into()))
        }
        C::IrreversiblyDisabled(_) => {
            ApiError(AgentumError::Unprocessable("irreversibly_disabled".into()))
        }
        C::ParentOff { .. } => ApiError(AgentumError::Unprocessable("parent_off".into())),
        other => ApiError(AgentumError::Config(other.to_string())),
    }
}

// ────────────────────────────────────────────────────────────────────────────
// S3-13 — Capability registry write routes.
//
// Three handlers per `.claude/plan/issues/S3-13-capability-write-routes.md`:
//
//   PUT    /tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/
//          :scope_value/capabilities/:capability_id            — put_toggle
//   DELETE .../capabilities/:capability_id/override            — delete_override
//   POST   /tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/
//          :scope_value/capabilities/bulk                      — post_bulk
//
// Auth posture: handlers gate on `require_role(Operator)`. S3-12 reads use
// `Viewer`; the natural escalation for write is `Operator` (the next role
// in the hierarchy `Viewer < Operator < Admin < Owner < SuperAdmin`). No
// `Editor` variant exists; per spec § Risk, `Operator` is the deliberate
// choice for the write surface — `Viewer` would be too permissive.
//
// Bulk atomicity: v1 ships per-entry transactions (each `toggle_capability`
// call opens + commits its own tx). Partial failure leaves earlier entries
// committed and short-circuits with the first error. The 100-entry cap
// bounds blast radius. v1.1 candidate per spec § Risk: a
// `toggle_capability_in_tx` variant wraps the whole bulk in a single tx.
// ────────────────────────────────────────────────────────────────────────────

/// Body of `PUT .../capabilities/:capability_id` — set an explicit
/// per-scope override. `reason` is a free-text audit annotation.
#[derive(Debug, Deserialize)]
pub struct PutToggleBody {
    pub enabled: bool,
    pub reason: Option<String>,
}

/// One entry in the `POST .../capabilities/bulk` body.
#[derive(Debug, Deserialize)]
pub struct BulkToggleEntry {
    pub capability_id: String,
    pub enabled: bool,
    pub reason: Option<String>,
}

/// Response shape for PUT / DELETE / bulk POST. Carries the new effective
/// set plus the `descendants_now_effective_off` / `dependents_now_effective_off`
/// cascade preview so the Z3 `<CapabilityToggles>` React component can show
/// the operator a confirmation dialog before the next commit (spec §Toggle
/// API).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ToggleResponse {
    pub new_effective_set: std::collections::BTreeSet<String>,
    /// Cascade preview (`descendants_now_effective_off` /
    /// `dependents_now_effective_off`). Typed as a free-form object here because
    /// `SideEffects` lives in the `agentum-capabilities` crate; deriving
    /// `ToSchema` on it would reach across crates (W4-B7 is agentum-api-only).
    #[schema(value_type = Object)]
    pub side_effects: SideEffects,
    pub from_state: String,
    pub to_state: String,
}

impl From<ToggleOutcome> for ToggleResponse {
    fn from(o: ToggleOutcome) -> Self {
        Self {
            new_effective_set: o.new_effective_set,
            side_effects: o.side_effects,
            from_state: o.from_state,
            to_state: o.to_state,
        }
    }
}

/// Maximum entries permitted in a single `POST .../bulk` body. Exceeding
/// this is rejected with 400 `bulk_too_large`.
const BULK_TOGGLE_MAX_ENTRIES: usize = 100;

/// S3-16: publish a `CapabilityEffectiveSetChanged` urgent SSE event after a
/// successful toggle commit. Fire-and-forget — the broadcast `Sender::send`
/// failure mode is "zero subscribers", which is not a toggle failure.
///
/// Wire format: `capability_set_hash` is hex-encoded SHA-256 over the sorted
/// effective-ON capability ids (see [`agentum_capabilities::cache::compute_set_hash`]).
/// GR-01: the event carries `tenant_id` (the handler's path param) so the
/// `/policy/stream` subscriber plane can scope delivery per tenant; it still
/// carries `scope_value` only (no `agent_name` / `scope_dimension`). Consumers
/// treat it as "invalidate broadly for this scope_value"; per-scope precision
/// is v1.1.
fn publish_capability_set_changed(
    state: &AppState,
    tenant_id: Uuid,
    scope_value: &str,
    new_effective_set: &std::collections::BTreeSet<String>,
) {
    let store = policy_store(state);
    publish_capability_set_changed_to(&store, tenant_id, scope_value, new_effective_set);
}

/// Pure publish primitive — exists separately from
/// [`publish_capability_set_changed`] so tests can pass a hermetic
/// [`PolicyStore`] (`new_for_tests`) without standing up an `AppState`.
/// The handler path always resolves through the process-global store via
/// [`policy_store`].
fn publish_capability_set_changed_to(
    store: &PolicyStore,
    tenant_id: Uuid,
    scope_value: &str,
    new_effective_set: &std::collections::BTreeSet<String>,
) {
    let hash = agentum_capabilities::cache::compute_set_hash(new_effective_set);
    let hash_hex = hex::encode(hash);
    let _ = store.publish_urgent(UrgentEvent::CapabilityEffectiveSetChanged {
        tenant_id: tenant_id.to_string(),
        scope_value: scope_value.to_string(),
        capability_set_hash: hash_hex,
    });
}

/// OPEN-05 / cross-replica capability invalidation: fire a best-effort
/// `pg_notify(agentum_capability_reload, <json>)` so peer API replicas bridge
/// the toggle into their process-local SSE `live` channel via
/// [`run_capability_reload_bridge`]. The in-process [`publish_urgent`] call in
/// [`publish_capability_set_changed`] only reaches *this* replica's
/// subscribers; without the NOTIFY, PDPs onboarded to other replicas never see
/// the toggle. Mirrors the policy-reload producer in `routes/policies.rs`.
///
/// Best-effort: serialize failure or a `pg_notify` error is logged at `warn!`
/// and never propagated — the toggle has already committed and the SSE
/// reconnect / poll backstops convergence.
async fn emit_capability_reload_notify(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    scope_value: &str,
    new_effective_set: &std::collections::BTreeSet<String>,
) {
    let hash = agentum_capabilities::cache::compute_set_hash(new_effective_set);
    let payload = agentum_authz::CapabilityReloadPayload {
        tenant_id: tenant_id.to_string(),
        scope_value: scope_value.to_string(),
        capability_set_hash: hex::encode(hash),
        reason: "capability_effective_set_changed".to_string(),
    };
    let json = match serde_json::to_string(&payload) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                error = %e,
                tenant_id = %tenant_id,
                "capability_reload payload serialize failed; skipping pg_notify"
            );
            return;
        }
    };
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(agentum_authz::CAPABILITY_RELOAD_CHANNEL)
        .bind(&json)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            payload = %json,
            "capability_reload pg_notify failed; peer replicas will converge on SSE reconnect"
        );
    }
}

/// Build the `ScopeKey` used by both `toggle_capability` and
/// `reset_override`. Centralised so the three handlers can't drift.
///
/// POLR-2: also used by the queued-apply replay arm
/// (`AppStateApplyHooks::replay_capability_toggle`) to rebuild the scope key
/// from the persisted `diff_payload`, so fast-path and queued apply key the
/// cache + audit identically.
pub(crate) fn scope_key(
    tenant_id: Uuid,
    agent_name: &str,
    scope_dimension: &str,
    scope_value: &str,
) -> ScopeKey {
    ScopeKey {
        tenant_id,
        agent_name: agent_name.to_string(),
        scope_dimension: scope_dimension.to_string(),
        scope_value: scope_value.to_string(),
    }
}

/// POLR-2: the toggle mutation, extracted so BOTH the fast-path `ApplyStep`
/// ([`PutToggleApply`]) AND the queued-apply replay arm
/// (`AppStateApplyHooks::replay_console_edit` → `replay_capability_toggle`)
/// perform byte-identical work — parity by construction. Writes
/// `customer_capability_state` via [`toggle_capability`] (which write-throughs
/// the effective set + fires the audit event), then preserves the sub-second
/// SSE propagation S3-22 / S3-16 provide: the in-process
/// `UrgentEvent::CapabilityEffectiveSetChanged` publish + the cross-replica
/// `pg_notify` bridge, so PDPs refetch the effective set.
///
/// Centralising these post-commit side effects here means a queued+approved
/// toggle reaches the same end state — `customer_capability_state` updated +
/// effective set republished — as a fast-path self-approve. Idempotent at the
/// DB layer: re-applying the same `(scope, capability, enabled)` is an upsert,
/// not a double-mutation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_capability_toggle_mutation(
    state: &AppState,
    tenant_id: Uuid,
    project_id: Uuid,
    key: &ScopeKey,
    capability_id: &str,
    enabled: bool,
    actor: &Actor,
    via: ToggleVia,
    reason: Option<&str>,
) -> Result<ToggleOutcome, AgentumError> {
    let outcome = toggle_capability(
        &state.workspaces_pg_pool,
        &state.capability_cache,
        state.audit_emit.clone(),
        project_id,
        key,
        capability_id,
        enabled,
        actor,
        via,
        reason,
    )
    .await
    .map_err(|e| map_capability_error(e).0)?;

    // Preserve sub-second SSE propagation (S3-22): in-process publish for THIS
    // replica's subscribers + cross-replica pg_notify bridge for peers. Both
    // are fire-and-forget — a failure never rolls back the (already-committed)
    // toggle; the SSE reconnect / poll backstops convergence.
    publish_capability_set_changed(
        state,
        tenant_id,
        &key.scope_value,
        &outcome.new_effective_set,
    );
    emit_capability_reload_notify(
        &state.workspaces_pg_pool,
        tenant_id,
        &key.scope_value,
        &outcome.new_effective_set,
    )
    .await;

    Ok(outcome)
}

/// `PUT .../scopes/:scope_dimension/:scope_value/capabilities/:capability_id`
///
/// Set an explicit per-scope override on `capability_id`. Composes S3-11's
/// [`toggle_capability`]: validate scope dim, resolve project, UPSERT the
/// override row + history row in one tx, recompute effective set, write
/// the cache, fire-and-forget audit.
///
/// Returns [`ToggleResponse`] including the side-effect preview.
///
/// The handler return type is `Json<serde_json::Value>` (the fast-path merges a
/// serialized [`ToggleResponse`] into the revision-proposal envelope; the queued
/// path returns 202 with a queued marker). `body = ToggleResponse` documents the
/// primary applied-inline payload without changing runtime behavior.
#[utoipa::path(
    put,
    path = "/tenants/{tenant_id}/agents/{agent_name}/scopes/{scope_dimension}/{scope_value}/capabilities/{capability_id}",
    tag = "capabilities",
    params(
        ("tenant_id" = String, Path, description = "Tenant UUID"),
        ("agent_name" = String, Path, description = "Agent name"),
        ("scope_dimension" = String, Path, description = "Scope dimension name"),
        ("scope_value" = String, Path, description = "Scope value"),
        ("capability_id" = String, Path, description = "Capability id to toggle"),
    ),
    responses(
        (status = 200, description = "Toggle applied inline (Owner+ fast path)", body = ToggleResponse),
        (status = 202, description = "Toggle queued awaiting approval (Operator)"),
    ),
)]
pub async fn put_toggle(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name, scope_dimension, scope_value, capability_id)): Path<(
        Uuid,
        String,
        String,
        String,
        String,
    )>,
    ValidJson(body): ValidJson<PutToggleBody>,
) -> Result<(StatusCode, Json<JsonValue>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_tenant_match(&op, tenant_id)?;

    let scope = resolve_project_id(&state, tenant_id, &agent_name).await?;
    enforce_project_action(
        &state,
        &op,
        &scope,
        tenant_id,
        scope_access::Action::ProjectCapabilityToggle,
    )
    .await?;
    let project_id = scope.project_id;
    validate_scope_dimension(&state, tenant_id, scope.agent_id, &scope_dimension).await?;

    let key = scope_key(tenant_id, &agent_name, &scope_dimension, &scope_value);
    let actor = Actor {
        id: op.email.clone(),
        role: op.role.as_str().to_string(),
    };

    // POLR-2 / D4: route the toggle through the revision gate instead of
    // writing `customer_capability_state` directly. The orchestrator records
    // an `agent_revisions` row, runs the cascade-SOD check, and either
    // fast-paths (Owner+ → applies inline + signs a `server_attested`
    // decision via POLR-3) or queues (Operator → `awaiting_approval`, replayed
    // on approval). The mutation + SSE propagation are performed by the shared
    // [`apply_capability_toggle_mutation`] helper so both paths reach the same
    // end state.
    let actor_pseudonym_id = resolve_op_pseudonym_for_capabilities(&state, tenant_id, &op).await?;
    let result_slot: Arc<tokio::sync::Mutex<Option<ToggleOutcome>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let apply_step = PutToggleApply {
        state: state.clone(),
        tenant_id,
        project_id,
        key: key.clone(),
        capability_id: capability_id.clone(),
        enabled: body.enabled,
        actor: actor.clone(),
        reason: body.reason.clone(),
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: scope.agent_id,
        project_id,
        actor_pseudonym_id,
        // F-19: cascade-SOD actor_role from the verified project grant
        // (same source `enforce_project_action` checked), not the HMAC's
        // self-asserted tenant role.
        actor_role: crate::orchestrator_glue::cascade_role_for_project_ids(
            &state,
            &op,
            scope.workspace_id,
            scope.project_id,
        )
        .await,
        diff_class: ProposedDiffClass::CapabilityToggle,
        // Fully replayable, non-secret payload — everything the queued-apply
        // replay needs to re-execute the toggle.
        diff_payload: json!({
            "scope_dimension": scope_dimension,
            "scope_value": scope_value,
            "capability_id": capability_id,
            "enabled": body.enabled,
            "reason": body.reason,
        }),
        title: format!(
            "capability toggle ({scope_dimension}={scope_value}): {capability_id} -> {}",
            if body.enabled { "on" } else { "off" }
        ),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // Fast path (Owner+) applied inline: 200 with the real toggle outcome so
    // the UI renders the new effective set + cascade preview. Queued
    // (Operator → awaiting_approval): 202, no state change yet — the toggle is
    // applied by the replay arm when an approver signs off.
    let (status_code, detail) = match &outcome {
        ProposalOutcome::AppliedLive { .. } => {
            let toggle_outcome = result_slot.lock().await.take().ok_or_else(|| {
                ApiError(AgentumError::Config(
                    "fast-path toggle applied but produced no outcome".into(),
                ))
            })?;
            let response: ToggleResponse = toggle_outcome.into();
            let detail = serde_json::to_value(&response).unwrap_or_else(|_| json!({}));
            (StatusCode::OK, detail)
        }
        ProposalOutcome::QueuedAwaitingApproval { .. } => (
            StatusCode::ACCEPTED,
            json!({
                "scope_dimension": scope_dimension,
                "scope_value": scope_value,
                "capability_id": capability_id,
                "enabled": body.enabled,
                "queued": true,
            }),
        ),
    };

    Ok((
        status_code,
        Json(capability_outcome_response(&outcome, detail)),
    ))
}

/// Merge the `ProposalOutcome` envelope (`outcome`, `revision_id`) with the
/// handler-specific `detail`. Mirrors `routes::addons::outcome_response` /
/// `routes::mcp_servers::outcome_response`.
fn capability_outcome_response(outcome: &ProposalOutcome, detail: JsonValue) -> JsonValue {
    let mut v = serde_json::to_value(outcome).unwrap_or_else(|_| json!({}));
    if let (Some(obj), JsonValue::Object(detail_obj)) = (v.as_object_mut(), detail) {
        for (k, val) in detail_obj {
            obj.insert(k, val);
        }
    }
    v
}

/// Resolve the operator's `actor_pseudonym_id` for the revision row. Mirrors
/// `resolve_op_pseudonym_for_addons` / `_for_vault` — the pseudonym is the
/// per-tenant deterministic actor identity persisted on the revision +
/// self-approval decision rows.
async fn resolve_op_pseudonym_for_capabilities(
    state: &Arc<AppState>,
    tenant_id: Uuid,
    op: &OperatorIdentity,
) -> Result<Uuid, ApiError> {
    let dao = Arc::new(ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    ));
    resolve_actor_pseudonym(&dao, tenant_id, &op.email, Some(&op.email), None)
        .await
        .map_err(ApiError)
}

/// POLR-2 fast-path apply step for [`put_toggle`]. Runs the shared
/// [`apply_capability_toggle_mutation`] (DB write + effective-set republish +
/// SSE) inside the orchestrator's fast path, AFTER the draft→applied
/// transition. The resulting [`ToggleOutcome`] is stashed in `result` so the
/// handler can render the cascade preview; the queued path instead re-executes
/// the same mutation from the persisted envelope at approval time
/// (`replay_capability_toggle`).
struct PutToggleApply {
    state: Arc<AppState>,
    tenant_id: Uuid,
    project_id: Uuid,
    key: ScopeKey,
    capability_id: String,
    enabled: bool,
    actor: Actor,
    reason: Option<String>,
    result: Arc<tokio::sync::Mutex<Option<ToggleOutcome>>>,
}

#[async_trait::async_trait]
impl ApplyStep for PutToggleApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let outcome = apply_capability_toggle_mutation(
            &self.state,
            self.tenant_id,
            self.project_id,
            &self.key,
            &self.capability_id,
            self.enabled,
            &self.actor,
            ToggleVia::Api,
            self.reason.as_deref(),
        )
        .await?;
        *self.result.lock().await = Some(outcome);
        Ok(())
    }
}

/// `DELETE .../scopes/:scope_dimension/:scope_value/capabilities/:capability_id/override`
///
/// Reset the explicit override on `capability_id`, reverting it to the
/// catalog default. Composes S3-11's [`reset_override`].
pub async fn delete_override(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name, scope_dimension, scope_value, capability_id)): Path<(
        Uuid,
        String,
        String,
        String,
        String,
    )>,
) -> Result<Json<ToggleResponse>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_tenant_match(&op, tenant_id)?;

    let scope = resolve_project_id(&state, tenant_id, &agent_name).await?;
    enforce_project_action(
        &state,
        &op,
        &scope,
        tenant_id,
        scope_access::Action::ProjectCapabilityToggle,
    )
    .await?;
    let project_id = scope.project_id;
    validate_scope_dimension(&state, tenant_id, scope.agent_id, &scope_dimension).await?;

    let key = scope_key(tenant_id, &agent_name, &scope_dimension, &scope_value);
    let actor = Actor {
        id: op.email.clone(),
        role: op.role.as_str().to_string(),
    };

    let outcome = reset_override(
        &state.workspaces_pg_pool,
        &state.capability_cache,
        state.audit_emit.clone(),
        project_id,
        &key,
        &capability_id,
        &actor,
        ToggleVia::Api,
        None,
    )
    .await
    .map_err(map_capability_error)?;

    // S3-16: fire-and-forget SSE broadcast with the post-reset effective set.
    publish_capability_set_changed(&state, tenant_id, &scope_value, &outcome.new_effective_set);
    // Cross-replica: bridge the reset to peer API replicas' SSE planes.
    emit_capability_reload_notify(
        &state.workspaces_pg_pool,
        tenant_id,
        &scope_value,
        &outcome.new_effective_set,
    )
    .await;

    Ok(Json(outcome.into()))
}

/// `POST .../scopes/:scope_dimension/:scope_value/capabilities/bulk`
///
/// Multi-toggle. Per `capabilities.md` invariant 10, the batch is
/// **all-or-nothing**: a single Postgres transaction wraps every entry via
/// [`toggle_capability_in_tx`]. If any entry fails validation or its DB write,
/// the `?` short-circuits, the still-open `tx` is dropped, and sqlx issues a
/// `ROLLBACK` — leaving zero rows committed. Cache write-through, audit emit,
/// and the SSE broadcast all run **after** `tx.commit()`.
///
/// Within-batch ordering: each entry's parent-OFF and `requires_caps` checks
/// use the pre-batch override snapshot (consistent view as of batch start).
/// If a single bulk body enables both a parent and one of its children, the
/// caller must place the parent-enable entry before the child-enable entry —
/// the child's parent-OFF check would otherwise see the parent still OFF.
/// Topological pre-sort is a v1.1 follow-up (OPEN-04 § Risk).
pub async fn post_bulk(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, agent_name, scope_dimension, scope_value)): Path<(
        Uuid,
        String,
        String,
        String,
    )>,
    ValidJson(entries): ValidJson<Vec<BulkToggleEntry>>,
) -> Result<Json<Vec<ToggleResponse>>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_tenant_match(&op, tenant_id)?;

    if entries.len() > BULK_TOGGLE_MAX_ENTRIES {
        return Err(ApiError(AgentumError::BadRequest(
            "bulk_too_large".to_string(),
        )));
    }

    let scope = resolve_project_id(&state, tenant_id, &agent_name).await?;
    enforce_project_action(
        &state,
        &op,
        &scope,
        tenant_id,
        scope_access::Action::ProjectCapabilityToggle,
    )
    .await?;
    let project_id = scope.project_id;
    validate_scope_dimension(&state, tenant_id, scope.agent_id, &scope_dimension).await?;

    let key = scope_key(tenant_id, &agent_name, &scope_dimension, &scope_value);
    let actor = Actor {
        id: op.email.clone(),
        role: op.role.as_str().to_string(),
    };

    // Empty batches are a no-op success: nothing to commit, no SSE to publish.
    if entries.is_empty() {
        return Ok(Json(Vec::new()));
    }

    // Invariant 10: one transaction wrapping every entry. Dropping `tx`
    // un-committed (on any `?` below) rolls the whole batch back.
    let mut tx = state
        .workspaces_pg_pool
        .begin()
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let mut prepared = Vec::with_capacity(entries.len());
    for entry in &entries {
        let p = toggle_capability_in_tx(
            &mut tx,
            &state.workspaces_pg_pool,
            project_id,
            &key,
            &entry.capability_id,
            entry.enabled,
            &actor,
            ToggleVia::Bulk,
            entry.reason.as_deref(),
        )
        .await
        .map_err(map_capability_error)?;
        prepared.push(p);
    }

    tx.commit()
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Post-commit side effects (cache + audit + SSE). Per invariant 10 these
    // run once after the whole batch lands, never per-entry inside the tx.
    //
    // Cache + SSE: each `PreparedToggle`'s effective set was computed against
    // the *pre-batch* override snapshot (the in-tx writes are invisible to the
    // pool reads inside `toggle_capability_in_tx`), so no single entry's set
    // reflects the cumulative batch. Recompute the true post-batch effective
    // set once from the now-committed DB state — invariant 4 (single
    // effective-set recompute after all overrides applied) + invariant 10.
    let caps = registry::list_live(&state.workspaces_pg_pool, tenant_id, project_id)
        .await
        .map_err(map_capability_error)?;
    let overrides_after = load_overrides_for_scope(
        &state,
        tenant_id,
        project_id,
        &scope_dimension,
        &scope_value,
    )
    .await?;
    let post_batch_effective = compute_effective_set(&caps, &overrides_after);

    // Write the single authoritative effective set through the cache. The
    // revision_id is shared by all rows from the live revision; reuse the one
    // carried on any prepared entry.
    if let Some(revision_id) = caps.first().map(|c| c.revision_id) {
        let cached = agentum_capabilities::cache::CachedEffectiveSet::from_set(
            post_batch_effective.clone(),
            revision_id,
        );
        state
            .capability_cache
            .put(&key, &cached)
            .await
            .map_err(map_capability_error)?;
    }

    // One audit event per entry (each toggle is a distinct operation) — but
    // only after the batch commits.
    for p in &prepared {
        p.emit_audit(&state.audit_emit);
    }

    // S3-16: a single coalesced SSE broadcast carrying the post-batch effective
    // set. Subscribers invalidate broadly per scope_value, so one event suffices.
    publish_capability_set_changed(&state, tenant_id, &scope_value, &post_batch_effective);

    let results: Vec<ToggleResponse> = prepared.into_iter().map(|p| p.outcome.into()).collect();
    Ok(Json(results))
}

// ────────────────────────────────────────────────────────────────────────────
// S3-13 — Audit-emit adapter.
//
// `agentum-capabilities::toggle::AuditEmit` is a tiny trait the crate
// exposes so it doesn't depend on `agentum-audit`. We implement it here
// by mapping each `CapabilityToggledEvent` onto an `AuditEvent` and
// pushing through the shared `AuditEmitter::emit_blocking` facade — which
// is what every other emit site on the API hot path uses (OPEN-39).
//
// `AuditEventType::CapabilityToggled` (snake_case `capability_toggled`) was
// promoted to a recognized variant in R33 — it is whitelisted in the audit
// store + alert-rule event-type lists, so toggle rows are now filterable in
// the audit UI instead of landing as `Unknown`. The structured fields stay in
// `detail` for `JSONExtract` queries.
// ────────────────────────────────────────────────────────────────────────────

/// Adapter wrapping the shared [`AuditEmitter`] facade so the
/// `agentum-capabilities` toggle path can emit audit events without
/// taking a hard dependency on `agentum-audit`. Routing through the
/// facade (OPEN-39) runs `event_validation::validate` before emit.
pub struct CapabilityAuditAdapter {
    recorder: Arc<AuditEmitter>,
}

impl CapabilityAuditAdapter {
    pub fn new(recorder: Arc<AuditEmitter>) -> Self {
        Self { recorder }
    }
}

impl AuditEmit for CapabilityAuditAdapter {
    fn emit_capability_toggled(&self, event: CapabilityToggledEvent) {
        // Structured detail payload — keeps the toggle-specific fields
        // queryable in ClickHouse via `JSONExtract` alongside the typed
        // `CapabilityToggled` event type.
        let detail = serde_json::json!({
            "event": "capability_toggled",
            "scope_dimension": event.scope_dimension,
            "scope_value": event.scope_value,
            "capability_id": event.capability_id,
            "from_state": event.from_state,
            "to_state": event.to_state,
            "via": event.via,
            "reason": event.reason,
        });

        let audit_event = AuditEvent {
            event_type: AuditEventType::CapabilityToggled,
            tenant_id: event.tenant_id.to_string(),
            agent_id: event.agent_name.clone(),
            actor: format!("{}:{}", event.actor_role, event.actor_id),
            tool: "capability_toggle".to_string(),
            resource: event.capability_id.clone(),
            outcome: event.to_state.clone(),
            detail,
            ..AuditEvent::default()
        };
        self.recorder.emit_blocking(audit_event);
    }
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, post};
    axum::Router::new()
        // Legacy capability-token surface.
        .route("/capabilities/issue", post(issue_capability))
        .route("/capabilities/verify", post(verify_capability))
        // S3-12 capability registry read routes.
        .route(
            // No trailing slash: the Next.js BFF (trailingSlash:false, the
            // default) 308-strips a trailing slash before proxying, so a
            // route registered as `.../capabilities/` is unreachable from the
            // console (it arrives as `.../capabilities`). Match the stripped
            // form. This is the collection route; `/capabilities/:capability_id`
            // (item) and `/capabilities/bulk` remain distinct children.
            "/tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/:scope_value/capabilities",
            get(list_for_scope),
        )
        .route(
            "/tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/:scope_value/capabilities/:capability_id",
            get(get_one).put(put_toggle),
        )
        .route(
            "/tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/:scope_value/capabilities/:capability_id/history",
            get(list_history),
        )
        .route(
            "/tenants/:tenant_id/agents/:agent_name/capabilities/defaults",
            get(list_defaults),
        )
        // S3-13 — write routes.
        .route(
            "/tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/:scope_value/capabilities/:capability_id/override",
            delete(delete_override),
        )
        .route(
            "/tenants/:tenant_id/agents/:agent_name/scopes/:scope_dimension/:scope_value/capabilities/bulk",
            post(post_bulk),
        )
}

// ────────────────────────────────────────────────────────────────────────────
// S3-16 — SSE broadcast tests.
//
// We test the publish primitive (`publish_capability_set_changed_to`)
// directly against a hermetic `PolicyStore::new_for_tests()`. Going through
// the handlers would require a populated Postgres + capability registry
// (covered by S3-13's handler integration tests and the future S3-16 e2e
// gated by `WORKSPACES_PG_URL`); here we lock down the wire-format contract
// and the per-entry fan-out semantics that S3-17 depends on.
// ────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod sse_broadcast_tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Fixture tenant threaded through every publish — GR-01 requires every
    /// `CapabilityEffectiveSetChanged` to carry the originating tenant.
    fn fixture_tenant() -> Uuid {
        Uuid::parse_str("11111111-1111-1111-1111-111111111111").expect("valid uuid")
    }

    /// PUT-style single publish → exactly one
    /// `CapabilityEffectiveSetChanged` event with matching `tenant_id` +
    /// `scope_value` and a non-empty hex-encoded `capability_set_hash`.
    #[test]
    fn put_publishes_single_event_with_scope_and_nonempty_hash() {
        let store = PolicyStore::new_for_tests();
        let mut rx = store.subscribe_live();
        let tenant = fixture_tenant();

        let set: BTreeSet<String> = ["cap.a".to_string(), "cap.b".to_string()]
            .into_iter()
            .collect();
        publish_capability_set_changed_to(&store, tenant, "scope-1", &set);

        let ev = rx
            .try_recv()
            .expect("CapabilityEffectiveSetChanged delivered");
        match ev.event {
            UrgentEvent::CapabilityEffectiveSetChanged {
                tenant_id,
                scope_value,
                capability_set_hash,
            } => {
                assert_eq!(tenant_id, tenant.to_string());
                assert_eq!(scope_value, "scope-1");
                assert_eq!(
                    capability_set_hash.len(),
                    64,
                    "hex(SHA-256) is 64 chars; got {capability_set_hash:?}"
                );
                assert!(
                    capability_set_hash.chars().all(|c| c.is_ascii_hexdigit()),
                    "hash must be lowercase hex; got {capability_set_hash:?}"
                );
            }
            other => panic!("expected CapabilityEffectiveSetChanged, got {other:?}"),
        }
        assert!(
            rx.try_recv().is_err(),
            "exactly one event per PUT — no extras"
        );
    }

    /// `POST .../bulk` with 3 entries fires 3 events. No coalescing for v1.
    #[test]
    fn bulk_publishes_one_event_per_entry() {
        let store = PolicyStore::new_for_tests();
        let mut rx = store.subscribe_live();
        let tenant = fixture_tenant();

        // Simulate three successive bulk iterations with distinct
        // post-toggle effective sets (entry N flips cap.N from OFF→ON).
        let mut set: BTreeSet<String> = BTreeSet::new();
        for n in 0..3 {
            set.insert(format!("cap.{n}"));
            publish_capability_set_changed_to(&store, tenant, "scope-bulk", &set);
        }

        for n in 0..3 {
            let ev = rx
                .try_recv()
                .unwrap_or_else(|_| panic!("event {n} delivered"));
            match ev.event {
                UrgentEvent::CapabilityEffectiveSetChanged {
                    tenant_id,
                    scope_value,
                    capability_set_hash,
                } => {
                    assert_eq!(tenant_id, tenant.to_string());
                    assert_eq!(scope_value, "scope-bulk");
                    assert_eq!(capability_set_hash.len(), 64);
                }
                other => panic!("expected CapabilityEffectiveSetChanged, got {other:?}"),
            }
        }
        assert!(rx.try_recv().is_err(), "exactly N events for N entries");
    }

    /// DELETE-style publish carries the post-reset effective set's hash —
    /// not the pre-reset hash. Modelled by publishing the reset set after
    /// publishing the override set, then asserting hashes differ.
    #[test]
    fn delete_publishes_post_reset_hash() {
        let store = PolicyStore::new_for_tests();
        let mut rx = store.subscribe_live();
        let tenant = fixture_tenant();

        // Pre-reset state: override added cap.x to the set.
        let with_override: BTreeSet<String> = ["cap.x".to_string(), "cap.y".to_string()]
            .into_iter()
            .collect();
        publish_capability_set_changed_to(&store, tenant, "scope-d", &with_override);

        // Post-reset state: cap.x reverts to default OFF, so removed.
        let post_reset: BTreeSet<String> = ["cap.y".to_string()].into_iter().collect();
        publish_capability_set_changed_to(&store, tenant, "scope-d", &post_reset);

        let first = rx.try_recv().expect("override event");
        let second = rx.try_recv().expect("reset event");
        let (h1, h2) = match (first.event, second.event) {
            (
                UrgentEvent::CapabilityEffectiveSetChanged {
                    capability_set_hash: a,
                    ..
                },
                UrgentEvent::CapabilityEffectiveSetChanged {
                    capability_set_hash: b,
                    ..
                },
            ) => (a, b),
            other => panic!("expected two CapabilityEffectiveSetChanged events, got {other:?}"),
        };
        assert_ne!(
            h1, h2,
            "post-reset hash must differ from pre-reset hash for different sets"
        );

        // And the second hash matches the canonical hex(SHA-256) of the
        // post-reset set — proves the helper hashes the *post-commit* state.
        let expected = hex::encode(agentum_capabilities::cache::compute_set_hash(&post_reset));
        assert_eq!(h2, expected);
    }

    /// Determinism: the same effective set yields the same hash across calls;
    /// different sets yield different hashes. Locks down the wire contract
    /// the S3-17 PDP consumer depends on for no-op skip.
    #[test]
    fn hash_is_deterministic_and_distinguishes_sets() {
        let store = PolicyStore::new_for_tests();
        let mut rx = store.subscribe_live();
        let tenant = fixture_tenant();

        let set_a: BTreeSet<String> = ["cap.a".to_string(), "cap.b".to_string()]
            .into_iter()
            .collect();
        let set_b: BTreeSet<String> = ["cap.a".to_string(), "cap.c".to_string()]
            .into_iter()
            .collect();

        publish_capability_set_changed_to(&store, tenant, "s", &set_a);
        publish_capability_set_changed_to(&store, tenant, "s", &set_a);
        publish_capability_set_changed_to(&store, tenant, "s", &set_b);

        let mut hashes: Vec<String> = Vec::with_capacity(3);
        for _ in 0..3 {
            match rx.try_recv().expect("event delivered").event {
                UrgentEvent::CapabilityEffectiveSetChanged {
                    tenant_id,
                    capability_set_hash,
                    ..
                } => {
                    assert_eq!(tenant_id, tenant.to_string());
                    hashes.push(capability_set_hash);
                }
                other => panic!("expected CapabilityEffectiveSetChanged, got {other:?}"),
            }
        }
        assert_eq!(hashes[0], hashes[1], "same set → same hash");
        assert_ne!(hashes[0], hashes[2], "different set → different hash");
    }
}
