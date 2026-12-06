use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

use crate::extractors::ValidJson;
use agentum_audit::compute_target_tenant_id;
use agentum_core::models::agent::{AgentStatus, RegisterAgentRequest, UpdateAgentRequest};
use agentum_core::models::project::ProjectKind;
use agentum_scylla::{ScyllaAgentCacheStore, ScyllaLeaseStore, ScyllaSessionStore};

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_agent_scope_match, require_role,
        OperatorIdentity, OperatorRole,
    },
    state::AppState,
};

/// Placeholder in `policies/templates/default_observe_permit.cedar.tmpl`
/// that gets replaced with the new agent's UUID.
const DEFAULT_POLICY_AGENT_ID_PLACEHOLDER: &str = "__AGENT_ID__";

/// Workspace-relative path of the default observe starter template.
/// Exposed so unit tests can reference the same file.
pub const DEFAULT_OBSERVE_TEMPLATE_RELPATH: &str =
    "policies/templates/default_observe_permit.cedar.tmpl";

/// Resolve the default observe template file against the workspace root.
///
/// The template is not shipped inside any single crate — it lives at the
/// workspace root under `policies/templates/`. We try the current working
/// directory first (matches the deployed server binary's CWD) and fall
/// back to the workspace root computed from `CARGO_MANIFEST_DIR`
/// (matches `cargo test` run from inside `crates/agentum-api`).
fn resolve_default_observe_template() -> std::path::PathBuf {
    let cwd_path = std::path::PathBuf::from(DEFAULT_OBSERVE_TEMPLATE_RELPATH);
    if cwd_path.exists() {
        return cwd_path;
    }
    // CARGO_MANIFEST_DIR at build time is `<workspace>/crates/agentum-api`;
    // the workspace root is two levels up.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(|p| p.parent())
        .map(|ws| ws.join(DEFAULT_OBSERVE_TEMPLATE_RELPATH))
        .unwrap_or(cwd_path)
}

/// Render the default observe-mode template scoped to a specific agent.
///
/// Reads the starter template and substitutes the `__AGENT_ID__`
/// placeholder with `agent_id`. Returns the rendered Cedar policy text.
/// Does not write anything to disk.
///
/// Separated from `apply_default_policy_profile` so unit tests can
/// exercise the rendering without requiring an `AppState` and a live
/// policy engine.
pub fn render_default_observe_policy(agent_id: &str) -> Result<String, std::io::Error> {
    // Validate the agent id is a valid UUID before interpolation to avoid
    // emitting a syntactically invalid Cedar file.
    uuid::Uuid::parse_str(agent_id).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("agent_id must be a UUID: {e}"),
        )
    })?;
    let path = resolve_default_observe_template();
    let template = std::fs::read_to_string(&path)?;
    Ok(template.replace(DEFAULT_POLICY_AGENT_ID_PLACEHOLDER, agent_id))
}

/// Apply the requested starter-policy profile for a newly registered agent.
///
/// * `profile = None` — render the default observe template appropriate for
///   `kind` (SDK `default_observe` for `Agent`, `endpoint_default_observe`
///   for `Endpoint`), write it to the canonical Cedar store, and hot-reload
///   so subsequent requests see the new permit immediately.
/// * `profile = Some("default_observe")` — explicit SDK template.
/// * `profile = Some("endpoint_default_observe")` — explicit endpoint template.
/// * `profile = Some("empty")` — no-op; caller opted out.
/// * Any other value is rejected as a configuration error.
///
/// **Enforce-mode gate:** when `state.gateway_mode == "enforce"`, both
/// `default_observe` and `endpoint_default_observe` are promoted to
/// `"empty"` and a warning is logged. Both templates are observe-only
/// permits that would silently shadow any tighter per-agent rule the
/// tenant installs later (a HITL-threshold policy that should deny over
/// Rs.5000 never fires because the blanket permit returns Allow first).
/// Operators who truly want an unbounded permit in enforce mode must
/// install it explicitly via `PUT /api/v1/policies/:agent_id`.
///
/// `kind` is threaded through to pick the right default template
/// for endpoint-mode projects.
/// The endpoint template is a single LLM-layer permit (prompt / tool / mcp).
/// The legacy `forbid process_exec` + `EDR_OUT_OF_SCOPE` tripwire was removed
/// in OPEN-37 (the EDR-out-of-scope stance was reversed 2026-06-12; EDR
/// governance now flows through operator/capability policies).
pub(crate) async fn apply_default_policy_profile(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    kind: ProjectKind,
    profile: Option<&str>,
) -> Result<(), agentum_core::AgentumError> {
    let requested = profile.unwrap_or(match kind {
        // W3-S1: Infra is behaviourally inert — same default profile as Agent.
        ProjectKind::Agent | ProjectKind::Infra => "default_observe",
        ProjectKind::Endpoint => "endpoint_default_observe",
    });
    // Security gate: no blanket permits written automatically in enforce mode.
    // Both observe templates are suppressed — the endpoint variant is also a
    // permit at heart and the same "silently shadows a tighter rule"
    // reasoning applies.
    let profile_key = if state.gateway_mode == "enforce"
        && matches!(requested, "default_observe" | "endpoint_default_observe")
    {
        tracing::warn!(
            agent_id = %agent_id,
            requested_profile = %requested,
            kind = ?kind,
            gateway_mode = %state.gateway_mode,
            "default policy suppressed in enforce mode; agent registered with empty policy set. \
             Install a per-agent policy via PUT /api/v1/policies/:agent_id before first use."
        );
        "empty"
    } else {
        requested
    };

    match profile_key {
        "default_observe" => {
            let rendered =
                render_default_observe_policy(agent_id).map_err(agentum_core::AgentumError::Io)?;
            // Validate Cedar syntax up front so we never write garbage to
            // the canonical store.
            state.policy.validate_policy_syntax(&rendered)?;
            // R23 §6.3: the rendered template is schema-checked like any
            // other save (it is a fixed, shipped text; in `enforce` a
            // template the schema refuses is a build defect, not a policy
            // to install).
            crate::policy_validation::validate_policy_for_agent(
                state, tenant_id, agent_id, &rendered,
            )
            .await?;
            crate::cedar_policy_write::write_cedar_policy(
                state.policy.store(),
                tenant_id,
                agent_id,
                &rendered,
                "default_permit",
                None,
                Some("system:agent_register"),
            )
            .await?;
            // Hot-reload so the new permit is live before /policies/simulate
            // runs. Per-tenant reload for non-system tenants so their
            // PolicySet gets populated; global for system tenant.
            if tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
                state.policy.reload_tenant(tenant_id).await?;
            } else {
                state.policy.reload().await?;
            }
            Ok(())
        }
        "endpoint_default_observe" => {
            // Endpoint-plane starter template. Permits LLM-layer actions only
            // (prompt / tool / mcp). The legacy `forbid process_exec` +
            // `EDR_OUT_OF_SCOPE` tripwire was removed in OPEN-37 — EDR controls
            // are first-class as of 2026-06-12 and governed by
            // operator/capability policies, not a blanket default forbid.
            let rendered = agentum_policy_bundle::render_endpoint_default_policy(agent_id)
                .map_err(agentum_core::AgentumError::Io)?;
            state.policy.validate_policy_syntax(&rendered)?;
            crate::policy_validation::validate_policy_for_agent(
                state, tenant_id, agent_id, &rendered,
            )
            .await?;
            crate::cedar_policy_write::write_cedar_policy(
                state.policy.store(),
                tenant_id,
                agent_id,
                &rendered,
                "endpoint_default_permit",
                None,
                Some("system:project_create_endpoint"),
            )
            .await?;
            if tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
                state.policy.reload_tenant(tenant_id).await?;
            } else {
                state.policy.reload().await?;
            }
            Ok(())
        }
        "empty" => Ok(()),
        other => Err(agentum_core::AgentumError::Config(format!(
            "unknown policy_profile '{other}' \
             (expected 'default_observe', 'endpoint_default_observe', or 'empty')",
        ))),
    }
}

/// Returns `true` when the operator holds at least one
/// `WorkspaceOwner` or `ProjectAdmin` grant within the tenant.
///
/// Used to gate the optional `?include_archived=true` query param on
/// list/stats endpoints. We deliberately query `role_grants` directly
/// rather than routing through `effective_actions(...)` because the
/// resolver's cascade gate filters workspace/project roles when the
/// resource is `ResourceRef::Tenant`; we want a tenant-wide
/// "has-any-such-grant" answer.
///
/// Group-mediated grants are honored via the same UNION the resolver
/// uses (operator → group memberships → role_grants).
async fn operator_has_workspace_or_project_admin_grant(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
) -> Result<bool, ApiError> {
    // Roles are stored as TEXT in `role_grants.role` (migration 110_role_grants:12).
    // Direct grants OR group-mediated grants via `group_memberships`.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM role_grants rg \
         WHERE rg.tenant_id = $1 \
           AND rg.role IN ('WorkspaceOwner', 'ProjectAdmin') \
           AND (rg.expires_at IS NULL OR rg.expires_at > NOW()) \
           AND ( \
                (rg.grantee_kind = 'operator' AND rg.grantee_id = $2) \
                OR (rg.grantee_kind = 'group' AND rg.grantee_id IN ( \
                    SELECT gm.group_id::text FROM group_memberships gm \
                    JOIN groups g ON g.group_id = gm.group_id \
                    WHERE gm.operator_email = $2 AND g.tenant_id = $1 \
                )) \
           )",
    )
    .bind(tenant_id)
    .bind(operator_email)
    .fetch_one(pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;
    Ok(count > 0)
}

#[derive(Debug, Deserialize)]
pub struct ListAgentsQuery {
    pub status: Option<String>,
    /// Optional substring search on agent name (case-insensitive).
    pub search: Option<String>,
    /// Maximum number of agents to return (default 100, max 500).
    pub limit: Option<usize>,
    /// Number of agents to skip for pagination (default 0).
    pub offset: Option<usize>,
    /// Opt-in to see agents whose owning project's workspace is in
    /// the 30-day soft-delete grace window.
    #[serde(default)]
    pub include_archived: Option<bool>,
    /// Used by the workspace/project-scoped list handlers
    /// (`list_workspace_agents` / `list_project_agents`). Wrapping
    /// `list_agents` reads these from the URL path and stuffs them here so
    /// the same SQL filter path serves the flat + workspace + project routes.
    #[serde(default)]
    pub workspace_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub project_id: Option<uuid::Uuid>,
}

/// Workspace-scoped agent list. Wraps `list_agents` by pre-populating
/// `q.workspace_id` from the URL path.
#[derive(Debug, Deserialize)]
pub struct WorkspaceAgentsPath {
    pub workspace_id: uuid::Uuid,
}

#[derive(Debug, Deserialize)]
pub struct ProjectAgentsPath {
    pub workspace_id: uuid::Uuid,
    pub project_id: uuid::Uuid,
}

/// Extractor for the 9 project-scoped per-agent endpoints
/// (`/workspaces/:ws/projects/:p/agents/:id...`). Used by thin
/// wrapper handlers that validate the URL scope then delegate to the
/// existing flat handlers. The flat `/agents/:id` route shape is kept
/// alongside so the inline lib-test harness (`POST /api/v1/agents` etc.)
/// remains green.
#[derive(Debug, Deserialize)]
pub struct AgentScopedPath {
    pub workspace_id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub id: uuid::Uuid,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub agent_id: String,
    pub name: String,
    pub status: String,
    pub public_key_pem: String,
    pub session_jwt: String,
}

#[utoipa::path(
    post,
    path = "/agents",
    tag = "agents",
    request_body = serde_json::Value,
    responses(
        (status = 201, description = "Agent registered successfully"),
        (status = 400, description = "Bad request"),
        (status = 500, description = "Internal server error"),
    ),
)]
pub async fn register_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    ValidJson(req): ValidJson<RegisterAgentRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;

    // Legacy `/agents` register path. The body of this handler was
    // extracted into `register_agent_internal` so the new
    // `POST /workspaces/{ws_id}/projects/{p_id}/onboard-agent` route can
    // reuse the same logic with `project_id = Some(...)`. The quota gate
    // and JWT blocklist live in the internal helper so both
    // call sites get them. `require_role` + `reject_scoped_key` stay in
    // this wrapper because the project-scoped onboard route uses the
    // typed `Action::ProjectAgentOnboard` middleware instead.
    register_agent_internal(&state, &op, req, None).await
}

/// Shared body of `POST /agents` (operator-scoped) and
/// `POST /workspaces/{ws_id}/projects/{p_id}/onboard-agent` (project-scoped).
///
/// `project_id` is `None` for the legacy /agents path and `Some(p_id)` for
/// the project onboard path. When `Some`, the helper asserts the project's
/// tenant_id equals `op.tenant_id` (defense in depth) and writes the
/// `agents.project_id` column after registration.
///
/// The quota gate (`max_agents`) and the JWT blocklist guard
/// (performed implicitly by the surrounding middleware before
/// this helper runs) apply uniformly to both call sites.
pub(crate) async fn register_agent_internal(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    req: RegisterAgentRequest,
    project_id: Option<uuid::Uuid>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // read_only keys cannot mutate. Gate inside the helper so both
    // call sites (legacy `/agents` and project `onboard-agent`) are covered
    // regardless of which Action middleware ran in front of them.
    reject_read_only_for_mutation(op)?;
    // When called from the project onboard path, assert the project
    // lives in the caller's tenant. The route layer has already enforced
    // `Action::ProjectAgentOnboard` and validated the workspace/project
    // path captures, but a tenant-id mismatch here would corrupt the 1:1
    // agent/project invariant. Returning Forbidden mirrors the equivalent
    // cross-tenant guards in `routes/sdk.rs::verify_agent_in_tenant`.
    if let Some(p_id) = project_id {
        let row: Option<String> = sqlx::query_scalar(
            "SELECT tenant_id FROM projects WHERE project_id = $1::uuid AND deleted_at IS NULL",
        )
        .bind(p_id.to_string())
        .fetch_optional(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
        match row {
            Some(project_tenant) if project_tenant == op.tenant_id => {}
            Some(_) => {
                return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
                    "project tenant_id does not match operator tenant_id".into(),
                )));
            }
            None => {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "project not found: {p_id}"
                ))));
            }
        }
    }

    // Input validation — reject empty or oversized strings at the API boundary
    if req.name.contains('\x00') || req.owner_email.contains('\x00') || req.purpose.contains('\x00')
    {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "request fields must not contain null bytes".into(),
        )));
    }
    if req.name.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "name must not be empty".into(),
        )));
    }
    if req.name.len() > 255 {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "name must not exceed 255 characters".into(),
        )));
    }
    if req.owner_email.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "owner_email must not be empty".into(),
        )));
    }
    // Email validation: exactly one '@', non-empty local part, domain has '.' and doesn't start with it
    {
        let parts: Vec<&str> = req.owner_email.splitn(3, '@').collect();
        let valid = parts.len() == 2
            && !parts[0].is_empty()
            && parts[1].contains('.')
            && !parts[1].starts_with('.');
        if !valid {
            return Err(ApiError(agentum_core::AgentumError::Config(
                "owner_email must be a valid email address".into(),
            )));
        }
    }
    if req.purpose.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "purpose must not be empty".into(),
        )));
    }

    // Persist the requested policy profile before moving `req` into the registry.
    // `None` defaults to the observe-mode template so SDK probes return Allow
    // out of the box; `Some("empty")` opts out entirely.
    let policy_profile = req.policy_profile.clone();

    // Capture the opt-in scoped-key flag + TTL before `req` moves into
    // the registry. Both default to "off" so existing operator/CI flows
    // (which omit them) hit no behavioural change.
    let want_scoped_key = req.mint_scoped_key.unwrap_or(false);
    let scoped_key_expires_at_raw = req.scoped_key_expires_at.clone();

    // Validate the optional TTL up front so a malformed RFC 3339 fails
    // fast (422) without orphaning an agent or burning a quota slot. Reuses
    // the same validator as `POST /admin/api-keys`.
    let scoped_key_expires_at = if want_scoped_key {
        crate::routes::admin_keys::parse_optional_expires_at(scoped_key_expires_at_raw.as_deref())?
    } else {
        None
    };

    // ── Tier quota gate ─────────────────────────────────────────────────────
    // Resolve effective limits (tier defaults + per-tenant overrides) and
    // check `max_agents`. In Advisory mode (pre-release default), a breach
    // emits a TenantQuotaExceeded audit row and the registration proceeds —
    // early adopters never hit a hostile 403. In Strict mode (post-billing),
    // the gate returns 429 and registration is blocked. Both modes audit.
    let limits = crate::routes::tenant_settings::effective_limits(state, &op.tenant_id).await?;
    let current_agents = crate::routes::quota::count_agents(state, &op.tenant_id).await?;
    // Pull the tier label for the audit/warning context. Best-effort —
    // failure here means we tag the warning as "unknown" but don't block.
    let tier_label = crate::routes::quota::fetch_tenant_tier(state, &op.tenant_id)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = crate::routes::quota::enforce_numeric_quota(
        state,
        &op.tenant_id,
        &op.actor(),
        Some(&op.email),
        "max_agents",
        current_agents,
        limits.max_agents,
        &tier_label,
    )
    .await?;

    // Quota-first ordering for the scoped-key opt-in path. Mirror the
    // `max_api_keys` gate from `admin_keys.rs::create_api_key` so an
    // over-quota tenant gets a clean 422 BEFORE an agent row is committed.
    // This avoids the "orphan agent + no key" failure mode where the agent
    // exists but the SDK never receives a credential.
    if want_scoped_key {
        let current_keys = crate::routes::quota::count_api_keys(state, &op.tenant_id).await?;
        let _ = crate::routes::quota::enforce_numeric_quota(
            state,
            &op.tenant_id,
            &op.actor(),
            Some(&op.email),
            "max_api_keys",
            current_keys,
            limits.max_api_keys,
            &tier_label,
        )
        .await?;
    }

    let (agent, _enc_key) = state.registry.register(req, &op.tenant_id).await?;

    // Link the agent to its project when this is the
    // `/onboard-agent` call path. `agents.project_id` is a nullable UUID
    // FK from `migrations/113_agents_attach_project.sql`. The CAS UPDATE
    // on `projects.agent_id` runs in the surrounding onboard handler;
    // here we only stamp the agent side of the 1:1 link. Cache
    // invalidation below picks up the new column value.
    if let Some(p_id) = project_id {
        // agents.project_id is UUID (mig 113), agents.agent_id is TEXT.
        // sqlx AnyPool binds .to_string() values as TEXT; explicit ::uuid
        // cast on $1 keeps Postgres from rejecting with "operator does
        // not exist: uuid = text" (42883).
        sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
            .bind(p_id.to_string())
            .bind(agent.agent_id.to_string())
            .execute(&state.pool)
            .await
            .map_err(agentum_core::AgentumError::Database)?;
    }

    // SEC-7 Phase-2: if the operator's tenant is under an active freeze, the
    // freshly-created agent must be born SUSPENDED (not active) and recorded in
    // the freeze's `frozen_agent_ids` so `unfreeze` reactivates it too. A new
    // agent = a new PDP that pulls a fresh bundle, so `agents.status` at birth
    // is the only escape hatch. Tenant-scope keys on the operator's tenant, not
    // a body value.
    crate::routes::tenant_freeze::born_frozen_guard(
        state,
        &op.tenant_id,
        &agent.agent_id.to_string(),
    )
    .await?;

    // Auto-apply the default observe policy when requested.
    // This must run after the agent row exists (so the Cedar file's principal
    // refers to a real agent) but before we return — so SDK probes like
    // `/policies/simulate` return Allow on the very first call.
    //
    // The legacy `/agents` register path is SDK-plane only (the
    // wizard never reaches here for endpoint projects; endpoint projects flow
    // through the atomic `create_project` path which threads `req.kind`).
    // Hard-code `ProjectKind::Agent` so this site always installs the SDK
    // template even if a future operator passes an endpoint-style profile
    // string by accident.
    if let Err(err) = apply_default_policy_profile(
        state,
        &op.tenant_id,
        &agent.agent_id.to_string(),
        ProjectKind::Agent,
        policy_profile.as_deref(),
    )
    .await
    {
        // Never fail registration because of a starter-policy write. Emit a
        // warning-level audit event so operators can see the gap and hand-apply
        // a policy via `PUT /policies/{agent_id}`.
        tracing::warn!(
            agent_id = %agent.agent_id,
            error = %err,
            "failed to auto-apply default policy profile; agent registered without starter policy"
        );
    }

    // Issue a session JWT for the newly registered agent.
    //
    // Order of operations (prevent orphaned JWTs):
    //   1. Issue JWT — pure in-memory, cannot fail after step 2.
    //   2. Write session record — if this fails, revoke the JWT immediately so
    //      it can never be used and will not persist as an unrevocable ghost token.
    let passport = state
        .registry
        .get_passport_for_agent(&agent.agent_id)
        .await?;
    let session_uuid = uuid::Uuid::new_v4();
    let session_id = session_uuid.to_string();
    let (jwt, jwt_jti, _claims) = passport.issue_session_jwt(&agent, &session_id, vec![], None)?;

    // Resolve project scope so the bootstrap session row carries
    // `workspace_id`/`project_id`. Fresh registrations typically have no
    // project assignment yet (operator-driven onboarding is a separate
    // call), so the common-case is `None` → NULL columns.
    let scope = state
        .agent_resolver
        .resolve(&agent.agent_id.to_string())
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    let (reg_ws_id, reg_prj_id): (Option<String>, Option<String>) = scope
        .as_ref()
        .map(|s| {
            (
                Some(s.workspace_id.to_string()),
                Some(s.project_id.to_string()),
            )
        })
        .unwrap_or((None, None));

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
            reg_ws_id.as_deref(),
            reg_prj_id.as_deref(),
        )
        .await
    {
        // Session DB write failed — revoke the JWT we just issued so it cannot
        // be used without a corresponding session record. Revocation failure is
        // logged but does not mask the original error; the registration fails.
        let _ = state
            .blocklist
            .revoke(&jwt_jti, "session_start_failed")
            .await;
        return Err(ApiError(e));
    }

    metrics::counter!("agentum_agent_registrations_total").increment(1);
    // Atomically invalidate this tenant's cached agent-list responses by
    // bumping the tenant generation embedded in `list_agents` cache keys.
    // Unlike `invalidate_prefix` (scheduled/best-effort under moka), this is
    // synchronous and race-free: the very next `list_agents` call builds its
    // key from the bumped generation and therefore cannot hit any entry
    // populated before the bump. Fixes: 409-on-re-register race observed when
    // a client restarts immediately after a successful registerAgent() and
    // its first listAgents() sees a pre-registration cached response.
    state.route_cache.bump_tenant(&op.tenant_id);
    // OPEN-13: cross-replica RouteCache bust so peers' L2 entries don't serve
    // stale route responses for up to L2_TTL_SECS after a register.
    crate::routes::policies::emit_route_cache_bust(&state.pool, &op.tenant_id).await;
    // The outer `state.policy_cache` keys on
    // (agent_id, action, resource, context_hash) and does not cover the
    // `AgentCedarContext` fields (capabilities / declared_tools / status /
    // mcp_servers / tool_to_server) that the simulate path now feeds into
    // Cedar. Blunt invalidate on every agent mutation keeps simulate from
    // serving stale decisions for up to the 1s TTL; per-key scoping is
    // deferred.
    state.policy_cache.invalidate_all();

    // Emit audit event for agent registration — critical for compliance attestation
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::AgentRegistered,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: agent.agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "register_agent".to_string(),
            resource: format!("agent://{}", agent.agent_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "name": agent.name,
                "owner_email": agent.owner_email,
                "framework": agent.framework,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(agent.agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    // Populate ScyllaDB agent_cache so the gateway hot-path can verify this agent
    // immediately without a PostgreSQL round-trip (fire-and-forget).
    {
        let scylla = state.scylla.clone();
        let ac_id = agent.agent_id.to_string();
        let ac_status = agent.status.to_string();
        let ac_key = agent.public_key_pem.clone();
        let ac_trust = agent.trust_level.to_string();
        // OPEN-02: stamp the owning tenant on the Scylla agent_cache row.
        let ac_tenant = agent.tenant_id.clone();
        if let Some(scylla) = scylla {
            tokio::spawn(async move {
                let store = ScyllaAgentCacheStore::new(&scylla);
                if let Err(e) = store
                    .upsert(&ac_id, &ac_status, &ac_key, &ac_trust, &ac_tenant)
                    .await
                {
                    tracing::warn!(error = %e, "ScyllaDB agent_cache upsert failed (non-fatal)");
                    crate::metrics::inc_counter("agentum_background_task_errors_total");
                }
            });
        }
    }

    // Warm the Cedar decision cache for this agent's declared tools so the first
    // proxied request hits a cache entry rather than a cold Cedar evaluation.
    // Fire-and-forget: registration response is not blocked on pre-warm completion.
    {
        let policy = state.policy.clone();
        let tenant_id = op.tenant_id.clone();
        let agent_id_str = agent.agent_id.to_string();
        let tools = agent.declared_tools.clone();
        tokio::spawn(async move {
            policy.pre_warm(&tenant_id, &agent_id_str, &tools).await;
        });
    }

    let mut response = serde_json::json!({
        "agent_id": agent.agent_id,
        "name": agent.name,
        "status": agent.status.to_string(),
        "public_key_pem": agent.public_key_pem,
        "session_jwt": jwt,
    });

    // Opt-in agent-scoped API key. Minted at this point because:
    //   * agent row is committed (foreign key for agent_scope is valid),
    //   * starter policy (if any) is in place so the key authorizes
    //     against a real Cedar policy on its very first request.
    // Role is **hard-clamped to Operator** regardless of caller role —
    // SDK runtime never needs Admin / Owner / SuperAdmin powers and a
    // leaked Owner-minted scoped key would otherwise carry tenant-owner
    // privileges.
    //
    // Failure here returns 500 to the caller; the agent row remains, so
    // the operator can recover by calling `POST /admin/api-keys` with
    // `agent_scope = <agent_id>` to mint without re-registering.
    if want_scoped_key {
        let label = Some(format!("sdk:{}", agent.name));
        let minted = crate::routes::admin_keys::mint_api_key_row(
            state,
            op,
            &op.tenant_id,
            OperatorRole::Operator,
            &op.email,
            Some(agent.agent_id.to_string()),
            scoped_key_expires_at,
            None,
            None,
            label,
        )
        .await?;
        response["api_key"] = serde_json::json!({
            "id": minted.key_id,
            "plaintext_key": minted.plaintext,
            "scope": "agent",
            "agent_id": agent.agent_id,
            "role": "Operator",
            "expires_at": minted.expires_at,
            "warning": "save now — plaintext is not retrievable later",
        });
    }

    Ok((StatusCode::CREATED, Json(response)))
}

#[utoipa::path(
    get,
    path = "/agents/{agent_id}",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent found"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn get_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    // B3-P5: per-agent read action gate (OperatorRole bridge). Legacy Viewer+
    // pass; grant-bearing scoped operators are resolved to the agent's
    // project. The registry-lookup + tenant guard below keeps the 404 mask.
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    // Workspace gate for scoped operators. The `agents` row
    // has a `project_id` column (mig 113); a scoped operator may only see
    // an agent whose project is in their allowlist. Owner / SuperAdmin /
    // TenantAdmin / TenantAuditor short-circuit to `None` and skip the
    // filter entirely. We re-fetch `agents.project_id` from Postgres
    // because `Agent` doesn't carry it as a typed field; the cached
    // registry row would have the value but the type system doesn't
    // expose it.
    if !op.role.is_super_admin() {
        let agents_filter = crate::middleware::scope_access::allowed_project_ids_for_agents(
            &state.pool,
            &op.email,
            &op.tenant_id,
            &op.role,
            op.platform_role,
        )
        .await
        .map_err(ApiError)?;
        if let Some(allowed) = agents_filter {
            // Look up this agent's project_id; agents without a project
            // are visible only to unrestricted callers per
            // the workspace-RBAC contract — 404 the rest.
            // COALESCE to '' so sqlx::Any can decode the column
            // even when project_id IS NULL (all-NULL columns can't be type-
            // inferred as TEXT by sqlx::Any → ColumnDecode error). Empty
            // string is already treated as "no project" below.
            let row = sqlx::query_scalar::<_, Option<String>>(
                "SELECT COALESCE(project_id::text, '') FROM agents WHERE agent_id = $1",
            )
            .bind(agent_id.to_string())
            .fetch_optional(&state.pool)
            .await
            .map_err(agentum_core::AgentumError::Database)?
            .flatten();
            let visible = match row {
                Some(pid) if !pid.is_empty() => allowed.contains(&pid),
                _ => false,
            };
            if !visible {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "agent not found: {agent_id}"
                ))));
            }
        }
    }

    // Pull the per-agent MCP-server inventory (migration 088).
    // Each row carries the server name, transport, upstream host, and a
    // JSON array of fully-qualified tool names. Best-effort: a query
    // failure here logs a warning and returns an empty list rather than
    // failing the whole agent fetch — the row is purely additive metadata
    // and existing clients must keep working when the table is missing
    // (e.g. fresh DB before migration 088 has been applied).
    #[derive(sqlx::FromRow)]
    struct McpRow {
        server_name: String,
        transport: String,
        upstream: String,
        tools: String,
    }
    let mcp_rows: Vec<McpRow> = sqlx::query_as::<_, McpRow>(
        "SELECT server_name, transport, upstream, tools \
         FROM agent_mcp_servers WHERE agent_id = $1 \
         ORDER BY server_name ASC",
    )
    .bind(agent_id.to_string())
    .fetch_all(&state.pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, agent_id = %agent_id, "agent_mcp_servers query failed; returning empty list");
        Vec::new()
    });

    let mcp_servers: Vec<serde_json::Value> = mcp_rows
        .into_iter()
        .map(|r| {
            // `tools` is stored as a JSON-encoded array of strings. Parse it
            // back so the UI receives a proper array rather than an opaque
            // string. Malformed rows degrade gracefully to an empty list.
            let tools: serde_json::Value =
                serde_json::from_str(&r.tools).unwrap_or(serde_json::json!([]));
            serde_json::json!({
                "server_name": r.server_name,
                "transport": r.transport,
                "upstream": r.upstream,
                "tools": tools,
            })
        })
        .collect();

    // NAV-5: resolve the agent's project + workspace so the flat `/agents/:id`
    // deep-link resolver can redirect to the real project agent tab. Additive;
    // agent→project→workspace via the FK chain (mig 113 / 108). `None` for an
    // unbound agent (no project) — the resolver then shows a not-found state.
    //
    // AnyPool-safe: a NULL `uuid` column surfaces to sqlx-Any as SQL type
    // `NULL`, which does NOT decode into `Option<String>` ("mismatched
    // types ... not compatible with SQL type NULL" → 500 on every unbound
    // agent). COALESCE to the empty-string sentinel and map it back to
    // `None` in Rust — the same convention `list_agents` uses.
    #[derive(sqlx::FromRow)]
    struct AgentScopeRow {
        project_id: String,
        workspace_id: String,
    }
    let scope: Option<AgentScopeRow> = sqlx::query_as::<_, AgentScopeRow>(
        "SELECT COALESCE(a.project_id::text, '') AS project_id, \
                COALESCE(p.workspace_id::text, '') AS workspace_id \
         FROM agents a LEFT JOIN projects p ON a.project_id = p.project_id \
         WHERE a.agent_id = $1",
    )
    .bind(agent_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;
    let scope_field = |s: &String| -> Option<String> {
        if s.is_empty() {
            None
        } else {
            Some(s.clone())
        }
    };

    let current_posture = agent.governance_posture.map(|p| p.to_string());
    let pending_posture = match pending_posture_change(
        &state.workspaces_pg_pool,
        &agent.tenant_id,
        agent_id,
        current_posture.as_deref(),
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, agent_id = %agent_id,
                "pending posture-change lookup failed; reporting none");
            None
        }
    };

    Ok(Json(serde_json::json!({
        "agent_id": agent.agent_id,
        "name": agent.name,
        "owner_email": agent.owner_email,
        "status": agent.status.to_string(),
        "trust_level": agent.trust_level.to_string(),
        "framework": agent.framework,
        "purpose": agent.purpose,
        "declared_tools": agent.declared_tools,
        "data_classes": agent.data_classes,
        "public_key_pem": agent.public_key_pem,
        "version": agent.version,
        "created_at": agent.created_at,
        "updated_at": agent.updated_at,
        "last_active": agent.last_active,
        // Capabilities-v2 + per-agent MCP inventory (additive).
        "capabilities": agent.capabilities,
        "mcp_servers": mcp_servers,
        // Per-agent governance posture override: "observe" / "enforce" /
        // null (= inherit the global gateway_mode). Drives the console
        // observe→enforce toggle.
        "governance_posture": current_posture,
        // Task H2: the open revision (proposed / approved, not yet applied)
        // that would change the posture, so the console can lock the toggle
        // and link the review. `null` when none (or on a lookup error, which
        // is logged — the write path's own gates are unaffected).
        "pending_posture_change": pending_posture,
        // NAV-5: owning scope for the flat-route deep-link resolver.
        "project_id": scope.as_ref().and_then(|s| scope_field(&s.project_id)),
        "workspace_id": scope.as_ref().and_then(|s| scope_field(&s.workspace_id)),
    })))
}

#[utoipa::path(
    get,
    path = "/agents",
    tag = "agents",
    params(
        ("status" = Option<String>, Query, description = "Filter by agent status"),
    ),
    responses(
        (status = 200, description = "List of agents"),
    ),
)]
/// Bind-free visibility predicates of `GET /agents` (list + count share them).
/// R98 — the endpoint engine's own identity (`identity_kind = 'engine'`,
/// migration 233) is never listed or counted.
fn agent_listing_visibility_conditions(include_archived: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(2);
    if !include_archived {
        out.push("(a.project_id IS NULL OR p.deleted_at IS NULL)".to_string());
    }
    out.push(crate::engine_identity::NOT_ENGINE_SQL.to_string());
    out
}

#[cfg(test)]
mod r98_listing_tests {
    use super::agent_listing_visibility_conditions;
    use crate::engine_identity::NOT_ENGINE_SQL;

    #[test]
    fn list_agents_always_excludes_engine_identities() {
        for archived in [false, true] {
            let c = agent_listing_visibility_conditions(archived);
            assert!(c.iter().any(|s| s == NOT_ENGINE_SQL), "archived={archived}");
        }
        assert_eq!(agent_listing_visibility_conditions(true).len(), 1);
        assert_eq!(agent_listing_visibility_conditions(false).len(), 2);
    }
}

/// Agent-list scoping + cache-key isolation (GET /agents, and the
/// workspace / project agent lists that wrap it).
#[cfg(test)]
mod list_scope_tests {
    use super::{
        agent_list_cache_key, agent_list_project_visible, agent_list_where,
        normalize_agent_allowlist, AgentListFilter,
    };
    use std::collections::HashSet;

    const TENANT: &str = "11111111-1111-1111-1111-111111111111";

    fn base_filter<'a>() -> AgentListFilter<'a> {
        AgentListFilter {
            tenant_id: Some(TENANT),
            scoped_projects_csv: None,
            status: None,
            search: None,
            workspace_id: None,
            project_id: None,
            include_archived: false,
        }
    }

    fn uuid(n: u8) -> uuid::Uuid {
        uuid::Uuid::from_bytes([n; 16])
    }

    /// The bug: an admin's tenant-wide body was cached under a key that a
    /// project-restricted operator's request also produced, so the
    /// restricted operator could be served the full list (and vice versa).
    #[test]
    fn cache_key_differs_between_unrestricted_and_project_restricted_callers() {
        let admin = base_filter();
        let restricted = AgentListFilter {
            scoped_projects_csv: Some("00000000-0000-0000-0000-00000000000a"),
            ..base_filter()
        };
        let other_restricted = AgentListFilter {
            scoped_projects_csv: Some("00000000-0000-0000-0000-00000000000b"),
            ..base_filter()
        };
        let k_admin = agent_list_cache_key(TENANT, 7, &admin, 100, 0);
        let k_restricted = agent_list_cache_key(TENANT, 7, &restricted, 100, 0);
        let k_other = agent_list_cache_key(TENANT, 7, &other_restricted, 100, 0);
        assert_ne!(k_admin, k_restricted);
        assert_ne!(k_restricted, k_other);
        assert_ne!(k_admin, k_other);
        // Same visibility + same query ⇒ same slot (the cache still works).
        assert_eq!(
            k_restricted,
            agent_list_cache_key(TENANT, 7, &restricted, 100, 0)
        );
    }

    #[test]
    fn cache_key_separates_super_tenant_and_url_scope() {
        let tenant = base_filter();
        let super_view = AgentListFilter {
            tenant_id: None,
            ..base_filter()
        };
        let ws = AgentListFilter {
            workspace_id: Some(uuid(1)),
            ..base_filter()
        };
        let pj = AgentListFilter {
            workspace_id: Some(uuid(1)),
            project_id: Some(uuid(2)),
            ..base_filter()
        };
        let keys: HashSet<String> = [&tenant, &super_view, &ws, &pj]
            .iter()
            .map(|f| agent_list_cache_key(TENANT, 1, f, 100, 0))
            .collect();
        assert_eq!(keys.len(), 4, "every distinct query needs its own slot");
    }

    #[test]
    fn allowlist_normalisation_is_order_independent_and_drops_junk() {
        let a: HashSet<String> = [uuid(2).to_string(), uuid(1).to_string()].into();
        let b: HashSet<String> = [
            uuid(1).to_string().to_uppercase(),
            uuid(2).to_string(),
            "not-a-uuid".to_string(),
        ]
        .into();
        assert_eq!(normalize_agent_allowlist(&a), normalize_agent_allowlist(&b));
        let only_junk: HashSet<String> = ["junk".to_string()].into();
        // Empty after normalisation ⇒ the handler returns an empty page
        // (fail-closed), never an unfiltered tenant-wide query.
        assert!(normalize_agent_allowlist(&only_junk).is_empty());
    }

    /// The bug: `workspace_id` / `project_id` were accepted but never reached
    /// the SQL, so the workspace/project lists returned tenant-wide rows.
    #[test]
    fn where_clause_applies_workspace_and_project_filters() {
        let f = AgentListFilter {
            workspace_id: Some(uuid(1)),
            project_id: Some(uuid(2)),
            ..base_filter()
        };
        let (sql, binds) = agent_list_where(&f);
        assert!(sql.contains("a.tenant_id = $1"), "{sql}");
        assert!(sql.contains("p.workspace_id::text = $2"), "{sql}");
        assert!(sql.contains("a.project_id::text = $3"), "{sql}");
        assert_eq!(
            binds,
            vec![TENANT.to_string(), uuid(1).to_string(), uuid(2).to_string()]
        );
    }

    #[test]
    fn where_clause_placeholders_match_binds_for_every_filter() {
        let csv = format!("{},{}", uuid(3), uuid(4));
        let f = AgentListFilter {
            scoped_projects_csv: Some(&csv),
            status: Some("active"),
            search: Some("%bot%"),
            workspace_id: Some(uuid(1)),
            project_id: Some(uuid(2)),
            ..base_filter()
        };
        let (sql, binds) = agent_list_where(&f);
        assert_eq!(binds.len(), 6);
        for i in 1..=binds.len() {
            assert!(sql.contains(&format!("${i}")), "missing ${i} in {sql}");
        }
        assert!(!sql.contains(&format!("${}", binds.len() + 1)), "{sql}");
        // SuperAdmin view: no tenant predicate, numbering starts at $1.
        let super_view = AgentListFilter {
            tenant_id: None,
            status: Some("active"),
            ..base_filter()
        };
        let (sql, binds) = agent_list_where(&super_view);
        assert!(!sql.contains("a.tenant_id"), "{sql}");
        assert!(sql.contains("a.status = $1"), "{sql}");
        assert_eq!(binds, vec!["active".to_string()]);
    }

    #[test]
    fn project_list_requires_the_project_in_the_callers_allowlist() {
        let p = uuid(9);
        // Unrestricted (tenant admin / owner / platform / auditor).
        assert!(agent_list_project_visible(None, p));
        // Restricted caller holding a grant on that project.
        let allowed = vec![uuid(1).to_string(), p.to_string()];
        assert!(agent_list_project_visible(Some(allowed.as_slice()), p));
        // Restricted caller without it, or with no grants at all → 403.
        assert!(!agent_list_project_visible(
            Some(&[uuid(1).to_string()][..]),
            p
        ));
        assert!(!agent_list_project_visible(Some(&[][..]), p));
    }
}

pub async fn list_agents(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListAgentsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    list_agents_in_scope(&state, &op, q, AgentListUrlScope::Flat).await
}

/// Which URL the agent list was reached through. The flat `GET /agents`
/// honours `?workspace_id=` / `?project_id=` as plain filters; the
/// workspace/project routes additionally verify that the URL scope exists in
/// the caller's tenant (404 otherwise) and, for a project, that the caller
/// may read it (403 otherwise).
#[derive(Clone, Copy, Debug)]
enum AgentListUrlScope {
    Flat,
    Workspace(uuid::Uuid),
    Project {
        workspace_id: uuid::Uuid,
        project_id: uuid::Uuid,
    },
}

/// Every input that changes the SQL (and so the body) of the agent list.
/// The cache key is derived from this same struct, so a filter added here
/// cannot be forgotten in the key.
#[derive(Debug)]
struct AgentListFilter<'a> {
    /// The caller's tenant, or `None` for the SuperAdmin cross-tenant view.
    tenant_id: Option<&'a str>,
    /// Sorted, de-duplicated, comma-joined project UUIDs the caller may see;
    /// `None` = unrestricted within `tenant_id`.
    scoped_projects_csv: Option<&'a str>,
    status: Option<&'a str>,
    search: Option<&'a str>,
    workspace_id: Option<uuid::Uuid>,
    project_id: Option<uuid::Uuid>,
    include_archived: bool,
}

/// WHERE clause shared by the list + count queries, plus its positional text
/// binds in placeholder order (`$1..=$n`). LIMIT/OFFSET take `$n+1`/`$n+2`.
fn agent_list_where(f: &AgentListFilter<'_>) -> (String, Vec<String>) {
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    if let Some(t) = f.tenant_id {
        binds.push(t.to_string());
        conditions.push(format!("a.tenant_id = ${}", binds.len()));
    }
    if let Some(csv) = f.scoped_projects_csv {
        binds.push(csv.to_string());
        conditions.push(format!(
            "a.project_id::text = ANY(string_to_array(${}, ','))",
            binds.len()
        ));
    }
    if let Some(s) = f.status {
        binds.push(s.to_string());
        conditions.push(format!("a.status = ${}", binds.len()));
    }
    if let Some(s) = f.search {
        binds.push(s.to_string());
        conditions.push(format!("LOWER(a.name) LIKE ${}", binds.len()));
    }
    if let Some(ws) = f.workspace_id {
        // `p` is the LEFT JOIN on the agent's project; agents with no
        // project are in no workspace and drop out, as they should.
        binds.push(ws.to_string());
        conditions.push(format!("p.workspace_id::text = ${}", binds.len()));
    }
    if let Some(pj) = f.project_id {
        binds.push(pj.to_string());
        conditions.push(format!("a.project_id::text = ${}", binds.len()));
    }
    conditions.extend(agent_listing_visibility_conditions(f.include_archived));
    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };
    (where_clause, binds)
}

/// Route-cache key for the agent list. Built from the exact SQL inputs plus
/// pagination, so two callers share a slot only when their queries are
/// identical. The caller's visibility enters through `tenant_id` (SuperAdmin
/// vs tenant) and a digest of `scoped_projects_csv`: a project-restricted
/// operator can never be served an admin's tenant-wide body, or the reverse.
fn agent_list_cache_key(
    op_tenant_id: &str,
    tenant_gen: u64,
    f: &AgentListFilter<'_>,
    limit: i64,
    offset: i64,
) -> String {
    use sha2::{Digest, Sha256};
    let visibility = match (f.tenant_id, f.scoped_projects_csv) {
        (None, _) => "super".to_string(),
        (Some(_), None) => "tenant".to_string(),
        (Some(_), Some(csv)) => format!("projects:{}", hex::encode(Sha256::digest(csv.as_bytes()))),
    };
    format!(
        "agents:tid={}:g={}:vis={}:s={:?}:q={:?}:ws={:?}:pj={:?}:l={}:o={}:arch={}",
        op_tenant_id,
        tenant_gen,
        visibility,
        f.status,
        f.search,
        f.workspace_id,
        f.project_id,
        limit,
        offset,
        f.include_archived,
    )
}

/// Normalise the per-caller project allowlist into sorted, de-duplicated
/// canonical UUID strings (so equal permissions give equal cache keys).
/// Entries that are not UUIDs are dropped; the caller treats an empty result
/// as deny-all.
fn normalize_agent_allowlist(allowed: &std::collections::HashSet<String>) -> Vec<String> {
    let mut ids: Vec<String> = allowed
        .iter()
        .filter_map(|s| uuid::Uuid::parse_str(s).ok().map(|u| u.to_string()))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Whether a caller with the given (normalised) allowlist may read the
/// project's agents. `None` = unrestricted within the tenant.
fn agent_list_project_visible(allowed: Option<&[String]>, project_id: uuid::Uuid) -> bool {
    match allowed {
        None => true,
        Some(ids) => ids.iter().any(|id| *id == project_id.to_string()),
    }
}

/// 404 unless `workspace_id` exists in the caller's tenant.
async fn ensure_workspace_in_tenant(
    state: &AppState,
    op: &OperatorIdentity,
    workspace_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workspaces WHERE workspace_id::text = $1 AND tenant_id = $2",
    )
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .fetch_one(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;
    if n == 0 {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }
    Ok(())
}

/// 404 unless `project_id` exists in the caller's tenant under `workspace_id`
/// (a mismatch is masked as 404, like `verify_agent_scope`).
async fn ensure_project_in_workspace(
    state: &AppState,
    op: &OperatorIdentity,
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let ws: Option<Option<String>> = sqlx::query_scalar(
        "SELECT workspace_id::text FROM projects WHERE project_id::text = $1 AND tenant_id = $2",
    )
    .bind(project_id.to_string())
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;
    if ws.flatten().as_deref() != Some(workspace_id.to_string().as_str()) {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "project not found: {project_id}"
        ))));
    }
    Ok(())
}

async fn list_agents_in_scope(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    mut q: ListAgentsQuery,
    url_scope: AgentListUrlScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(op, OperatorRole::Viewer)?;
    reject_scoped_key(op)?;

    // The workspace/project routes take their scope from the URL (it
    // overrides any query param) and must name a scope in this tenant.
    let required_project = match url_scope {
        AgentListUrlScope::Flat => None,
        AgentListUrlScope::Workspace(workspace_id) => {
            ensure_workspace_in_tenant(state, op, workspace_id).await?;
            q.workspace_id = Some(workspace_id);
            None
        }
        AgentListUrlScope::Project {
            workspace_id,
            project_id,
        } => {
            ensure_project_in_workspace(state, op, workspace_id, project_id).await?;
            q.workspace_id = Some(workspace_id);
            q.project_id = Some(project_id);
            Some(project_id)
        }
    };

    // Validate status filter before passing to DB — unknown values silently return empty results
    if let Some(ref s) = q.status {
        s.parse::<AgentStatus>().map_err(|_| {
            agentum_core::AgentumError::Config(
                "status must be one of: provisioning, active, suspended, quarantined, decommissioned".into()
            )
        })?;
    }
    let limit = q.limit.unwrap_or(100).min(500) as i64;
    let offset = q.offset.unwrap_or(0).min(10_000_000) as i64;
    let status_filter = q.status.as_deref();
    // Push LIMIT/OFFSET and name search to SQL — avoid loading all rows into memory.
    let search_pattern = q
        .search
        .as_deref()
        .map(|s| format!("%{}%", s.to_lowercase()));
    let search_filter = search_pattern.as_deref();

    // `?include_archived=true` is honored only when the caller has a
    // `WorkspaceOwner` / `ProjectAdmin` grant somewhere in this tenant.
    // SuperAdmin is cross-tenant by definition and always sees the full
    // universe (its existing semantics). For every other role the param is
    // silently downgraded to `false` rather than returning a 403: a
    // TenantAdmin without workspace/project membership cannot see archived
    // agents.
    let requested_archived = q.include_archived.unwrap_or(false);
    let include_archived = if requested_archived {
        op.role.is_super_admin()
            || operator_has_workspace_or_project_admin_grant(&state.pool, &op.email, &op.tenant_id)
                .await?
    } else {
        false
    };

    // Resolve the operator's project-plane allowlist BEFORE the cache lookup:
    // it decides what this caller may see, so it is part of the cache key.
    // Owner / SuperAdmin / TenantAdmin / TenantAuditor return `None` → no
    // extra filter, preserves the existing tenant-wide path verbatim.
    let is_super = op.role.is_super_admin();
    let scoped_projects: Option<Vec<String>> = if is_super {
        // SuperAdmin sees cross-tenant; that is not constrained here.
        None
    } else {
        crate::middleware::scope_access::allowed_project_ids_for_agents(
            &state.pool,
            &op.email,
            &op.tenant_id,
            &op.role,
            op.platform_role,
        )
        .await
        .map_err(ApiError)?
        .as_ref()
        .map(normalize_agent_allowlist)
    };

    // Project route: the caller must be able to read that project.
    if let Some(project_id) = required_project {
        if !agent_list_project_visible(scoped_projects.as_deref(), project_id) {
            return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
                format!("ProjectRead on project {project_id}"),
            )));
        }
    }

    // Scoped operator with no readable project (zero grants, or only
    // unparseable scope ids): fail closed with an empty page.
    if scoped_projects.as_ref().is_some_and(|ids| ids.is_empty()) {
        return Ok(Json(serde_json::json!({
            "agents": [],
            "total": 0,
            "offset": offset,
            "limit": limit,
        })));
    }
    let scoped_projects_csv: Option<String> = scoped_projects.as_ref().map(|ids| ids.join(","));

    // SuperAdmin sees ALL tenants' agents (mirrors `GET /api/v1/tenants`);
    // every other role is scoped to their own tenant_id.
    let filter = AgentListFilter {
        tenant_id: if is_super {
            None
        } else {
            Some(op.tenant_id.as_str())
        },
        scoped_projects_csv: scoped_projects_csv.as_deref(),
        status: status_filter,
        search: search_filter,
        workspace_id: q.workspace_id,
        project_id: q.project_id,
        include_archived,
    };

    // Route cache. The tenant generation (`g=`) lets any write path calling
    // `route_cache.bump_tenant(&tenant_id)` invalidate every prior cached
    // entry for this tenant in O(1); TTL on the moka layer ages stranded
    // entries out. The key covers every SQL input including the caller's
    // visibility (see `agent_list_cache_key`).
    let tenant_gen = state.route_cache.tenant_generation(&op.tenant_id);
    let cache_key = agent_list_cache_key(&op.tenant_id, tenant_gen, &filter, limit, offset);
    if let Some(cached) = state.route_cache.get(&cache_key).await {
        return Ok(Json((*cached).clone()));
    }

    let (where_clause, binds) = agent_list_where(&filter);

    // Canonical JOIN: surface the owning project's `deleted_at` (archive
    // filter) and `workspace_id` (workspace filter). LEFT JOIN by PK.
    let count_sql = format!(
        "SELECT COUNT(*) FROM agents a \
         LEFT JOIN projects p ON p.project_id = a.project_id {}",
        where_clause,
    );
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &binds {
        count_q = count_q.bind(b);
    }
    let total: usize = count_q
        .fetch_one(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)? as usize;

    // JOIN tenants so the response carries the owning tenant's display name.
    // SuperAdmin's cross-tenant view depends on this so the UI can label rows
    // with their tenant; tenant-scoped roles also benefit (system tenant
    // resolution, future filtering UIs).
    // The LEFT JOIN to `projects p` mirrors the count query
    // so the filter and the row set stay consistent.
    let list_sql = format!(
        "SELECT COALESCE(a.agent_id,'') AS agent_id, a.name, a.status, a.trust_level, a.owner_email, \
         a.purpose, a.framework, a.declared_tools, a.data_classes, a.version, \
         a.created_at, a.updated_at, COALESCE(a.last_active,'') AS last_active, \
         a.tenant_id, COALESCE(t.name, '') AS tenant_name \
         FROM agents a \
         LEFT JOIN tenants t ON t.tenant_id = a.tenant_id \
         LEFT JOIN projects p ON p.project_id = a.project_id {} \
         ORDER BY a.created_at DESC LIMIT ${} OFFSET ${}",
        where_clause,
        binds.len() + 1,
        binds.len() + 2,
    );

    #[derive(sqlx::FromRow)]
    struct AgentListRow {
        agent_id: String,
        name: String,
        status: String,
        trust_level: String,
        owner_email: String,
        purpose: String,
        framework: String,
        declared_tools: String,
        data_classes: String,
        version: i64,
        created_at: String,
        updated_at: String,
        last_active: String,
        tenant_id: String,
        tenant_name: String,
    }

    let mut list_q = sqlx::query_as::<_, AgentListRow>(&list_sql);
    for b in &binds {
        list_q = list_q.bind(b);
    }
    list_q = list_q.bind(limit).bind(offset);

    let rows = list_q
        .fetch_all(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?;

    let items: Vec<_> = rows
        .iter()
        .map(|r| {
            // declared_tools and data_classes are stored as JSON text.
            // Parse them back to arrays so the response matches the type expected by the frontend.
            let declared_tools: serde_json::Value =
                serde_json::from_str(&r.declared_tools).unwrap_or(serde_json::json!([]));
            let data_classes: serde_json::Value =
                serde_json::from_str(&r.data_classes).unwrap_or(serde_json::json!([]));
            let last_active = if r.last_active.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.last_active)
            };
            let tenant_name = if r.tenant_name.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.tenant_name)
            };
            serde_json::json!({
                "agent_id": r.agent_id,
                "name": r.name,
                "status": r.status,
                "trust_level": r.trust_level,
                "owner_email": r.owner_email,
                "purpose": r.purpose,
                "framework": r.framework,
                "declared_tools": declared_tools,
                "data_classes": data_classes,
                "version": r.version,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
                "last_active": last_active,
                "tenant_id": r.tenant_id,
                "tenant_name": tenant_name,
            })
        })
        .collect();

    let body = serde_json::json!({
        "agents": items,
        "total": total,
        "offset": offset,
        "limit": limit,
    });
    let body = std::sync::Arc::new(body);
    state.route_cache.insert(cache_key, body.clone()).await;
    Ok(Json((*body).clone()))
}

#[derive(Debug, Deserialize)]
pub struct UpdateStatusBody {
    pub status: String,
    pub reason: Option<String>,
}

#[utoipa::path(
    put,
    path = "/agents/{agent_id}/status",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent status updated"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn update_agent_status(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
    Json(body): Json<UpdateStatusBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent configure action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;
    if body
        .reason
        .as_deref()
        .map(|r| r.len() > 1000)
        .unwrap_or(false)
    {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "reason too long (max 1000)".into(),
        )));
    }
    let new_status: AgentStatus = body
        .status
        .parse()
        .map_err(|e: String| agentum_core::AgentumError::Config(e))?;

    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    agentum_lifecycle::validate_transition(&agent.status, &new_status)?;

    state
        .registry
        .update_status(&agent_id, new_status.clone())
        .await?;
    // Synchronous, race-free per-tenant cache invalidation (see register_agent).
    state.route_cache.bump_tenant(&op.tenant_id);
    // OPEN-13: cross-replica RouteCache bust (see register_agent).
    crate::routes::policies::emit_route_cache_bust(&state.pool, &op.tenant_id).await;
    // Status flip changes `principal.status` for the simulate
    // path; flush the outer policy_cache so a stale Allow can't be served
    // during the 1s TTL window.
    state.policy_cache.invalidate_all();

    // Revoke JWTs on Suspended/Quarantined/Decommissioned. Suspended is a
    // *reversible* lifecycle pause; if reactivated the agent must re-mint via
    // the normal issuance path.
    let revoked = match &new_status {
        AgentStatus::Quarantined | AgentStatus::Decommissioned | AgentStatus::Suspended => {
            let reason = format!("status_change:{}", new_status.to_string().to_lowercase());
            state
                .blocklist
                .revoke_all_for_agent(&agent_id.to_string(), &reason)
                .await?
        }
        _ => 0,
    };

    // Notify subscribed PDPs (via `pg_notify` → bridge → SSE) that
    // this agent's lifecycle status changed. Fire on EVERY transition (incl.
    // back-to-active and between two non-active states) so
    // the PDP's `EnforcementBundle.agent_status` refreshes uniformly and the
    // early-deny stops firing on reactivation. Best-effort: the helper
    // swallows errors and logs at warn — must not fail the user request.
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        &op.tenant_id,
        &agent_id.to_string(),
    )
    .await;

    // W01a: emit the agent-scoped fail-CLOSED fast-path only when
    // transitioning INTO a suspend-class status. GR-09: the symmetric
    // `AgentActivated` fires on the `Active` transition so PDP subscribers
    // clear their fail-CLOSED blocklist without waiting for the bundle
    // refetch. `tenant_id` mirrors the adjacent `AgentSuspended` emit so the
    // two arms of this handler never diverge.
    if matches!(
        new_status,
        AgentStatus::Quarantined | AgentStatus::Decommissioned | AgentStatus::Suspended
    ) {
        let store = crate::routes::policy_distribution::policy_store(&state);
        let _ = store.publish_urgent(
            crate::routes::policy_distribution::UrgentEvent::AgentSuspended {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
            },
        );
        // TC1: cross-replica fan-out via pg_notify bridge.
        crate::routes::policy_distribution::emit_agent_lifecycle_notify(
            &state.pool,
            &op.tenant_id,
            &agent_id.to_string(),
            "agent_suspended",
        )
        .await;
    } else if matches!(new_status, AgentStatus::Active) {
        let store = crate::routes::policy_distribution::policy_store(&state);
        let _ = store.publish_urgent(
            crate::routes::policy_distribution::UrgentEvent::AgentActivated {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
            },
        );
        // TC1: cross-replica fan-out via pg_notify bridge.
        crate::routes::policy_distribution::emit_agent_lifecycle_notify(
            &state.pool,
            &op.tenant_id,
            &agent_id.to_string(),
            "agent_activated",
        )
        .await;
    }

    // Reflect status change in ScyllaDB agent_cache immediately (fire-and-forget).
    // Quarantine/Decommission: invalidate so the gateway sees the denial on the next request.
    // Other transitions: upsert with the new status so the gateway has fresh data.
    {
        let scylla = state.scylla.clone();
        let aid = agent_id.to_string();
        let ns = new_status.clone();
        // OPEN-02: stamp the owning tenant on the Scylla agent_cache row.
        let cache_tenant = op.tenant_id.clone();
        let updated_agent = state.registry.lookup(&agent_id).await.ok();
        if let Some(scylla) = scylla {
            tokio::spawn(async move {
                let store = ScyllaAgentCacheStore::new(&scylla);
                if matches!(ns, AgentStatus::Quarantined | AgentStatus::Decommissioned) {
                    if let Err(e) = store.invalidate(&aid).await {
                        tracing::warn!(error = %e, agent_id = %aid, "ScyllaDB agent_cache invalidate failed");
                    }
                } else if let Some(a) = updated_agent {
                    if let Err(e) = store
                        .upsert(
                            &aid,
                            &ns.to_string(),
                            &a.public_key_pem,
                            &a.trust_level.to_string(),
                            &cache_tenant,
                        )
                        .await
                    {
                        tracing::warn!(error = %e, agent_id = %aid, "ScyllaDB agent_cache upsert on status change failed");
                    }
                }
            });
        }
    }

    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "status": new_status.to_string(),
        "updated": true,
        "sessions_revoked": revoked,
    })))
}

#[utoipa::path(
    post,
    path = "/agents/{agent_id}/kill",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent killed"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn kill_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent kill action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentKill,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    // Tenant ownership check — prevent cross-tenant kill via known UUID (IDOR).
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    let agent_id_str = agent_id.to_string();
    let revoked = state.kill_switch.kill(&agent_id_str, &op.actor()).await?;
    // Synchronous, race-free per-tenant cache invalidation (see register_agent).
    state.route_cache.bump_tenant(&agent.tenant_id);
    // OPEN-13: cross-replica RouteCache bust (see register_agent).
    crate::routes::policies::emit_route_cache_bust(&state.pool, &agent.tenant_id).await;
    // Kill flips `principal.status` to "decommissioned";
    // flush the outer policy_cache so simulate reflects the new status
    // immediately rather than at the next TTL eviction.
    state.policy_cache.invalidate_all();

    // Push a `pg_notify(agentum_policy_reload, ...)` after the kill
    // succeeds so any subscribed PDP refetches the bundle, observes the new
    // `agent_status` ("decommissioned"), and short-circuits subsequent
    // `authorize` calls via the engine's `deny_agent_inactive` early-deny.
    // `KillSwitch::kill` already revokes the JWT blocklist; the notify closes
    // the PDP-side gap. Best-effort emit.
    crate::routes::policies::emit_agent_status_reload(&state.pool, &agent.tenant_id, &agent_id_str)
        .await;

    // W01a: agent-scoped fail-CLOSED fast-path. Additive to the
    // coarse `cedar_reload` above. Kill → PDP must drop cached
    // allows for this agent within SSE-fanout latency.
    {
        let store = crate::routes::policy_distribution::policy_store(&state);
        let _ = store.publish_urgent(
            crate::routes::policy_distribution::UrgentEvent::AgentSuspended {
                tenant_id: agent.tenant_id.clone(),
                agent_id: agent_id_str.clone(),
            },
        );
        // TC1: cross-replica fan-out via pg_notify bridge.
        crate::routes::policy_distribution::emit_agent_lifecycle_notify(
            &state.pool,
            &agent.tenant_id,
            &agent_id_str,
            "agent_suspended",
        )
        .await;
    }

    // Ghost-credential cleanup. Revoke any scoped api_keys bound to
    // this agent so the same key cannot continue to authenticate against
    // any plane that doesn't share the SDK route's status check. Failure
    // here aborts the response: a half-killed agent with live credentials
    // is the failure mode this closes, so we fail-CLOSED.
    let scoped_keys_revoked = crate::routes::admin_keys::revoke_scoped_keys_for_agent(
        &state.pool,
        &agent.tenant_id,
        &agent_id_str,
    )
    .await?;
    if scoped_keys_revoked > 0 {
        tracing::info!(
            agent_id = %agent_id_str,
            scoped_keys_revoked,
            "L07 ghost-credential cleanup on kill"
        );
    }

    // Revoke all ScyllaDB sessions, leases, and agent_cache for the killed agent (fire-and-forget).
    // Kill is security-critical — revoke hot-path data immediately so the gateway
    // stops accepting requests even on the ~200ns ScyllaDB fast path.
    {
        let scylla = state.scylla.clone();
        let aid = agent_id_str.clone();
        if let Some(scylla) = scylla {
            tokio::spawn(async move {
                let cache_store = ScyllaAgentCacheStore::new(&scylla);
                if let Err(e) = cache_store.invalidate(&aid).await {
                    tracing::warn!(error = %e, agent_id = %aid, "ScyllaDB agent_cache invalidate on kill failed");
                }
                let sess_store = ScyllaSessionStore::new(&scylla);
                match sess_store.end_all_for_agent(&aid).await {
                    Ok(n) => {
                        tracing::info!(agent_id = %aid, ended = n, "ScyllaDB sessions revoked on kill")
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, agent_id = %aid, "ScyllaDB session revoke on kill failed")
                    }
                }
                let lease_store = ScyllaLeaseStore::new(&scylla);
                match lease_store.revoke_all_for_agent(&aid).await {
                    Ok(n) => {
                        tracing::info!(agent_id = %aid, revoked = n, "ScyllaDB leases revoked on kill")
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, agent_id = %aid, "ScyllaDB lease revoke on kill failed")
                    }
                }
            });
        }
    }

    // Fire a critical alert non-blocking.
    // Spawned in a detached task so the HTTP response is not delayed by the
    // DB INSERT or webhook delivery inside `AlertNotifier::critical()`.
    let notifier = state.notifier.clone();
    let aid2 = agent_id_str.clone();
    tokio::spawn(async move {
        let _ = notifier
            .critical(
                &format!("KILL SWITCH: Agent {} decommissioned", aid2),
                "kill_switch",
                Some(aid2.as_str()),
                serde_json::json!({"revoked_sessions": revoked}),
            )
            .await;
    });

    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "decommissioned": true,
        "revoked_count": revoked,
    })))
}

#[utoipa::path(
    post,
    path = "/agents/{agent_id}/rotate",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent credentials rotated"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn rotate_credentials(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent configure (credential rotation) action gate (bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    // Tenant ownership check — prevent cross-tenant credential rotation via known UUID (IDOR).
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    let new_pub_key = state.rotator.rotate(&agent_id.to_string()).await?;

    let audit_event =
        build_rotate_credentials_audit_event(&op, agent_id, &agent.tenant_id, &new_pub_key);
    state.audit_emitter.emit(audit_event).await;

    state.siem_dispatcher.dispatch(
        agentum_lifecycle::siem::NotificationTrigger::LifecycleAlert(
            agentum_lifecycle::siem::LifecycleAlertEvent {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
                event: "credentials_rotated".to_string(),
                actor: op.actor(),
                reason: "operator action".to_string(),
                timestamp: chrono::Utc::now(),
            },
        ),
    );

    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "public_key_pem": new_pub_key,
        "rotated": true,
    })))
}

#[utoipa::path(
    post,
    path = "/agents/{agent_id}/suspend",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent suspended"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn suspend_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent suspend action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentSuspend,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    let from_status = agent.status.to_string();
    agentum_lifecycle::validate_transition(&agent.status, &AgentStatus::Suspended)?;
    state
        .registry
        .update_status(&agent_id, AgentStatus::Suspended)
        .await?;
    // Suspend flips `principal.status` to "suspended"; flush
    // the outer policy_cache so simulate reflects the new status within the
    // 1s TTL rather than after it.
    state.policy_cache.invalidate_all();

    // Revoke JWTs on Suspended. Suspended is a *reversible* lifecycle pause;
    // if reactivated the agent must re-mint via the normal issuance path.
    let revoked = state
        .blocklist
        .revoke_all_for_agent(&agent_id.to_string(), "status_change:suspended")
        .await?;

    // Invalidate subscribed PDPs so the next `/v1/authorize` short-
    // circuits to `deny_agent_inactive` rather than serving up to 60s of
    // allowing decisions from the last bundle. Best-effort.
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        &op.tenant_id,
        &agent_id.to_string(),
    )
    .await;

    // W01a: agent-scoped fail-CLOSED fast-path. Additive to the
    // coarse `cedar_reload` above — PDP subscribers blocklist the
    // agent on this event without waiting for the bundle refetch.
    {
        let store = crate::routes::policy_distribution::policy_store(&state);
        let _ = store.publish_urgent(
            crate::routes::policy_distribution::UrgentEvent::AgentSuspended {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
            },
        );
        // TC1: cross-replica fan-out via pg_notify bridge.
        crate::routes::policy_distribution::emit_agent_lifecycle_notify(
            &state.pool,
            &op.tenant_id,
            &agent_id.to_string(),
            "agent_suspended",
        )
        .await;
    }

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: compute_target_tenant_id(&op.tenant_id, &agent.tenant_id),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "suspend_agent".to_string(),
            resource: format!("agent://{agent_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail: serde_json::json!({"from": from_status, "to": "suspended", "sessions_revoked": revoked}),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
    state.siem_dispatcher.dispatch(
        agentum_lifecycle::siem::NotificationTrigger::LifecycleAlert(
            agentum_lifecycle::siem::LifecycleAlertEvent {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
                event: "suspended".to_string(),
                actor: op.actor(),
                reason: "operator action".to_string(),
                timestamp: chrono::Utc::now(),
            },
        ),
    );
    Ok(Json(
        serde_json::json!({"agent_id": agent_id, "status": "suspended", "sessions_revoked": revoked}),
    ))
}

#[utoipa::path(
    post,
    path = "/agents/{agent_id}/activate",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent activated"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn activate_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent configure (activate) action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    let from_status = agent.status.to_string();
    agentum_lifecycle::validate_transition(&agent.status, &AgentStatus::Active)?;
    state
        .registry
        .update_status(&agent_id, AgentStatus::Active)
        .await?;
    // Activate flips `principal.status` back to "active";
    // flush the outer policy_cache so simulate doesn't keep denying via a
    // cached pre-activation decision.
    state.policy_cache.invalidate_all();
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        &agent.tenant_id,
        &agent_id.to_string(),
    )
    .await;
    // GR-09 / W01b: emit `UrgentEvent::AgentActivated` so PDP subscribers
    // remove the agent from their fail-CLOSED blocklist without waiting for
    // the bundle refetch. Use the agent's owning tenant (a SuperAdmin may
    // activate cross-tenant). The coarse `emit_agent_status_reload` above
    // stays as the cross-replica backstop.
    {
        let store = crate::routes::policy_distribution::policy_store(&state);
        let _ = store.publish_urgent(
            crate::routes::policy_distribution::UrgentEvent::AgentActivated {
                tenant_id: agent.tenant_id.clone(),
                agent_id: agent_id.to_string(),
            },
        );
        // TC1: cross-replica fan-out via pg_notify bridge.
        crate::routes::policy_distribution::emit_agent_lifecycle_notify(
            &state.pool,
            &agent.tenant_id,
            &agent_id.to_string(),
            "agent_activated",
        )
        .await;
    }
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: compute_target_tenant_id(&op.tenant_id, &agent.tenant_id),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "activate_agent".to_string(),
            resource: format!("agent://{agent_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({"from": from_status, "to": "active"}),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
    Ok(Json(
        serde_json::json!({"agent_id": agent_id, "status": "active"}),
    ))
}

#[utoipa::path(
    post,
    path = "/agents/{agent_id}/quarantine",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent quarantined"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn quarantine_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent configure (quarantine) action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    let from_status = agent.status.to_string();
    agentum_lifecycle::validate_transition(&agent.status, &AgentStatus::Quarantined)?;
    state
        .registry
        .update_status(&agent_id, AgentStatus::Quarantined)
        .await?;
    // Quarantine flips `principal.status` to "quarantined";
    // flush the outer policy_cache so simulate reflects the lifecycle change
    // immediately rather than within the 1s TTL.
    state.policy_cache.invalidate_all();
    // Revoke all active sessions — a quarantined agent should not retain valid JWTs
    let revoked = state
        .blocklist
        .revoke_all_for_agent(&agent_id.to_string(), "quarantined")
        .await?;

    // Invalidate subscribed PDPs so the next `/v1/authorize` short-
    // circuits to `deny_agent_inactive` rather than serving allowing
    // decisions from the last bundle until the polling backstop fires.
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        &op.tenant_id,
        &agent_id.to_string(),
    )
    .await;

    // W01a: agent-scoped fail-CLOSED fast-path. Additive to the
    // coarse `cedar_reload` above. Quarantine → PDP must drop
    // cached allows for this agent within SSE-fanout latency.
    {
        let store = crate::routes::policy_distribution::policy_store(&state);
        let _ = store.publish_urgent(
            crate::routes::policy_distribution::UrgentEvent::AgentSuspended {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
            },
        );
        // TC1: cross-replica fan-out via pg_notify bridge.
        crate::routes::policy_distribution::emit_agent_lifecycle_notify(
            &state.pool,
            &op.tenant_id,
            &agent_id.to_string(),
            "agent_suspended",
        )
        .await;
    }

    // Ghost-credential cleanup. Same rationale as `kill_agent`: an
    // agent transitioning to Quarantined must lose its scoped api_keys
    // so any plane that doesn't gate on `agent.status` (today: every
    // non-SDK route that doesn't share `require_sdk_agent`) immediately
    // refuses the credential. Fail-CLOSED on revoke errors.
    let scoped_keys_revoked = crate::routes::admin_keys::revoke_scoped_keys_for_agent(
        &state.pool,
        &agent.tenant_id,
        &agent_id.to_string(),
    )
    .await?;
    if scoped_keys_revoked > 0 {
        tracing::info!(
            agent_id = %agent_id,
            scoped_keys_revoked,
            "L07 ghost-credential cleanup on quarantine"
        );
    }

    state.audit_emitter.emit(agentum_core::models::audit::AuditEvent {
        event_id: uuid::Uuid::new_v4(),
        event_type: agentum_core::models::audit::AuditEventType::StateTransition,
        ts: chrono::Utc::now(),
        tenant_id: op.tenant_id.clone(),
        target_tenant_id: compute_target_tenant_id(&op.tenant_id, &agent.tenant_id),
        agent_id: agent_id.to_string(),
        session_id: String::new(),
        actor: op.actor(),
        tool: "quarantine_agent".to_string(),
        resource: format!("agent://{agent_id}"),
        outcome: "success".to_string(),
        rule_id: None,
        risk_score: 0.5,
        detail: serde_json::json!({"from": from_status, "to": "quarantined", "sessions_revoked": revoked}),
        user_id: Some(op.email.clone()),
        user_email: Some(op.email.clone()),
        operator_email: Some(op.email.clone()),
        resource_id: Some(agent_id.to_string()),
        ..agentum_core::models::audit::AuditEvent::default()
    }).await;
    state.siem_dispatcher.dispatch(
        agentum_lifecycle::siem::NotificationTrigger::LifecycleAlert(
            agentum_lifecycle::siem::LifecycleAlertEvent {
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_id.to_string(),
                event: "quarantined".to_string(),
                actor: op.actor(),
                reason: "operator action".to_string(),
                timestamp: chrono::Utc::now(),
            },
        ),
    );
    Ok(Json(
        serde_json::json!({"agent_id": agent_id, "status": "quarantined", "sessions_revoked": revoked}),
    ))
}

#[utoipa::path(
    put,
    path = "/agents/{agent_id}",
    tag = "agents",
    params(
        ("agent_id" = uuid::Uuid, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent updated"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn update_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
    ValidJson(req): ValidJson<UpdateAgentRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    reject_read_only_for_mutation(&op)?;
    // B3-P5: per-agent configure (update) action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;
    // Field length validation — prevent oversized inputs from polluting the DB
    if let Some(email) = req.owner_email.as_deref() {
        if email.len() > 254 {
            return Err(ApiError(agentum_core::AgentumError::Config(
                "owner_email too long (max 254)".into(),
            )));
        }
        let parts: Vec<&str> = email.splitn(3, '@').collect();
        if parts.len() != 2
            || parts[0].is_empty()
            || !parts[1].contains('.')
            || parts[1].starts_with('.')
        {
            return Err(ApiError(agentum_core::AgentumError::Config(
                "owner_email must be a valid email address".into(),
            )));
        }
    }
    if req
        .purpose
        .as_deref()
        .map(|s| s.len() > 2000)
        .unwrap_or(false)
    {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "purpose too long (max 2000)".into(),
        )));
    }
    if req
        .framework
        .as_deref()
        .map(|s| s.len() > 100)
        .unwrap_or(false)
    {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "framework too long (max 100)".into(),
        )));
    }
    if req
        .declared_tools
        .as_deref()
        .map(|v| v.len() > 200 || v.iter().any(|t| t.len() > 200))
        .unwrap_or(false)
    {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "declared_tools: too many or tool name too long".into(),
        )));
    }
    if req
        .data_classes
        .as_deref()
        .map(|v| v.len() > 50 || v.iter().any(|c| c.len() > 100))
        .unwrap_or(false)
    {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "data_classes: too many or class name too long".into(),
        )));
    }
    // Posture write path (observe→enforce least-privilege switch): accept only
    // the three canonical values. `inherit`/empty clears the per-agent override
    // back to the global gateway_mode; the registry normalizes it to NULL.
    if let Some(p) = req.governance_posture.as_deref() {
        let t = p.trim().to_ascii_lowercase();
        if !matches!(t.as_str(), "observe" | "enforce" | "inherit" | "none" | "") {
            return Err(ApiError(agentum_core::AgentumError::Config(
                "governance_posture must be one of: observe, enforce, inherit".into(),
            )));
        }
    }
    // Verify tenant ownership before modifying — prevents cross-tenant IDOR.
    let existing = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    // Route this PUT through the Revisions orchestrator instead of
    // mutating `agents` directly. Every dashboard-edit becomes a Revision:
    // fast-path (self-approve) for at-or-above-threshold actors, queued
    // (awaiting_approval) for operator-tier actors. The
    // `reject_read_only_for_mutation` guard above runs BEFORE this so
    // feature-restricted keys still 403 without touching the orchestrator.

    // Resolve the project_id for this agent — required by ProposalInput
    // even though Edit Agent is per-agent in nature; the orchestrator
    // looks up the project's `approval_threshold_role` to drive the SOD
    // check. The resolver returns None for unattached agents; treat
    // that as a precondition failure rather than a NotFound (the route
    // already verified tenant ownership above).
    let agent_id_str = agent_id.to_string();
    let scope = state
        .agent_resolver
        .resolve(&agent_id_str)
        .await
        .map_err(agentum_core::AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(agentum_core::AgentumError::Config(format!(
                "agent {agent_id} is not attached to a project; \
                 attach it before routing edits through Revisions"
            )))
        })?;

    // Tenant must parse as a UUID — the revisions tables are FK-typed
    // `UUID`, no `SYSTEM_TENANT_ID_STR` sentinel allowed.
    let tenant_uuid = uuid::Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })?;

    // Resolve the actor's pseudonym via the same DAO every revisions handler
    // uses (constructed inline per the AppState contract — we deliberately
    // do NOT thread the DAO onto AppState; see the `revisions_cipher` doc
    // comment).
    let pseudonyms_dao = Arc::new(
        agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao::new(
            state.workspaces_pg_pool.clone(),
            state.revisions_cipher.clone(),
        ),
    );
    // OperatorIdentity has no separate operator_id today; use the email
    // as a stable per-tenant subject (every operator row has a unique
    // email per tenant, so the `(tenant_id, oidc_subject)` lookup key
    // collapses cleanly).
    let actor_pseudonym_id = crate::orchestrator_glue::resolve_actor_pseudonym(
        &pseudonyms_dao,
        tenant_uuid,
        &op.email,
        Some(op.email.as_str()),
        None,
    )
    .await?;

    // Build the human-readable title for the Revisions list. Surfaces
    // which fields the edit touched so approvers can triage at a glance
    // without opening every revision.
    let mut field_summary: Vec<&'static str> = Vec::new();
    if req.owner_email.is_some() {
        field_summary.push("owner_email");
    }
    if req.purpose.is_some() {
        field_summary.push("purpose");
    }
    if req.framework.is_some() {
        field_summary.push("framework");
    }
    if req.declared_tools.is_some() {
        field_summary.push("declared_tools");
    }
    if req.data_classes.is_some() {
        field_summary.push("data_classes");
    }
    if req.trust_level.is_some() {
        field_summary.push("trust_level");
    }
    if req.capabilities.is_some() {
        field_summary.push("capabilities");
    }
    if req.auth_mode.is_some() {
        field_summary.push("auth_mode");
    }
    if req.governance_posture.is_some() {
        field_summary.push("governance_posture");
    }
    let title = if field_summary.is_empty() {
        "Edit agent: (no-op)".to_string()
    } else {
        format!("Edit agent: {}", field_summary.join(", "))
    };

    let diff_payload = serde_json::to_value(&req).map_err(|e| {
        ApiError(agentum_core::AgentumError::Config(format!(
            "serialize update payload: {e}"
        )))
    })?;

    // F-19: derive the cascade-SOD actor_role from the operator's effective
    // PROJECT grant (the same source the route RBAC gate verified), not the
    // self-asserted tenant role on the operator HMAC.
    let actor_role = crate::orchestrator_glue::cascade_role_for_project(&state, &op, &scope).await;

    // POLR-4 (D1): split the metadata edit by blast radius. An edit that
    // changes `capabilities` or `declared_tools` alters the enforcement
    // surface (PDP `EnforcementBundle.declared_tools`, Cedar principal
    // `capabilities` set), so it is NOT fast-path — it queues for a second
    // approver. A pure purpose/framework/owner_email/trust_level/data_classes
    // edit cannot widen enforcement and stays fast-path eligible.
    // A posture flip (especially observe→enforce) turns hard-blocking on, so it
    // alters the enforcement surface and must queue for a second approver — same
    // blast-radius class as a capabilities/declared_tools change.
    let changes_enforcement_surface = req.capabilities.is_some()
        || req.declared_tools.is_some()
        || req.governance_posture.is_some();
    // Asymmetric F-4: a posture change that WEAKENS governance
    // (enforce|NULL→observe, or enforce→inherit/none/cleared) must ALWAYS queue for a
    // second approver — even on a tenant where two-person is OFF — so an
    // attacker or mistake cannot DISABLE enforcement on a fast-path self-approve.
    // A TIGHTENING change (anything→enforce) keeps `AgentCapabilityChange` (queued
    // only when two-person is ON, via the cascade-SOD threshold).
    let is_posture_weakening = posture_change_is_weakening(
        existing.governance_posture,
        req.governance_posture.as_deref(),
    );
    // GATE-1: does this edit WIDEN the enforceable surface? Adding a tool or
    // capability grants new reach and is the dangerous direction, so it always
    // queues for a distinct approver — the same asymmetry as
    // `is_posture_weakening` above. Narrowing (or re-sending an unchanged set)
    // cannot grant reach and stays fast-path eligible. Compared against the
    // CURRENT agent row, so the classification reflects the real delta rather
    // than merely "the field was present in the request".
    let is_tool_surface_widening = {
        let tools_widened = req.declared_tools.as_ref().is_some_and(|new| {
            let old: std::collections::BTreeSet<&str> =
                existing.declared_tools.iter().map(String::as_str).collect();
            new.iter().any(|t| !old.contains(t.as_str()))
        });
        // `AgentCapabilities` is a struct of `Option<bool>` flags, so compare as
        // JSON: widening = some flag becomes `true` that was not `true` before.
        // Doing it structurally (rather than field-by-field) means a capability
        // added to the struct later is covered automatically instead of silently
        // escaping the gate.
        let caps_widened = req.capabilities.as_ref().is_some_and(|new| {
            let old_v =
                serde_json::to_value(&existing.capabilities).unwrap_or(serde_json::Value::Null);
            let new_v = serde_json::to_value(new).unwrap_or(serde_json::Value::Null);
            match new_v.as_object() {
                Some(n) => n.iter().any(|(k, v)| {
                    v.as_bool() == Some(true)
                        && old_v
                            .as_object()
                            .and_then(|o| o.get(k))
                            .and_then(|x| x.as_bool())
                            != Some(true)
                }),
                None => false,
            }
        });
        tools_widened || caps_widened
    };
    // Task J (J-2): a posture-only edit that STRENGTHENS governance (re-arms
    // enforcement) applies immediately — exempt from the two-person switch
    // (`two_person_exempt`), still behind the cascade-SOD role threshold.
    // Any other field in the same request keeps the normal classification.
    let is_posture_strengthening = request_changes_only_posture(&req)
        && posture_change_is_strengthening(
            existing.governance_posture,
            req.governance_posture.as_deref(),
        );
    let diff_class = if is_posture_weakening {
        agentum_revisions::ProposedDiffClass::PostureWeakening
    } else if is_posture_strengthening {
        agentum_revisions::ProposedDiffClass::PostureStrengthening
    } else if is_tool_surface_widening {
        agentum_revisions::ProposedDiffClass::ToolSurfaceWidening
    } else if changes_enforcement_surface {
        agentum_revisions::ProposedDiffClass::AgentCapabilityChange
    } else {
        agentum_revisions::ProposedDiffClass::AgentMetaOnly
    };

    let input = agentum_revisions::ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id,
        project_id: scope.project_id,
        actor_pseudonym_id,
        actor_role,
        diff_class,
        diff_payload,
        title,
    };

    let apply_step = AgentMetadataApplyStep {
        state: state.clone(),
        op: op.clone(),
        agent_id,
        req,
    };

    let keys = crate::orchestrator_glue::approval_keys_dao(&state);
    let outcome = agentum_revisions::propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &keys,
        input,
        apply_step,
    )
    .await
    .map_err(|e| {
        ApiError(agentum_core::AgentumError::Config(format!(
            "revision proposal failed: {e}"
        )))
    })?;

    Ok(Json(serde_json::to_value(&outcome).map_err(|e| {
        ApiError(agentum_core::AgentumError::Config(format!(
            "serialize proposal outcome: {e}"
        )))
    })?))
}

/// Apply step that runs the existing `registry.update_metadata`
/// path PLUS the post-update side effects (policy_cache invalidate,
/// `AgentUpdated` audit event) once the Revisions orchestrator has
/// determined the actor can self-approve. Captures everything by
/// owned data so the orchestrator's `&dyn` boundary stays happy.
struct AgentMetadataApplyStep {
    state: Arc<AppState>,
    op: OperatorIdentity,
    agent_id: uuid::Uuid,
    req: agentum_core::models::agent::UpdateAgentRequest,
}

#[async_trait::async_trait]
impl agentum_revisions::ApplyStep for AgentMetadataApplyStep {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), agentum_core::AgentumError> {
        // The orchestrator hands us its own Postgres pool, but the
        // `registry.update_metadata` path runs against the `AnyPool`
        // attached to `AgentRegistry` at construction time. We stick
        // with the registry's pool so the update participates in the
        // same cache-invalidation contract every other write path uses.
        let agent = self
            .state
            .registry
            .update_metadata(&self.agent_id, &self.req)
            .await?;

        // Metadata update may change `capabilities` or `declared_tools`,
        // both of which surface as principal entity attrs to Cedar via
        // `AgentCedarContext`. Flush the outer policy_cache so simulate
        // reflects the new attribute set within the 1s TTL.
        self.state.policy_cache.invalidate_all();

        // Track which fields actually changed for the audit detail.
        let mut changed: Vec<&'static str> = Vec::new();
        if self.req.owner_email.is_some() {
            changed.push("owner_email");
        }
        if self.req.purpose.is_some() {
            changed.push("purpose");
        }
        if self.req.framework.is_some() {
            changed.push("framework");
        }
        if self.req.declared_tools.is_some() {
            changed.push("declared_tools");
        }
        if self.req.data_classes.is_some() {
            changed.push("data_classes");
        }
        if self.req.trust_level.is_some() {
            changed.push("trust_level");
        }
        if self.req.capabilities.is_some() {
            changed.push("capabilities");
        }
        if self.req.auth_mode.is_some() {
            changed.push("auth_mode");
        }
        if self.req.governance_posture.is_some() {
            changed.push("governance_posture");
        }
        let auth_mode_str = self.req.auth_mode.as_ref().map(|m| m.to_string());

        // Emit audit event for agent metadata update. This still fires
        // on the fast-path (self-approve) branch only — the queued path
        // emits its own audit row via the Revisions lifecycle worker
        // when the future approver signs off.
        self.state
            .audit_emitter
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::AgentUpdated,
                ts: chrono::Utc::now(),
                tenant_id: self.op.tenant_id.clone(),
                target_tenant_id: compute_target_tenant_id(&self.op.tenant_id, &agent.tenant_id),
                agent_id: self.agent_id.to_string(),
                session_id: String::new(),
                actor: self.op.actor(),
                tool: "agent_update".to_string(),
                resource: format!("agent://{}", self.agent_id),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: 0.1,
                detail: serde_json::json!({
                    "auth_mode": auth_mode_str,
                }),
                changed_fields: Some(changed.iter().map(|s| s.to_string()).collect()),
                user_id: Some(self.op.email.clone()),
                user_email: Some(self.op.email.clone()),
                operator_email: Some(self.op.email.clone()),
                resource_id: Some(self.agent_id.to_string()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        Ok(())
    }

    async fn propagate(&self) -> Result<(), String> {
        // GR-12: parity with `AppStateApplyHooks::invalidate_agent_cache`
        // (routes/revisions.rs::invalidate_agent_cache). `declared_tools` /
        // `capabilities` / `trust_level` feed the PDP `EnforcementBundle`
        // via the moka-cached `AgentRegistry` row — drop that entry so the
        // bundle endpoint serves the new metadata on the next fetch, and
        // fire a SchemaChanged SSE tick so remote PDPs refetch rather than
        // waiting for the 60s poll backstop.
        self.state.registry.invalidate(&self.agent_id).await;
        crate::orchestrator_glue::nudge_pdp_bundle_refetch(
            &self.state,
            self.op.tenant_id.clone(),
            self.agent_id,
        );
        Ok(())
    }
}

/// GET /agents/stats — lightweight counts per status, used by the dashboard.
/// Returns one COUNT query per status rather than fetching all agent rows.
pub async fn agent_stats(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    #[derive(sqlx::FromRow)]
    struct StatsRow {
        active: i64,
        suspended: i64,
        quarantined: i64,
        decommissioned: i64,
        archived: i64,
        total: i64,
    }

    // SuperAdmin sees stats across all tenants; everyone else is tenant-scoped.
    //
    // `active` counts agents that are status='active' AND whose
    // owning workspace is NOT in the grace window (or have no project at
    // all). `archived` is a NEW field: how many agents sit in the 30-day
    // grace window cascaded from a soft-deleted workspace. `total` keeps
    // counting every row (including cascaded) so dashboards can show the
    // diff between "visible" and "actually present."
    // The four operationally-actionable status buckets (active, suspended,
    // quarantined, decommissioned) all carry the archive-exclusion
    // predicate, so cascaded agents in a soft-deleted workspace's
    // grace window appear ONLY under `archived_count`. Each agent is
    // counted in exactly one actionable bucket. `total` still counts
    // every row (visible vs present).
    let base_select = r#"SELECT
               COALESCE(SUM(CASE WHEN a.status = 'active'
                                  AND (a.project_id IS NULL OR p.deleted_at IS NULL)
                                 THEN 1 ELSE 0 END), 0) as active,
               COALESCE(SUM(CASE WHEN a.status = 'suspended'
                                  AND (a.project_id IS NULL OR p.deleted_at IS NULL)
                                 THEN 1 ELSE 0 END), 0) as suspended,
               COALESCE(SUM(CASE WHEN a.status = 'quarantined'
                                  AND (a.project_id IS NULL OR p.deleted_at IS NULL)
                                 THEN 1 ELSE 0 END), 0) as quarantined,
               COALESCE(SUM(CASE WHEN a.status = 'decommissioned'
                                  AND (a.project_id IS NULL OR p.deleted_at IS NULL)
                                 THEN 1 ELSE 0 END), 0) as decommissioned,
               COALESCE(SUM(CASE WHEN p.deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0) as archived,
               COUNT(*) as total
           FROM agents a
           LEFT JOIN projects p ON p.project_id = a.project_id"#;
    let row: StatsRow = if op.role.is_super_admin() {
        sqlx::query_as(base_select)
            .fetch_one(&state.pool)
            .await
            .map_err(agentum_core::AgentumError::Database)?
    } else {
        sqlx::query_as(&format!("{base_select} WHERE a.tenant_id = $1"))
            .bind(&op.tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(agentum_core::AgentumError::Database)?
    };

    Ok(Json(serde_json::json!({
        "active":          row.active,
        "suspended":       row.suspended,
        "quarantined":     row.quarantined,
        "decommissioned":  row.decommissioned,
        // Cascaded agents in the 30-day soft-delete grace window.
        // Surfaced so dashboards can show a "frozen" badge without
        // double-counting against `active`.
        "archived_count":  row.archived,
        "total":           row.total,
    })))
}

/// Pure status-derivation helper for the interception-health endpoint.
///
/// Extracted so unit tests can exercise the status enum without
/// standing up a database. The four-arm logic mirrors the migration
/// 089 documentation: `never_seen` → `stale` → `warning` → `healthy`.
pub(crate) fn derive_interception_status(
    last_seen_ago_seconds: Option<i64>,
    traffic_mode: &str,
    request_count_24h: i64,
) -> &'static str {
    match last_seen_ago_seconds {
        None => "never_seen",
        Some(age) if age > 86_400 => "stale",
        Some(_) if traffic_mode == "unknown" || request_count_24h == 0 => "warning",
        Some(_) => "healthy",
    }
}

/// GET /agents/:id/interception-health.
///
/// Surfaces whether the gateway is actually intercepting traffic for
/// this agent, distinct from `last_active` (which is bumped by
/// lifecycle paths that may not traverse the proxy). Status enum:
///
/// * `never_seen` — `last_seen_at IS NULL`. Agent has been registered
///   but the gateway has not recorded a single successful Allow for
///   it. Most common cause: HTTPS_PROXY not set in the agent process.
/// * `stale` — last seen >24h ago. Agent was healthy at some point
///   but has gone quiet.
/// * `warning` — last seen recently but `traffic_mode = 'unknown'`
///   OR no observations in the rolling 24h window.
/// * `healthy` — last seen recently with a known traffic mode and
///   non-zero 24h request count.
///
/// Diagnostics carry operator-actionable hints (info / warn / error).
pub async fn get_interception_health(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    // B3-P5: per-agent read action gate (OperatorRole bridge). Legacy Viewer+
    // pass; grant-bearing scoped operators are resolved to the agent's
    // project. The registry-lookup + tenant guard below keeps the 404 mask.
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    #[derive(sqlx::FromRow)]
    struct HealthRow {
        last_seen_at: String,
        traffic_mode: String,
        last_seen_ip: String,
        request_count_24h: i64,
        request_count_total: i64,
        created_at: String,
    }

    let row: HealthRow = sqlx::query_as(
        "SELECT \
            COALESCE(last_seen_at, '')        AS last_seen_at, \
            COALESCE(traffic_mode, 'unknown') AS traffic_mode, \
            COALESCE(last_seen_ip, '')        AS last_seen_ip, \
            COALESCE(request_count_24h, 0)    AS request_count_24h, \
            COALESCE(request_count_total, 0)  AS request_count_total, \
            created_at \
         FROM agents WHERE agent_id = $1",
    )
    .bind(agent_id.to_string())
    .fetch_one(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    let now = chrono::Utc::now();
    let last_seen_dt = if row.last_seen_at.is_empty() {
        None
    } else {
        chrono::DateTime::parse_from_rfc3339(&row.last_seen_at)
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc))
    };
    let last_seen_ago_seconds: Option<i64> = last_seen_dt.map(|t| (now - t).num_seconds().max(0));

    let created_dt = chrono::DateTime::parse_from_rfc3339(&row.created_at)
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc));
    let agent_age_seconds: i64 = created_dt
        .map(|t| (now - t).num_seconds().max(0))
        .unwrap_or(0);

    // Status logic — pure helper, see `derive_interception_status` above.
    let status: &str = derive_interception_status(
        last_seen_ago_seconds,
        &row.traffic_mode,
        row.request_count_24h,
    );

    // Build diagnostics — operator-actionable hints. Order follows
    // the failure flow operators are most likely walking through.
    let mut diagnostics: Vec<serde_json::Value> = Vec::new();
    if status == "never_seen" {
        if agent_age_seconds > 300 {
            diagnostics.push(serde_json::json!({
                "level": "warn",
                "message":
                    "Agent registered more than 5 minutes ago but no traffic has reached Agentum. \
                     If your webapp is in a container, verify HTTPS_PROXY=http://agentum:7070 is set."
            }));
        } else {
            diagnostics.push(serde_json::json!({
                "level": "info",
                "message":
                    "Agent just registered — waiting for the first proxied request to confirm interception."
            }));
        }
    } else if status == "stale" {
        diagnostics.push(serde_json::json!({
            "level": "warn",
            "message": format!(
                "Last successful interception was {} h ago. Verify the agent process is still running and HTTPS_PROXY is intact.",
                last_seen_ago_seconds.unwrap_or(0) / 3600
            )
        }));
    } else if status == "warning" {
        if row.traffic_mode == "unknown" {
            diagnostics.push(serde_json::json!({
                "level": "warn",
                "message": "Traffic mode is unknown — the gateway has not yet classified this agent's transport."
            }));
        }
        if row.request_count_24h == 0 {
            diagnostics.push(serde_json::json!({
                "level": "info",
                "message": "No requests recorded in the last 24h. Counters may have just rolled over."
            }));
        }
    } else {
        diagnostics.push(serde_json::json!({
            "level": "info",
            "message": format!(
                "Healthy — last seen {} s ago via {}.",
                last_seen_ago_seconds.unwrap_or(0),
                row.traffic_mode
            )
        }));
    }

    Ok(Json(serde_json::json!({
        "agent_id": agent.agent_id,
        "status": status,
        "last_seen_at": last_seen_dt,
        "last_seen_ago_seconds": last_seen_ago_seconds,
        "traffic_mode": row.traffic_mode,
        "last_seen_ip": row.last_seen_ip,
        "request_count_24h": row.request_count_24h,
        "request_count_total": row.request_count_total,
        "diagnostics": diagnostics,
    })))
}

/// Parse a TEXT-encoded timestamp read back from the `agents` table under
/// `sqlx::AnyPool`. The engine-heartbeat write path (`engine_heartbeat`,
/// `launcher.rs`) stores `heartbeat_at`/`applied_at` via
/// `CAST($n AS TIMESTAMPTZ)` into a TEXT column. On Postgres that round-trips
/// to Postgres' own text rendering — `2026-07-11 10:30:28.688+00` (space
/// separator, `+00` offset) — which `DateTime::parse_from_rfc3339` REJECTS,
/// while on SQLite the cast is a no-op that leaves the original rfc3339 string.
/// So a live-heartbeating engine reads back an unparseable string on Postgres
/// and gets misclassified as never-heartbeated. This mirrors
/// `fleets::parse_db_timestamp`: try rfc3339 first, then the Postgres text
/// forms, so the read is portable across both `Any` backends (ENG-7-fix).
pub(crate) fn parse_db_timestamp(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(dt) = chrono::DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&chrono::Utc));
        }
    }
    None
}

/// W4-B7 (D2 Slice-2) — OpenAPI schema mirror of the [`get_engine_health`]
/// response. Documentation-only: the handler keeps returning
/// `Json<serde_json::Value>` built from an inline `json!`, so serialization is
/// byte-identical. `sync_state` is the snake_case-serialized `launcher::SyncState`
/// (`in_sync` | `pending` | `stale` | `drifted`), typed here as `String` since
/// the enum lives on the same wire form.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EngineHealthResponse {
    pub agent_id: String,
    pub sync_state: String,
    #[schema(nullable)]
    pub applied_bundle_hash: Option<String>,
    #[schema(nullable)]
    pub desired_bundle_hash: Option<String>,
    #[schema(nullable)]
    pub heartbeat_at: Option<String>,
    #[schema(nullable)]
    pub protocol_version: Option<i64>,
}

/// GET /agents/:id/engine-health  (ENG-4 / ENG-5).
///
/// Surfaces the bundle sync-state between the agentum-engine's LAST-APPLIED
/// bundle (reported via `POST /engine/heartbeat`) and central's current DESIRED
/// bundle for the agent's tenant. Distinct from `interception-health` (which is
/// about proxy traffic, not policy convergence). Powers the ENG-5 console panel.
///
/// Returns `{ sync_state, applied_bundle_hash, desired_bundle_hash,
/// heartbeat_at, protocol_version }`. Same auth guards as
/// `get_interception_health`.
#[utoipa::path(
    get,
    path = "/agents/{agent_id}/engine-health",
    tag = "agents",
    params(("agent_id" = String, Path, description = "Agent UUID")),
    responses(
        (status = 200, description = "Engine bundle sync-state snapshot", body = EngineHealthResponse),
    ),
)]
pub async fn get_engine_health(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_agent_scope_match(&op, &agent_id.to_string())?;
    crate::middleware::scope_access::require_project_action_for_agent_bridged(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let agent = state.registry.lookup(&agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    #[derive(sqlx::FromRow)]
    struct EngineRow {
        applied_bundle_hash: String,
        heartbeat_at: String,
        engine_protocol_version: i64,
    }

    let row: EngineRow = sqlx::query_as(
        "SELECT \
            COALESCE(applied_bundle_hash, '')       AS applied_bundle_hash, \
            COALESCE(heartbeat_at, '')              AS heartbeat_at, \
            COALESCE(engine_protocol_version, 0)    AS engine_protocol_version \
         FROM agents WHERE agent_id = $1",
    )
    .bind(agent_id.to_string())
    .fetch_one(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    let now = chrono::Utc::now();
    // Portable parse: Postgres renders the TEXT `heartbeat_at` in its own
    // space-separated form under AnyPool, not rfc3339 — see `parse_db_timestamp`.
    let heartbeat_dt = parse_db_timestamp(&row.heartbeat_at);
    let heartbeat_age_secs: Option<i64> = heartbeat_dt.map(|t| (now - t).num_seconds().max(0));

    let applied = if row.applied_bundle_hash.is_empty() {
        None
    } else {
        Some(row.applied_bundle_hash.as_str())
    };
    let desired = crate::routes::policy_distribution::policy_store(&state)
        .desired_bundle_hash(&agent.tenant_id);

    // The engine's self-reported `stale` flag is transient (only carried on the
    // heartbeat itself); at rest we derive from applied-vs-desired + recency and
    // treat a persisted divergence as engine-reported for the drift arm.
    let sync_state = crate::routes::launcher::derive_sync_state(
        applied,
        desired.as_deref(),
        heartbeat_age_secs,
        applied.is_some() && desired.is_some() && applied != desired.as_deref(),
    );

    let protocol_version: Option<i64> = if row.engine_protocol_version == 0 {
        None
    } else {
        Some(row.engine_protocol_version)
    };

    Ok(Json(serde_json::json!({
        "agent_id": agent.agent_id,
        "sync_state": sync_state,
        "applied_bundle_hash": applied,
        "desired_bundle_hash": desired,
        "heartbeat_at": heartbeat_dt,
        "protocol_version": protocol_version,
    })))
}

/// Per-agent heartbeat snapshot fed to the fleet fold. `heartbeat_age_secs`
/// is `None` when the agent has never heart-beated.
pub(crate) struct FleetAgentSnapshot<'a> {
    pub applied: Option<&'a str>,
    pub heartbeat_age_secs: Option<i64>,
}

/// Tenant-wide sync-state counts. `never_heartbeated` is its OWN bucket; the
/// four `SyncState` buckets only count agents that HAVE heartbeated.
/// `offline` (O-1) counts enrolled endpoint devices that are disconnected or
/// silent for more than a day — not enforcing anything, but not diverging.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct FleetSyncCounts {
    pub total: u64,
    pub in_sync: u64,
    pub pending: u64,
    pub stale: u64,
    pub drifted: u64,
    pub never_heartbeated: u64,
    pub offline: u64,
}

/// O-1: past this a device with no heartbeat counts as offline.
pub(crate) const DEVICE_OFFLINE_SECS: i64 = 24 * 60 * 60;

/// One member of the tenant's enforcement fleet (O-1).
pub(crate) enum FleetMember<'a> {
    /// A policy-decision engine (PDP sidecar / R22 proxy): heartbeats and the
    /// applied bundle hash live on the agent row.
    Engine(FleetAgentSnapshot<'a>),
    /// An endpoint device agent: the shield heartbeats on the device row and
    /// central records the bundle it served (`fetched_current` = the last
    /// served policy + posture are the live ones).
    Device {
        heartbeat_age_secs: Option<i64>,
        disconnected: bool,
        fetched_current: bool,
    },
    /// Not an enforcement point: an endpoint project's declared agent (the
    /// device agents are enforced instead) or a binary discovered on a device.
    NotAnEngine,
}

/// Fold the whole fleet: engines through [`fold_fleet_sync_states`]'s rules,
/// devices by heartbeat + bundle fetch, non-engines skipped.
pub(crate) fn fold_fleet(members: &[FleetMember<'_>], desired: Option<&str>) -> FleetSyncCounts {
    use crate::routes::launcher::HEARTBEAT_STALE_SECS;
    let engines: Vec<FleetAgentSnapshot<'_>> = members
        .iter()
        .filter_map(|m| match m {
            FleetMember::Engine(s) => Some(FleetAgentSnapshot {
                applied: s.applied,
                heartbeat_age_secs: s.heartbeat_age_secs,
            }),
            _ => None,
        })
        .collect();
    let mut counts = fold_fleet_sync_states(&engines, desired);
    for m in members {
        let FleetMember::Device {
            heartbeat_age_secs,
            disconnected,
            fetched_current,
        } = m
        else {
            continue;
        };
        counts.total += 1;
        match heartbeat_age_secs {
            _ if *disconnected => counts.offline += 1,
            None => counts.never_heartbeated += 1,
            Some(age) if *age > DEVICE_OFFLINE_SECS => counts.offline += 1,
            Some(age) if *age > HEARTBEAT_STALE_SECS => counts.stale += 1,
            Some(_) if *fetched_current => counts.in_sync += 1,
            // Heartbeating but not yet served the live policy: the proxy
            // pulls within ~30 s — grace, like an engine's pending arm.
            Some(_) => counts.pending += 1,
        }
    }
    counts
}

/// Classify one agent row for [`fold_fleet`]: device agents use the device's
/// heartbeat; other agents on a device, and non-device agents of an endpoint
/// project, are not engines.
pub(crate) fn fleet_role(framework: &str, device_id: &str, project_kind: &str) -> FleetRole {
    if framework == "device" && !device_id.is_empty() {
        FleetRole::Device
    } else if !device_id.is_empty() || project_kind == "endpoint" {
        FleetRole::NotAnEngine
    } else {
        FleetRole::Engine
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FleetRole {
    Engine,
    Device,
    NotAnEngine,
}

/// Pure fleet fold (MISSING-3). Given each agent's applied hash + heartbeat age
/// and the tenant's single desired hash, bucket every agent by its derived
/// [`SyncState`] via `derive_sync_state` (single-sourcing the
/// [`HEARTBEAT_STALE_SECS`](crate::routes::launcher::HEARTBEAT_STALE_SECS)
/// threshold in Rust — never re-encoded in SQL). Agents that never heart-beated
/// (`heartbeat_age_secs == None`) go to `never_heartbeated`, NOT `pending`.
///
/// Extracted from the handler so the aggregation is unit-testable without a DB.
pub(crate) fn fold_fleet_sync_states(
    agents: &[FleetAgentSnapshot<'_>],
    desired: Option<&str>,
) -> FleetSyncCounts {
    use crate::routes::launcher::{derive_sync_state, SyncState};
    let mut counts = FleetSyncCounts {
        total: agents.len() as u64,
        ..Default::default()
    };
    for a in agents {
        let Some(age) = a.heartbeat_age_secs else {
            counts.never_heartbeated += 1;
            continue;
        };
        // Same drift-arm derivation as the single-agent handler: at rest we
        // treat a persisted applied-vs-desired divergence as engine-reported.
        let engine_reported_stale =
            a.applied.is_some() && desired.is_some() && a.applied != desired;
        match derive_sync_state(a.applied, desired, Some(age), engine_reported_stale) {
            SyncState::InSync => counts.in_sync += 1,
            SyncState::Pending => counts.pending += 1,
            SyncState::Stale => counts.stale += 1,
            SyncState::Drifted => counts.drifted += 1,
        }
    }
    counts
}

/// GET /agents/engine-fleet-health  (MISSING-3).
///
/// Tenant-wide roll-up of the single-agent engine-health signal: counts every
/// non-deleted agent in the CALLER's tenant by its derived [`SyncState`], plus a
/// dedicated `never_heartbeated` bucket. Powers the fleet card (a separate fe
/// slice).
///
/// The staleness threshold ([`HEARTBEAT_STALE_SECS`]) is single-sourced in Rust:
/// we SELECT the raw heartbeat fields for every agent + the tenant's one desired
/// bundle hash, then fold each row through `derive_sync_state` — NEVER re-encode
/// the threshold in SQL (the recon flagged SQL duplication as a drift risk).
/// Fleet sizes are modest (tens–hundreds), so select-all-then-fold is fine.
///
/// O-1: endpoint device agents are counted by their device's heartbeat and the
/// bundle central last served them; an endpoint project's declared agent and
/// binaries discovered on a device are not enforcement points and are left
/// out (see [`fold_fleet`]).
///
/// Response: `{ total, in_sync, pending, stale, drifted, never_heartbeated,
/// offline }`.
/// Note `never_heartbeated` is its OWN bucket (not folded into `pending`); the
/// four `SyncState` buckets cover agents that HAVE heartbeated.
pub async fn get_engine_fleet_health(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    // STRICT tenant-scope: the caller's own tenant fleet only.
    let tenant_id = op.tenant_id.as_str();

    #[derive(sqlx::FromRow)]
    struct FleetRow {
        agent_id: String,
        applied_bundle_hash: String,
        heartbeat_at: String,
        framework: String,
        device_id: String,
        project_kind: String,
        device_heartbeat_at: String,
        device_status: String,
        governance_posture: String,
        served_hash: String,
        served_posture: String,
        has_served_posture: i32,
    }

    // O-1: endpoint device agents are counted by their DEVICE's heartbeat
    // and the bundle central served them (the shield does not send PDP
    // engine heartbeats), and agents that are not enforcement points are
    // left out — otherwise a healthy endpoint fleet reads "never connected".
    let rows: Vec<FleetRow> = sqlx::query_as(
        "SELECT \
            a.agent_id                                AS agent_id, \
            COALESCE(a.applied_bundle_hash, '')       AS applied_bundle_hash, \
            COALESCE(a.heartbeat_at, '')              AS heartbeat_at, \
            COALESCE(a.framework, '')                 AS framework, \
            COALESCE(a.device_id, '')                 AS device_id, \
            COALESCE(CAST(p.kind AS TEXT), '')        AS project_kind, \
            COALESCE(CAST(d.last_heartbeat_at AS TEXT), '') AS device_heartbeat_at, \
            COALESCE(d.status, '')                    AS device_status, \
            COALESCE(a.governance_posture, '')        AS governance_posture, \
            COALESCE(a.bundle_served_policy_hash, '') AS served_hash, \
            COALESCE(a.bundle_served_posture, '')     AS served_posture, \
            CASE WHEN a.bundle_served_posture IS NULL THEN 0 ELSE 1 END AS has_served_posture \
         FROM agents a \
         LEFT JOIN projects p ON p.project_id = a.project_id \
         LEFT JOIN devices d ON d.device_id = a.device_id AND d.tenant_id = a.tenant_id \
         WHERE a.tenant_id = $1 AND a.status != 'deleted' \
           AND COALESCE(d.status, '') <> 'terminated'",
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    // The tenant's single desired hash (one central-side value for the whole
    // fleet), resolved once — NOT per row.
    let desired =
        crate::routes::policy_distribution::policy_store(&state).desired_bundle_hash(tenant_id);

    let now = chrono::Utc::now();
    let age_of = |ts: &str| parse_db_timestamp(ts).map(|t| (now - t).num_seconds().max(0));
    // One policy-store read for the whole tenant (not one per device):
    // agent_id → the `policy_hash` its bundle carries. An agent with no
    // policy row is served the hash of "".
    let empty_policy_hash = crate::cedar_review::bundle_policy_hash("");
    let live_hashes: Result<std::collections::HashMap<String, String>, ()> = if rows
        .iter()
        .any(|r| fleet_role(&r.framework, &r.device_id, &r.project_kind) == FleetRole::Device)
    {
        match state.policy.store().list_tenant_policies(tenant_id).await {
            Ok(policies) => Ok(policies
                .into_iter()
                .map(|p| {
                    let h = crate::cedar_review::bundle_policy_hash(&p.cedar_source);
                    (p.agent_id, h)
                })
                .collect()),
            Err(e) => {
                tracing::warn!(error = %e, "fleet health: policy list failed");
                Err(())
            }
        }
    } else {
        Ok(std::collections::HashMap::new())
    };
    let mut members: Vec<FleetMember<'_>> = Vec::with_capacity(rows.len());
    for row in &rows {
        match fleet_role(&row.framework, &row.device_id, &row.project_kind) {
            FleetRole::NotAnEngine => members.push(FleetMember::NotAnEngine),
            FleetRole::Device => {
                // Fail-closed: a policy-store error reads as "not current".
                let fetched_current = match &live_hashes {
                    Ok(hashes) => {
                        let live = hashes
                            .get(row.agent_id.as_str())
                            .map_or(empty_policy_hash.as_str(), String::as_str);
                        row.served_hash == live
                            && row.has_served_posture != 0
                            && row.served_posture == row.governance_posture
                    }
                    Err(()) => false,
                };
                members.push(FleetMember::Device {
                    heartbeat_age_secs: age_of(&row.device_heartbeat_at),
                    disconnected: row.device_status == "disconnected",
                    fetched_current,
                });
            }
            FleetRole::Engine => {
                // `heartbeat_age_secs == None` ⇒ never heart-beated → its own
                // bucket. Portable parse (ENG-7-fix): Postgres renders the TEXT
                // `heartbeat_at` in its own space-separated form under
                // AnyPool, not rfc3339 — a live engine parsed as `None` here
                // would be miscounted `never_heartbeated`.
                let applied = if row.applied_bundle_hash.is_empty() {
                    None
                } else {
                    Some(row.applied_bundle_hash.as_str())
                };
                members.push(FleetMember::Engine(FleetAgentSnapshot {
                    applied,
                    heartbeat_age_secs: age_of(&row.heartbeat_at),
                }));
            }
        }
    }

    let counts = fold_fleet(&members, desired.as_deref());
    Ok(Json(serde_json::to_value(&counts).map_err(|e| {
        ApiError(agentum_core::AgentumError::Gateway(format!(
            "fleet counts serialize: {e}"
        )))
    })?))
}

/// Workspace-scoped agent list.
/// GET /workspaces/{ws_id}/agents → ProjectRead (cascaded via WorkspaceRead).
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/agents",
    tag = "agents",
    params(
        ("workspace_id" = uuid::Uuid, Path, description = "Workspace UUID"),
        ("status" = Option<String>, Query, description = "Filter by agent status"),
    ),
    responses((status = 200, description = "List of agents in this workspace")),
)]
pub async fn list_workspace_agents(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<WorkspaceAgentsPath>,
    Query(q): Query<ListAgentsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // 404 for a workspace outside the caller's tenant; rows are limited to
    // the workspace AND to the projects the caller may read (the same
    // per-caller allowlist the flat list applies).
    list_agents_in_scope(&state, &op, q, AgentListUrlScope::Workspace(p.workspace_id)).await
}

/// Project-scoped agent list (typically 0-1 rows
/// under the 1:1 agent/project invariant; plural shape preserved for FE).
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/projects/{project_id}/agents",
    tag = "agents",
    params(
        ("workspace_id" = uuid::Uuid, Path, description = "Workspace UUID"),
        ("project_id" = uuid::Uuid, Path, description = "Project UUID"),
        ("status" = Option<String>, Query, description = "Filter by agent status"),
    ),
    responses((status = 200, description = "List of agents (0-1 under 1:1 invariant)")),
)]
pub async fn list_project_agents(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<ProjectAgentsPath>,
    Query(q): Query<ListAgentsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // 404 unless the project is in this workspace + tenant; 403 unless the
    // caller may read the project; rows are limited to the project.
    list_agents_in_scope(
        &state,
        &op,
        q,
        AgentListUrlScope::Project {
            workspace_id: p.workspace_id,
            project_id: p.project_id,
        },
    )
    .await
}

/// Validate that `agent_id` belongs to the
/// `(workspace_id, project_id)` pair from the URL. 404 if the agent is
/// unknown, unattached, or attached to a different project. Reuses the
/// cached `agent_resolver` (5-min TTL, ~no DB load on the hot path).
pub(crate) async fn verify_agent_scope(
    state: &Arc<AppState>,
    p: &AgentScopedPath,
) -> Result<(), ApiError> {
    let scope = state
        .agent_resolver
        .resolve(&p.id.to_string())
        .await
        .map_err(agentum_core::AgentumError::Database)
        .map_err(ApiError)?
        .ok_or_else(|| {
            ApiError(agentum_core::AgentumError::NotFound(format!(
                "agent not found: {}",
                p.id
            )))
        })?;
    if scope.workspace_id != p.workspace_id || scope.project_id != p.project_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {}",
            p.id
        ))));
    }
    Ok(())
}

// ── project-scoped wrapper handlers ────────────
// Each wrapper validates the URL scope via `verify_agent_scope`, then
// delegates to the existing flat handler. The flat handlers retain
// their own `require_role` + tenant-ownership guards as defence in
// depth. Wrapping (rather than a full handler refactor) keeps the 100+
// inline lib tests that POST to `/api/v1/agents` green.

pub async fn get_agent_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    let agent_id = p.id;
    get_agent(State(state), Extension(op), Path(agent_id)).await
}

pub async fn update_agent_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    body: ValidJson<UpdateAgentRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let agent_id = p.id;
    update_agent(State(state), Extension(op), Path(agent_id), body).await
}

pub async fn update_agent_status_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    body: Json<UpdateStatusBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    let agent_id = p.id;
    update_agent_status(State(state), Extension(op), Path(agent_id), body).await
}

pub async fn kill_agent_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentKill,
    )
    .await
    .map_err(ApiError)?;
    let agent_id = p.id;
    kill_agent(State(state), Extension(op), Path(agent_id)).await
}

pub async fn rotate_credentials_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let agent_id = p.id;
    rotate_credentials(State(state), Extension(op), Path(agent_id)).await
}

pub async fn suspend_agent_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentSuspend,
    )
    .await
    .map_err(ApiError)?;
    let agent_id = p.id;
    suspend_agent(State(state), Extension(op), Path(agent_id)).await
}

pub async fn activate_agent_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let agent_id = p.id;
    activate_agent(State(state), Extension(op), Path(agent_id)).await
}

pub async fn quarantine_agent_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let agent_id = p.id;
    quarantine_agent(State(state), Extension(op), Path(agent_id)).await
}

pub async fn get_interception_health_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    let agent_id = p.id;
    get_interception_health(State(state), Extension(op), Path(agent_id)).await
}

// ── GOVERNED-CAPABILITY-LIFECYCLE Phase 1: observe → declare promote loop ──
//
// The operator-gated loop that promotes OBSERVED tool-calls into an agent's
// `declared_tools` allowlist. Two endpoints, both project-scoped:
//
//   * `GET  .../declared-tools/candidates` (ProjectAuditRead) — surfaces the
//     agent's observed tool-CALLS (filtered to `TOOL_CALL_EVENT_TYPES`, so NO
//     model names / governance verbs), each marked `already_declared` vs
//     `drift` (observed-but-undeclared).
//   * `POST .../declared-tools/promote` (ProjectAgentConfigure) — promotes an
//     operator-selected subset into `declared_tools`. Each requested tool MUST
//     be a real observed tool-call (validated against the same observed set),
//     so a governance verb (`revision_approve`, …) can NEVER be promoted. The
//     validated set is UNIONed with the existing `declared_tools` and written
//     through the EXISTING declared-tools write path (`update_agent`, which
//     routes through the revisions orchestrator) so `require_two_person` is
//     respected (applied-live or queued-awaiting-approval) and the change
//     propagates to the `EnforcementBundle` (R22/PDP pick up the new set).

/// One promote-candidate: an observed tool-call for the agent, tagged with
/// whether it is already in `declared_tools` (`already_declared`) or is drift
/// (observed-but-not-declared).
#[derive(Debug, Serialize)]
pub struct DeclaredToolCandidate {
    pub tool: String,
    pub event_count: u64,
    pub denied_count: u64,
    pub distinct_sessions: u64,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
    /// `true` when `tool` is already in the agent's `declared_tools`.
    pub already_declared: bool,
    /// `true` when `tool` is observed but NOT declared (drift) — i.e. the
    /// complement of `already_declared`. Surfaced explicitly so the console
    /// can highlight drift without recomputing.
    pub drift: bool,
}

/// Body for `POST .../declared-tools/promote`: the operator-selected candidate
/// tool names to promote into `declared_tools`.
#[derive(Debug, Deserialize)]
pub struct PromoteDeclaredToolsBody {
    pub tools: Vec<String>,
}

/// Load the agent's observed tool-CALL names (the promote-candidate set).
///
/// Returns the deduped set of `tool` values from `list_observed_tool_calls`
/// (already filtered to `TOOL_CALL_EVENT_TYPES`). The bool flags on each
/// candidate are layered on at the call site against the agent's current
/// `declared_tools`.
async fn load_observed_tool_calls(
    state: &Arc<AppState>,
    tenant_id: &str,
    project_id: &uuid::Uuid,
    agent_id: &uuid::Uuid,
) -> Result<Vec<agentum_audit::ObservedToolCallRow>, ApiError> {
    let project_id_str = project_id.to_string();
    let agent_id_str = agent_id.to_string();
    state
        .audit_store
        .list_observed_tool_calls(
            tenant_id,
            Some(&agent_id_str),
            Some(&project_id_str),
            None,
            None,
            200,
        )
        .await
        .map_err(ApiError)
}

/// Pure candidate-derivation: tag each observed tool-CALL row `already_declared`
/// / `drift` against the agent's current `declared_tools`.
///
/// This is the SINGLE source of the "observed minus declared" logic. Both the
/// per-agent `list_declared_tool_candidates_scoped` and the workspace
/// drift-summary aggregate call it so the two views stay byte-identical — the
/// aggregate never re-derives drift on its own.
fn build_tool_candidates(
    observed: Vec<agentum_audit::ObservedToolCallRow>,
    declared: &std::collections::HashSet<&str>,
) -> Vec<DeclaredToolCandidate> {
    observed
        .into_iter()
        .map(|r| {
            let already_declared = declared.contains(r.tool.as_str());
            DeclaredToolCandidate {
                already_declared,
                drift: !already_declared,
                tool: r.tool,
                event_count: r.event_count,
                denied_count: r.denied_count,
                distinct_sessions: r.distinct_sessions,
                last_seen_at: r.last_seen_at,
            }
        })
        .collect()
}

/// Pure promote core: validate the requested tools against the observed
/// tool-call set, then UNION the validated set with the existing declared
/// tools.
///
/// * `Err(rejected)` — one or more requested names are NOT in `observed`
///   (never-seen tool OR a governance verb the candidate filter excluded);
///   the caller returns 400 and writes NOTHING. `rejected` preserves request
///   order and is deduped.
/// * `Ok(new_declared)` — every requested name is a real observed tool-call;
///   the returned set is the sorted, deduped union of `existing` + requested.
///
/// DB-free + side-effect-free so the validation + union invariants are
/// unit-testable without a live Postgres/ClickHouse harness.
fn promote_declared_tools_core(
    existing: &[String],
    requested: &[String],
    observed: &std::collections::HashSet<&str>,
) -> Result<Vec<String>, Vec<String>> {
    let mut rejected: Vec<String> = Vec::new();
    let mut seen_reject: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for t in requested {
        if !observed.contains(t.as_str()) && seen_reject.insert(t.as_str()) {
            rejected.push(t.clone());
        }
    }
    if !rejected.is_empty() {
        return Err(rejected);
    }

    let mut union: std::collections::BTreeSet<String> = existing.iter().cloned().collect();
    for t in requested {
        union.insert(t.clone());
    }
    Ok(union.into_iter().collect())
}

/// `GET /workspaces/:workspace_id/projects/:project_id/agents/:id/declared-tools/candidates`
///
/// List the agent's observed tool-CALL promote candidates, each tagged
/// `already_declared` / `drift`. Gated by `ProjectAuditRead` (reading observed
/// tools is an audit read, mirroring `customer-tools`).
pub async fn list_declared_tool_candidates_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAuditRead,
    )
    .await
    .map_err(ApiError)?;

    let existing = state.registry.lookup(&p.id).await?;
    if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {}",
            p.id
        ))));
    }
    let declared: std::collections::HashSet<&str> =
        existing.declared_tools.iter().map(String::as_str).collect();

    let observed = load_observed_tool_calls(&state, &op.tenant_id, &p.project_id, &p.id).await?;
    let candidates = build_tool_candidates(observed, &declared);

    let drift_count = candidates.iter().filter(|c| c.drift).count();
    Ok(Json(serde_json::json!({
        "agent_id": p.id.to_string(),
        "declared_tools": existing.declared_tools,
        "candidates": candidates,
        "drift_count": drift_count,
    })))
}

/// `POST /workspaces/:workspace_id/projects/:project_id/agents/:id/declared-tools/promote`
///
/// Promote operator-selected observed tool-calls into the agent's
/// `declared_tools`. Gated by `ProjectAgentConfigure` (ProjectAdmin) — the
/// same write gate as Edit Agent.
///
/// Validation: every requested tool MUST be a real observed tool-call for this
/// agent (in the `list_observed_tool_calls` set). A name that is not observed
/// — a never-seen tool OR a governance verb that the candidate filter
/// excluded — is rejected with 422 and NOTHING is written.
///
/// The validated set is UNIONed with the existing `declared_tools` (sorted,
/// deduped) and written through `update_agent`, so the revisions orchestrator
/// applies it live (or queues it `awaiting_approval` under `require_two_person`)
/// and the new set propagates to the `EnforcementBundle`.
pub async fn promote_declared_tools_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    ValidJson(body): ValidJson<PromoteDeclaredToolsBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;

    if body.tools.is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "promote: `tools` must contain at least one tool name".into(),
        )));
    }

    let existing = state.registry.lookup(&p.id).await?;
    if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {}",
            p.id
        ))));
    }

    // The observed tool-CALL set is the ONLY admissible promote source. Build
    // it once and validate every requested name against it. Anything not in
    // the set — a never-observed tool OR a governance verb the candidate
    // filter excluded — is rejected; nothing is written.
    let observed = load_observed_tool_calls(&state, &op.tenant_id, &p.project_id, &p.id).await?;
    let observed_set: std::collections::HashSet<&str> =
        observed.iter().map(|r| r.tool.as_str()).collect();

    // Validate + union via the pure core. A rejected name (never-observed or a
    // governance verb the candidate filter excluded) yields 400 and NOTHING is
    // written.
    let new_declared =
        promote_declared_tools_core(&existing.declared_tools, &body.tools, &observed_set).map_err(
            |rejected| {
                ApiError(agentum_core::AgentumError::BadRequest(format!(
                    "promote: {} requested tool(s) are not observed tool-calls for this agent \
                     (only real observed tool-calls may be promoted): {}",
                    rejected.len(),
                    rejected.join(", ")
                )))
            },
        )?;

    // Write through the EXISTING declared-tools path: `update_agent` routes
    // the change through the revisions orchestrator (respects
    // `require_two_person`) and `AgentMetadataApplyStep` propagates it to the
    // `EnforcementBundle` on the live path.
    let req = UpdateAgentRequest {
        declared_tools: Some(new_declared.clone()),
        ..Default::default()
    };
    let agent_id = p.id;
    let outcome = update_agent(State(state), Extension(op), Path(agent_id), ValidJson(req)).await?;

    Ok(Json(serde_json::json!({
        "agent_id": agent_id.to_string(),
        "declared_tools": new_declared,
        "promoted": body.tools,
        "revision": outcome.0,
    })))
}

// ── GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13: observe → grant MCP-SERVER loop ──
//
// The MCP analogue of the Phase 1 declared-tools promote loop. Surfaces an
// agent's OBSERVED MCP-server calls (from the W14 `mcp_server_id` audit column,
// rolled up by `AuditStore::list_observed_mcp_servers`) and lets a
// ProjectAdmin grant the agent access to the observed-but-ungranted ones via
// the EXISTING `mcp_server_store::grant_access` path, ROUTED THROUGH the
// revisions orchestrator (so `require_two_person` is respected).
//
//   * `GET  .../mcp-servers/candidates` (ProjectAuditRead) — observed MCP
//     servers/tools, each tagged `granted` vs `drift` by reconciling against
//     `mcp_server_access` (`server_store::list_declared_servers_reconciled`),
//     plus a `drift_count`.
//   * `POST .../mcp-servers/promote` (ProjectAgentConfigure) — grants access to
//     the operator-selected observed-but-ungranted servers. Each requested
//     server id MUST be a real observed MCP server for this agent (validated
//     against the same observed set), so a non-observed / spoofed server id can
//     never be granted.

/// One MCP-server promote candidate: an observed MCP server/tool for the agent,
/// tagged with whether the agent already holds an `mcp_server_access` grant for
/// it (`granted`) or it is drift (observed-but-ungranted).
#[derive(Debug, Serialize)]
pub struct McpServerCandidate {
    /// Canonical MCP server id (the W14 `mcp_server_id` audit column).
    pub server_id: String,
    /// Wire-form tool name observed on this server.
    pub tool: String,
    pub call_count: u64,
    pub denied_count: u64,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
    /// `true` when the agent already holds an active `mcp_server_access` grant
    /// for `server_id` (reconciled via `list_declared_servers_reconciled`).
    pub granted: bool,
    /// `true` when `server_id` is observed but NOT granted (drift) — the
    /// complement of `granted`. Surfaced explicitly so the console can
    /// highlight drift without recomputing.
    pub drift: bool,
}

/// Body for `POST .../mcp-servers/promote`: the operator-selected observed MCP
/// server ids to grant the agent access to. Optional `allowed_tools` scopes the
/// grant; absent / empty means full access (`["*"]`), matching
/// `mcp_servers::grant_access`.
#[derive(Debug, Deserialize)]
pub struct PromoteMcpServersBody {
    pub server_ids: Vec<String>,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
}

/// Load the agent's observed MCP-server rollup (the MCP promote-candidate set).
async fn load_observed_mcp_servers(
    state: &Arc<AppState>,
    tenant_id: &str,
    project_id: &uuid::Uuid,
    agent_id: &uuid::Uuid,
) -> Result<Vec<agentum_audit::ObservedMcpServerRow>, ApiError> {
    let project_id_str = project_id.to_string();
    let agent_id_str = agent_id.to_string();
    state
        .audit_store
        .list_observed_mcp_servers(
            tenant_id,
            Some(&agent_id_str),
            Some(&project_id_str),
            None,
            None,
            200,
        )
        .await
        .map_err(ApiError)
}

/// Pure validation core for the MCP promote: every requested server id MUST be
/// a real observed MCP server for this agent.
///
/// * `Err(rejected)` — one or more requested ids are NOT in `observed` (a
///   never-observed / spoofed server id); the caller returns 400 and grants
///   NOTHING. `rejected` preserves request order and is deduped.
/// * `Ok(to_grant)` — every requested id is observed; the returned vec is the
///   deduped, request-ordered set to grant.
///
/// DB-free + side-effect-free so the validation invariant is unit-testable
/// without a live Postgres/ClickHouse harness.
fn validate_mcp_promote_core(
    requested: &[String],
    observed: &std::collections::HashSet<&str>,
) -> Result<Vec<String>, Vec<String>> {
    let mut rejected: Vec<String> = Vec::new();
    let mut seen_reject: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for s in requested {
        if !observed.contains(s.as_str()) && seen_reject.insert(s.as_str()) {
            rejected.push(s.clone());
        }
    }
    if !rejected.is_empty() {
        return Err(rejected);
    }

    let mut to_grant: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for s in requested {
        if seen.insert(s.as_str()) {
            to_grant.push(s.clone());
        }
    }
    Ok(to_grant)
}

/// `GET /workspaces/:workspace_id/projects/:project_id/agents/:id/mcp-servers/candidates`
///
/// List the agent's observed MCP-server promote candidates, each tagged
/// `granted` / `drift`. Gated by `ProjectAuditRead` (reading observed MCP
/// servers is an audit read, mirroring `declared-tools/candidates`).
pub async fn list_mcp_server_candidates_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAuditRead,
    )
    .await
    .map_err(ApiError)?;

    let existing = state.registry.lookup(&p.id).await?;
    if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {}",
            p.id
        ))));
    }

    // Reconcile against the operator-managed grant tables to build the set of
    // server ids the agent already holds an active grant for. Reuses the
    // existing `list_declared_servers_reconciled` machinery (the SEE half of
    // the MCP module) — a pure read that never mutates grants.
    let reconciled = state
        .mcp_server_store
        .list_declared_servers_reconciled(&p.id.to_string(), &op.tenant_id)
        .await
        .map_err(ApiError)?;
    let granted_server_ids: std::collections::HashSet<String> = reconciled
        .iter()
        .filter(|d| d.enforcement_state == "granted")
        .filter_map(|d| d.mcp_server_id.clone())
        .collect();

    let observed = load_observed_mcp_servers(&state, &op.tenant_id, &p.project_id, &p.id).await?;
    let candidates: Vec<McpServerCandidate> = observed
        .into_iter()
        .map(|r| {
            let granted = granted_server_ids.contains(&r.server_id);
            McpServerCandidate {
                granted,
                drift: !granted,
                server_id: r.server_id,
                tool: r.tool,
                call_count: r.call_count,
                denied_count: r.denied_count,
                last_seen_at: r.last_seen_at,
            }
        })
        .collect();

    let drift_count = candidates.iter().filter(|c| c.drift).count();
    Ok(Json(serde_json::json!({
        "agent_id": p.id.to_string(),
        "candidates": candidates,
        "drift_count": drift_count,
    })))
}

/// `POST /workspaces/:workspace_id/projects/:project_id/agents/:id/mcp-servers/promote`
///
/// Grant the agent access to operator-selected observed MCP servers. Gated by
/// `ProjectAgentConfigure` (ProjectAdmin) — the same write gate as Edit Agent.
///
/// Validation: every requested server id MUST be a real observed MCP server for
/// this agent (in the `list_observed_mcp_servers` set). A non-observed / spoofed
/// id is rejected with 400 and NOTHING is granted. Each validated server is
/// granted via `mcp_servers::grant_mcp_access_via_revision`, which routes the
/// `mcp_server_store::grant_access` write through the revisions orchestrator
/// (applied-live or queued `awaiting_approval` under `require_two_person`) and
/// propagates the new grant to the `EnforcementBundle`.
pub async fn promote_mcp_servers_scoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    ValidJson(body): ValidJson<PromoteMcpServersBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_agent_scope(&state, &p).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &p.id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;

    if body.server_ids.is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "promote: `server_ids` must contain at least one MCP server id".into(),
        )));
    }

    let existing = state.registry.lookup(&p.id).await?;
    if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {}",
            p.id
        ))));
    }

    // The observed MCP-server set is the ONLY admissible promote source. Build
    // it once and validate every requested server id against it. Anything not
    // in the set — a never-observed / spoofed server id — is rejected; NOTHING
    // is granted.
    let observed = load_observed_mcp_servers(&state, &op.tenant_id, &p.project_id, &p.id).await?;
    let observed_set: std::collections::HashSet<&str> =
        observed.iter().map(|r| r.server_id.as_str()).collect();

    let to_grant =
        validate_mcp_promote_core(&body.server_ids, &observed_set).map_err(|rejected| {
            ApiError(agentum_core::AgentumError::BadRequest(format!(
                "promote: {} requested server id(s) are not observed MCP servers for this agent \
             (only real observed MCP servers may be promoted): {}",
                rejected.len(),
                rejected.join(", ")
            )))
        })?;

    // FIX 2 (least-privilege): each server's grant defaults to the SPECIFIC
    // observed tool(s) for THAT server — what the agent was actually seen using
    // — not a whole-server "*". An explicit `allowed_tools` in the body overrides
    // for every server. The tool ids are the observed wire-form names, the same
    // strings the grant fence matches against the canonical resource, so the
    // grant covers exactly the observed call. Computed per-server in the loop.
    let body_override = body.allowed_tools.clone().filter(|t| !t.is_empty());

    // Grant each validated server via the orchestrator-routed write. The first
    // failure surfaces (nothing is rolled back across servers — each grant is
    // its own revision proposal, the same per-server semantics the operator
    // grant UI has). Collect the per-server outcome for the response.
    let mut grants: Vec<serde_json::Value> = Vec::with_capacity(to_grant.len());
    for server_id in &to_grant {
        let allowed_tools = match &body_override {
            Some(ov) => ov.clone(),
            None => {
                let mut tools: Vec<String> = observed
                    .iter()
                    .filter(|r| &r.server_id == server_id)
                    .map(|r| r.tool.clone())
                    .collect();
                tools.sort();
                tools.dedup();
                if tools.is_empty() {
                    vec!["*".to_string()]
                } else {
                    tools
                }
            }
        };
        let outcome = crate::routes::mcp_servers::grant_mcp_access_via_revision(
            &state,
            &op,
            server_id,
            p.id,
            allowed_tools.clone(),
            format!("Promote observed MCP server {server_id} → agent {}", p.id),
        )
        .await?;
        let queued = matches!(
            outcome,
            agentum_revisions::ProposalOutcome::QueuedAwaitingApproval { .. }
        );
        grants.push(serde_json::json!({
            "server_id": server_id,
            "allowed_tools": allowed_tools,
            "queued": queued,
            "revision": serde_json::to_value(&outcome).unwrap_or_else(|_| serde_json::json!({})),
        }));
    }

    Ok(Json(serde_json::json!({
        "agent_id": p.id.to_string(),
        "promoted": to_grant,
        "grants": grants,
    })))
}

// ── GOV-4: workspace drift-summary aggregate (replaces the client N+1) ──
//
// The Wave-2.5 drift-review board previously fanned out 2 HTTP requests PER
// agent (candidates + declared) to build a workspace roll-up. This single
// endpoint returns, for every agent in the workspace the caller may read, the
// observed-but-undeclared (`drift`) tool candidates — computed via the SAME
// `build_tool_candidates` helper the per-agent endpoint uses, over ONE grouped
// ClickHouse query (`list_observed_tool_calls_grouped`) rather than per-agent
// round-trips.

/// One Postgres row: an agent in the workspace, joined to its project. The
/// candidate set is layered on from the grouped ClickHouse result.
///
/// `declared_tools` is the raw `TEXT` column (a JSON array string, `'[]'` by
/// default — mig 001), decoded to a `Vec<String>` in `declared_tools_vec()`.
/// Kept as `String` because `state.pool` is an `AnyPool` that cannot decode a
/// Postgres array type directly (mirrors the mig-215 note).
#[derive(sqlx::FromRow, Clone)]
struct WorkspaceAgentRow {
    agent_id: String,
    project_id: String,
    name: String,
    declared_tools: String,
}

impl WorkspaceAgentRow {
    /// Parse the JSON-array `declared_tools` text into a `Vec<String>`.
    /// Malformed / empty text degrades to an empty set (never a hard error) —
    /// an undecodable column just means "no declared tools yet", which yields
    /// maximal drift rather than masking it.
    fn declared_tools_vec(&self) -> Vec<String> {
        serde_json::from_str::<Vec<String>>(&self.declared_tools).unwrap_or_default()
    }
}

/// One agent's drift roll-up in the workspace drift-summary response.
#[derive(Debug, Serialize)]
struct DriftSummaryAgent {
    agent_id: String,
    project_id: String,
    agent_name: String,
    candidate_count: usize,
    /// The DRIFT candidates (observed-but-undeclared). Already-declared tools
    /// are excluded — they are not drift.
    candidates: Vec<DeclaredToolCandidate>,
}

/// The full workspace drift-summary aggregate.
#[derive(Debug, Serialize)]
struct DriftSummary {
    workspace_id: String,
    agents: Vec<DriftSummaryAgent>,
    total_candidates: usize,
    total_agents_with_drift: usize,
}

/// Pure aggregate builder: fold the workspace's agents + the (bucketed)
/// grouped observed rows into the drift-summary. Uses the SAME
/// `build_tool_candidates` derivation the per-agent endpoint uses, then keeps
/// only DRIFT candidates. DB-free + side-effect-free so the roll-up + counts
/// are unit-testable without a live Postgres/ClickHouse harness.
fn build_drift_summary(
    workspace_id: uuid::Uuid,
    agents: &[WorkspaceAgentRow],
    mut observed_by_agent: std::collections::HashMap<
        String,
        Vec<agentum_audit::ObservedToolCallRow>,
    >,
) -> DriftSummary {
    let mut total_candidates: usize = 0;
    let mut total_agents_with_drift: usize = 0;
    let mut agents_out: Vec<DriftSummaryAgent> = Vec::with_capacity(agents.len());
    for a in agents {
        let declared_vec = a.declared_tools_vec();
        let declared: std::collections::HashSet<&str> =
            declared_vec.iter().map(String::as_str).collect();
        let observed = observed_by_agent.remove(&a.agent_id).unwrap_or_default();
        let candidates = build_tool_candidates(observed, &declared);
        // The roll-up surfaces DRIFT candidates (observed-but-undeclared);
        // already-declared tools are not drift and are excluded from the board.
        let drift: Vec<DeclaredToolCandidate> =
            candidates.into_iter().filter(|c| c.drift).collect();
        let candidate_count = drift.len();
        total_candidates += candidate_count;
        if candidate_count > 0 {
            total_agents_with_drift += 1;
        }
        agents_out.push(DriftSummaryAgent {
            agent_id: a.agent_id.clone(),
            project_id: a.project_id.clone(),
            agent_name: a.name.clone(),
            candidate_count,
            candidates: drift,
        });
    }
    DriftSummary {
        workspace_id: workspace_id.to_string(),
        agents: agents_out,
        total_candidates,
        total_agents_with_drift,
    }
}

/// Enumerate the workspace's non-deleted agents (join `agents`→`projects` on
/// `projects.workspace_id`), strictly tenant-scoped. Postgres via `state.pool`.
async fn load_workspace_agents(
    state: &Arc<AppState>,
    tenant_id: &str,
    workspace_id: uuid::Uuid,
) -> Result<Vec<WorkspaceAgentRow>, ApiError> {
    let rows = sqlx::query_as::<_, WorkspaceAgentRow>(
        "SELECT a.agent_id::text          AS agent_id, \
                a.project_id::text         AS project_id, \
                a.name                     AS name, \
                COALESCE(a.declared_tools, '[]') AS declared_tools \
         FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE p.workspace_id = $1::uuid \
           AND a.tenant_id    = $2 \
           AND a.status      != 'deleted' \
           AND p.deleted_at IS NULL \
         ORDER BY a.name",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)
    .map_err(ApiError)?;
    Ok(rows)
}

/// `GET /workspaces/:workspace_id/declared-tools/drift-summary`
///
/// Per-agent roll-up of observed-but-undeclared tool candidates for the whole
/// workspace. Gated by `WorkspaceAuditRead` (a workspace spans projects, so we
/// require the workspace-level read role, mirroring the other `/workspaces/:ws`
/// read endpoints). Tenant-scoped: the workspace must belong to `op.tenant_id`.
pub async fn workspace_declared_tools_drift_summary(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<WorkspaceAgentsPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Workspace-level read RBAC + tenant-scope. `effective_actions` over the
    // `ResourceRef::Workspace` resolves the caller's grants at the workspace;
    // a cross-tenant / unknown workspace fails closed here.
    let cascade = crate::routes::projects::lookup_cascade_for_workspace(
        &state.workspaces_pg_pool,
        p.workspace_id,
        &op.tenant_id,
    )
    .await;
    let resource = crate::middleware::scope_access::ResourceRef::Workspace {
        tenant_id: op.tenant_id.clone(),
        workspace_id: p.workspace_id,
        cascade_tenant_admins: cascade,
    };
    // Scope-aware: an agent-scoped key holds no workspace-plane action, so it
    // never reads a workspace-wide roll-up through its creator's grants.
    let actions = crate::middleware::scope_access::effective_actions_for_op(&state, &op, &resource)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&crate::middleware::scope_access::Action::WorkspaceAuditRead) {
        return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
            format!("WorkspaceAuditRead on workspace {}", p.workspace_id),
        )));
    }

    let agents = load_workspace_agents(&state, &op.tenant_id, p.workspace_id).await?;
    if agents.is_empty() {
        let empty = build_drift_summary(p.workspace_id, &[], std::collections::HashMap::new());
        return Ok(Json(serde_json::to_value(&empty).map_err(|e| {
            ApiError(agentum_core::AgentumError::Config(format!(
                "serialize drift summary: {e}"
            )))
        })?));
    }

    // ONE grouped ClickHouse query over the workspace's agents (replaces the
    // per-agent N+1). Bucket the flat result back per agent_id.
    let agent_ids: Vec<String> = agents.iter().map(|a| a.agent_id.clone()).collect();
    let grouped = state
        .audit_store
        .list_observed_tool_calls_grouped(&op.tenant_id, &agent_ids, 200)
        .await
        .map_err(ApiError)?;
    let mut observed_by_agent: std::collections::HashMap<
        String,
        Vec<agentum_audit::ObservedToolCallRow>,
    > = std::collections::HashMap::new();
    for r in grouped {
        observed_by_agent
            .entry(r.agent_id)
            .or_default()
            .push(agentum_audit::ObservedToolCallRow {
                tool: r.tool,
                event_count: r.event_count,
                denied_count: r.denied_count,
                distinct_sessions: r.distinct_sessions,
                last_seen_at: r.last_seen_at,
            });
    }

    let summary = build_drift_summary(p.workspace_id, &agents, observed_by_agent);
    Ok(Json(serde_json::to_value(&summary).map_err(|e| {
        ApiError(agentum_core::AgentumError::Config(format!(
            "serialize drift summary: {e}"
        )))
    })?))
}

// ── GOV-4: bulk-promote declared tools across a workspace ──
//
// One-action promote for the drift-review board. Fans out over a batch of
// `{agent_id, tools[]}` items. CRUX (the security-critical invariant): the
// `ProjectAgentConfigure` gate is checked PER agent's project, NOT once at the
// workspace level — an operator may hold the configure grant on some projects
// in the workspace but not others (cross-project permission asymmetry). Each
// item is best-effort: a forbidden / rejected / errored agent is reported in
// its per-agent result and the batch continues — one bad agent never 500s the
// whole request. Every dispatch goes through the SAME `update_agent` revisions
// path the per-agent promote uses, so `require_two_person` is honored (an
// agent can come back `queued_awaiting_approval`) and each promotion is audited
// by the existing apply step.

/// One `{agent_id, tools[]}` item in a bulk-promote request.
#[derive(Debug, Deserialize)]
pub struct BulkPromoteItem {
    pub agent_id: uuid::Uuid,
    pub tools: Vec<String>,
}

/// Body for `POST /workspaces/:ws/declared-tools/bulk-promote`.
#[derive(Debug, Deserialize)]
pub struct BulkPromoteBody {
    pub items: Vec<BulkPromoteItem>,
}

/// The per-agent outcome of a bulk-promote item. `serde` tag `outcome` mirrors
/// the per-agent promote UX vocabulary; `promoted` / `queued` / `failed` are
/// bucketed from these at the top level.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum BulkPromoteOutcome {
    /// Applied live (fast path) — revision is `live`.
    Promoted,
    /// Routed through Revisions but sits `awaiting_approval` under
    /// `require_two_person`.
    QueuedAwaitingApproval,
    /// The caller lacks `ProjectAgentConfigure` on this agent's project.
    Forbidden,
    /// One or more requested tools are not observed tool-calls for this agent.
    Rejected,
    /// An unexpected error dispatching this agent (surfaced, batch continues).
    Error,
}

/// Classify a `ProposalOutcome` JSON value (as returned by `update_agent`) into
/// the bulk vocabulary. Pure so the applied/queued bucketing is unit-testable.
fn classify_proposal_outcome(outcome: &serde_json::Value) -> BulkPromoteOutcome {
    match outcome.get("outcome").and_then(|v| v.as_str()) {
        Some("queued_awaiting_approval") => BulkPromoteOutcome::QueuedAwaitingApproval,
        Some("applied_live") => BulkPromoteOutcome::Promoted,
        // Any other applied-class status is a live application.
        _ => BulkPromoteOutcome::Promoted,
    }
}

/// Tally a set of per-agent outcomes into the top-level counts. `promoted` =
/// applied-live, `queued` = awaiting-approval, `failed` = forbidden / rejected
/// / error. Pure so the count bucketing is unit-testable without a DB.
fn bulk_promote_counts(outcomes: &[BulkPromoteOutcome]) -> (usize, usize, usize) {
    let mut promoted = 0;
    let mut queued = 0;
    let mut failed = 0;
    for o in outcomes {
        match o {
            BulkPromoteOutcome::Promoted => promoted += 1,
            BulkPromoteOutcome::QueuedAwaitingApproval => queued += 1,
            BulkPromoteOutcome::Forbidden
            | BulkPromoteOutcome::Rejected
            | BulkPromoteOutcome::Error => failed += 1,
        }
    }
    (promoted, queued, failed)
}

/// `POST /workspaces/:workspace_id/declared-tools/bulk-promote`
///
/// Promote observed tool-calls into `declared_tools` for a batch of agents in
/// one action. Per-agent RBAC (`ProjectAgentConfigure` on THAT agent's
/// project), per-agent observed-tool validation, per-agent dispatch through the
/// Revisions orchestrator. Best-effort: partial failures are reported, never
/// aborted. Returns per-agent results + `{promoted, queued, failed}` counts.
pub async fn workspace_bulk_promote_declared_tools(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<WorkspaceAgentsPath>,
    ValidJson(body): ValidJson<BulkPromoteBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.items.is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "bulk-promote: `items` must contain at least one agent".into(),
        )));
    }
    if body.items.len() > 200 {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "bulk-promote: too many items (max 200)".into(),
        )));
    }

    let mut results: Vec<serde_json::Value> = Vec::with_capacity(body.items.len());
    let mut outcomes: Vec<BulkPromoteOutcome> = Vec::with_capacity(body.items.len());

    for item in &body.items {
        let agent_id = item.agent_id;
        let (outcome, error): (BulkPromoteOutcome, Option<String>) =
            promote_one_agent_bulk(&state, &op, p.workspace_id, item).await;
        let mut entry = serde_json::json!({
            "agent_id": agent_id.to_string(),
        });
        // Merge the tagged outcome so the wire shape is
        // `{ agent_id, outcome, error? }`.
        if let (Some(obj), serde_json::Value::Object(tag)) = (
            entry.as_object_mut(),
            serde_json::to_value(&outcome).unwrap_or_else(|_| serde_json::json!({})),
        ) {
            for (k, v) in tag {
                obj.insert(k, v);
            }
            if let Some(e) = error {
                obj.insert("error".to_string(), serde_json::Value::String(e));
            }
        }
        results.push(entry);
        outcomes.push(outcome);
    }

    let (promoted, queued, failed) = bulk_promote_counts(&outcomes);
    Ok(Json(serde_json::json!({
        "results": results,
        "promoted": promoted,
        "queued": queued,
        "failed": failed,
    })))
}

/// Promote a single bulk item, returning its classified outcome (+ optional
/// error message). Never propagates an error — every failure mode maps to a
/// `BulkPromoteOutcome` so the batch is strictly best-effort.
async fn promote_one_agent_bulk(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: uuid::Uuid,
    item: &BulkPromoteItem,
) -> (BulkPromoteOutcome, Option<String>) {
    let agent_id = item.agent_id;
    let agent_id_str = agent_id.to_string();

    // Tenant-scope + workspace/project membership: the agent must live in this
    // workspace and this tenant. Existence-masked as a rejected item (never a
    // cross-tenant / cross-workspace leak).
    let scope = match state.agent_resolver.resolve(&agent_id_str).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return (
                BulkPromoteOutcome::Rejected,
                Some(format!("agent {agent_id} not found in this workspace")),
            );
        }
        Err(e) => {
            return (
                BulkPromoteOutcome::Error,
                Some(format!("resolve failed: {e}")),
            )
        }
    };
    if scope.tenant_id != op.tenant_id || scope.workspace_id != workspace_id {
        return (
            BulkPromoteOutcome::Rejected,
            Some(format!("agent {agent_id} not found in this workspace")),
        );
    }

    // CRUX: check `ProjectAgentConfigure` for THIS agent's project. An operator
    // with the grant on some projects but not others is forbidden per-agent.
    if let Err(e) = crate::middleware::scope_access::require_project_action_for_agent(
        state,
        op,
        &agent_id_str,
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    {
        // Both PermissionDenied and NotFound (cross-tenant mask) surface as a
        // non-fatal forbidden item — the batch continues.
        return (BulkPromoteOutcome::Forbidden, Some(e.to_string()));
    }

    if item.tools.is_empty() {
        return (
            BulkPromoteOutcome::Rejected,
            Some("no tools requested for this agent".into()),
        );
    }

    let existing = match state.registry.lookup(&agent_id).await {
        Ok(a) => a,
        Err(e) => {
            return (
                BulkPromoteOutcome::Error,
                Some(format!("lookup failed: {e}")),
            )
        }
    };

    // Validate each requested tool against THIS agent's observed candidate set
    // (the same source + validation the per-agent promote uses). A never-seen
    // tool or a governance verb is rejected — nothing is written for this agent.
    let observed =
        match load_observed_tool_calls(state, &op.tenant_id, &scope.project_id, &agent_id).await {
            Ok(o) => o,
            Err(e) => {
                return (
                    BulkPromoteOutcome::Error,
                    Some(format!("observed lookup failed: {}", e.0)),
                )
            }
        };
    let observed_set: std::collections::HashSet<&str> =
        observed.iter().map(|r| r.tool.as_str()).collect();
    let new_declared =
        match promote_declared_tools_core(&existing.declared_tools, &item.tools, &observed_set) {
            Ok(set) => set,
            Err(rejected) => {
                return (
                    BulkPromoteOutcome::Rejected,
                    Some(format!(
                        "{} requested tool(s) are not observed tool-calls for this agent: {}",
                        rejected.len(),
                        rejected.join(", ")
                    )),
                );
            }
        };

    // Dispatch through the EXISTING `update_agent` revisions path (honors
    // `require_two_person`, audits, propagates the bundle). Clone `op` per item.
    let req = UpdateAgentRequest {
        declared_tools: Some(new_declared),
        ..Default::default()
    };
    match update_agent(
        State(state.clone()),
        Extension(op.clone()),
        Path(agent_id),
        ValidJson(req),
    )
    .await
    {
        Ok(Json(outcome)) => (classify_proposal_outcome(&outcome), None),
        Err(e) => (BulkPromoteOutcome::Error, Some(e.0.to_string())),
    }
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route("/agents", post(register_agent))
        .route("/agents", get(list_agents))
        .route("/agents/stats", get(agent_stats))
        // MISSING-3 — tenant-wide engine-fleet roll-up (counts by sync_state).
        // Static segment; registered before `/agents/:id` so it is not
        // shadowed by the param route.
        .route("/agents/engine-fleet-health", get(get_engine_fleet_health))
        .route("/agents/:id", get(get_agent).put(update_agent))
        .route(
            "/agents/:id/interception-health",
            get(get_interception_health),
        )
        .route("/agents/:id/engine-health", get(get_engine_health))
        .route(
            "/agents/:id/onboarding-readiness",
            get(crate::routes::policies::get_onboarding_readiness),
        )
        .route("/agents/:id/status", put(update_agent_status))
        .route("/agents/:id/kill", post(kill_agent))
        .route("/agents/:id/rotate", post(rotate_credentials))
        .route("/agents/:id/suspend", post(suspend_agent))
        .route("/agents/:id/activate", post(activate_agent))
        .route("/agents/:id/quarantine", post(quarantine_agent))
        .route(
            "/workspaces/:workspace_id/agents",
            get(list_workspace_agents),
        )
        // GOV-4 — workspace drift-summary aggregate (replaces the client N+1).
        // Static `declared-tools/drift-summary` tail under `/workspaces/:ws`.
        .route(
            "/workspaces/:workspace_id/declared-tools/drift-summary",
            get(workspace_declared_tools_drift_summary),
        )
        // GOV-4 — workspace bulk-promote (per-agent RBAC fan-out).
        .route(
            "/workspaces/:workspace_id/declared-tools/bulk-promote",
            post(workspace_bulk_promote_declared_tools),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents",
            get(list_project_agents),
        )
        // Project-scoped per-agent routes the
        // frontend's `api.agents.*(wsId, pId, agentId)` calls land on.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id",
            get(get_agent_scoped).put(update_agent_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/interception-health",
            get(get_interception_health_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/status",
            put(update_agent_status_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/kill",
            post(kill_agent_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/rotate",
            post(rotate_credentials_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/suspend",
            post(suspend_agent_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/activate",
            post(activate_agent_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/quarantine",
            post(quarantine_agent_scoped),
        )
        // GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — observe→declare promote loop.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/declared-tools/candidates",
            get(list_declared_tool_candidates_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/declared-tools/promote",
            post(promote_declared_tools_scoped),
        )
        // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13 — observe→grant MCP-server loop.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/mcp-servers/candidates",
            get(list_mcp_server_candidates_scoped),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/mcp-servers/promote",
            post(promote_mcp_servers_scoped),
        )
}

/// Pure builder for the `CredentialRotated` audit event emitted by
/// `rotate_credentials`. Extracted so the payload shape can be unit-tested
/// without the heavyweight DB-backed route harness.
fn build_rotate_credentials_audit_event(
    op: &OperatorIdentity,
    agent_id: uuid::Uuid,
    agent_tenant_id: &str,
    public_key_pem: &str,
) -> agentum_core::models::audit::AuditEvent {
    agentum_core::models::audit::AuditEvent {
        event_id: uuid::Uuid::new_v4(),
        event_type: agentum_core::models::audit::AuditEventType::CredentialRotated,
        ts: chrono::Utc::now(),
        tenant_id: op.tenant_id.clone(),
        target_tenant_id: compute_target_tenant_id(&op.tenant_id, agent_tenant_id),
        agent_id: agent_id.to_string(),
        session_id: String::new(),
        actor: op.actor(),
        tool: "rotate_credentials".to_string(),
        resource: format!("agent://{agent_id}"),
        outcome: "success".to_string(),
        rule_id: None,
        risk_score: 0.2,
        detail: serde_json::json!({ "public_key_pem": public_key_pem }),
        user_id: Some(op.email.clone()),
        user_email: Some(op.email.clone()),
        operator_email: Some(op.email.clone()),
        resource_id: Some(agent_id.to_string()),
        ..agentum_core::models::audit::AuditEvent::default()
    }
}

/// Asymmetric F-4: does setting the posture to `requested` (raw request
/// string; `None` = field absent) WEAKEN governance relative to `existing`?
///
/// Task G: an absent / NULL posture is treated as ENFORCE here — the endpoint
/// plane maps a missing posture to Enforce (fail-closed), so `None → observe`
/// disables enforcement exactly like `Enforce → observe` and must take the same
/// always-queue `PostureWeakening` route.
/// * `Enforce`/`None → observe` ⇒ weakening.
/// * `Enforce → inherit/none/""` ⇒ weakening (clears an explicit enforce).
/// * `None → inherit/none/""` ⇒ NOT weakening (the row stays NULL — a no-op).
/// * anything `→ enforce`, `Observe → *` ⇒ NOT weakening (unchanged).
fn posture_change_is_weakening(
    existing: Option<agentum_core::models::agent::GovernancePosture>,
    requested: Option<&str>,
) -> bool {
    use agentum_core::models::agent::GovernancePosture;
    let Some(requested) = requested else {
        return false;
    };
    match requested.trim().to_ascii_lowercase().as_str() {
        "observe" => matches!(existing, None | Some(GovernancePosture::Enforce)),
        "inherit" | "none" | "" => existing == Some(GovernancePosture::Enforce),
        _ => false,
    }
}

/// Task J (J-2): does `requested` move the agent's posture TOWARD
/// enforcement? Mirror of [`posture_change_is_weakening`]: a NULL posture is
/// treated as ENFORCE (the endpoint plane maps a missing posture to Enforce,
/// fail-closed), so `observe|NULL → enforce` and `observe → cleared` are
/// strengthenings. Unknown strings ⇒ false.
fn posture_change_is_strengthening(
    existing: Option<agentum_core::models::agent::GovernancePosture>,
    requested: Option<&str>,
) -> bool {
    use agentum_core::models::agent::GovernancePosture;
    let Some(requested) = requested else {
        return false;
    };
    match requested.trim().to_ascii_lowercase().as_str() {
        "enforce" => existing != Some(GovernancePosture::Enforce),
        "inherit" | "none" | "" => existing == Some(GovernancePosture::Observe),
        _ => false,
    }
}

/// Task J (J-2): the request sets `governance_posture` and nothing else, so
/// a two-person exemption for a strengthening cannot carry other edits.
///
/// Exhaustive destructure (no `..`): adding a field to `UpdateAgentRequest`
/// fails to compile here until it is consciously classified, so a new field
/// can never silently ride the posture-strengthening exemption.
fn request_changes_only_posture(req: &agentum_core::models::agent::UpdateAgentRequest) -> bool {
    let agentum_core::models::agent::UpdateAgentRequest {
        owner_email,
        purpose,
        framework,
        declared_tools,
        data_classes,
        trust_level,
        capabilities,
        auth_mode,
        governance_posture,
    } = req;
    governance_posture.is_some()
        && owner_email.is_none()
        && purpose.is_none()
        && framework.is_none()
        && declared_tools.is_none()
        && data_classes.is_none()
        && trust_level.is_none()
        && capabilities.is_none()
        && auth_mode.is_none()
}

/// Task H2 — normalized wire form of a posture value: `observe` / `enforce`,
/// and `inherit` for a cleared override (`inherit` / `none` / empty / NULL).
/// Unknown strings are passed through lowercased (the write path rejects
/// them, so they never reach a revision).
fn normalize_posture(p: Option<&str>) -> String {
    match p.map(|s| s.trim().to_ascii_lowercase()) {
        None => "inherit".to_string(),
        Some(s) if s.is_empty() || s == "none" || s == "inherit" => "inherit".to_string(),
        Some(s) => s,
    }
}

/// Task H2 — the posture an open revision would set, if its diff CHANGES
/// `governance_posture` relative to `current` (the agent's live posture).
/// Only agent-metadata console edits (`update_agent`'s classes) carry a
/// posture; anything else / unparseable ⇒ `None`.
fn revision_posture_target(manifest_yaml: &str, current: Option<&str>) -> Option<String> {
    use agentum_revisions::ProposedDiffClass as C;
    let env = agentum_revisions::parse_lupid_internal_envelope(manifest_yaml).ok()?;
    if !matches!(
        env.diff_class,
        C::PostureWeakening
            | C::PostureStrengthening
            | C::ToolSurfaceWidening
            | C::AgentCapabilityChange
            | C::AgentMetaOnly
    ) {
        return None;
    }
    let requested = env
        .diff_payload
        .get("governance_posture")
        .and_then(serde_json::Value::as_str)?;
    let to = normalize_posture(Some(requested));
    (to != normalize_posture(current)).then_some(to)
}

/// Revision states that are still OPEN (not applied / rejected / superseded
/// / expired / rolled back / invalid).
const OPEN_REVISION_STATES: &[&str] = &[
    "draft",
    "validating",
    "simulating",
    "awaiting_approval",
    "approved",
];

/// Task H2 — `{revision_id, to, state}` of the most recent OPEN revision on
/// `agent_id` whose diff changes `governance_posture`, else `None`.
/// Tenant-scoped (the revision's tenant must be the agent's tenant).
pub(crate) async fn pending_posture_change(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    agent_id: uuid::Uuid,
    current: Option<&str>,
) -> Result<Option<serde_json::Value>, sqlx::Error> {
    let Ok(tenant_uuid) = uuid::Uuid::parse_str(tenant_id) else {
        // Revisions are UUID-tenant only; a non-UUID tenant has none.
        return Ok(None);
    };
    let states: Vec<String> = OPEN_REVISION_STATES.iter().map(|s| s.to_string()).collect();
    let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT revision_id, state, manifest_yaml FROM agent_revisions \
         WHERE tenant_id = $1 AND agent_id = $2 AND state = ANY($3) \
           AND manifest_yaml LIKE '%governance_posture%' \
         ORDER BY submitted_at DESC, revision_id DESC",
    )
    .bind(tenant_uuid)
    .bind(agent_id)
    .bind(&states)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().find_map(|(revision_id, state, yaml)| {
        revision_posture_target(&yaml, current).map(|to| {
            serde_json::json!({
                "revision_id": revision_id,
                "to": to,
                "state": state,
            })
        })
    }))
}

#[cfg(test)]
mod pending_posture_tests {
    use super::{normalize_posture, revision_posture_target};

    /// Same shape `propose_and_maybe_apply` persists (YAML ⊇ JSON).
    fn envelope(class: agentum_revisions::ProposedDiffClass, payload: serde_json::Value) -> String {
        serde_json::json!({"lupid_internal": {
            "source": "dashboard_edit", "diff_class": class,
            "title": "Edit agent: x", "diff_payload": payload,
        }})
        .to_string()
    }

    #[test]
    fn normalizes_cleared_override_to_inherit() {
        for v in [None, Some(""), Some(" none "), Some("Inherit")] {
            assert_eq!(normalize_posture(v), "inherit", "{v:?}");
        }
        assert_eq!(normalize_posture(Some(" Observe ")), "observe");
    }

    #[test]
    fn only_agent_edits_that_change_posture_are_pending() {
        use agentum_revisions::ProposedDiffClass as C;
        let observe = envelope(
            C::PostureWeakening,
            serde_json::json!({"governance_posture": "observe", "purpose": null}),
        );
        assert_eq!(
            revision_posture_target(&observe, None).as_deref(),
            Some("observe")
        );
        assert_eq!(
            revision_posture_target(&observe, Some("enforce")).as_deref(),
            Some("observe")
        );
        // Already observe ⇒ the revision changes nothing.
        assert_eq!(revision_posture_target(&observe, Some("observe")), None);
        // Tightening.
        let enforce = envelope(
            C::AgentCapabilityChange,
            serde_json::json!({"governance_posture": "enforce"}),
        );
        assert_eq!(
            revision_posture_target(&enforce, None).as_deref(),
            Some("enforce")
        );
        // Clearing an explicit enforce.
        let clear = envelope(
            C::PostureWeakening,
            serde_json::json!({"governance_posture": "inherit"}),
        );
        assert_eq!(
            revision_posture_target(&clear, Some("enforce")).as_deref(),
            Some("inherit")
        );
        // Posture not touched (null) ⇒ not pending.
        let meta = envelope(
            C::AgentMetaOnly,
            serde_json::json!({"governance_posture": null, "purpose": "x"}),
        );
        assert_eq!(revision_posture_target(&meta, None), None);
        // A Cedar revision mentioning the word is never a posture change.
        let cedar = envelope(
            C::CedarPolicy,
            serde_json::json!({"op": "update", "policy": "// governance_posture", "governance_posture": "observe"}),
        );
        assert_eq!(revision_posture_target(&cedar, None), None);
        assert_eq!(revision_posture_target("not yaml: [", None), None);
    }
}

#[cfg(test)]
mod posture_weakening_tests {
    use super::posture_change_is_weakening;
    use agentum_core::models::agent::GovernancePosture::{Enforce, Observe};

    /// Task G: an absent / NULL posture is enforcing on the endpoint plane
    /// (the shield-proxy maps missing ⇒ Enforce), so `None → observe` is a
    /// weakening and must route exactly like `enforce → observe`.
    #[test]
    fn none_to_observe_is_weakening_like_enforce_to_observe() {
        assert!(posture_change_is_weakening(Some(Enforce), Some("observe")));
        assert!(posture_change_is_weakening(None, Some("observe")));
        assert!(posture_change_is_weakening(None, Some(" Observe ")));
    }

    #[test]
    fn enforce_to_cleared_is_weakening() {
        for r in ["inherit", "none", "", " INHERIT "] {
            assert!(posture_change_is_weakening(Some(Enforce), Some(r)), "{r:?}");
        }
    }

    #[test]
    fn tightening_and_no_ops_are_not_weakening() {
        // → enforce (tightening) — unchanged, never a weakening.
        assert!(!posture_change_is_weakening(Some(Observe), Some("enforce")));
        assert!(!posture_change_is_weakening(None, Some("enforce")));
        assert!(!posture_change_is_weakening(Some(Enforce), Some("enforce")));
        // None → inherit/none/"" leaves the row NULL: a no-op, not weakening.
        for r in ["inherit", "none", ""] {
            assert!(!posture_change_is_weakening(None, Some(r)), "{r:?}");
        }
        // Already observing: nothing left to weaken.
        assert!(!posture_change_is_weakening(Some(Observe), Some("observe")));
        assert!(!posture_change_is_weakening(Some(Observe), Some("inherit")));
        // Field absent.
        assert!(!posture_change_is_weakening(None, None));
        assert!(!posture_change_is_weakening(Some(Enforce), None));
    }
}

#[cfg(test)]
mod posture_strengthening_tests {
    use super::{posture_change_is_strengthening, request_changes_only_posture};
    use agentum_core::models::agent::GovernancePosture::{Enforce, Observe};
    use agentum_core::models::agent::UpdateAgentRequest;

    /// Task J (J-2): a move TOWARD enforcement is a strengthening.
    #[test]
    fn to_enforce_is_strengthening() {
        assert!(posture_change_is_strengthening(
            Some(Observe),
            Some("enforce")
        ));
        assert!(posture_change_is_strengthening(None, Some(" Enforce ")));
    }

    /// Observe → cleared (NULL) re-arms enforcement: NULL means enforce.
    #[test]
    fn observe_to_cleared_is_strengthening() {
        for r in ["inherit", "none", "", " INHERIT "] {
            assert!(
                posture_change_is_strengthening(Some(Observe), Some(r)),
                "{r:?}"
            );
        }
    }

    #[test]
    fn weakenings_and_no_ops_are_not_strengthening() {
        for (existing, requested) in [
            (Some(Enforce), Some("enforce")),
            (Some(Enforce), Some("observe")),
            (None, Some("observe")),
            (Some(Enforce), Some("inherit")),
            (None, Some("inherit")),
            (Some(Observe), Some("observe")),
            (Some(Observe), None),
            (Some(Observe), Some("bogus")),
        ] {
            assert!(
                !posture_change_is_strengthening(existing, requested),
                "{existing:?} -> {requested:?}"
            );
        }
    }

    /// The two-person exemption must never carry other fields along.
    #[test]
    fn only_a_posture_only_request_qualifies() {
        let posture = UpdateAgentRequest {
            governance_posture: Some("enforce".into()),
            ..Default::default()
        };
        assert!(request_changes_only_posture(&posture));
        let with_tools = UpdateAgentRequest {
            governance_posture: Some("enforce".into()),
            declared_tools: Some(vec!["bash".into()]),
            ..Default::default()
        };
        assert!(!request_changes_only_posture(&with_tools));
        let with_purpose = UpdateAgentRequest {
            governance_posture: Some("enforce".into()),
            purpose: Some("x".into()),
            ..Default::default()
        };
        assert!(!request_changes_only_posture(&with_purpose));
        assert!(!request_changes_only_posture(&UpdateAgentRequest::default()));
    }

    /// Final review #6: EVERY non-posture field disqualifies the exemption
    /// (one case per field of the exhaustive destructure).
    #[test]
    fn every_other_field_disqualifies_posture_only() {
        let base = || UpdateAgentRequest {
            governance_posture: Some("enforce".into()),
            ..Default::default()
        };
        let cases: Vec<(&str, UpdateAgentRequest)> = vec![
            (
                "owner_email",
                UpdateAgentRequest {
                    owner_email: Some("a@b.c".into()),
                    ..base()
                },
            ),
            (
                "purpose",
                UpdateAgentRequest {
                    purpose: Some("x".into()),
                    ..base()
                },
            ),
            (
                "framework",
                UpdateAgentRequest {
                    framework: Some("x".into()),
                    ..base()
                },
            ),
            (
                "declared_tools",
                UpdateAgentRequest {
                    declared_tools: Some(vec![]),
                    ..base()
                },
            ),
            (
                "data_classes",
                UpdateAgentRequest {
                    data_classes: Some(vec![]),
                    ..base()
                },
            ),
            (
                "trust_level",
                UpdateAgentRequest {
                    trust_level: Some(agentum_core::models::agent::TrustLevel::High),
                    ..base()
                },
            ),
            (
                "capabilities",
                UpdateAgentRequest {
                    capabilities: Some(Default::default()),
                    ..base()
                },
            ),
            (
                "auth_mode",
                UpdateAgentRequest {
                    auth_mode: Some(Default::default()),
                    ..base()
                },
            ),
        ];
        for (field, req) in cases {
            assert!(!request_changes_only_posture(&req), "{field}");
        }
    }
}

#[cfg(test)]
mod interception_health_status_tests {
    use super::derive_interception_status;

    #[test]
    fn never_seen_when_last_seen_at_is_null() {
        assert_eq!(derive_interception_status(None, "unknown", 0), "never_seen");
        assert_eq!(
            derive_interception_status(None, "https-proxy", 100),
            "never_seen",
            "even bogus counts on a never-seen row stay never_seen"
        );
    }

    #[test]
    fn stale_when_last_seen_more_than_24h_ago() {
        let twenty_five_hours = 25 * 3_600;
        assert_eq!(
            derive_interception_status(Some(twenty_five_hours), "https-proxy", 5),
            "stale"
        );
    }

    #[test]
    fn warning_when_recent_but_mode_unknown_or_zero_requests() {
        // Recent + unknown mode → warning
        assert_eq!(
            derive_interception_status(Some(60), "unknown", 5),
            "warning"
        );
        // Recent + known mode but zero requests in 24h → warning
        assert_eq!(
            derive_interception_status(Some(60), "https-proxy", 0),
            "warning"
        );
    }

    #[test]
    fn healthy_when_recent_with_traffic() {
        assert_eq!(
            derive_interception_status(Some(12), "https-proxy", 47),
            "healthy"
        );
        assert_eq!(
            derive_interception_status(Some(3_600), "mcp-jsonrpc", 1),
            "healthy"
        );
    }
}

#[cfg(test)]
mod d16_target_tenant_attribution_tests {
    //! The four registry-loaded handlers (`suspend_agent`,
    //! `activate_agent`, `quarantine_agent`, `update_agent`) populate
    //! `target_tenant_id` from `agent.tenant_id`. The rule is shared with
    //! the sites in `schema.rs` / `scopes.rs` but the discriminator
    //! is different (registry-loaded `agent.tenant_id` instead of the
    //! path-param `tid`).
    use super::compute_target_tenant_id;
    use uuid::Uuid;

    #[test]
    fn same_tenant_operator_action_is_none() {
        // An Operator suspends an agent in their own tenant. Actor and
        // target match → `target_tenant_id` stays `None` so ClickHouse
        // index locality is preserved on the dominant traffic pattern.
        let tid = Uuid::new_v4().to_string();
        assert_eq!(compute_target_tenant_id(&tid, &tid), None);
    }

    #[test]
    fn super_admin_cross_tenant_action_is_some_target() {
        // SuperAdmin from tenant-A suspends an agent owned by tenant-B
        // (`agent.tenant_id == B`). The emitted `AuditEvent` must carry
        // `target_tenant_id = Some("B")` so tenant-B's operator audit
        // feed surfaces the cross-tenant operator action.
        let actor = Uuid::new_v4().to_string();
        let agent_tenant = Uuid::new_v4().to_string();
        let out = compute_target_tenant_id(&actor, &agent_tenant);
        assert_eq!(out.as_deref(), Some(agent_tenant.as_str()));
    }
}

#[cfg(test)]
mod d18_rotate_credentials_audit_tests {
    //! `rotate_credentials` emits a `CredentialRotated` audit event.
    //! Tests target the pure `build_rotate_credentials_audit_event` builder
    //! so the payload shape can be asserted without the heavyweight
    //! DB-backed route harness.
    use super::build_rotate_credentials_audit_event;
    use crate::middleware::{OperatorIdentity, OperatorRole};
    use agentum_core::models::audit::AuditEventType;
    use uuid::Uuid;

    fn op_with_tenant(tenant_id: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "test@example.com".to_string(),
            role: OperatorRole::Owner,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: tenant_id.to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn same_tenant_rotation_omits_target_tenant_id() {
        let op = op_with_tenant("A");
        let agent_id = Uuid::new_v4();
        let event = build_rotate_credentials_audit_event(&op, agent_id, "A", "PEM-data");

        assert_eq!(event.event_type, AuditEventType::CredentialRotated);
        assert_eq!(event.tool, "rotate_credentials");
        assert_eq!(event.tenant_id, "A");
        assert_eq!(event.target_tenant_id, None);
        assert_eq!(event.agent_id, agent_id.to_string());
        assert_eq!(event.resource_id, Some(agent_id.to_string()));
        assert_eq!(event.detail["public_key_pem"], "PEM-data");
        assert_eq!(event.outcome, "success");
    }

    #[test]
    fn cross_tenant_rotation_populates_target_tenant_id() {
        // SuperAdmin from tenant-A rotates an agent owned by tenant-B.
        let op = op_with_tenant("A");
        let agent_id = Uuid::new_v4();
        let event = build_rotate_credentials_audit_event(&op, agent_id, "B", "PEM-data");

        assert_eq!(event.event_type, AuditEventType::CredentialRotated);
        assert_eq!(event.tool, "rotate_credentials");
        assert_eq!(event.tenant_id, "A");
        assert_eq!(event.target_tenant_id, Some("B".to_string()));
        assert_eq!(event.agent_id, agent_id.to_string());
        assert_eq!(event.resource_id, Some(agent_id.to_string()));
        assert_eq!(event.detail["public_key_pem"], "PEM-data");
        assert_eq!(event.outcome, "success");
    }
}

#[cfg(test)]
mod ws_mc_12_agents_workspace_rbac_tests {
    //! Workspace RBAC on `GET /agents` + `GET /agents/:id`.
    //!
    //! Pure-logic invariants for the new helper
    //! `allowed_project_ids_for_agents` (Admin/Owner/SuperAdmin → None)
    //! live alongside the function in `middleware/scope_access.rs`. The
    //! HTTP-level "Workspace-A operator sees only Workspace-A agents" +
    //! "TenantAdmin sees all agents" scenarios require a live AppState +
    //! multi-workspace fixture; stubs are kept here so the checklist is
    //! visible in the routes file.

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_agents_list_workspace_a_operator_sees_only_workspace_a() {}

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_agents_list_tenant_admin_sees_all() {}
}

#[cfg(test)]
mod missing3_fleet_fold_tests {
    //! MISSING-3 — the pure engine-fleet aggregation. Exercises
    //! `fold_fleet_sync_states` (the DB-free core of
    //! `get_engine_fleet_health`): mixed states aggregate correctly, an empty
    //! fleet is all-zeros, and `never_heartbeated` is its OWN bucket (not
    //! folded into `pending`). The staleness threshold is single-sourced via
    //! `derive_sync_state` — these tests inherit it rather than restating it.

    use super::{
        fleet_role, fold_fleet, fold_fleet_sync_states, FleetAgentSnapshot, FleetMember, FleetRole,
        FleetSyncCounts, DEVICE_OFFLINE_SECS,
    };
    use crate::routes::launcher::HEARTBEAT_STALE_SECS;

    #[test]
    fn o1_roles_device_agent_engine_and_non_engines() {
        assert_eq!(fleet_role("device", "dev-1", "endpoint"), FleetRole::Device);
        // The endpoint project's declared agent is not enforced.
        assert_eq!(fleet_role("custom", "", "endpoint"), FleetRole::NotAnEngine);
        // A binary discovered on a device (no project) is not an engine.
        assert_eq!(fleet_role("claude", "dev-1", ""), FleetRole::NotAnEngine);
        // A web agent is a PDP engine as before.
        assert_eq!(fleet_role("custom", "", "agent"), FleetRole::Engine);
        assert_eq!(fleet_role("custom", "", ""), FleetRole::Engine);
    }

    #[test]
    fn o1_heartbeating_device_that_fetched_the_live_policy_is_in_sync() {
        let members = vec![
            FleetMember::Device {
                heartbeat_age_secs: Some(30),
                disconnected: false,
                fetched_current: true,
            },
            // Disconnected for days: offline, never "stale/drifted".
            FleetMember::Device {
                heartbeat_age_secs: Some(3 * 86_400),
                disconnected: true,
                fetched_current: false,
            },
            // Silent for more than a day but not yet swept: offline too.
            FleetMember::Device {
                heartbeat_age_secs: Some(DEVICE_OFFLINE_SECS + 1),
                disconnected: false,
                fetched_current: true,
            },
            // Heartbeating, not yet served the live policy: pending.
            FleetMember::Device {
                heartbeat_age_secs: Some(10),
                disconnected: false,
                fetched_current: false,
            },
            // Quiet past the stale threshold but within a day: stale.
            FleetMember::Device {
                heartbeat_age_secs: Some(HEARTBEAT_STALE_SECS + 60),
                disconnected: false,
                fetched_current: true,
            },
            // Enrolled, never heart-beated.
            FleetMember::Device {
                heartbeat_age_secs: None,
                disconnected: false,
                fetched_current: false,
            },
            FleetMember::NotAnEngine,
            FleetMember::NotAnEngine,
        ];
        let counts = fold_fleet(&members, Some("D"));
        assert_eq!(
            counts,
            FleetSyncCounts {
                total: 6,
                in_sync: 1,
                pending: 1,
                stale: 1,
                drifted: 0,
                never_heartbeated: 1,
                offline: 2,
            }
        );
    }

    #[test]
    fn o1_engines_still_fold_like_before() {
        let members = vec![
            FleetMember::Engine(FleetAgentSnapshot {
                applied: Some("D"),
                heartbeat_age_secs: Some(5),
            }),
            FleetMember::Engine(FleetAgentSnapshot {
                applied: None,
                heartbeat_age_secs: None,
            }),
            FleetMember::NotAnEngine,
        ];
        let counts = fold_fleet(&members, Some("D"));
        assert_eq!(counts.total, 2);
        assert_eq!(counts.in_sync, 1);
        assert_eq!(counts.never_heartbeated, 1);
    }

    #[test]
    fn empty_fleet_is_all_zeros() {
        let counts = fold_fleet_sync_states(&[], Some("desired"));
        assert_eq!(counts, FleetSyncCounts::default());
    }

    #[test]
    fn never_heartbeated_is_its_own_bucket() {
        // Two agents that never heart-beated (heartbeat_age = None) must land in
        // never_heartbeated, NOT pending — even though the desired hash exists.
        let agents = vec![
            FleetAgentSnapshot {
                applied: None,
                heartbeat_age_secs: None,
            },
            FleetAgentSnapshot {
                applied: Some("stale-hash"),
                heartbeat_age_secs: None,
            },
        ];
        let counts = fold_fleet_sync_states(&agents, Some("desired"));
        assert_eq!(counts.total, 2);
        assert_eq!(counts.never_heartbeated, 2);
        assert_eq!(counts.pending, 0);
        assert_eq!(counts.in_sync, 0);
    }

    #[test]
    fn mixed_states_aggregate_correctly() {
        let desired = Some("D");
        let agents = vec![
            // in_sync: applied == desired, recent heartbeat.
            FleetAgentSnapshot {
                applied: Some("D"),
                heartbeat_age_secs: Some(5),
            },
            // drifted: applied != desired, recent, self-reported stale (derived
            // from persisted divergence).
            FleetAgentSnapshot {
                applied: Some("OLD"),
                heartbeat_age_secs: Some(10),
            },
            // stale: heartbeat older than the threshold wins regardless of hash.
            FleetAgentSnapshot {
                applied: Some("D"),
                heartbeat_age_secs: Some(HEARTBEAT_STALE_SECS + 1),
            },
            // pending: recent heartbeat but applied unknown (None) — grace arm.
            FleetAgentSnapshot {
                applied: None,
                heartbeat_age_secs: Some(3),
            },
            // never_heartbeated: its own bucket.
            FleetAgentSnapshot {
                applied: None,
                heartbeat_age_secs: None,
            },
        ];
        let counts = fold_fleet_sync_states(&agents, desired);
        assert_eq!(counts.total, 5);
        assert_eq!(counts.in_sync, 1, "applied==desired recent");
        assert_eq!(counts.drifted, 1, "divergence + recent");
        assert_eq!(counts.stale, 1, "heartbeat past threshold");
        assert_eq!(counts.pending, 1, "recent, applied unknown");
        assert_eq!(counts.never_heartbeated, 1, "no heartbeat on record");
    }
}

#[cfg(test)]
mod eng7_heartbeat_read_tests {
    //! ENG-7-fix — the TEXT `heartbeat_at` read path. The engine-heartbeat write
    //! stores `CAST($n AS TIMESTAMPTZ)` into a TEXT column, so on Postgres/AnyPool
    //! the value reads back in Postgres' own space-separated form, NOT rfc3339.
    //! `parse_db_timestamp` must accept BOTH forms so a live-heartbeating engine
    //! is not misclassified `never_heartbeated`/pending. Live-verified on r4.

    use super::{fold_fleet_sync_states, parse_db_timestamp, FleetAgentSnapshot, FleetSyncCounts};
    use crate::routes::launcher::{derive_sync_state, SyncState};

    #[test]
    fn parses_postgres_space_separated_text_form() {
        // The exact shape a TEXT column round-trips through CAST(... AS TIMESTAMPTZ)
        // on Postgres — space separator, fractional secs, `+00` offset. rfc3339
        // parsing REJECTS this; the fixed parser must accept it.
        let dt = parse_db_timestamp("2026-07-11 10:30:28.688+00")
            .expect("postgres space-separated form must parse");
        assert_eq!(dt.to_rfc3339(), "2026-07-11T10:30:28.688+00:00");
    }

    #[test]
    fn parses_postgres_form_without_fractional_secs() {
        let dt = parse_db_timestamp("2026-07-11 10:30:28+00")
            .expect("postgres form without fractional secs must parse");
        assert_eq!(dt.to_rfc3339(), "2026-07-11T10:30:28+00:00");
    }

    #[test]
    fn parses_rfc3339_form_too() {
        // SQLite path (CAST is a no-op) keeps the bound rfc3339 string.
        let dt = parse_db_timestamp("2026-07-11T10:30:28.688+00:00")
            .expect("rfc3339 form must still parse");
        assert_eq!(dt.to_rfc3339(), "2026-07-11T10:30:28.688+00:00");
    }

    #[test]
    fn empty_string_is_none() {
        assert!(parse_db_timestamp("").is_none());
        assert!(parse_db_timestamp("   ").is_none());
    }

    #[test]
    fn fresh_heartbeat_yields_small_age_not_never_heartbeated() {
        // The end-to-end contract: a heartbeat written "just now" in the Postgres
        // TEXT form must parse to a tiny age → derive_sync_state sees Some(0), and
        // the fleet fold counts it in in_sync/pending, NOT never_heartbeated.
        let now = chrono::Utc::now();
        let hb_text = now.to_rfc3339(); // rfc3339 also covered; PG form covered above
        let parsed = parse_db_timestamp(&hb_text).expect("fresh heartbeat parses");
        let age = (chrono::Utc::now() - parsed).num_seconds().max(0);
        assert!(
            (0..5).contains(&age),
            "fresh heartbeat age should be tiny: {age}"
        );

        // Single-agent: applied == desired, tiny age → InSync (NOT Pending).
        let state = derive_sync_state(Some("H"), Some("H"), Some(age), false);
        assert_eq!(state, SyncState::InSync);

        // Fleet fold: same fresh agent lands in in_sync, never_heartbeated stays 0.
        let counts = fold_fleet_sync_states(
            &[FleetAgentSnapshot {
                applied: Some("H"),
                heartbeat_age_secs: Some(age),
            }],
            Some("H"),
        );
        assert_eq!(
            counts,
            FleetSyncCounts {
                total: 1,
                in_sync: 1,
                ..Default::default()
            }
        );
        assert_eq!(counts.never_heartbeated, 0);
    }

    #[test]
    fn null_heartbeat_maps_to_never_heartbeated() {
        // A NULL heartbeat_at reads as empty TEXT → parse yields None → the fold
        // routes it to never_heartbeated (its own bucket), never pending.
        let age = parse_db_timestamp("").map(|_| 0i64);
        assert!(age.is_none());
        let counts = fold_fleet_sync_states(
            &[FleetAgentSnapshot {
                applied: None,
                heartbeat_age_secs: age,
            }],
            Some("H"),
        );
        assert_eq!(counts.never_heartbeated, 1);
        assert_eq!(counts.pending, 0);
    }
}

#[cfg(test)]
mod governed_capability_lifecycle_promote_tests {
    //! GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — the observe→declare promote
    //! loop. The pure validation + union core is unit-tested here; the
    //! full HTTP path (two-person ON queues / OFF applies live, bundle
    //! propagation) requires a live Postgres + ClickHouse fixture and is
    //! covered by integration tests.
    use super::promote_declared_tools_core;
    use std::collections::HashSet;

    fn observed<'a>(tools: &[&'a str]) -> HashSet<&'a str> {
        tools.iter().copied().collect()
    }

    #[test]
    fn candidate_filter_set_is_only_tool_calls() {
        // The candidate-filter event-type set must contain ONLY the real
        // tool-CALL event types — never model-name carriers (`llm_call`,
        // `llm_end`) nor governance verbs (those have their own event types
        // entirely; the rollup that mixed them grouped by `tool`, this set
        // narrows by `event_type`).
        let set: HashSet<&str> = agentum_audit::TOOL_CALL_EVENT_TYPES
            .iter()
            .copied()
            .collect();
        assert_eq!(set.len(), 4, "exactly the four tool-call event types");
        for want in [
            "llm_tool_call_observed",
            "llm_tool_call_allowed",
            "llm_tool_call_blocked",
            "mcp_tool_call",
        ] {
            assert!(set.contains(want), "must include {want}");
        }
        // Model-name carriers + governance / admin verbs must NOT be in the
        // filter set — those would let a model name or a governance verb leak
        // into the promote candidates.
        for forbidden in [
            "llm_call",
            "llm_end",
            "agent_updated",
            "approval_granted",
            "credential_read",
            "policy_updated",
            "api_key_minted",
        ] {
            assert!(
                !set.contains(forbidden),
                "{forbidden} must NOT be a promote-candidate event type"
            );
        }
    }

    #[test]
    fn promote_real_observed_tool_unions_no_dupes() {
        // Existing declared = [send_email]; promote get_weather (observed).
        // Result is the sorted, deduped union.
        let existing = vec!["send_email".to_string()];
        let requested = vec!["get_weather".to_string()];
        let obs = observed(&["send_email", "get_weather", "echo-mcp____echo____mcp"]);
        let out = promote_declared_tools_core(&existing, &requested, &obs)
            .expect("real observed tool promotes");
        assert_eq!(
            out,
            vec!["get_weather".to_string(), "send_email".to_string()]
        );
    }

    #[test]
    fn promote_already_declared_tool_is_noop_union() {
        // Promoting a tool already in declared_tools is a no-op union (no
        // duplicate row).
        let existing = vec!["send_email".to_string()];
        let requested = vec!["send_email".to_string()];
        let obs = observed(&["send_email"]);
        let out = promote_declared_tools_core(&existing, &requested, &obs)
            .expect("already-declared observed tool is fine");
        assert_eq!(out, vec!["send_email".to_string()]);
    }

    #[test]
    fn promote_governance_verb_is_rejected() {
        // A governance verb is never an observed tool-CALL (the candidate
        // filter excludes its event type), so it is never in the observed
        // set → rejected, nothing written.
        let existing = vec!["send_email".to_string()];
        let requested = vec!["revision_approve".to_string()];
        let obs = observed(&["send_email", "get_weather"]);
        let rejected = promote_declared_tools_core(&existing, &requested, &obs)
            .expect_err("governance verb must be rejected");
        assert_eq!(rejected, vec!["revision_approve".to_string()]);
    }

    #[test]
    fn promote_never_observed_tool_is_rejected() {
        let existing: Vec<String> = vec![];
        let requested = vec!["exfiltrate_data".to_string()];
        let obs = observed(&["get_weather"]);
        let rejected = promote_declared_tools_core(&existing, &requested, &obs)
            .expect_err("never-observed tool must be rejected");
        assert_eq!(rejected, vec!["exfiltrate_data".to_string()]);
    }

    #[test]
    fn promote_rejects_whole_batch_if_any_invalid() {
        // One bad name in the batch rejects the whole request (nothing
        // written) — the bad name is surfaced, deduped, in request order.
        let existing = vec!["send_email".to_string()];
        let requested = vec![
            "get_weather".to_string(),
            "revision_approve".to_string(),
            "get_weather".to_string(),
            "revision_approve".to_string(),
        ];
        let obs = observed(&["send_email", "get_weather"]);
        let rejected = promote_declared_tools_core(&existing, &requested, &obs)
            .expect_err("any invalid name rejects the batch");
        assert_eq!(rejected, vec!["revision_approve".to_string()]);
    }

    #[test]
    fn promote_mcp_wire_form_tool() {
        // MCP wire-form tool names promote like any other observed tool-call.
        let existing: Vec<String> = vec![];
        let requested = vec!["echo-mcp____echo____mcp".to_string()];
        let obs = observed(&["echo-mcp____echo____mcp"]);
        let out = promote_declared_tools_core(&existing, &requested, &obs)
            .expect("mcp wire-form observed tool promotes");
        assert_eq!(out, vec!["echo-mcp____echo____mcp".to_string()]);
    }
}

#[cfg(test)]
mod governed_capability_lifecycle_mcp_promote_tests {
    //! GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13 — the observe→grant MCP-server
    //! loop. The pure validation core is unit-tested here; the full HTTP path
    //! (reconcile-against-grants, two-person ON queues / OFF applies live,
    //! bundle propagation) requires a live Postgres + ClickHouse fixture and is
    //! covered by integration tests.
    use super::validate_mcp_promote_core;
    use std::collections::HashSet;

    fn observed<'a>(ids: &[&'a str]) -> HashSet<&'a str> {
        ids.iter().copied().collect()
    }

    #[test]
    fn promote_real_observed_server_passes_deduped() {
        // Two requests for the same observed server collapse to one grant.
        let requested = vec!["srv-123".to_string(), "srv-123".to_string()];
        let obs = observed(&["srv-123", "srv-456"]);
        let out = validate_mcp_promote_core(&requested, &obs)
            .expect("real observed server is promotable");
        assert_eq!(out, vec!["srv-123".to_string()]);
    }

    #[test]
    fn promote_preserves_request_order() {
        let requested = vec!["srv-b".to_string(), "srv-a".to_string()];
        let obs = observed(&["srv-a", "srv-b"]);
        let out = validate_mcp_promote_core(&requested, &obs).expect("both observed");
        assert_eq!(out, vec!["srv-b".to_string(), "srv-a".to_string()]);
    }

    #[test]
    fn promote_never_observed_server_is_rejected() {
        // A spoofed / never-seen server id is never in the observed set →
        // rejected, NOTHING granted.
        let requested = vec!["srv-evil".to_string()];
        let obs = observed(&["srv-123"]);
        let rejected = validate_mcp_promote_core(&requested, &obs)
            .expect_err("non-observed server must be rejected");
        assert_eq!(rejected, vec!["srv-evil".to_string()]);
    }

    #[test]
    fn promote_rejects_whole_batch_if_any_invalid() {
        // One bad id in the batch rejects the whole request (nothing granted) —
        // the bad id is surfaced, deduped, in request order.
        let requested = vec![
            "srv-123".to_string(),
            "srv-evil".to_string(),
            "srv-123".to_string(),
            "srv-evil".to_string(),
        ];
        let obs = observed(&["srv-123"]);
        let rejected = validate_mcp_promote_core(&requested, &obs)
            .expect_err("any invalid id rejects the batch");
        assert_eq!(rejected, vec!["srv-evil".to_string()]);
    }
}

#[cfg(test)]
mod gov4_drift_summary_tests {
    //! GOV-4 — the workspace drift-summary aggregate. The pure roll-up +
    //! counts are unit-tested here via `build_drift_summary`; the full HTTP
    //! path (workspace-level RBAC, the grouped ClickHouse query, Postgres agent
    //! enumeration, tenant-scoping) is exercised by the integration harness.
    use super::{build_drift_summary, WorkspaceAgentRow};
    use std::collections::HashMap;

    fn agent(agent_id: &str, project_id: &str, name: &str, declared: &[&str]) -> WorkspaceAgentRow {
        let declared_json =
            serde_json::to_string(&declared.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .expect("serialize declared_tools");
        WorkspaceAgentRow {
            agent_id: agent_id.to_string(),
            project_id: project_id.to_string(),
            name: name.to_string(),
            declared_tools: declared_json,
        }
    }

    fn obs_row(tool: &str) -> agentum_audit::ObservedToolCallRow {
        agentum_audit::ObservedToolCallRow {
            tool: tool.to_string(),
            event_count: 3,
            denied_count: 0,
            distinct_sessions: 1,
            last_seen_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn aggregates_drift_across_two_agents() {
        // Agent A: declares send_email; observed [send_email, get_weather] →
        //   1 drift (get_weather).
        // Agent B: declares nothing; observed [search] → 1 drift (search).
        let ws = uuid::Uuid::new_v4();
        let agents = vec![
            agent(
                "11111111-1111-1111-1111-111111111111",
                "p-a",
                "Agent A",
                &["send_email"],
            ),
            agent(
                "22222222-2222-2222-2222-222222222222",
                "p-b",
                "Agent B",
                &[],
            ),
        ];
        let mut observed: HashMap<String, Vec<agentum_audit::ObservedToolCallRow>> = HashMap::new();
        observed.insert(
            "11111111-1111-1111-1111-111111111111".to_string(),
            vec![obs_row("send_email"), obs_row("get_weather")],
        );
        observed.insert(
            "22222222-2222-2222-2222-222222222222".to_string(),
            vec![obs_row("search")],
        );

        let summary = build_drift_summary(ws, &agents, observed);
        assert_eq!(summary.workspace_id, ws.to_string());
        assert_eq!(summary.agents.len(), 2, "one row per workspace agent");
        // Only observed-but-undeclared candidates are surfaced.
        let a = &summary.agents[0];
        assert_eq!(a.agent_name, "Agent A");
        assert_eq!(a.candidate_count, 1);
        assert_eq!(a.candidates.len(), 1);
        assert_eq!(a.candidates[0].tool, "get_weather");
        assert!(a.candidates[0].drift);
        let b = &summary.agents[1];
        assert_eq!(b.candidate_count, 1);
        assert_eq!(b.candidates[0].tool, "search");
        // Totals roll up.
        assert_eq!(summary.total_candidates, 2);
        assert_eq!(summary.total_agents_with_drift, 2);
    }

    #[test]
    fn agent_with_no_drift_is_counted_but_empty() {
        // An agent whose every observed tool is already declared contributes
        // NO drift candidates and is not counted in `total_agents_with_drift`,
        // but still appears (candidate_count = 0).
        let ws = uuid::Uuid::new_v4();
        let agents = vec![agent(
            "33333333-3333-3333-3333-333333333333",
            "p-c",
            "Agent C",
            &["send_email", "get_weather"],
        )];
        let mut observed: HashMap<String, Vec<agentum_audit::ObservedToolCallRow>> = HashMap::new();
        observed.insert(
            "33333333-3333-3333-3333-333333333333".to_string(),
            vec![obs_row("send_email"), obs_row("get_weather")],
        );
        let summary = build_drift_summary(ws, &agents, observed);
        assert_eq!(summary.agents.len(), 1);
        assert_eq!(summary.agents[0].candidate_count, 0);
        assert!(summary.agents[0].candidates.is_empty());
        assert_eq!(summary.total_candidates, 0);
        assert_eq!(summary.total_agents_with_drift, 0);
    }

    #[test]
    fn agent_without_observed_rows_yields_no_candidates() {
        // Tenant-scope defence: an agent with no bucketed observed rows (e.g.
        // no governed turns, or filtered out of the grouped query) contributes
        // nothing — never a panic, never phantom drift.
        let ws = uuid::Uuid::new_v4();
        let agents = vec![agent(
            "44444444-4444-4444-4444-444444444444",
            "p-d",
            "Agent D",
            &["send_email"],
        )];
        let summary = build_drift_summary(ws, &agents, HashMap::new());
        assert_eq!(summary.agents.len(), 1);
        assert_eq!(summary.agents[0].candidate_count, 0);
        assert_eq!(summary.total_candidates, 0);
        assert_eq!(summary.total_agents_with_drift, 0);
    }
}

#[cfg(test)]
mod gov4_bulk_promote_tests {
    //! GOV-4 — the workspace bulk-promote fan-out. The per-agent RBAC gate,
    //! observed-tool validation, and Revisions dispatch require a live
    //! Postgres + ClickHouse fixture (integration harness); the pure
    //! outcome-classification + count-bucketing invariants are unit-tested
    //! here so the applied/queued/failed vocabulary can't drift.
    use super::{bulk_promote_counts, classify_proposal_outcome, BulkPromoteOutcome};

    #[test]
    fn applied_live_classifies_as_promoted() {
        // `update_agent` fast path returns `AppliedLive` → serialized as
        // `{"outcome":"applied_live", ...}` → Promoted.
        let outcome = serde_json::json!({
            "outcome": "applied_live",
            "revision_id": "00000000-0000-0000-0000-000000000001",
        });
        assert_eq!(
            classify_proposal_outcome(&outcome),
            BulkPromoteOutcome::Promoted
        );
    }

    #[test]
    fn require_two_person_surfaces_queued() {
        // (c) require_two_person → the orchestrator returns
        // `QueuedAwaitingApproval` → serialized as
        // `{"outcome":"queued_awaiting_approval", ...}` → surfaced as queued,
        // NOT counted as promoted.
        let outcome = serde_json::json!({
            "outcome": "queued_awaiting_approval",
            "revision_id": "00000000-0000-0000-0000-000000000002",
        });
        assert_eq!(
            classify_proposal_outcome(&outcome),
            BulkPromoteOutcome::QueuedAwaitingApproval
        );
        // And it buckets into `queued`, not `promoted`.
        let (promoted, queued, failed) =
            bulk_promote_counts(&[BulkPromoteOutcome::QueuedAwaitingApproval]);
        assert_eq!((promoted, queued, failed), (0, 1, 0));
    }

    #[test]
    fn mixed_batch_buckets_correctly_without_abort() {
        // (b) A mixed batch: one promotable (applied), one forbidden-by-RBAC,
        // one un-observed-tool (rejected). The per-agent outcomes are
        // independent — a forbidden / rejected agent never aborts the batch,
        // and each maps to `failed` while the good one is `promoted`.
        let outcomes = vec![
            BulkPromoteOutcome::Promoted,
            BulkPromoteOutcome::Forbidden,
            BulkPromoteOutcome::Rejected,
        ];
        let (promoted, queued, failed) = bulk_promote_counts(&outcomes);
        assert_eq!(promoted, 1, "the one promotable agent applied");
        assert_eq!(queued, 0);
        assert_eq!(failed, 2, "forbidden + rejected both count as failed");
    }

    #[test]
    fn error_outcome_counts_as_failed() {
        let outcomes = vec![BulkPromoteOutcome::Error, BulkPromoteOutcome::Promoted];
        let (promoted, queued, failed) = bulk_promote_counts(&outcomes);
        assert_eq!((promoted, queued, failed), (1, 0, 1));
    }
}
