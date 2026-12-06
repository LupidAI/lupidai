// SDK-facing onboarding primitives.
//
// The single existing onramp (`POST /launcher/enroll`) is overkill for the
// common "any webapp wants to register itself by name" path: it mints a
// session JWT and an HTTPS-proxy token even when the caller only needs the
// agent_id. It also gates on admin/operator/superadmin role, which forces
// every webapp integration to ship admin-class credentials.
//
// `POST /sdk/register` is the minimal idempotent primitive:
//
//   - Takes `{name, purpose?, framework?, declared_tools?, data_classes?}`.
//   - Idempotent on `(tenant_id, name)` — repeat calls return the same
//     `agent_id`. Webapps no longer have to hardcode a UUID in their `.env`
//     and the agent survives gateway restarts / container recreation.
//   - Auth: any `OperatorIdentity` (admin / operator / superadmin). The
//     classic ak_* runtime API key issued to a webapp tenant works.
//   - Response: `{agent_id, created}` where `created=true` iff this call
//     was the one that inserted the row.
//
// The endpoint also merges `declared_tools` into the existing row when
// discovery surfaces new MCP tools; on first-create it only sets them.

use std::sync::Arc;

use axum::{extract::State, http::StatusCode, Extension, Json};
use serde::{Deserialize, Serialize};

use agentum_core::{
    models::{
        agent::{
            Agent, AgentCapabilities, AgentMcpServer, AgentStatus, RegisterAgentRequest,
            UpdateAgentRequest,
        },
        audit::{AuditEvent, AuditEventType},
    },
    AgentumError,
};
use sqlx::Row;

use crate::{
    error::ApiError,
    middleware::auth::{
        reject_scoped_key, require_agent_scope_match, OperatorIdentity, OperatorRole,
    },
    state::AppState,
};

/// Default permit-everything Cedar policy applied at first registration when
/// the caller does not supply an explicit policy. Operators can tighten this
/// later via `PUT /policies/:agent_id` — but until they do, having SOME
/// policy on disk is what keeps the gateway's allow path functional. Without
/// it, every request hits the empty-policy default (Deny) and a freshly
/// registered agent appears completely broken even though enrolment
/// succeeded.
const DEFAULT_PERMIT_POLICY: &str = "permit(principal, action, resource);\n";

/// Placeholder owner email the SDK register slow path falls back to when the
/// caller did not supply a real `owner_email` (see the `unwrap_or_else` at the
/// `RegisterAgentRequest` construction below). We never auto-provision a
/// console operator for this placeholder — there is no human to govern.
const SDK_PLACEHOLDER_OWNER_EMAIL: &str = "sdk@agentum.local";

/// Role allowlist for the four SDK control-plane handlers. Every other
/// route in `agentum-api` gates through `require_role!`, which uses the
/// derived `Ord` ranking (`Viewer < Operator < Admin < Owner < SuperAdmin`)
/// and therefore admits `Owner` automatically. The four SDK handlers below
/// historically used a hand-written `matches!` allowlist that listed
/// `Admin/Operator/SuperAdmin` only and silently excluded `Owner` — denying
/// tenant owners access to the SDK control plane in their own tenant.
///
/// This helper centralises the allowlist so the four sites cannot drift
/// individually. The error message at each call site stays inline (each
/// handler reports its own route name).
#[inline]
fn sdk_role_allowed(role: &OperatorRole) -> bool {
    matches!(
        role,
        OperatorRole::Admin
            | OperatorRole::Operator
            | OperatorRole::Owner
            | OperatorRole::SuperAdmin
    )
}

/// Verify that `agent_id` belongs to `tenant_id`.
///
/// SDK endpoints accept the agent_id from the caller; without this check
/// a tenant-A operator could pass a tenant-B agent_id and (a) update
/// tenant-B's `agents.last_seen_at` / `request_count` columns via the
/// fire-and-forget interception-health updater, (b) write audit events
/// stamped with a foreign agent_id into their own tenant's stream
/// (data pollution), and (c) upsert sessions referencing a foreign agent.
///
/// Cross-tenant agent ownership returns `Err(PermissionDenied)`. A
/// missing agent also returns `PermissionDenied` rather than `NotFound`
/// to avoid leaking which agent_ids exist in other tenants.
pub(crate) async fn verify_agent_in_tenant(
    state: &AppState,
    agent_id: &str,
    tenant_id: &str,
) -> Result<(), ApiError> {
    let agent_uuid = uuid::Uuid::parse_str(agent_id)
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a valid UUID".into())))?;
    match state.registry.lookup(&agent_uuid).await {
        Ok(agent) if agent.tenant_id == tenant_id => {
            // Frozen-during-grace observability. When an SDK request lands
            // on a cascaded-workspace agent during the 30-day grace window,
            // the call must succeed (existing API keys keep working under
            // the frozen-during-grace semantics) but operators benefit from
            // a structured trace event so lingering traffic is visible. No
            // SQL filter — we deliberately do NOT reject; only WARN.
            if let Some(deleted_at) = agent.workspace_archived_at {
                tracing::warn!(
                    agent_id = %agent_id,
                    tenant_id = %tenant_id,
                    workspace_archived_at = %deleted_at,
                    "SDK call from archived-workspace agent during grace period",
                );
            }
            Ok(())
        }
        Ok(_) | Err(_) => Err(ApiError(AgentumError::PermissionDenied(
            "agent_id does not belong to caller's tenant".into(),
        ))),
    }
}

/// Unified SDK-plane authorisation extractor.
///
/// Bundles every check the four scoped SDK handlers
/// (`/sdk/evaluate-tool-call`, `/sdk/observe-prompt`, `/sdk/end-session`)
/// must perform before touching any tenant state:
///
/// 1. Role allowlist (`sdk_role_allowed`) — admin / operator / owner /
///    superadmin only. Mirrors the existing per-handler check.
/// 2. **Agent-scope match** (`require_agent_scope_match`) — when the calling
///    api_key is scoped to a specific agent (`OperatorIdentity.agent_scope`),
///    the request's `agent_id` must match. Tenant-wide keys
///    (`agent_scope.is_none()`) pass unconditionally; see
///    `middleware/auth.rs:240-264`. Closes the gap where scoped keys
///    were silently treated as tenant-wide on the SDK plane.
/// 3. Tenant equality lookup — resolves the agent and verifies
///    `agent.tenant_id == identity.tenant_id` (mirrors `verify_agent_in_tenant`
///    but reuses the resolved row rather than re-looking-up).
/// 4. Active-status gate — `agent.status == AgentStatus::Active`. Suspended
///    or quarantined agents must not be operable via SDK direct.
///
/// Returns the resolved `Agent` so callers that need it (e.g. for follow-up
/// audit detail) can avoid a second registry lookup.
pub(crate) async fn require_sdk_agent(
    state: &AppState,
    identity: &OperatorIdentity,
    body_agent_id: &str,
) -> Result<Agent, ApiError> {
    if !sdk_role_allowed(&identity.role) {
        return Err(ApiError(AgentumError::PermissionDenied(
            "role not permitted on SDK plane".into(),
        )));
    }
    require_agent_scope_match(identity, body_agent_id)?;
    let agent_uuid = uuid::Uuid::parse_str(body_agent_id)
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a valid UUID".into())))?;
    let agent = match state.registry.lookup(&agent_uuid).await {
        Ok(a) if a.tenant_id == identity.tenant_id => a,
        Ok(_) | Err(_) => {
            return Err(ApiError(AgentumError::PermissionDenied(
                "agent_id does not belong to caller's tenant".into(),
            )));
        }
    };
    if agent.status != AgentStatus::Active {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "agent not active: {}",
            agent.status
        ))));
    }
    Ok(agent)
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub name: String,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub framework: Option<String>,
    #[serde(default)]
    pub declared_tools: Option<Vec<String>>,
    #[serde(default)]
    pub data_classes: Option<Vec<String>>,
    #[serde(default)]
    pub owner_email: Option<String>,
    #[serde(default)]
    pub shared_user_model: Option<bool>,
    /// Capabilities-v2 booleans (`web_search`, `file_search`,
    /// `execute_code`, `image_generation`, `ocr`, `artifacts`, `chain`,
    /// `memory`). When the caller supplies a value that differs from
    /// what's stored, the row is patched in place and the change is
    /// visible to Cedar policy on the next request.
    #[serde(default)]
    pub capabilities: Option<agentum_core::models::agent::AgentCapabilities>,
    /// When `true` (default) and this call creates the agent for the first
    /// time, a permit-all Cedar policy is written and reloaded so the agent
    /// is immediately usable. Existing agents never have their policy
    /// rewritten — operators retain full control over deployed policy.
    #[serde(default)]
    pub default_policy: Option<bool>,
    /// Per-agent MCP-server inventory. Each entry describes
    /// one MCP server the agent has declared (server name, transport,
    /// upstream host, list of LLM-wire-format tool names that server
    /// exposes). The server diffs the supplied list against the stored
    /// rows and patches in place; a missing entry on a subsequent call
    /// removes the server, a new entry adds it. Tools listed inside an
    /// `mcp_servers` entry are NOT automatically merged into the flat
    /// `declared_tools` field — callers that need both should populate
    /// both. (Decoupling them keeps semantics predictable: operators
    /// can have additional non-MCP tools in declared_tools without the
    /// SDK silently dropping them on the next sync.)
    #[serde(default)]
    pub mcp_servers: Option<Vec<AgentMcpServer>>,
    /// **Required** — the project the new SDK agent attaches to.
    ///
    ///   * tenant-scoped lookup runs first (cross-tenant project IDs
    ///     return 404, never the kind sentinel);
    ///   * the project's `kind` must be `agent` — `endpoint`-mode projects
    ///     reject with the typed `project_kind_mismatch` 400;
    ///   * on the slow path (NEW agent), the project's `kind_locked_at`
    ///     flips from NULL to NOW() exactly once via the idempotent
    ///     `lock_kind_after_enrol` helper, and the freshly-minted agent
    ///     row's `project_id` column is stamped to the same value.
    ///
    /// Missing `project_id` returns 400 `bad_request` with a message
    /// pointing the caller at the fix. The legacy "headless /
    /// may-be-project-less" carve-out is removed: every SDK agent must
    /// live inside an `agent`-kind project the caller declares explicitly.
    ///
    /// The fast-path re-register (existing agent by name) does NOT
    /// require this field — the existing agent already has a
    /// project binding from its first registration.
    #[serde(default)]
    pub project_id: Option<uuid::Uuid>,
    /// **Required when `project_id` is supplied** (and `project_id` is
    /// always required on the slow path per the field above) — the
    /// workspace that owns the project. The resolver uses this to
    /// verify the operator holds the per-workspace/project RBAC grant.
    ///
    /// Sending `project_id` without `workspace_id` returns 400
    /// `workspace_id_required_with_project_id`.
    #[serde(default)]
    pub workspace_id: Option<uuid::Uuid>,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub created: bool,
    /// `true` when this call wrote the default permit policy to disk and
    /// hot-reloaded the per-tenant policy set. Always `false` for existing
    /// agents, regardless of whether they currently have a policy.
    pub default_policy_applied: bool,
    /// `true` when this call modified the agent's `declared_tools` (either
    /// on first-create with non-empty discovered tools, or on a subsequent
    /// call where the discovered set differed from what's stored). The
    /// tunnel-memo refresh path then makes the change effective on the very
    /// next request without restarting the agent.
    pub declared_tools_synced: bool,
    /// `true` when capabilities-v2 (web_search, file_search, execute_code,
    /// image_generation, ocr, artifacts, chain, memory) were patched on
    /// this call.
    pub capabilities_synced: bool,
    /// `true` when the agent's MCP-server inventory was updated (rows
    /// added, removed, or modified in `agent_mcp_servers`).
    pub mcp_servers_synced: bool,
    /// Bootstrap session JWT minted for the SDK on every successful
    /// register call (both slow-path first-create and fast-path
    /// re-register). The SDK's `ensureAgent()` flow at
    /// `sdk/typescript/src/ensure-agent.ts:137` consumes this field and
    /// uses it as the session bearer until the SDK rotates via the
    /// normal session lifecycle. A fresh `session_id` (UUID v4) is
    /// generated per call — idempotent re-register yields a new session,
    /// matching the legacy operator `POST /agents` behaviour at
    /// `routes/agents.rs:540-546`. CL-1.
    pub session_jwt: String,
    /// PASS2-ONBOARD-01. Set to the UUID of a console operator that this
    /// slow-path register call auto-provisioned for the agent's
    /// `owner_email`, in a **non-loginable pending state**. The operator
    /// cannot authenticate until an Admin/SuperAdmin approves it via
    /// `POST /tenant/operators/:id/approve`. `None` when `owner_email` was
    /// the `sdk@agentum.local` placeholder, when an operator already exists
    /// for `(tenant_id, owner_email)`, or on the fast/race-loss paths.
    /// Additive + optional so existing SDK clients ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_operator_id: Option<String>,
}

async fn sdk_register(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<OperatorIdentity>,
    Json(body): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    if !sdk_role_allowed(&identity.role) {
        return Err(ApiError(AgentumError::PermissionDenied(
            "sdk/register requires admin, operator, owner, or superadmin role".into(),
        )));
    }
    // `/sdk/register` is the boot-path primitive — it either creates a
    // new agent (slow path, genuinely tenant-wide) or re-binds an
    // existing one by name (fast path, idempotent).
    //
    // The scoped-key guard is intentionally NOT applied unconditionally
    // here. A scoped api_key minted by the console onboarding wizard
    // (`agents.rs:700-714`, `agent_scope=<agent_id>`) must be able to
    // re-register *its own* agent — that is what the SDK's `init()` →
    // `ensureAgent()` does on every boot. What we forbid is:
    //   - a scoped key *creating* a new agent (the tenant-wide op) —
    //     enforced by `reject_scoped_key` on the slow path below, and
    //   - a scoped key for agent X re-registering a *different* agent Y
    //     by name (which would overwrite Y's declared_tools / framework /
    //     capabilities / MCP bindings) — enforced by
    //     `require_agent_scope_match` against the *resolved* agent id on
    //     the fast path below.
    // Matching against the resolved id (never the requested name) closes
    // the name-collision bypass: an attacker cannot pick a name that
    // resolves to a foreign agent.

    if body.name.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "name must not be empty".into(),
        )));
    }

    let tenant_id = identity.tenant_id.as_str();

    // Fast path: an agent with this name in this tenant already exists.
    // Lookup is tenant-scoped — same name in another tenant cannot
    // shadow this caller's row.
    if let Ok(existing) = state.registry.lookup_by_name(&body.name, tenant_id).await {
        if existing.tenant_id == tenant_id {
            // Scoped-key guard for the fast path. Match the calling key's
            // `agent_scope` against the *resolved* existing agent's id
            // (never `body.name`) so a name collision can't be used to
            // re-shape a foreign agent. A tenant-scoped key
            // (`agent_scope=None`) passes unconditionally; an agent-scoped
            // key passes only when it is scoped to exactly this agent;
            // a scoped key for a different agent → 403.
            require_agent_scope_match(&identity, &existing.agent_id.to_string())?;
            // GR-13: the fast path mutates declared_tools / framework /
            // capabilities / mcp_servers — all enforcement inputs — so it
            // must re-validate the SAME project-scope grant the slow path
            // checks (Action::WorkspaceProjectEnrol at :461-467). An
            // operator evicted from the project gets 403 here instead of
            // silently re-shaping the agent on every reboot. Agents with no
            // project binding fail closed (legacy pre-project rows must be
            // attached before re-register).
            crate::middleware::scope_access::require_project_action_for_agent(
                &state,
                &identity,
                &existing.agent_id.to_string(),
                crate::middleware::scope_access::Action::WorkspaceProjectEnrol,
            )
            .await
            .map_err(ApiError)?;
            // Sync declared_tools when the caller has discovered
            // a different set than what we have stored. Webapps that just
            // booted and re-enumerated their MCP servers' tools will hit
            // this path on every restart; the registry's cache invalidates
            // on update so the tunnel-memo refresh picks up the
            // new list on the very next request.
            let synced = sync_declared_tools_if_changed(
                &state,
                &existing.agent_id,
                &existing.declared_tools,
                body.declared_tools.as_deref(),
            )
            .await;
            // Self-healing: webapps that initially registered with a
            // wrong / placeholder framework label (e.g. "librechat" when
            // the runtime is actually LangGraph) get corrected on the
            // next /sdk/register call without operator action. Wrong
            // framework labels show as misleading badges in the Agentum
            // UI and corrupt downstream policy templates that key on
            // framework — so silent self-correction beats silent drift.
            sync_framework_if_changed(
                &state,
                &existing.agent_id,
                &existing.framework,
                body.framework.as_deref(),
            )
            .await;
            // Capabilities-v2 sync. Same diff-and-update pattern as
            // declared_tools; absent caller value is a no-op.
            let capabilities_synced = sync_capabilities_if_changed(
                &state,
                &existing.agent_id,
                &existing.capabilities,
                body.capabilities.as_ref(),
            )
            .await;
            // MCP-server inventory sync. Replaces the rows for this agent
            // with what the caller declared. The refresh still picks up
            // the change on the next request.
            let mcp_servers_synced = sync_mcp_servers_if_changed(
                &state,
                tenant_id,
                &existing.agent_id,
                body.mcp_servers.as_deref(),
            )
            .await;
            // CL-1: mint a fresh bootstrap session JWT on every
            // re-register so the SDK's `ensureAgent()` always receives a
            // usable bearer. A new session UUID per call mirrors the
            // legacy operator path (`routes/agents.rs:540-546`).
            let session_jwt = mint_register_session_jwt(&state, &existing).await?;
            return Ok((
                StatusCode::OK,
                Json(RegisterResponse {
                    agent_id: existing.agent_id.to_string(),
                    tenant_id: existing.tenant_id.clone(),
                    created: false,
                    default_policy_applied: false,
                    declared_tools_synced: synced,
                    capabilities_synced,
                    mcp_servers_synced,
                    session_jwt,
                    // Fast path re-register never auto-provisions an operator —
                    // the agent already existed, so onboarding already happened
                    // (or was declined) on the original slow-path create.
                    pending_operator_id: None,
                }),
            ));
        }
    }

    // ── Slow path (create) — scoped keys are forbidden ───────────────────
    // We fell through the fast path, so no existing agent matched this name
    // in this tenant: this call would *create* a new agent, which is a
    // genuinely tenant-wide mutation. A scoped api_key (bound to one
    // already-existing agent) must never mint a new agent or escalate to a
    // tenant-wide op, so reject it here. (A tenant-scoped key passes.)
    reject_scoped_key(&identity)?;

    // ── Step 1 — `project_id` is required ───────────────────────────────
    // No more orphan SDK agents. Every fresh `/sdk/register` slow-path
    // call must declare the project the agent attaches to (and the
    // owning workspace). The headless legacy carve-out is removed.
    // The fast-path re-register branch above (existing agent by name)
    // is untouched — it does NOT need the new fields because the agent
    // already exists with a project binding from its first registration.
    let project_id = body.project_id.ok_or_else(|| {
        ApiError(AgentumError::BadRequest(
            "project_id is required: every SDK agent must be created inside an \
             existing project of kind='agent' (pass `project_id` + `workspace_id` \
             in the /sdk/register body)"
                .into(),
        ))
    })?;

    // ── Mode-aware enrol guard ───────────────────────────────────────────
    // The caller supplied `project_id`; they MUST also declare the owning
    // `workspace_id` so the resolver can verify the operator holds the
    // per-workspace/project RBAC grant. Order of guards:
    //   1. DTO consistency: project_id Some + workspace_id None → 400
    //      `workspace_id_required_with_project_id`.
    //   2. Tenant + workspace + kind lookup: 404 on cross-tenant /
    //      cross-workspace / unknown project (never the kind sentinel).
    //   3. Workspace + group RBAC: operator must hold
    //      `Action::WorkspaceProjectEnrol` at the project scope via the
    //      `effective_actions` resolver (direct grant, group grant, or
    //      cascade from a workspace-plane role). 403 on miss.
    //   4. Kind plane check: project's `kind` must match the route's
    //      plane (SDK = agent). 400 with `project_kind_mismatch`.
    {
        let p = project_id;
        let ws_id = body.workspace_id.ok_or_else(|| {
            ApiError(AgentumError::WorkspaceIdRequiredWithProjectId {
                route: "sdk_register",
            })
        })?;

        match crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
            &state.pool,
            ws_id,
            p,
            &identity.tenant_id,
        )
        .await?
        {
            None => {
                // Not found OR cross-tenant OR cross-workspace. Returned
                // as 404 (NotFound) so we never leak the kind or workspace
                // membership to a probing operator.
                return Err(ApiError(AgentumError::NotFound(format!("project {p}"))));
            }
            Some(kind) => {
                // Step 3 — workspace + group RBAC.
                // The project + workspace exist in the tenant; now check
                // the operator's effective action set. We compute against
                // `ResourceRef::Project` so direct project grants, group
                // grants, and workspace-plane cascade are all honoured by
                // the resolver.
                let resource = crate::middleware::scope_access::ResourceRef::Project {
                    tenant_id: identity.tenant_id.clone(),
                    workspace_id: ws_id,
                    project_id: p,
                    // `cascade_tenant_admins` only matters for tenant-plane
                    // grants; the workspace lookup below populates it from
                    // the workspaces row. Default to `false` so we fail-CLOSED
                    // if the row is missing.
                    cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
                        &state.workspaces_pg_pool,
                        ws_id,
                        &identity.tenant_id,
                    )
                    .await,
                };
                // Scope-aware resolver. Agent-scoped keys were already
                // refused above (`reject_scoped_key`), so this is identical to
                // the raw resolver here; it keeps the slow path fail-closed
                // if that guard ever moves.
                let actions = crate::middleware::scope_access::effective_actions_for_op(
                    &state, &identity, &resource,
                )
                .await
                .map_err(ApiError)?;
                if !actions
                    .contains(&crate::middleware::scope_access::Action::WorkspaceProjectEnrol)
                {
                    return Err(ApiError(AgentumError::PermissionDenied(format!(
                        "sdk_register: workspace.project.enrol on project {p}"
                    ))));
                }

                // Step 4 — kind plane check.
                if kind != agentum_core::models::project::ProjectKind::Agent {
                    return Err(ApiError(AgentumError::ProjectKindMismatch {
                        project_id: p.to_string(),
                        requested_kind: "agent",
                        project_kind: serde_json::to_value(kind)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_else(|| format!("{kind:?}")),
                        route: "sdk_register",
                    }));
                }
            }
        }
    }

    // ── One-agent-per-project cardinality guard (kind=agent) ───────────────
    // Reached ONLY on the slow/create path — the fast-path re-register of the
    // project's own existing agent returned 200 above (inside the
    // `lookup_by_name` branch), so this never blocks idempotent self-reboot.
    // kind=endpoint projects never reach here: the kind-plane check above
    // rejects them with `ProjectKindMismatch` before this point, so fleets
    // remain unaffected.
    //
    // The DB `uq_projects_agent` index + create/onboard CAS enforce one agent
    // per kind=agent project on those paths, but they key off
    // `projects.agent_id` — and `/sdk/register` never writes that column, so a
    // second SDK-registered agent could otherwise bind to a project that
    // already has one. We close that gap here: if the project already has an
    // attached agent, refuse the create with 409.
    if project_has_attached_agent(&state.pool, project_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?
    {
        return Err(ApiError(AgentumError::Conflict(
            "agent_already_attached: project already has a registered SDK agent".into(),
        )));
    }

    // ── Tier quota gate ───────────────────────────────────────────────────
    // Mirrors `routes::agents::register_agent` (agents.rs:242–259) verbatim,
    // substituting only the identity binding. Runs on the slow path only —
    // the fast-path re-register above (returns `created: false` at :246)
    // intentionally bypasses the gate, so quota only applies to NEW rows.
    // Pre-onboarding is safe: `fetch_tenant_tier` and `effective_limits`
    // both fall back to "free" on a missing tenant row.
    let limits =
        crate::routes::tenant_settings::effective_limits(&state, &identity.tenant_id).await?;
    let current_agents = crate::routes::quota::count_agents(&state, &identity.tenant_id).await?;
    let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &identity.tenant_id)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = crate::routes::quota::enforce_numeric_quota(
        &state,
        &identity.tenant_id,
        &identity.actor(),
        Some(&identity.email),
        "max_agents",
        current_agents,
        limits.max_agents,
        &tier_label,
    )
    .await?;

    // Slow path: register a new row. The downstream `register()` enforces
    // the (tenant_id, name) unique constraint, so concurrent first-create
    // races still land at most one row; the loser falls through to the
    // lookup_by_name read on its retry — but practically, webapps onboard
    // serially at process start, so the simple two-step lookup-then-insert
    // is enough.
    let req = RegisterAgentRequest {
        name: body.name.clone(),
        owner_email: body
            .owner_email
            .clone()
            .unwrap_or_else(|| SDK_PLACEHOLDER_OWNER_EMAIL.to_string()),
        purpose: body
            .purpose
            .clone()
            .unwrap_or_else(|| "agentum SDK auto-registered agent".to_string()),
        framework: body
            .framework
            .clone()
            .unwrap_or_else(|| "agentum-sdk".to_string()),
        declared_tools: body.declared_tools.clone().unwrap_or_default(),
        data_classes: body.data_classes.clone().unwrap_or_default(),
        capabilities: body.capabilities.clone().unwrap_or_default(),
        trust_level: None,
        policy_profile: None,
        shared_user_model: body.shared_user_model.unwrap_or(false),
        // `/sdk/register` does not surface the auth_mode flag to the SDK;
        // the secure default `Authenticated` matches migration 092's column
        // default and operators flip it via `PUT /agents/:id`.
        auth_mode: Default::default(),
        // `/sdk/register` does not support inline scoped-key minting: the
        // SDK already authenticates with an `AGENTUM_API_KEY` and never
        // calls `POST /agents`. Scoped-key issuance happens on the operator
        // path. Pass `None` explicitly.
        mint_scoped_key: None,
        scoped_key_expires_at: None,
    };

    match state.registry.register(req, tenant_id).await {
        Ok((agent, _)) => {
            let want_default_policy = body.default_policy.unwrap_or(true);
            let agent_id_str = agent.agent_id.to_string();
            let default_policy_applied = if want_default_policy {
                apply_default_policy(&state, tenant_id, &agent_id_str).await
            } else {
                false
            };

            // Attach the freshly-minted agent to the project the caller
            // declared. `Registry::register()` does NOT set
            // `agents.project_id` (historical "onboarding attaches later"
            // carve-out, see comment in
            // `crates/agentum-identity/src/registry.rs:270`); we close
            // the gap here so no SDK agent ever lands orphan.
            //
            // Mirrors the project-side stamp in
            // `routes/agents.rs::register_agent_internal:495`. AnyPool
            // binds .to_string() as TEXT — the explicit `::uuid` cast
            // keeps Postgres from rejecting with "operator does not
            // exist: uuid = text" (42883).
            sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
                .bind(project_id.to_string())
                .bind(agent.agent_id.to_string())
                .execute(&state.pool)
                .await
                .map_err(agentum_core::AgentumError::Database)?;

            // Flip `kind_locked_at` on first successful slow-path enrol.
            // The helper is idempotent (single SQL UPDATE guarded by
            // `WHERE kind_locked_at IS NULL`), so a subsequent register
            // against the same project leaves the timestamp untouched.
            agentum_core::models::project::lock_kind_after_enrol(&state.pool, project_id).await?;

            // SEC-7 Phase-2: if this tenant is under an active freeze, the
            // agent must be born SUSPENDED (not active) and recorded in the
            // freeze so `unfreeze` reactivates it. A new agent = a new PDP that
            // pulls a fresh bundle, so `agents.status` at birth is the only
            // escape hatch. Tenant-scope keys on the RESOLVED register tenant.
            crate::routes::tenant_freeze::born_frozen_guard(&state, tenant_id, &agent_id_str)
                .await?;

            // declared_tools + capabilities were set on INSERT; mcp_servers
            // need a separate write since they live in their own table.
            let declared_tools_synced = body
                .declared_tools
                .as_ref()
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let capabilities_synced = body
                .capabilities
                .as_ref()
                .map(|c| c != &AgentCapabilities::default())
                .unwrap_or(false);
            let mcp_servers_synced = sync_mcp_servers_if_changed(
                &state,
                tenant_id,
                &agent.agent_id,
                body.mcp_servers.as_deref(),
            )
            .await;
            // PASS2-ONBOARD-01: auto-provision a console operator for the
            // agent's owner_email in a NON-loginable pending state so the
            // tenant can govern this SDK agent from the dashboard out of the
            // box. System-initiated (not gated on the SDK caller's role —
            // the caller already passed the SDK role allowlist + project
            // RBAC above). Best-effort: a provisioning failure must not fail
            // the register call (the agent is already created), so errors are
            // logged and swallowed.
            let pending_operator_id = match provision_pending_operator_inner(
                &state.pool,
                &agent.tenant_id,
                &agent.owner_email,
            )
            .await
            {
                Ok(Some(operator_id)) => {
                    // Emit the structured onboarding event so the dashboard can
                    // surface an "approve operator" banner. Best-effort path.
                    state
                        .recorder
                        .emit(AuditEvent {
                            event_id: uuid::Uuid::new_v4(),
                            event_type: AuditEventType::AgentOnboardOperatorPending,
                            ts: chrono::Utc::now(),
                            tenant_id: agent.tenant_id.clone(),
                            actor: "system:sdk_register".to_string(),
                            agent_id: agent_id_str.clone(),
                            tool: "sdk_register".to_string(),
                            outcome: "ok".to_string(),
                            detail: serde_json::json!({
                                "agent_id": agent_id_str,
                                "owner_email": agent.owner_email,
                                "operator_id": operator_id,
                            }),
                            user_email: Some(agent.owner_email.clone()),
                            resource_id: Some(operator_id.clone()),
                            ..AuditEvent::default()
                        })
                        .await;
                    Some(operator_id)
                }
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(
                        tenant_id = %agent.tenant_id,
                        agent_id = %agent_id_str,
                        error = %e,
                        "failed to auto-provision pending operator on sdk/register (non-fatal)"
                    );
                    None
                }
            };

            // SCHEMA-CONSOLE-AUTHORING (STEP 5): grant the owner_email operator
            // ProjectAdmin on the agent's project so a NON-superadmin operator
            // can govern this SDK-onboarded agent from the dashboard (author an
            // identity schema, manage capabilities, …) once approved. The wizard
            // onboarding path already does this; the pure-SDK path skipped it,
            // leaving SDK-onboarded tenants with a pending operator but ZERO
            // project-scoped grants — so `require_action(ProjectAgentConfigure)`
            // returned 403 for every non-superadmin. Best-effort + idempotent;
            // a provisioning failure must not fail the (already-created) agent.
            if let Err(e) = provision_project_admin_grant_inner(
                &state.pool,
                &agent.tenant_id,
                &agent.owner_email,
                project_id,
            )
            .await
            {
                tracing::warn!(
                    tenant_id = %agent.tenant_id,
                    error = %e,
                    "failed to provision ProjectAdmin grant on sdk/register (non-fatal)"
                );
            }

            // CL-1: mint the bootstrap session JWT for the newly-created
            // SDK agent so `ensureAgent()` returns a usable bearer on
            // first contact. Fresh session UUID per call.
            let session_jwt = mint_register_session_jwt(&state, &agent).await?;
            Ok((
                StatusCode::CREATED,
                Json(RegisterResponse {
                    agent_id: agent_id_str,
                    tenant_id: agent.tenant_id.clone(),
                    created: true,
                    default_policy_applied,
                    declared_tools_synced,
                    capabilities_synced,
                    mcp_servers_synced,
                    session_jwt,
                    pending_operator_id,
                }),
            ))
        }
        Err(AgentumError::Conflict(_)) => {
            // Lost a race against a concurrent first-create. Re-resolve and
            // still try to sync declared_tools — the winner of the race may
            // have inserted with an empty tool list.
            let existing = state
                .registry
                .lookup_by_name(&body.name, tenant_id)
                .await
                .map_err(ApiError)?;
            // PASS2-ONBOARD-01 Item 2: this race-loss branch mutates
            // declared_tools / capabilities / mcp_servers — the same
            // enforcement inputs the fast path guards at :321-328 — so it
            // MUST re-validate the same project-scope grant before syncing.
            // Without this, an operator evicted from the project could
            // re-shape the agent on every reboot/race by losing the create
            // race. Agents with no project binding fail closed.
            crate::middleware::scope_access::require_project_action_for_agent(
                &state,
                &identity,
                &existing.agent_id.to_string(),
                crate::middleware::scope_access::Action::WorkspaceProjectEnrol,
            )
            .await
            .map_err(ApiError)?;
            let synced = sync_declared_tools_if_changed(
                &state,
                &existing.agent_id,
                &existing.declared_tools,
                body.declared_tools.as_deref(),
            )
            .await;
            let capabilities_synced = sync_capabilities_if_changed(
                &state,
                &existing.agent_id,
                &existing.capabilities,
                body.capabilities.as_ref(),
            )
            .await;
            let mcp_servers_synced = sync_mcp_servers_if_changed(
                &state,
                tenant_id,
                &existing.agent_id,
                body.mcp_servers.as_deref(),
            )
            .await;
            // CL-1: even on the race-loss branch we hand the caller a
            // working bootstrap session JWT — the SDK can't tell from
            // the client side that it lost a concurrent first-create.
            let session_jwt = mint_register_session_jwt(&state, &existing).await?;
            Ok((
                StatusCode::OK,
                Json(RegisterResponse {
                    agent_id: existing.agent_id.to_string(),
                    tenant_id: existing.tenant_id.clone(),
                    created: false,
                    default_policy_applied: false,
                    declared_tools_synced: synced,
                    capabilities_synced,
                    mcp_servers_synced,
                    session_jwt,
                    // Race-loss branch: the winning concurrent create owns the
                    // operator auto-provision (it ran the Ok arm). We must not
                    // double-provision here — the unique(email) constraint
                    // would reject it anyway.
                    pending_operator_id: None,
                }),
            ))
        }
        Err(e) => Err(ApiError(e)),
    }
}

/// PASS2-ONBOARD-01. Auto-provision a console operator for an SDK-registered
/// agent's `owner_email`, in a **non-loginable pending state**.
///
/// Returns `Ok(Some(operator_id))` when a new pending operator row was
/// inserted, `Ok(None)` when no row was created (placeholder owner email, or
/// an operator already exists for `(tenant_id, email)`), and `Err` only on an
/// unexpected DB failure.
///
/// The inserted row is deliberately:
/// - `role = 'viewer'` — the least-privileged role; an Admin upgrades it at
///   approval time if the human should govern more.
/// - `is_active = true` so approval is a single `pending_approval = false`
///   flip rather than a reactivation.
/// - `pending_approval = true` so the login chokepoint
///   (`POST /auth/operator-verify`, which filters
///   `AND pending_approval = false`) refuses it — **fail-CLOSED**. The
///   operator cannot authenticate until an Admin/SuperAdmin approves.
/// - `password_hash = '!'` — an intentionally invalid bcrypt hash that can
///   never match any password. Even if the `pending_approval` gate were ever
///   bypassed, bcrypt verification against this sentinel can only ever fail,
///   so no usable login credential exists at register time.
/// - `created_by = 'system:sdk_register'` so the audit trail shows the row
///   was system-initiated, not minted by an operator.
///
/// Split out from `sdk_register` so it is unit-testable against a plain pool
/// without constructing the full `AppState`.
pub(crate) async fn provision_pending_operator_inner(
    pool: &agentum_core::DbPool,
    tenant_id: &str,
    owner_email: &str,
) -> Result<Option<String>, sqlx::Error> {
    let email = owner_email.trim().to_lowercase();
    // No human to govern for the placeholder, blanks, or non-addresses.
    if email.is_empty() || email == SDK_PLACEHOLDER_OWNER_EMAIL || !email.contains('@') {
        return Ok(None);
    }

    // Idempotent: never auto-provision a second operator for the same email.
    // The `operators` table has a global UNIQUE(email); we scope the existence
    // check to the tenant so a foreign-tenant collision still falls through to
    // the INSERT and surfaces the unique-violation as a no-op (handled below).
    let existing: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM operators WHERE LOWER(email) = $1 AND tenant_id = $2",
    )
    .bind(&email)
    .bind(tenant_id)
    .fetch_one(pool)
    .await?;
    if existing > 0 {
        return Ok(None);
    }

    let operator_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let insert = sqlx::query(
        "INSERT INTO operators \
         (operator_id, tenant_id, email, password_hash, full_name, role, is_active, pending_approval, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, '!', $4, 'viewer', true, true, 'system:sdk_register', $5::timestamptz, $5::timestamptz)",
    )
    .bind(&operator_id)
    .bind(tenant_id)
    .bind(&email)
    // full_name defaults to the email local-part for a readable banner.
    .bind(email.split('@').next().unwrap_or(&email))
    .bind(&now)
    .execute(pool)
    .await;

    match insert {
        Ok(_) => Ok(Some(operator_id)),
        Err(e) => {
            // A concurrent register for the same email may have won the
            // UNIQUE(email) race. Treat the unique-violation as "already
            // provisioned" (no row created by us) rather than an error.
            if let sqlx::Error::Database(ref db_err) = e {
                let code = db_err.code();
                if code.as_deref() == Some("23505")
                    || code.as_deref() == Some("2067")
                    || db_err.message().contains("UNIQUE constraint failed")
                {
                    return Ok(None);
                }
            }
            Err(e)
        }
    }
}

/// SCHEMA-CONSOLE-AUTHORING (STEP 5): grant the SDK agent's `owner_email`
/// operator `ProjectAdmin` on the agent's project, so a NON-superadmin operator
/// resolves `Action::ProjectAgentConfigure` (and the project-admin cascade) and
/// can govern the agent from the dashboard once their pending account is
/// approved. The wizard onboarding path already inserts this grant; the
/// pure-SDK `/sdk/register` path skipped it, which is why SDK-onboarded tenants
/// had a pending operator but no project access (superadmin worked via the
/// platform wildcard; everyone else 403'd).
///
/// Idempotent (the unique grant index → `ON CONFLICT DO NOTHING`) and guarded
/// to real owner addresses, mirroring [`provision_pending_operator_inner`].
/// `scope_id` is the project UUID as text (the column is `text`). Returns
/// `Ok(false)` when there is no real owner to grant to.
pub(crate) async fn provision_project_admin_grant_inner(
    pool: &agentum_core::DbPool,
    tenant_id: &str,
    owner_email: &str,
    project_id: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    let email = owner_email.trim().to_lowercase();
    if email.is_empty() || email == SDK_PLACEHOLDER_OWNER_EMAIL || !email.contains('@') {
        return Ok(false);
    }
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO role_grants \
           (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
            granted_by_email, granted_at) \
         VALUES ($1, 'operator', $2, 'ProjectAdmin', 'project', $3, \
                 'system:sdk_register', $4::timestamptz) \
         ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) \
         DO NOTHING",
    )
    .bind(tenant_id)
    .bind(&email)
    .bind(project_id.to_string())
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(true)
}

/// CL-1 helper. Mint a fresh bootstrap session JWT for an SDK register
/// response. A new `session_id` (UUID v4) is generated on every call —
/// idempotent re-register yields a new session, mirroring the legacy
/// operator path at `routes/agents.rs:540-546`.
///
/// Unlike the legacy operator path, this helper deliberately does NOT
/// write a corresponding `sessions` row: SDK-direct sessions are
/// upserted lazily by the `upsert_sdk_session_inner` write-path on the
/// first proxied request. Issuing the JWT alone is safe — its JTI ends
/// up in the SDK's bearer header and the gateway materialises the row
/// when the first request lands. The blocklist still wins on
/// revocation. `allowed_tools` is empty (the agent's `declared_tools`
/// already gate evaluate-tool-call) and `user` is None (SDK-direct
/// bootstrap has no user binding yet).
async fn mint_register_session_jwt(
    state: &AppState,
    agent: &agentum_core::models::agent::Agent,
) -> Result<String, ApiError> {
    let passport = state
        .registry
        .get_passport_for_agent(&agent.agent_id)
        .await
        .map_err(ApiError)?;
    let session_id = uuid::Uuid::new_v4().to_string();
    let (jwt, _jti, _claims) = passport
        .issue_session_jwt(agent, &session_id, vec![], None)
        .map_err(ApiError)?;
    Ok(jwt)
}

/// Write the default permit policy to the tenant-scoped policy directory and
/// hot-reload so the new agent is immediately usable. Failures are logged but
/// never bubble up — agent registration is the primary outcome and a missing
/// policy file is recoverable via `PUT /policies/:agent_id`.
async fn apply_default_policy(state: &AppState, tenant_id: &str, agent_id: &str) -> bool {
    // Security gate (mirrors routes/agents.rs::apply_default_policy_profile):
    // in enforce mode an SDK agent must start deny-all and be explicitly
    // whitelisted. Writing a blanket permit on register opens a permissive
    // window before the operator installs a per-agent policy. Suppress it.
    if state.gateway_mode == "enforce" {
        tracing::warn!(
            %tenant_id,
            %agent_id,
            "sdk/register: blanket permit suppressed in enforce mode; install a per-agent policy via PUT /policies/:agent_id before first use"
        );
        return false;
    }

    // Route through the dual-write helper. Identifies this write as the
    // default-permit so audit queries can distinguish operator edits from
    // system writes.
    if let Err(e) = crate::cedar_policy_write::write_cedar_policy(
        state.policy.store(),
        tenant_id,
        agent_id,
        DEFAULT_PERMIT_POLICY,
        "default_permit",
        None,
        Some("system:sdk_register"),
    )
    .await
    {
        tracing::warn!(
            tenant_id, agent_id, error = %e,
            "sdk/register: failed to write default policy"
        );
        return false;
    }

    // Hot-reload — per-tenant for non-system tenants (the common case),
    // global for the system tenant.
    let reload_result = if tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
        state.policy.reload_tenant(tenant_id).await
    } else {
        state.policy.reload().await
    };
    if let Err(e) = reload_result {
        tracing::warn!(
            tenant_id, agent_id, error = %e,
            "sdk/register: default policy written but reload failed"
        );
        return false;
    }

    // Invalidate API-layer policy cache + bump generation so SDK-side caches
    // pick up the new policy on their next call. Same invalidation pattern as
    // PUT /policies/:agent_id.
    state.policy_cache.invalidate_all();
    state
        .policy_generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    tracing::info!(
        tenant_id,
        agent_id,
        "sdk/register: default permit policy applied"
    );
    true
}

/// One-agent-per-project cardinality check for the `/sdk/register` slow
/// (create) path. Returns `true` when the kind=agent project already has an
/// agent bound to it (`projects.agent_id IS NOT NULL`).
///
/// The DB `uq_projects_agent` index + the create/onboard CAS enforce 1:1 for
/// kind=agent projects on those paths, but they key off `projects.agent_id`.
/// `/sdk/register` slow-path stamps `agents.project_id` and never writes
/// `projects.agent_id`, so without this guard a second SDK agent could bind to
/// a project that already has one — the unique index never fires. Split out so
/// it is unit-testable against a plain pool.
///
/// `AnyPool` binds `.to_string()` as TEXT; the explicit `::uuid` cast keeps
/// Postgres from rejecting with "operator does not exist: uuid = text" (42883),
/// mirroring the project-side stamp at `:665`.
async fn project_has_attached_agent(
    pool: &sqlx::AnyPool,
    project_id: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    let existing_agent: Option<String> = sqlx::query_scalar(
        "SELECT agent_id FROM projects \
         WHERE project_id = $1::uuid AND agent_id IS NOT NULL",
    )
    .bind(project_id.to_string())
    .fetch_optional(pool)
    .await?;
    Ok(existing_agent.is_some())
}

/// Compare the caller-supplied `declared_tools` (typically from a fresh
/// round of MCP `list_tools` discovery on the webapp side) against the
/// stored set. If different, write through `update_metadata` so the registry
/// cache is invalidated and the next request through any in-flight CONNECT
/// tunnel picks up the new list.
///
/// Order-independent comparison: the caller may have discovered the same
/// tools in a different order than we stored them. Both sides are sorted
/// + deduped before comparison so a no-op restart doesn't churn the row.
///
/// Returns `true` iff a write actually happened.
async fn sync_declared_tools_if_changed(
    state: &AppState,
    agent_id: &uuid::Uuid,
    stored: &[String],
    caller: Option<&[String]>,
) -> bool {
    let Some(caller) = caller else {
        return false;
    };

    let mut stored_sorted: Vec<&str> = stored.iter().map(String::as_str).collect();
    stored_sorted.sort_unstable();
    stored_sorted.dedup();

    let mut caller_sorted: Vec<&str> = caller.iter().map(String::as_str).collect();
    caller_sorted.sort_unstable();
    caller_sorted.dedup();

    if stored_sorted == caller_sorted {
        return false;
    }

    let req = UpdateAgentRequest {
        declared_tools: Some(caller.to_vec()),
        ..Default::default()
    };
    match state.registry.update_metadata(agent_id, &req).await {
        Ok(_) => {
            tracing::info!(
                agent_id = %agent_id,
                old_n = stored.len(),
                new_n = caller.len(),
                "sdk/register: declared_tools synced from caller-supplied set"
            );
            true
        }
        Err(e) => {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "sdk/register: declared_tools sync failed (caller-supplied set ignored)"
            );
            false
        }
    }
}

/// Companion to `sync_declared_tools_if_changed` — same write-through pattern
/// for the `framework` field. Cheap (no-op when value matches), defensive
/// (failure is logged, never returned to the caller).
async fn sync_framework_if_changed(
    state: &AppState,
    agent_id: &uuid::Uuid,
    stored: &str,
    caller: Option<&str>,
) -> bool {
    let Some(caller) = caller else {
        return false;
    };
    if caller == stored {
        return false;
    }
    let req = UpdateAgentRequest {
        framework: Some(caller.to_string()),
        ..Default::default()
    };
    match state.registry.update_metadata(agent_id, &req).await {
        Ok(_) => {
            tracing::info!(
                agent_id = %agent_id,
                old_framework = %stored,
                new_framework = %caller,
                "sdk/register: framework label corrected"
            );
            true
        }
        Err(e) => {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "sdk/register: framework sync failed"
            );
            false
        }
    }
}

/// Capabilities-v2 sync. Diff stored vs caller, write through
/// `update_metadata` which invalidates the registry cache so the
/// tunnel-memo refresh picks up the new value on the next request.
async fn sync_capabilities_if_changed(
    state: &AppState,
    agent_id: &uuid::Uuid,
    stored: &AgentCapabilities,
    caller: Option<&AgentCapabilities>,
) -> bool {
    let Some(caller) = caller else {
        return false;
    };
    if caller == stored {
        return false;
    }
    let req = UpdateAgentRequest {
        capabilities: Some(caller.clone()),
        ..Default::default()
    };
    match state.registry.update_metadata(agent_id, &req).await {
        Ok(_) => {
            tracing::info!(
                agent_id = %agent_id,
                "sdk/register: capabilities-v2 synced"
            );
            true
        }
        Err(e) => {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "sdk/register: capabilities sync failed"
            );
            false
        }
    }
}

/// MCP-server inventory sync. Replaces ALL rows for this agent with the
/// caller-supplied list (transactional UPSERT) so the table always
/// reflects the current snapshot. A `None` caller value is
/// a no-op (don't touch existing rows). An empty `Some(vec![])` clears
/// the inventory.
async fn sync_mcp_servers_if_changed(
    state: &AppState,
    tenant_id: &str,
    agent_id: &uuid::Uuid,
    caller: Option<&[AgentMcpServer]>,
) -> bool {
    let Some(caller) = caller else {
        return false;
    };

    // Read current rows; only write if the set differs (cheap on the
    // common no-op path because the registry cache is hot).
    let agent_id_str = agent_id.to_string();
    let stored: Vec<AgentMcpServer> = match sqlx::query(
        "SELECT server_name, transport, upstream, tools \
         FROM agent_mcp_servers WHERE agent_id = $1",
    )
    .bind(&agent_id_str)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|r| AgentMcpServer {
                server_name: r.get("server_name"),
                transport: r.get("transport"),
                upstream: r.get("upstream"),
                tools: r
                    .try_get::<String, _>("tools")
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default(),
            })
            .collect(),
        Err(e) => {
            tracing::warn!(agent_id = %agent_id, error = %e,
                "sdk/register: mcp_servers read failed; skipping sync");
            return false;
        }
    };

    if mcp_inventory_equal(&stored, caller) {
        return false;
    }

    // MCP-REDESIGN Phase 1: resolve each declared server's upstream (or alias)
    // to the canonical registered `server_id`, tenant-scoped, BEFORE opening
    // the write tx so resolver round-trips don't hold it open. `None` = the
    // declared server isn't registered yet (observed-ungoverned); the column
    // stays NULL and the reconciliation view shows it as declared-only.
    let mut resolved_ids: Vec<Option<String>> = Vec::with_capacity(caller.len());
    for srv in caller {
        resolved_ids.push(
            state
                .mcp_server_store
                .resolve_server_id(tenant_id, &srv.upstream)
                .await,
        );
    }

    // Replace-all write: delete then insert, wrapped in a transaction
    // so a partial failure between the DELETE and an INSERT can't leave
    // the agent with an empty/partial MCP inventory. The FK
    // ON DELETE CASCADE already handles agent deletion.
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(agent_id = %agent_id, error = %e,
                "sdk/register: mcp_servers tx begin failed");
            return false;
        }
    };

    if let Err(e) = sqlx::query("DELETE FROM agent_mcp_servers WHERE agent_id = $1")
        .bind(&agent_id_str)
        .execute(&mut *tx)
        .await
    {
        tracing::warn!(agent_id = %agent_id, error = %e,
            "sdk/register: mcp_servers DELETE failed");
        // Transaction drops here without commit → automatic rollback.
        return false;
    }

    for (i, srv) in caller.iter().enumerate() {
        let row_id = uuid::Uuid::new_v4().to_string();
        let tools_json = match serde_json::to_string(&srv.tools) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(agent_id = %agent_id, server = %srv.server_name,
                    error = %e, "sdk/register: mcp_servers tools-json failed");
                continue;
            }
        };
        // Index-aligned with `caller` (resolved before the tx, above).
        let resolved_server_id = resolved_ids.get(i).and_then(|o| o.as_deref());
        if let Err(e) = sqlx::query(
            "INSERT INTO agent_mcp_servers \
             (agent_mcp_id, agent_id, server_name, transport, upstream, tools, discovered_at, mcp_server_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&row_id)
        .bind(&agent_id_str)
        .bind(&srv.server_name)
        .bind(&srv.transport)
        .bind(&srv.upstream)
        .bind(&tools_json)
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(resolved_server_id)
        .execute(&mut *tx)
        .await
        {
            tracing::warn!(agent_id = %agent_id, server = %srv.server_name,
                error = %e, "sdk/register: mcp_servers INSERT failed; rolling back");
            // Transaction drops here without commit → automatic rollback,
            // so the prior inventory survives intact.
            return false;
        }
    }

    if let Err(e) = tx.commit().await {
        tracing::warn!(agent_id = %agent_id, error = %e,
            "sdk/register: mcp_servers tx commit failed");
        return false;
    }

    tracing::info!(
        agent_id = %agent_id,
        old_n = stored.len(),
        new_n = caller.len(),
        "sdk/register: mcp_servers inventory synced"
    );
    true
}

/// Order-independent equality across two MCP-server inventories. Both
/// sides are sorted on `server_name` (which is unique per agent) and
/// each entry's `tools` is sorted+deduped before comparison.
fn mcp_inventory_equal(a: &[AgentMcpServer], b: &[AgentMcpServer]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut a_sorted: Vec<&AgentMcpServer> = a.iter().collect();
    let mut b_sorted: Vec<&AgentMcpServer> = b.iter().collect();
    a_sorted.sort_by(|x, y| x.server_name.cmp(&y.server_name));
    b_sorted.sort_by(|x, y| x.server_name.cmp(&y.server_name));
    a_sorted.iter().zip(b_sorted.iter()).all(|(x, y)| {
        x.server_name == y.server_name
            && x.transport == y.transport
            && x.upstream == y.upstream
            && {
                let mut xt: Vec<&String> = x.tools.iter().collect();
                let mut yt: Vec<&String> = y.tools.iter().collect();
                xt.sort();
                xt.dedup();
                yt.sort();
                yt.dedup();
                xt == yt
            }
    })
}

// ── POST /sdk/evaluate-tool-call ───────────────────────────────────────────
//
// SDK-facing thin wrapper over the existing `policy.check_cached` /
// `policy.evaluate` primitives. Lets in-process SDKs (the new
// `agentum.init()` monkeypatches in Python/TS/Go) ask Cedar:
//
//     "agent X is about to invoke tool Y with arguments Z — allow?"
//
// before they dispatch the call. The response is intentionally tight:
// the SDK doesn't need the full `/policies/simulate` diagnostic surface
// (that one requires Admin role and includes inline-policy support).
// This endpoint takes Operator+ and is hot-path-friendly: cache lookup
// hits return in <100 µs.
//
// Cedar action format (matches the gateway proxy's `agentum-llm-filter`
// at sse.rs:386, evaluator.rs:132): `tool:<tool_name>`, resource `"*"`,
// context carries the supplied arguments JSON. Same policies that
// govern proxy-mode traffic apply unchanged to SDK-mode traffic.
#[derive(Debug, Deserialize)]
pub struct EvaluateToolCallRequest {
    pub agent_id: String,
    pub tool_name: String,
    /// Optional tool-call arguments (JSON object). Used for Cedar
    /// context-aware policies (`when context.arguments.url like ...`).
    /// Hashed for cache keying — empty / null map to context_hash=0.
    #[serde(default)]
    pub arguments: Option<serde_json::Value>,
    /// SDK-side session correlation. When present, we upsert a row in
    /// `sessions` so the Sessions UI surfaces SDK-direct agents. Optional:
    /// anonymous / single-shot SDK callers that don't carry a session can
    /// omit this and the eval still works.
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    /// Tenant identity-schema dimensions resolved by the SDK manifest
    /// resolver. Keys are Cedar-attribute names declared in the manifest
    /// (e.g. `"account"`, not `"account_id"`); values are stringified.
    /// Empty when the caller has no manifest-aware resolver in place.
    /// Dimensions are folded into the decision-cache key via
    /// `hash_authz_context_with_dims` so requests with different dimension
    /// values cannot collide on a stale cache entry.
    #[serde(default)]
    pub dimensions: Option<std::collections::BTreeMap<String, String>>,
    /// MCP-REDESIGN Phase 2b: the observed MCP server identifier, so central can
    /// resolve the canonical `server_id` and evaluate `mcp.tool.call` +
    /// `mcp/{server_id}/{tool}` (parity with the R22 LLM-plane fence). The SDK
    /// sends the upstream URL (Streamable-HTTP) and/or the `serverInfo.name`
    /// (stdio). Both `#[serde(default)]` so an older SDK that omits them keeps
    /// the legacy `tool:{tool_name}` evaluation (dual-accept).
    #[serde(default)]
    pub mcp_server_url: Option<String>,
    #[serde(default)]
    pub mcp_server_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EvaluateToolCallResponse {
    /// `"allow"` or `"deny"`. Lower-case string is intentional for
    /// cross-language ergonomics — Python/Go SDKs stay enum-free.
    pub decision: String,
    /// Cedar rule id that produced the decision, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Human-readable explanation. Pass-through from Cedar diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Machine-readable categorical deny code. Always `None` on allow; on
    /// deny carries one of the `DenyCode` wire strings (`deny_cedar_policy`,
    /// `deny_invalid_context`, ...). SDKs branch on this for triage /
    /// dashboards / structured error UX. The free-text `reason` remains the
    /// primary user-facing string for backward compatibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_code: Option<String>,
    /// `@advice("...")` annotations from every contributing policy.
    /// SDK middleware looks for `require_hitl[:params]` here to
    /// escalate to `session.requestApproval(...)` rather than
    /// returning 403 — same convention as the existing simulate
    /// endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<String>,
    /// SHA-256 content hash (hex) of the Cedar `PolicySet` that produced
    /// this decision. Lets SDKs detect policy version drift and invalidate
    /// their local decision cache when the central policy changes — same
    /// role as the `policy_hash` field round-tripped from the local PDP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_hash: String,
    /// Where the decision was produced: `central_evaluated`,
    /// `central_cache_hit`, `local_pdp_evaluated`, `local_pdp_cache_hit`.
    /// SDK telemetry can use this to distinguish "did we save a round
    /// trip via cache?" from "did we fall back to the local PDP?".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decision_source: String,
    /// Suggested SDK-side cache TTL in milliseconds. Defaults to 15_000
    /// (matches the existing TS Express middleware DecisionCache TTL).
    /// Operators may override per-policy via an `@cache_ttl_ms("…")`
    /// annotation in Cedar — falls back to the default when absent.
    pub ttl_ms: u64,
}

const DEFAULT_TOOL_CALL_TTL_MS: u64 = 15_000;

async fn sdk_evaluate_tool_call(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<OperatorIdentity>,
    Json(body): Json<EvaluateToolCallRequest>,
) -> Result<Json<EvaluateToolCallResponse>, ApiError> {
    if body.agent_id.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "agent_id must not be empty".into(),
        )));
    }
    if body.tool_name.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "tool_name must not be empty".into(),
        )));
    }

    // Unified SDK-plane authorisation. Bundles the role allowlist,
    // agent-scope match (closes the scoped-key gap), tenant equality, and
    // active-status checks — one call where there used to be two ad-hoc
    // checks plus a missing scope guard.
    let agent = require_sdk_agent(&state, &identity, &body.agent_id).await?;

    // Resolve agent_user_id once for both the cache-hit and the
    // fresh-eval emit sites. One Postgres roundtrip on the hot path; on
    // any failure we fall back to None and continue (analytics gap only,
    // not an auth or correctness failure).
    let agent_user_id_str: Option<String> = match body.session_id.as_deref() {
        Some(sid) => match uuid::Uuid::parse_str(sid) {
            Ok(sid_uuid) => state
                .sessions
                .get_for_tenant(&sid_uuid, Some(&identity.tenant_id))
                .await
                .ok()
                .and_then(|s| s.agent_user_id)
                .map(|uuid| uuid.to_string()),
            Err(_) => None,
        },
        None => None,
    };

    // declared_tools fence on the hot path. Mirrors the simulate-side
    // check (policies.rs::simulate_policy) and the PDP early-deny in
    // `agentum_pdp::engine::authorize_with_context`. Must run BEFORE the
    // decision-cache fast-path below: a stale cached `allow` for a tool
    // since removed from `declared_tools` would otherwise slip through
    // until the policy generation bumps. Empty `declared_tools` = legacy
    // unconstrained agent → no-op (see `check_declared_tools` docs).
    //
    // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W2: pivot on the agent's
    // `governance_posture` (mig 202; `None` = inherit). The branch mirrors the
    // PDP early-deny at `agentum-pdp/src/engine.rs:694`:
    //   * `None` (inherit) → EXACT legacy fence (empty=unconstrained, non-empty
    //     blocks undeclared). No existing agent changes.
    //   * `Observe` → never block: emit a `would_block` observed audit and
    //     PROCEED to Cedar evaluation (learning mode).
    //   * `Enforce` → default-deny: undeclared tools (incl. every tool against
    //     an empty declared set) are blocked.
    // F-MCP: MCP tools arrive as wire-forms (`{id}____{tool}____mcp` or
    // `{tool}_mcp_{server}`) and are GRANTED, not declared — route them PAST the
    // declared_tools (Gate-1) fence to the canonical MCP server-access +
    // `mcp.tool.call` fence below (parity with the PDP `engine.rs` bypass and the
    // R22 `is_mcp_marker`). Otherwise a GRANTED MCP tool is wrongly
    // declared_tools-denied before the MCP fence ever runs.
    // AGN-1: resolve the MCP fence inputs UP FRONT — before the Gate-1
    // declared_tools fence — so bundle-known BARE MCP tool names (Dify-class: no
    // `____mcp` / `_mcp_` delimiter) are recognized as MCP and routed PAST Gate-1
    // to the MCP server-access fence below (parity with the PDP `engine.rs`
    // bundle-driven bypass). This query already ran unconditionally further down
    // (`resolve_mcp_fence_inputs` at the pre-AGN-1 fence site) for every allowed
    // call, so hoisting it adds no cost on the allow path. Fail-CLOSED on a DB
    // error (`?` surfaces a 500 rather than silently disabling the fence).
    let mcp_fence = resolve_mcp_fence_inputs(&state, &body.agent_id).await?;
    // B1 — the agent's declared `user_tier` enum vocab (parity with the PDP
    // resolver at `agentum-identity-schema/src/resolve.rs`), fetched once so
    // every session-upsert branch below enum-validates the forwarded tier
    // instead of trusting it freeform. `None` = fall back to
    // `CANONICAL_USER_TIER_VOCAB`. Best-effort read; never fails the evaluate.
    let user_tier_vocab =
        resolve_declared_user_tier_vocab(&state, &identity.tenant_id, &body.agent_id).await;
    // B2 — the agent's configured customer dimension key
    // (`identity_model.primary_key`), resolved once so every session-upsert
    // branch below can stamp `agent_users.customer_id` from
    // `dimensions[<primary_key>]` (the customer→user→session spine). `None` =
    // no customer model configured; best-effort read, never fails the evaluate.
    let customer_dim_key =
        resolve_customer_dimension_key(&state, &identity.tenant_id, &body.agent_id).await;
    let tool_is_mcp = tool_is_mcp_shape_or_known(&body.tool_name, &mcp_fence.tool_to_server);
    let posture_decision = if tool_is_mcp {
        agentum_authz::PostureDecision::Allow
    } else {
        agentum_authz::check_declared_tools_with_posture(
            &agent.declared_tools,
            &body.tool_name,
            agent.governance_posture,
        )
    };
    match posture_decision {
        agentum_authz::PostureDecision::Allow => {}
        agentum_authz::PostureDecision::WouldDeny(mismatch) => {
            // Observe mode: do NOT block. Record the would-deny as an observed
            // drift signal so operators can review undeclared tools before they
            // flip Enforce; then fall through to Cedar evaluation. Reuse the
            // existing `LlmToolCallObserved` event (no new Action variant → no
            // action-vocabulary regen).
            emit_would_block_declared_tools_audit(&state, &identity, &body, &mismatch.tool_name);
        }
        agentum_authz::PostureDecision::Deny(mismatch) => {
            // Synthesize an `AuthzDecision` deny so we can reuse the existing
            // audit emission path (no Cedar evaluation occurred, so no
            // `policy_hash` and no advice — matches the simulate-side
            // contract at `routes/policies.rs`).
            let synthetic = agentum_authz::AuthzDecision {
                outcome: agentum_authz::Outcome::Deny,
                rule_id: None,
                reason: Some(format!(
                    "tool '{}' is not in agent's declared_tools",
                    mismatch.tool_name
                )),
                deny_code: Some(agentum_authz::DenyCode::DeclaredToolsMismatch),
                advice: Vec::new(),
                policy_hash: agentum_authz::POLICY_HASH_NONE,
                decision_source: agentum_authz::DecisionSource::Inproc,
                cache_hit: false,
            };
            emit_tool_call_audit(
                &state,
                &identity,
                &body,
                &synthetic,
                agent_user_id_str.as_deref(),
            );
            update_sdk_interception_health(&state, &body.agent_id);
            if let Some(sid) = body.session_id.as_deref() {
                let (tier, tier_source) = derive_session_user_tier(
                    body.user_id.as_deref(),
                    body.dimensions.as_ref(),
                    user_tier_vocab.as_deref(),
                );
                let customer_id =
                    extract_customer_id(body.dimensions.as_ref(), customer_dim_key.as_deref());
                upsert_sdk_session(
                    &state,
                    &body.agent_id,
                    &identity.tenant_id,
                    sid,
                    body.user_id.as_deref(),
                    tier.as_deref(),
                    tier_source.as_deref(),
                    customer_id.as_deref(),
                    // US-3b: the SDK evaluate plane carries no raw `display`
                    // dimension here; display-name capture is R22-proxy-side.
                    None,
                );
            }
            return Ok(Json(decision_to_response(
                synthetic,
                DEFAULT_TOOL_CALL_TTL_MS,
            )));
        }
    }

    // ── PDPC-C: MCP server-access fence (observe-first) ───────────────────
    // After the declared_tools fence and BEFORE the decision-cache lookup /
    // `evaluate_with_context_cached` below — so a grant/revoke is never served
    // stale and a fence outcome (deny) is never cached. This brings the
    // central SDK evaluate path to parity with the PDP-direct plane
    // (`agentum-pdp/src/engine.rs:717`) and the cloud MCP gateway. The fence
    // inputs are resolved from the SAME tables the PDP bundle build uses
    // (`policies.rs:1534-1544` + `:1256-1299`); **fail-CLOSED on a DB error**.
    // AGN-1: `mcp_fence` was resolved up front (above the Gate-1 fence) so
    // bundle-known bare MCP tool names bypass Gate-1; reuse that binding here.
    if let Some(synthetic) = apply_mcp_server_access_fence(
        &state,
        &identity,
        &mcp_fence,
        &body.agent_id,
        &body.tool_name,
        agent.governance_posture,
    )
    .await
    {
        // Enforce-mode deny. Reuse the existing audit emission path; do NOT
        // touch the decision cache (neither read nor write), so the deny is
        // recomputed on every call — matching the PDP, where a later grant
        // bumps the bundle generation and the next call allows.
        emit_tool_call_audit(
            &state,
            &identity,
            &body,
            &synthetic,
            agent_user_id_str.as_deref(),
        );
        update_sdk_interception_health(&state, &body.agent_id);
        if let Some(sid) = body.session_id.as_deref() {
            let (tier, tier_source) = derive_session_user_tier(
                body.user_id.as_deref(),
                body.dimensions.as_ref(),
                user_tier_vocab.as_deref(),
            );
            let customer_id =
                extract_customer_id(body.dimensions.as_ref(), customer_dim_key.as_deref());
            upsert_sdk_session(
                &state,
                &body.agent_id,
                &identity.tenant_id,
                sid,
                body.user_id.as_deref(),
                tier.as_deref(),
                tier_source.as_deref(),
                customer_id.as_deref(),
                // US-3b: SDK evaluate plane — no raw display dim here.
                None,
            );
        }
        return Ok(Json(decision_to_response(
            synthetic,
            DEFAULT_TOOL_CALL_TTL_MS,
        )));
    }

    // MCP-REDESIGN Phase 2b: when the SDK reports the observed MCP server
    // (Phase-2b SDK sends mcp_server_url / mcp_server_name), resolve the
    // canonical server_id and evaluate the canonical vocabulary
    // (`mcp.tool.call` + `mcp/{server_id}/{tool}`) — parity with the R22
    // LLM-plane fence so the SAME canonical / grant-driven policies match here.
    // Dual-accept: no server reported OR unresolved (older SDK, unregistered)
    // → legacy `tool:{tool_name}` / `"*"` exactly as before.
    // Resolve the canonical server_id: try the reported URL first, then fall
    // back to the reported NAME. A host (LobeChat) may send a URL that does not
    // byte-match the registry, or only a name (stdio, or a name-keyed config);
    // resolve_server_id now also matches by name, so trying both here closes the
    // gap where a mismatched URL would shadow a resolvable name.
    let mut resolved_sid: Option<String> = None;
    if let Some(u) = body.mcp_server_url.as_deref().filter(|s| !s.is_empty()) {
        resolved_sid = state
            .mcp_server_store
            .resolve_server_id(&identity.tenant_id, u)
            .await;
    }
    if resolved_sid.is_none() {
        if let Some(n) = body.mcp_server_name.as_deref().filter(|s| !s.is_empty()) {
            resolved_sid = state
                .mcp_server_store
                .resolve_server_id(&identity.tenant_id, n)
                .await;
        }
    }

    // FIX-PE1 — plane parity with PDP/R22: when the SDK reported no server
    // (mcp_server_url/name absent or unresolved) but the tool_name IS an MCP
    // wire form, recover the server ident from the wire form itself and resolve
    // the canonical server_id, exactly as the PDP/R22 do (parse_mcp_tool_name →
    // resolve_server_id). Agnostic: delimiter-parsed (____mcp / _mcp_) + the
    // agent's own MCP inventory (tool_to_server) for bare Dify-class names — NO
    // per-framework string rules. Fallback only: an explicit SDK-reported server
    // still wins because this runs solely when resolved_sid is None.
    if resolved_sid.is_none() {
        if let Some(ident) = mcp_server_ident_from_wire(&body.tool_name, &mcp_fence.tool_to_server)
        {
            resolved_sid = state
                .mcp_server_store
                .resolve_server_id(&identity.tenant_id, &ident)
                .await;
        }
    }

    // MCP-REDESIGN Phase 2b (item 2): tool-level grant fence on the central
    // plane. When the SDK reported a registered server (`resolved_sid`) and the
    // agent has grants, the grant's `allowed_tools` IS the tool-level policy —
    // a tool the grant excludes is denied in enforce mode (parity with the R22
    // fence). `granted_tools` keys are exactly the granted server_ids, so a
    // resolved server absent from the map is "registered but not granted". Like
    // the server-level fence, this is observe-first (active only with ≥1 grant)
    // and never touches the decision cache.
    if let Some(sid) = resolved_sid.as_deref() {
        if !mcp_fence.granted_tools.is_empty() {
            let bare = mcp_bare_tool(&body.tool_name);
            let tool_ok = match mcp_fence.granted_tools.get(sid) {
                Some(tools) => tools.iter().any(|t| t == "*" || t == &bare),
                None => false, // server registered but not granted to this agent
            };
            if !tool_ok && state.gateway_mode == "enforce" {
                let synthetic = agentum_authz::AuthzDecision {
                    outcome: agentum_authz::Outcome::Deny,
                    rule_id: None,
                    reason: Some(format!(
                        "agent's MCP grant for server '{sid}' does not allow tool '{bare}'"
                    )),
                    deny_code: Some(agentum_authz::DenyCode::DenyMcpServerNotGranted),
                    advice: Vec::new(),
                    policy_hash: agentum_authz::POLICY_HASH_NONE,
                    decision_source: agentum_authz::DecisionSource::Inproc,
                    cache_hit: false,
                };
                emit_tool_call_audit(
                    &state,
                    &identity,
                    &body,
                    &synthetic,
                    agent_user_id_str.as_deref(),
                );
                update_sdk_interception_health(&state, &body.agent_id);
                if let Some(s) = body.session_id.as_deref() {
                    let (tier, tier_source) = derive_session_user_tier(
                        body.user_id.as_deref(),
                        body.dimensions.as_ref(),
                        user_tier_vocab.as_deref(),
                    );
                    let customer_id =
                        extract_customer_id(body.dimensions.as_ref(), customer_dim_key.as_deref());
                    upsert_sdk_session(
                        &state,
                        &body.agent_id,
                        &identity.tenant_id,
                        s,
                        body.user_id.as_deref(),
                        tier.as_deref(),
                        tier_source.as_deref(),
                        customer_id.as_deref(),
                        // US-3b: SDK evaluate plane — no raw display dim here.
                        None,
                    );
                }
                return Ok(Json(decision_to_response(
                    synthetic,
                    DEFAULT_TOOL_CALL_TTL_MS,
                )));
            }
        }
    }

    let action: String;
    let resource_string: String;
    match resolved_sid.as_deref() {
        Some(sid) => {
            action = "mcp.tool.call".to_string();
            resource_string = format!("mcp/{sid}/{}", mcp_bare_tool(&body.tool_name));
        }
        None => {
            action = format!("tool:{}", body.tool_name);
            resource_string = "*".to_string();
        }
    }
    let resource: &str = &resource_string;

    // Pre-compute the context_hash exactly the way the gateway hot path
    // does (see proxy.rs:4149-4176) so SDK-mode and proxy-mode share a
    // cache key for the same triple. Arguments contribute a single hash
    // field so policies that key on argument content (e.g. URL allowlist)
    // resolve to the same cache slot regardless of caller. JSON `null`
    // arguments are no arguments.
    let arg_string = body
        .arguments
        .as_ref()
        .filter(|v| !v.is_null())
        .map(|v| serde_json::to_string(v).unwrap_or_default())
        .unwrap_or_default();
    // Fold manifest-resolved dimensions into the cache key alongside
    // arguments. `hash_authz_context_with_dims(p, &empty)` is
    // byte-identical to `hash_authz_context(p)` (parity test at
    // `agentum-authz/src/policy.rs:3612`), so the "no dimensions"
    // request hashes the same as before this change. With dims, the
    // disambiguator-prefixed fold guarantees a different cache slot
    // per dim-value tuple — required so a `forbid when
    // context.user_class == "anonymous"` rule cannot serve a cached
    // `paying` decision to an `anonymous` request.
    let dimensions = body.dimensions.clone().unwrap_or_default();
    let context_hash = if arg_string.is_empty() && dimensions.is_empty() {
        // Preserve the legacy `0` sentinel for the (empty arguments,
        // empty dimensions) case so older cache entries remain hot
        // during rollout.
        0
    } else if arg_string.is_empty() {
        agentum_authz::hash_authz_context_with_dims(&[], &dimensions)
    } else {
        agentum_authz::hash_authz_context_with_dims(
            &[("arguments", arg_string.as_str())],
            &dimensions,
        )
    };

    // R21: an `mcp.tool.call` context names the server being called — the
    // REGISTERED name and URL of the resolved `server_id`, not what the SDK
    // reported (that may be an alias). A lookup error fails the request
    // (`?`): the SDK fails closed on it.
    let mcp_server = match resolved_sid.as_deref() {
        Some(sid) => {
            let server = state.mcp_server_store.get(sid).await?;
            Some((sid.to_string(), server.name, server.url))
        }
        None => None,
    };

    // R23 §7: the SDK plane describes the call like every other plane —
    // the agent's descriptors type and mask the arguments (capped,
    // secrets redacted, `arguments_meta` / `arguments_text` /
    // `arguments_hash`), a shell tool's command yields program requests,
    // and the MCP identity comes from the registry (an unregistered
    // server is `~<name>`), never from the caller.
    // A descriptor read error fails the request (`?`, the last good set is
    // served when there is one): the built-ins would drop an operator
    // shell tool's program requests and its `secret` masking.
    let descriptors = crate::policy_validation::try_effective_descriptor_set(
        &state.pool,
        &identity.tenant_id,
        &body.agent_id,
    )
    .await?;
    let described = describe_sdk_tool_call(
        &descriptors,
        &body,
        &arg_string,
        &dimensions,
        mcp_server
            .as_ref()
            .map(|(sid, name, url)| (sid.as_str(), name.as_str(), url.as_str())),
    );

    // GR-05 / POLR-6: build the agent's Cedar entity context (effective
    // capabilities, declared_tools, status) from the row `require_sdk_agent`
    // already resolved, and thread it through `evaluate_with_context_cached`.
    // Before this fix the SDK central path called the capability-BLIND
    // `evaluate()`, which falls through to `Entities::empty()` — so
    // `principal.capabilities` was empty and a capability-gated rule
    // (`permit(...) when { principal.capabilities.contains("cap.X") }`)
    // silently never fired on this plane while the PDP / autopatch planes
    // (which DO build entities) returned the opposite answer. The
    // `agent_cedar_context_from_agent` projection matches the PDP bundle's
    // static `capabilities` field; per-scope effective sets remain a
    // PDP-plane concern (GR-05 scope note in `entities.rs`).
    let mut agent_ctx = agentum_authz::agent_cedar_context_from_agent(&agent);
    // B3-FINDING — project `principal.customer_id` on the central plane from
    // the per-request dimensions keyed by the agent's configured customer
    // dimension key (`identity_model.primary_key`, resolved into
    // `customer_dim_key` above). This mirrors the PDP's
    // `build_entities_from_bundle` (engine.rs) which projects
    // `principal.customer_id` from `identity_model_primary_key`, so
    // per-customer Cedar (`when { principal has customer_id &&
    // principal.customer_id == "acme" }`) enforces identically on
    // `/sdk/evaluate` and the PDP/R22 plane. Folded into the fingerprint below
    // so acme/globex never share a decision-cache slot.
    agent_ctx.customer_id =
        extract_customer_id(body.dimensions.as_ref(), customer_dim_key.as_deref());

    // Fold the context fingerprint into `context_hash` so the decision cache
    // key covers the agent's entity attributes — two agents that differ only
    // in capabilities/status/declared_tools must not collide in the cache and
    // serve each other's decision. This is the documented CALLER CONTRACT for
    // `evaluate_with_context_cached` (`policy.rs`). The mixed hash is used for
    // BOTH the `check_cached` fast-path probe below and the `AuthzRequest`
    // built on the slow path, so the two agree on the slot.
    let context_hash =
        agentum_authz::mix_context_fingerprint(context_hash, agent_ctx.fingerprint());

    // Base request: the action and resource this plane always used, with
    // the base context of the description. Its digest is mixed into the
    // cache key (R23 §2.3: a context with arguments must never share a
    // slot with another).
    let (base_context, base_digest, program_requests) = match described.requests.split_first() {
        Some((base, rest)) => (
            sdk_base_context(&base.context, mcp_server.is_some()),
            base.context.digest,
            rest,
        ),
        // Unreachable (the describer always yields a base request); fail
        // closed on an empty context rather than panic.
        None => (serde_json::json!({}), 0, &[][..]),
    };
    let base_hash = agentum_authz::mix_context_fingerprint(context_hash, base_digest);

    let base_decision = match state.policy.check_cached(
        &identity.tenant_id,
        &body.agent_id,
        &action,
        resource,
        base_hash,
    ) {
        // Fast path — cached decision.
        Some(cached) => cached,
        // Slow path — full Cedar eval. ~150-300 µs typical.
        None => {
            let req = agentum_authz::AuthzRequest {
                tenant_id: identity.tenant_id.as_str(),
                agent_id: body.agent_id.as_str(),
                action: action.as_str(),
                resource,
                context: base_context,
                context_hash: base_hash,
                // Manifest-resolved dimensions sent by the SDK. Folded into
                // `context_hash` above; engine merges them into the Cedar
                // context via `merge_dimensions_into_context` (`policy.rs`)
                // so policies can express `context.user_class == "anonymous"`.
                dimensions: dimensions.clone(),
            };
            // GR-05 / POLR-6: capability-AWARE evaluation. `req.context_hash`
            // already carries `agent_ctx.fingerprint()` (folded above),
            // satisfying the `evaluate_with_context_cached` caller contract
            // so cache slots stay distinct per agent-attribute tuple.
            state
                .policy
                .evaluate_with_context_cached(&req, Some(&agent_ctx))
                .await
        }
    };

    // R23 §7 — program requests on a cloud plane are FORBID-ONLY: a
    // program (or `@unanalyzable`) request denies the call only when a
    // `forbid` produced the deny, so an existing policy that permits
    // `tool:bash` and has no permit for `tool:bash:kubectl:get` keeps
    // working. Kill switch: `AGENTUM_PROGRAM_FACTS=off`.
    let mut decision = base_decision;
    if decision.outcome == agentum_authz::Outcome::Allow && program_facts_enabled() {
        for (action, context, digest) in
            sdk_program_contexts(program_requests, mcp_server.is_some())
        {
            let hash = agentum_authz::mix_context_fingerprint(context_hash, digest);
            let req = agentum_authz::AuthzRequest {
                tenant_id: identity.tenant_id.as_str(),
                agent_id: body.agent_id.as_str(),
                action: action.as_str(),
                resource: "*",
                context,
                context_hash: hash,
                dimensions: dimensions.clone(),
            };
            let d = state
                .policy
                .evaluate_with_context_cached(&req, Some(&agent_ctx))
                .await;
            if d.outcome == agentum_authz::Outcome::Deny && !d.is_default_deny() {
                decision = d;
                break;
            }
        }
    }

    emit_tool_call_audit(
        &state,
        &identity,
        &body,
        &decision,
        agent_user_id_str.as_deref(),
    );
    // Emit one `agent.invoke` usage row per SDK tool-call evaluation,
    // regardless of cache outcome. The cache-hit path skips
    // `PolicyEngine::evaluate` (and thus the engine's `policy.evaluation`
    // emission); the `agent.invoke` row is the API-layer canonical signal
    // for SDK-driven invocations.
    emit_agent_invoke_usage(&state, &identity.tenant_id, &body.agent_id, &decision).await?;
    update_sdk_interception_health(&state, &body.agent_id);
    if let Some(sid) = body.session_id.as_deref() {
        let (tier, tier_source) = derive_session_user_tier(
            body.user_id.as_deref(),
            body.dimensions.as_ref(),
            user_tier_vocab.as_deref(),
        );
        let customer_id =
            extract_customer_id(body.dimensions.as_ref(), customer_dim_key.as_deref());
        upsert_sdk_session(
            &state,
            &body.agent_id,
            &identity.tenant_id,
            sid,
            body.user_id.as_deref(),
            tier.as_deref(),
            tier_source.as_deref(),
            customer_id.as_deref(),
            // US-3b: SDK evaluate plane — no raw display dim here.
            None,
        );
    }
    Ok(Json(decision_to_response(
        decision,
        DEFAULT_TOOL_CALL_TTL_MS,
    )))
}

/// `AGENTUM_PROGRAM_FACTS=off` turns off the forbid-only program requests
/// of the cloud planes (base request only).
fn program_facts_enabled() -> bool {
    !matches!(
        std::env::var("AGENTUM_PROGRAM_FACTS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("off" | "OFF" | "0" | "false")
    )
}

/// R23 §7: describe one SDK tool call. `mcp_server` is the registered
/// server central resolved the call to (`(server_id, name, url)`); without
/// one the client's claimed name only yields the `~<name>` segment.
pub(crate) fn describe_sdk_tool_call(
    descriptors: &agentum_policy_model::descriptor::DescriptorSet,
    body: &EvaluateToolCallRequest,
    arguments_json: &str,
    dimensions: &std::collections::BTreeMap<String, String>,
    mcp_server: Option<(&str, &str, &str)>,
) -> agentum_llm_filter::Described {
    use agentum_policy_model::context::{CallMeta, Plane};
    use agentum_policy_model::mcp::{McpDirectory, McpHint};
    let mut dir = McpDirectory::new();
    let hint = match mcp_server {
        Some((sid, name, url)) => {
            dir.add_server(name, sid, url);
            McpHint {
                server_name: name,
                server_url: url,
                server_id: sid,
                ..McpHint::default()
            }
        }
        None => McpHint {
            server_name: body.mcp_server_name.as_deref().unwrap_or(""),
            server_url: body.mcp_server_url.as_deref().unwrap_or(""),
            ..McpHint::default()
        },
    };
    let has_hint = !hint.server_name.is_empty() || !hint.server_url.is_empty();
    let meta = CallMeta {
        session_id: body.session_id.as_deref().unwrap_or(""),
        user_id: body.user_id.as_deref().unwrap_or(""),
        dims: dimensions,
        mcp: has_hint.then_some(hint),
        ..CallMeta::default()
    };
    agentum_llm_filter::describe::tool_call(
        descriptors,
        &dir,
        Plane::Sdk,
        &body.tool_name,
        arguments_json,
        &meta,
    )
}

/// The Cedar context of the base request of an SDK tool call: the v3
/// context of the description. The legacy flat keys `mcp_server_name` /
/// `mcp_server_url` name only a REGISTERED server (R21): for a call that
/// central could not resolve they are `""`, so a server rule can never be
/// satisfied by what a client calls its server.
fn sdk_base_context(
    built: &agentum_policy_model::context::BuiltContext,
    resolved: bool,
) -> serde_json::Value {
    let mut value = built.value.clone();
    if !resolved {
        if let Some(obj) = value.as_object_mut() {
            for key in ["mcp_server_name", "mcp_server_url"] {
                if obj.contains_key(key) {
                    obj.insert(key.to_string(), serde_json::Value::String(String::new()));
                }
            }
        }
    }
    value
}

/// The program requests of an SDK tool call as `(action, context, digest)`,
/// each context blanked like the base request's ([`sdk_base_context`]):
/// the flat `mcp_server_name` / `mcp_server_url` keys name only a server
/// central resolved, never the caller's claim.
fn sdk_program_contexts<'a>(
    requests: &'a [agentum_llm_filter::describe::DescribedRequest],
    resolved: bool,
) -> impl Iterator<Item = (&'a String, serde_json::Value, u64)> + 'a {
    requests.iter().map(move |r| {
        (
            &r.action,
            sdk_base_context(&r.context, resolved),
            r.context.digest,
        )
    })
}

/// Update the agent row's interception-health columns from the SDK plane.
///
/// The debounced writer (`crates/agentum-gateway/src/interception_health.rs`)
/// only fires for traffic that traverses the MITM gateway on port 7070 — i.e.
/// `traffic_mode='https-proxy'`. SDK-mode customers (in-process monkey-patch)
/// hit `/sdk/evaluate-tool-call` directly on the API plane and the gateway
/// never sees their traffic, so without this update the agent detail page
/// misleadingly reports `status: never_seen` even when the SDK is actively
/// enforcing Cedar policy.
///
/// Migration 089 already declared `'sdk-direct'` as a valid `traffic_mode`
/// value; we wire it up here. Fire-and-forget tokio::spawn so the HTTP
/// response path stays sub-millisecond on cache hits. The 5-min coalesce
/// window from the gateway debouncer doesn't apply — SDK calls are an
/// API-plane volume (~10s of req/s peak per agent) where a synchronous
/// per-call UPDATE is cheap and gives the dashboard live counters.
fn update_sdk_interception_health(state: &AppState, agent_id: &str) {
    touch_interception_health(state, agent_id, 1);
}

/// Refresh the SDK-plane interception-health columns on the `agents` row.
///
/// Always stamps `last_seen_at = now()` and `traffic_mode = 'sdk-direct'`, and
/// adds `request_delta` to both request counters (`0` = refresh-only, no count).
///
/// Two call planes share this:
/// * `/sdk/evaluate-tool-call` + `/sdk/observe-prompt` increment by `1` per call.
/// * `/audit/ingest{,/batch}` (GR-26): inproc agents govern locally and only
///   ship audit — they never hit the evaluate endpoint, so without an audit-fed
///   update the Overview shows "no traffic seen" forever and the >5min banner
///   misfires. Those call sites pass a delta counting only request-initiating
///   event types, so the Overview counter reflects real LLM/MCP requests rather
///   than the 3-4 sub-events each request fans out into.
pub(crate) fn touch_interception_health(state: &AppState, agent_id: &str, request_delta: i64) {
    let pool = state.pool.clone();
    let agent_id = agent_id.to_string();
    tokio::spawn(async move {
        if let Err(e) = touch_interception_health_inner(&pool, &agent_id, request_delta).await {
            tracing::warn!(agent_id = %agent_id, error = %e,
                "interception-health: failed to update columns");
        }
    });
}

/// The Postgres write behind [`touch_interception_health`]. Extracted so it is
/// unit-testable without constructing an [`AppState`]; the public fn just spawns
/// this off the hot path.
async fn touch_interception_health_inner(
    pool: &sqlx::AnyPool,
    agent_id: &str,
    request_delta: i64,
) -> Result<(), sqlx::Error> {
    let now = chrono::Utc::now().to_rfc3339();
    // sqlx `Any` doesn't support `INTERVAL '24 hours'` in a portable form,
    // so the 24h counter ticks up alongside the total counter. The hourly
    // sweep job handles the 24h window decay (matches gateway path).
    // BUG-B — also stamp `last_active` on the same governed-turn UPDATE.
    // Previously `last_active` was written ONLY by the lifecycle
    // access-reviewer (`agentum-identity::registry::update_last_active`), so
    // governed agents driving heavy R22/SDK traffic showed `last_active=NULL`
    // forever (the left-rail "Active" badge never appeared, and the
    // orphan/access-review logic mis-judged busy agents as stale). This adds
    // no round-trip — it rides the existing fire-and-forget interception
    // -health write that already runs on every governed turn (SDK evaluate +
    // audit-ingest GR-26).
    let sql = "UPDATE agents \
        SET last_seen_at = $1, \
            last_active = $1, \
            traffic_mode = 'sdk-direct', \
            request_count_total = request_count_total + $2, \
            request_count_24h = request_count_24h + $2 \
        WHERE agent_id = $3";
    sqlx::query(sql)
        .bind(&now)
        .bind(request_delta)
        .bind(agent_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Emit one `agent.invoke` usage row for an SDK tool-call evaluation. The
/// canonical surface for the `agent.invoke` event is
/// `routes/sdk.rs::evaluate_tool_call`.
///
/// `(workspace_id, project_id)` are resolved via
/// `state.agent_resolver.resolve(agent_id)` — the same cached resolver
/// `ClickHouseAuditStore::write_batch` uses, so audit and usage rows align
/// on scope. `None` returns surface as NULL columns (un-onboarded agent —
/// the expected steady state). Resolver errors are demoted to NULL scope
/// rather than propagated; the audit-write path makes the same choice
/// (`store.rs`).
///
/// Synchronous on the SDK request path (matches the 8 inline INSERTs in
/// `workspaces.rs` / `projects.rs` / `addons.rs`) so the usage row is
/// durable before the response leaves the API. A real Postgres outage will
/// fail the request — operator-visible.
async fn emit_agent_invoke_usage(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    decision: &agentum_authz::AuthzDecision,
) -> Result<(), AgentumError> {
    let (ws_id, prj_id) = match state.agent_resolver.resolve(agent_id).await {
        Ok(Some(scope)) => (Some(scope.workspace_id), Some(scope.project_id)),
        Ok(None) => (None, None),
        Err(e) => {
            tracing::debug!(
                agent_id = %agent_id,
                error = %e,
                "WS-16 agent_resolver error during agent.invoke emit; emitting with NULL scope"
            );
            (None, None)
        }
    };
    state
        .usage_emitter
        .emit(
            tenant_id,
            ws_id,
            prj_id,
            "agent.invoke",
            1,
            serde_json::json!({
                "agent_id": agent_id,
                "decision": match decision.outcome {
                    agentum_authz::Outcome::Allow => "allow",
                    agentum_authz::Outcome::Deny => "deny",
                },
            }),
        )
        .await
}

/// Emit an audit event for an SDK-plane tool-call evaluation, mirroring the
/// gateway pattern in `crates/agentum-gateway/src/mitm_impl.rs::emit_tool_call_decision`:
/// `LlmToolCallBlocked` on deny / `LlmToolCallAllowed` on allow, with
/// `outcome` of `"deny"` / `"allow"` and a structured `detail` payload.
///
/// `source: "sdk_evaluate_tool_call"` distinguishes SDK-side evaluations from
/// the gateway-side LLM-filter denials so dashboards can tell them apart even
/// though they land in the same audit-event stream.
///
/// Fire-and-forget: `FlightRecorder::emit_blocking` is non-yielding and does
/// not allocate beyond the event itself, so the HTTP response stays fast
/// (<1 ms cache-hit path). The audit→alert bridge in `crates/agentum-api/src/lib.rs`
/// already maps `LlmToolCallBlocked` to a `tool_call_blocked` alert, so denies
/// surface on the alerts page automatically without any further plumbing.
/// AGN-1: does this tool name look like an MCP tool — either by wire-form shape
/// (`{id}____{tool}____mcp`, `{tool}_mcp_{server}`) or because the agent's
/// bundle MCP inventory (`tool_to_server`, keyed by bare protocol names) knows
/// it? A `true` verdict routes the call PAST the Gate-1 declared_tools fence to
/// the MCP server-access fence (which keys on the bare `tool_name`), so a
/// Dify-class delimiter-less MCP tool on an ungranted server is denied by the
/// grant-fence rather than wrongly Gate-1-denied. Agnostic: no per-framework
/// string rule — bare detection is purely bundle-driven.
fn tool_is_mcp_shape_or_known(
    tool: &str,
    tool_to_server: &std::collections::HashMap<String, String>,
) -> bool {
    let ends_form = tool
        .strip_suffix("____mcp")
        .map(|s| {
            let mut it = s.splitn(2, "____");
            matches!((it.next(), it.next()), (Some(a), Some(b)) if !a.is_empty() && !b.is_empty())
        })
        .unwrap_or(false);
    let mid_form = tool
        .find("_mcp_")
        .map(|i| !tool[..i].is_empty() && !tool[i + "_mcp_".len()..].is_empty())
        .unwrap_or(false);
    // Dify-class bare name — a delimiter-less tool the agent's MCP inventory
    // knows is an MCP tool.
    let bare_known = tool_to_server.contains_key(tool);
    ends_form || mid_form || bare_known
}

/// FIX-PE1 — recover the MCP server identifier (alias / registered name) from a
/// wire-form tool name so the central plane can canonicalize like the PDP/R22.
/// Mirrors `extract_mcp_ident_from_tool` (audit_ingest.rs) for the two delimiter
/// forms, plus the agent's own MCP inventory for bare Dify-class names:
///   * LobeChat `<ident>____<tool>____mcp` → `ident`
///   * SDK stdio `<tool>_mcp_<server>`     → `server`
///   * Dify bare `<tool>` known to the agent's inventory → `tool_to_server[<tool>]`
///
/// Returns `None` when the name isn't a recognised MCP tool. Agnostic —
/// delimiter + inventory only, NO per-framework string rules. Pure + testable.
fn mcp_server_ident_from_wire(
    tool: &str,
    tool_to_server: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if tool.ends_with("____mcp") {
        if let Some((ident, _)) = tool.split_once("____") {
            if !ident.is_empty() {
                return Some(ident.to_string());
            }
        }
    }
    if let Some(idx) = tool.rfind("_mcp_") {
        let server = &tool[idx + "_mcp_".len()..];
        if !server.is_empty() {
            return Some(server.to_string());
        }
    }
    tool_to_server.get(tool).cloned() // bare Dify-class name
}

/// Pre-resolved inputs for the SDK-plane MCP server-access fence (PDPC-C).
///
/// Mirrors the two fields the PDP's `EnforcementBundle` carries
/// (`agentum-pdp/src/state.rs:279-293`):
///   * `mcp_server_access` — granted MCP server *names* (join of
///     `mcp_server_access` + `mcp_servers`, exactly as the bundle build at
///     `policies.rs:1534-1544`). Empty = fence inactive (back-compat).
///   * `tool_to_server` — tool → owning server name (from `agent_mcp_servers`,
///     exactly as the bundle build at `policies.rs:1256-1299`).
///
/// Resolving both from the same tables the bundle uses keeps the central SDK
/// evaluate path byte-for-byte at parity with `engine.rs:717`.
struct McpFenceInputs {
    mcp_server_access: Vec<String>,
    tool_to_server: std::collections::HashMap<String, String>,
    /// MCP-REDESIGN Phase 2b (item 2): per-server allowed tools (`server_id` →
    /// granted tool names; `["*"]` = all), from `mcp_server_access.allowed_tools`.
    /// The grant IS the tool-level policy — used by the central evaluate handler
    /// to deny a tool the grant excludes (parity with the R22 fence).
    granted_tools: std::collections::HashMap<String, Vec<String>>,
}

/// Resolve the MCP server-access fence inputs for one agent.
///
/// **Fail-CLOSED on a query error** (`?` surfaces `AgentumError::Database`):
/// an access-control allowlist that silently degraded to empty would *disable*
/// the fence (empty = unconstrained), letting an ungranted server through —
/// worse than a 500. Mirrors the bundle-build posture at
/// `policies.rs:1529-1544`.
/// Strip an MCP framework namespace from a tool name to recover the bare
/// protocol tool name. Handles the SDK form `{tool}_mcp_{server}` and the
/// LLM-plane form `{ident}____{tool}____mcp`. Returns the input unchanged when
/// no marker is present (already bare). MCP-REDESIGN Phase 2b.
fn mcp_bare_tool(name: &str) -> String {
    if let Some(stripped) = name.strip_suffix("____mcp") {
        if let Some((_, tool)) = stripped.split_once("____") {
            return tool.to_string();
        }
    }
    if let Some(idx) = name.find("_mcp_") {
        return name[..idx].to_string();
    }
    name.to_string()
}

async fn resolve_mcp_fence_inputs(
    state: &AppState,
    agent_id: &str,
) -> Result<McpFenceInputs, ApiError> {
    // Granted server NAMES — same source the cloud MCP gateway gates on
    // (`mcp_server_access` joined to `mcp_servers`). See policies.rs:1534-1544.
    let mcp_server_access: Vec<String> = sqlx::query_scalar(
        "SELECT s.name \
         FROM mcp_server_access a \
         INNER JOIN mcp_servers s ON s.server_id = a.server_id \
         WHERE a.agent_id = $1 \
         ORDER BY s.name ASC",
    )
    .bind(agent_id)
    .fetch_all(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    // tool → owning server name, from `agent_mcp_servers`. Same table +
    // last-write-wins inversion the bundle build uses (policies.rs:1256-1299),
    // so the two values spaces (`tool_to_server` values ↔ `mcp_server_access`
    // entries) line up exactly, matching the PDP fence.
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT server_name, tools \
         FROM agent_mcp_servers WHERE agent_id = $1 \
         ORDER BY server_name ASC",
    )
    .bind(agent_id)
    .fetch_all(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    let mut tool_to_server: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (server_name, tools_json) in &rows {
        // Malformed `tools` JSON degrades to empty (same posture as the bundle
        // build) rather than failing the whole evaluate call.
        let tools: Vec<String> = serde_json::from_str(tools_json).unwrap_or_else(|e| {
            tracing::warn!(
                agent_id = %agent_id,
                tools_json = %tools_json,
                error = %e,
                "PDPC-C: failed to parse agent_mcp_servers.tools JSON — defaulting to empty"
            );
            Vec::new()
        });
        for tool in tools {
            tool_to_server.insert(tool, server_name.clone());
        }
    }

    // MCP-REDESIGN Phase 2b (item 2): per-server allowed tools keyed by
    // canonical server_id (identical query to the bundle build at
    // policies.rs). The grant IS the tool-level policy. `["*"]` / malformed →
    // all-tools (degrade to the server-level grant, never deny-everything).
    let mut granted_tools: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    {
        use sqlx::Row as _;
        let grant_rows = sqlx::query(
            "SELECT s.server_id, COALESCE(a.allowed_tools, '[\"*\"]') AS allowed_tools \
             FROM mcp_server_access a \
             INNER JOIN mcp_servers s ON s.server_id = a.server_id \
             WHERE a.agent_id = $1",
        )
        .bind(agent_id)
        .fetch_all(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
        for r in &grant_rows {
            let sid: String = r.try_get("server_id").unwrap_or_default();
            if sid.is_empty() {
                continue;
            }
            let tools_json: String = r.try_get("allowed_tools").unwrap_or_default();
            let tools: Vec<String> =
                serde_json::from_str(&tools_json).unwrap_or_else(|_| vec!["*".to_string()]);
            granted_tools.insert(sid, tools);
        }
    }

    Ok(McpFenceInputs {
        mcp_server_access,
        tool_to_server,
        granted_tools,
    })
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W3 — should the central MCP
/// server-access fence BLOCK an ungranted-server drift, given the agent's
/// per-agent posture and the global gateway_mode?
///
///   * `Enforce` → always block (the agent governs its own MCP fence).
///   * `Observe` → never block (would-deny audit only, learning mode).
///   * `None` (inherit) → EXACT legacy behavior: follow the global
///     `gateway_mode` (`"enforce"` blocks, anything else observes). A
///     `None`-posture agent is byte-for-byte unchanged.
fn mcp_fence_should_block(
    posture: Option<agentum_core::models::agent::GovernancePosture>,
    gateway_mode: &str,
) -> bool {
    use agentum_core::models::agent::GovernancePosture;
    match posture {
        Some(GovernancePosture::Enforce) => true,
        Some(GovernancePosture::Observe) => false,
        None => gateway_mode == "enforce",
    }
}

/// Apply the MCP server-access fence to one tool call (PDPC-C, observe-first).
///
/// Replicates `agentum_pdp::engine::authorize_with_context` → `EnforcementBundle::
/// check_mcp_server_access` (`engine.rs:717` / `state.rs:279-293`) EXACTLY:
///   * empty `mcp_server_access` → fence inactive, `Ok(None)` (pass through);
///   * tool with no `tool_to_server` mapping → not MCP-gated, `Ok(None)`;
///   * tool whose owning server IS in the allowlist → `Ok(None)`;
///   * tool whose owning server is ABSENT from the allowlist → drift. The
///     drift outcome pivots on the agent's `governance_posture`
///     (GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W3) — NOT the global
///     `gateway_mode` — so an explicitly-postured agent governs its own MCP
///     fence uniformly with its declared-tools fence:
///       - **`Enforce`:** return `Ok(Some(synthetic_deny))` with
///         `DenyCode::DenyMcpServerNotGranted`. The caller short-circuits
///         without consulting / populating the decision cache, so the deny is
///         never cached.
///       - **`Observe`:** emit a drift audit row and return `Ok(None)` (ALLOW
///         — learning mode); never cached.
///       - **`None` (inherit):** EXACT legacy behavior — follow the global
///         `gateway_mode` (`"enforce"` → deny, else observe-allow-with-audit).
///         A `None`-posture agent is byte-for-byte unchanged.
async fn apply_mcp_server_access_fence(
    state: &AppState,
    identity: &OperatorIdentity,
    fence: &McpFenceInputs,
    agent_id: &str,
    tool_name: &str,
    posture: Option<agentum_core::models::agent::GovernancePosture>,
) -> Option<agentum_authz::AuthzDecision> {
    // Empty allowlist = fence inactive (state.rs:281). Arms only once ≥1 grant.
    if fence.mcp_server_access.is_empty() {
        return None;
    }
    // Non-MCP tool calls (no server mapping) are out of this fence's scope
    // (state.rs:285).
    let server_name = fence.tool_to_server.get(tool_name)?;
    // Granted → pass through (state.rs:288).
    if fence.mcp_server_access.iter().any(|s| s == server_name) {
        return None;
    }

    // Drift: the tool resolves to a server the agent is NOT granted. Resolve the
    // effective block decision from the per-agent posture, falling back to the
    // global gateway_mode for `None` (inherit) so existing agents are unchanged.
    let block = mcp_fence_should_block(posture, &state.gateway_mode);

    if block {
        // Enforce: synthetic deny mirroring the declared_tools synthetic above
        // and the PDP deny shape at engine.rs:718-734. Returned to the caller,
        // which short-circuits BEFORE the cache lookup — so this deny is never
        // cached (matches the PDP, where the deny is recomputed each call).
        return Some(agentum_authz::AuthzDecision {
            outcome: agentum_authz::Outcome::Deny,
            rule_id: None,
            reason: Some(format!(
                "agent not granted access to MCP server '{server_name}'"
            )),
            deny_code: Some(agentum_authz::DenyCode::DenyMcpServerNotGranted),
            advice: Vec::new(),
            policy_hash: agentum_authz::POLICY_HASH_NONE,
            decision_source: agentum_authz::DecisionSource::Inproc,
            cache_hit: false,
        });
    }

    // Not blocking (posture Observe, or Inherit under a non-enforce global
    // gateway_mode): ALLOW, but record the ungranted-server usage as a drift
    // signal so operators can see the gap before they flip Enforce. Reuse the
    // existing `McpToolCall` audit event (no new `Action` enum variant → no
    // action-vocabulary regen); the drift is distinguished by `outcome` +
    // `detail`.
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::McpToolCall,
            ts: chrono::Utc::now(),
            tenant_id: identity.tenant_id.clone(),
            actor: agent_id.to_string(),
            agent_id: agent_id.to_string(),
            tool: tool_name.to_string(),
            outcome: "allow_observed_drift".to_string(),
            detail: serde_json::json!({
                "fence": "mcp_server_access",
                "mode": "observe",
                "source": "sdk_evaluate_tool_call",
                "reason": format!(
                    "agent not granted access to MCP server '{server_name}'"
                ),
                "tool": tool_name,
                "resolved_server": server_name,
                "granted_servers": fence.mcp_server_access,
            }),
            operator_email: Some(identity.email.clone()),
            operator_role: Some(identity.role.as_str().to_string()),
            ..AuditEvent::default()
        })
        .await;
    None
}

fn emit_tool_call_audit(
    state: &AppState,
    identity: &OperatorIdentity,
    body: &EvaluateToolCallRequest,
    decision: &agentum_authz::AuthzDecision,
    agent_user_id: Option<&str>,
) {
    let allowed = matches!(decision.outcome, agentum_authz::Outcome::Allow);
    let event_type = if allowed {
        AuditEventType::LlmToolCallAllowed
    } else {
        AuditEventType::LlmToolCallBlocked
    };
    // Thread SDK-resolved dimensions into the audit event so the
    // ClickHouse `dim_*` columns are populated. The dims arrive in
    // `body.dimensions`, are passed to Cedar via `AuthzRequest`, and here
    // we mirror them onto the audit row so dashboards / scope-index /
    // behavioural analytics can see them. Same wire shape as the
    // resolver-side ALS path used by the audit-ingest flow.
    let dimensions: std::collections::BTreeMap<
        String,
        agentum_core::models::audit::DimensionValue,
    > = body
        .dimensions
        .as_ref()
        .map(|m| {
            m.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        agentum_core::models::audit::DimensionValue::String(v.clone()),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    state.audit_emitter.emit_blocking(AuditEvent {
        event_type,
        tenant_id: identity.tenant_id.clone(),
        agent_id: body.agent_id.clone(),
        actor: body.agent_id.clone(),
        tool: body.tool_name.clone(),
        outcome: if allowed { "allow" } else { "deny" }.to_string(),
        rule_id: decision.rule_id.clone(),
        // Policy version + advice + decision source.
        policy_hash: agentum_authz::policy_hash_hex(&decision.policy_hash),
        advice: decision.advice.clone(),
        decision_source: decision.decision_source.as_str().to_string(),
        detail: serde_json::json!({
            "tool_name": body.tool_name,
            "arguments": body.arguments,
            "reason": decision.reason,
            "advice": decision.advice,
            "source": "sdk_evaluate_tool_call",
        }),
        operator_email: Some(identity.email.clone()),
        operator_role: Some(identity.role.as_str().to_string()),
        // Stamp end-user identity onto every tool-call event so the
        // behavioral pipeline can group by `(agent_user_id, action)`
        // and so the per-user analytics surface can answer "how many
        // distinct tools has this user triggered" without a sessions
        // join. `user_id` comes from the SDK body; `agent_user_id` is the
        // pre-resolved canonical-registry id from the caller.
        user_id: body.user_id.clone(),
        agent_user_id: agent_user_id.map(String::from),
        dimensions,
        ..AuditEvent::default()
    });
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W2 — emit a `would_block` observed
/// audit row for an Observe-posture agent whose declared-tools fence WOULD have
/// denied this tool, but learning mode allowed it through. Mirrors the PDP
/// `note = "would_block_declared_tools"` signal so an operator can review
/// undeclared tools before flipping Enforce. Uses the existing
/// `LlmToolCallObserved` event (no new Action variant → no action-vocabulary
/// regen); the would-block intent is distinguished by `detail.fence` +
/// `detail.would_block`.
fn emit_would_block_declared_tools_audit(
    state: &AppState,
    identity: &OperatorIdentity,
    body: &EvaluateToolCallRequest,
    tool_name: &str,
) {
    state.audit_emitter.emit_blocking(AuditEvent {
        event_type: AuditEventType::LlmToolCallObserved,
        tenant_id: identity.tenant_id.clone(),
        agent_id: body.agent_id.clone(),
        actor: body.agent_id.clone(),
        tool: body.tool_name.clone(),
        outcome: "allow_would_block".to_string(),
        detail: serde_json::json!({
            "tool_name": tool_name,
            "fence": "declared_tools",
            "mode": "observe",
            "would_block": true,
            "source": "sdk_evaluate_tool_call",
            "reason": format!("tool '{tool_name}' is not in agent's declared_tools"),
        }),
        operator_email: Some(identity.email.clone()),
        operator_role: Some(identity.role.as_str().to_string()),
        user_id: body.user_id.clone(),
        ..AuditEvent::default()
    });
}

fn decision_to_response(d: agentum_authz::AuthzDecision, ttl_ms: u64) -> EvaluateToolCallResponse {
    let decision = match d.outcome {
        agentum_authz::Outcome::Allow => "allow".to_string(),
        agentum_authz::Outcome::Deny => "deny".to_string(),
    };
    let deny_code = d.deny_code.map(|c| c.as_str().to_string());
    EvaluateToolCallResponse {
        decision,
        rule_id: d.rule_id,
        reason: d.reason,
        deny_code,
        advice: d.advice,
        // Surface the policy version + decision source so SDKs can observe
        // cache effectiveness and detect policy drift.
        policy_hash: agentum_authz::policy_hash_hex(&d.policy_hash),
        decision_source: d.decision_source.as_str().to_string(),
        ttl_ms,
    }
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new()
        .route("/sdk/register", post(sdk_register))
        .route("/sdk/evaluate-tool-call", post(sdk_evaluate_tool_call))
        .route("/sdk/observe-prompt", post(sdk_observe_prompt))
        .route("/sdk/end-session", post(sdk_end_session))
}

// ── SDK-direct session upsert ──────────────────────────────────────────────
//
// Gateway-MITM traffic creates a `sessions` row via `SessionManager::start`
// when an agent authenticates the proxy CONNECT. SDK-direct traffic skips
// that path entirely — the agent talks to the LLM provider directly and
// only POSTs `/sdk/observe-prompt` + `/sdk/evaluate-tool-call` to Agentum
// out-of-band. Without this helper the Sessions UI page stays empty for
// SDK-onboarded agents (the universal-substrate goal).
//
// Behaviour:
//   1. The first call for a given `session_id` INSERTs a row with the
//      sentinel `jwt_jti = 'sdk:<session_id>'` (no real JWT) and
//      `directive = 'sdk-direct'` so the UI / queries can distinguish it
//      from gateway-issued sessions.
//   2. Repeat calls for the same `session_id` UPDATE the row's
//      `heartbeat_at = now()` and bump `request_count`.
//   3. Concurrent first-INSERTs lose to the PK; we catch the unique
//      violation, swallow it, and rely on the row that won.
//   4. user-bound sessions: the partial unique index
//      `u_sessions_active_per_user` (migration 085) constrains
//      `(agent_id, tenant_id, user_id)` while `status='active'` — for
//      SDK-direct callers that supply a user_id, we INSERT fresh rows
//      with the SDK's session_id. A repeat user_id from the same SDK
//      with a *different* session_id would race the partial index; we
//      fall back to a SELECT-then-UPDATE on the existing active row in
//      that case so we never explode the table.
//
// Fire-and-forget — `tokio::spawn` so observe-prompt / evaluate-tool-call
// stay sub-millisecond on cache hits. Errors log; never propagate.
#[allow(clippy::too_many_arguments)] // positional upsert params; BUG-A added tier/tier_source; B2 added customer_id; US-3b added encrypted_display_name
pub(crate) fn upsert_sdk_session(
    state: &AppState,
    agent_id: &str,
    tenant_id: &str,
    session_id: &str,
    user_id: Option<&str>,
    tier: Option<&str>,
    tier_source: Option<&str>,
    customer_id: Option<&str>,
    // US-3b (R1b): display name ALREADY encrypted by the caller. Owned `Vec`
    // so it moves into the spawned task. Threaded down to the canonical-user
    // upsert (fill-once).
    encrypted_display_name: Option<Vec<u8>>,
) {
    let pool = state.pool.clone();
    let resolver = state.agent_resolver.clone();
    let agent_id = agent_id.to_string();
    let tenant_id = tenant_id.to_string();
    let session_id = session_id.to_string();
    let user_id = user_id.map(str::to_string);
    let tier = tier.map(str::to_string);
    let tier_source = tier_source.map(str::to_string);
    let customer_id = customer_id.map(str::to_string);
    tokio::spawn(async move {
        // Resolve project scope so SDK-onboarded sessions write populated
        // `workspace_id`/`project_id` columns. Without this, strict
        // project-scoped operators would never see SDK sessions (the
        // server-side-resolution guarantee). Cold-miss = one Postgres
        // round-trip; LRU + 5 min TTL after.
        let (ws_id, prj_id): (Option<String>, Option<String>) =
            match resolver.resolve(&agent_id).await {
                Ok(Some(s)) => (
                    Some(s.workspace_id.to_string()),
                    Some(s.project_id.to_string()),
                ),
                Ok(None) => (None, None),
                Err(e) => {
                    // Resolver miss is non-fatal — write NULL scope so the
                    // session still surfaces in the (non-project-scoped)
                    // sessions UI; project-scoped operators will not see it.
                    tracing::warn!(
                        agent_id = %agent_id,
                        error = %e,
                        "sdk: agent_resolver lookup failed for session upsert; writing NULL scope"
                    );
                    (None, None)
                }
            };
        if let Err(e) = upsert_sdk_session_inner(
            &pool,
            &agent_id,
            &tenant_id,
            &session_id,
            user_id.as_deref(),
            ws_id.as_deref(),
            prj_id.as_deref(),
            tier.as_deref(),
            tier_source.as_deref(),
            customer_id.as_deref(),
            encrypted_display_name.as_deref(),
        )
        .await
        {
            tracing::warn!(
                agent_id = %agent_id,
                session_id = %session_id,
                error = %e,
                "sdk: session upsert failed"
            );
        }
    });
}

#[allow(clippy::too_many_arguments)] // positional upsert params; BUG-A added tier/tier_source; B2 added customer_id; US-3b added encrypted_display_name
async fn upsert_sdk_session_inner(
    pool: &sqlx::AnyPool,
    agent_id: &str,
    tenant_id: &str,
    session_id: &str,
    user_id: Option<&str>,
    workspace_id: Option<&str>,
    project_id: Option<&str>,
    tier: Option<&str>,
    tier_source: Option<&str>,
    customer_id: Option<&str>,
    encrypted_display_name: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
    let now = chrono::Utc::now().to_rfc3339();
    let jti = format!("sdk:{session_id}");

    // Fast path: row already exists — bump heartbeat + counters. Scope
    // is COALESCE-merged so a transient resolver miss on a refresh
    // call does not clear previously-populated columns; once the
    // resolver caches the scope, subsequent calls keep them stable.
    let updated = sqlx::query(
        "UPDATE sessions SET \
            heartbeat_at = $1, \
            request_count = COALESCE(request_count, 0) + 1, \
            user_id = COALESCE(NULLIF($2, ''), user_id), \
            status = 'active', \
            workspace_id = COALESCE(workspace_id, NULLIF($5, '')), \
            project_id   = COALESCE(project_id,   NULLIF($6, '')) \
         WHERE session_id = $3 AND tenant_id = $4",
    )
    .bind(&now)
    .bind(user_id.unwrap_or(""))
    .bind(session_id)
    .bind(tenant_id)
    .bind(workspace_id.unwrap_or(""))
    .bind(project_id.unwrap_or(""))
    .execute(pool)
    .await?;

    if updated.rows_affected() > 0 {
        // Session row already existed and was refreshed — materialise the
        // canonical user best-effort so the Users module is populated for
        // SDK-direct agents. Mirrors the gateway/authn path which writes
        // `agent_users` + `sessions.agent_user_id`.
        maybe_upsert_agent_user(
            pool,
            tenant_id,
            agent_id,
            session_id,
            user_id,
            &now,
            tier,
            tier_source,
            customer_id,
            encrypted_display_name,
        )
        .await;
        return Ok(());
    }

    // Slow path: fresh row. Use NULLIF to write SQL NULL for empty user_id
    // so the partial unique index `u_sessions_active_per_user` stays out.
    // Scope columns follow the same NULLIF convention.
    let insert_res = sqlx::query(
        "INSERT INTO sessions \
         (session_id, tenant_id, agent_id, jwt_jti, started_at, status, \
          heartbeat_at, request_count, directive, user_id, \
          workspace_id, project_id) \
         VALUES ($1, $2, $3, $4, $5, 'active', $5, 1, 'sdk-direct', NULLIF($6, ''), \
                 NULLIF($7, ''), NULLIF($8, ''))",
    )
    .bind(session_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&jti)
    .bind(&now)
    .bind(user_id.unwrap_or(""))
    .bind(workspace_id.unwrap_or(""))
    .bind(project_id.unwrap_or(""))
    .execute(pool)
    .await;

    match insert_res {
        Ok(_) => {
            // Fresh session row inserted — materialise the canonical user.
            maybe_upsert_agent_user(
                pool,
                tenant_id,
                agent_id,
                session_id,
                user_id,
                &now,
                tier,
                tier_source,
                customer_id,
                encrypted_display_name,
            )
            .await;
            Ok(())
        }
        Err(sqlx::Error::Database(db_err))
            if db_err.code().as_deref() == Some("23505")
                || db_err.message().to_ascii_lowercase().contains("unique") =>
        {
            // sdk-direct sessions are per-conversation: migration 190 excludes
            // `directive = 'sdk-direct'` from the per-user active index, so a
            // distinct conversation no longer collapses into one row per user.
            // The only remaining conflict here is a concurrent first-INSERT for
            // the SAME session_id (two events of one conversation racing before
            // either commits) — the other tokio task won. Re-run the fast-path
            // bump on that session_id so this event is still counted, then
            // materialise the canonical user. Best-effort; failures log.
            let _ = sqlx::query(
                "UPDATE sessions SET \
                    heartbeat_at = $1, \
                    request_count = COALESCE(request_count, 0) + 1, \
                    user_id = COALESCE(NULLIF($2, ''), user_id), \
                    status = 'active' \
                 WHERE session_id = $3 AND tenant_id = $4",
            )
            .bind(&now)
            .bind(user_id.unwrap_or(""))
            .bind(session_id)
            .bind(tenant_id)
            .execute(pool)
            .await;
            maybe_upsert_agent_user(
                pool,
                tenant_id,
                agent_id,
                session_id,
                user_id,
                &now,
                tier,
                tier_source,
                customer_id,
                encrypted_display_name,
            )
            .await;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// B1 — enum-validate an agent-forwarded `user_tier` against the declared
/// vocabulary, achieving parity with the PDP/R22 resolver
/// (`agentum-identity-schema/src/resolve.rs:28-29,61-65`). This closes the
/// central-plane freeform-trust hole (G7): an out-of-vocab forwarded tier is
/// NORMALIZED to `DEFAULT_USER_TIER` (least privilege) with source
/// `"normalized"` rather than trusted as `"agent"`.
///
/// * `declared_vocab` — the agent's schema `user_tier` enum values (union of
///   `Source::Derived.enum_values` + `CedarBinding.enum_values`) when declared;
///   `None` falls back to `CANONICAL_USER_TIER_VOCAB`.
///
/// Returns `(tier, source)`:
///   * in-vocab forwarded → `(Some(tier), "agent")` (validated pass-through);
///   * out-of-vocab forwarded → `(Some(DEFAULT_USER_TIER), "normalized")`;
///   * absent/empty forwarded → `(None, "agent")` — the tier is left for a
///     later fill; the source is unused when the tier is `None`.
pub(crate) fn validate_user_tier(
    forwarded: Option<&str>,
    declared_vocab: Option<&[String]>,
) -> (Option<String>, &'static str) {
    let Some(f) = forwarded.filter(|s| !s.is_empty()) else {
        return (None, "agent");
    };
    let in_vocab = match declared_vocab {
        Some(vocab) => vocab.iter().any(|v| v == f),
        None => agentum_identity_schema::CANONICAL_USER_TIER_VOCAB.contains(&f),
    };
    if in_vocab {
        (Some(f.to_string()), "agent")
    } else {
        (
            Some(agentum_identity_schema::DEFAULT_USER_TIER.to_string()),
            "normalized",
        )
    }
}

/// B1 — fetch the agent's declared `user_tier` enum vocabulary from its live
/// identity schema (union of `Source::Derived.enum_values` +
/// `CedarBinding.enum_values` on the `user_tier` dimension, de-duped). Mirrors
/// the enum-vocab projection in `policies.rs::agent_schema_projections`.
///
/// Returns `None` when there is no live schema, the schema does not declare
/// `user_tier`, or it declares it without any enum values — in which case
/// [`validate_user_tier`] falls back to `CANONICAL_USER_TIER_VOCAB`.
/// Best-effort: a DB / parse error degrades to `None` (canonical vocab) rather
/// than failing the evaluate call.
async fn resolve_declared_user_tier_vocab(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> Option<Vec<String>> {
    let tenant_uuid = uuid::Uuid::parse_str(tenant_id).ok()?;
    let agent_uuid = uuid::Uuid::parse_str(agent_id).ok()?;
    let stored = state
        .tenant_schema_store
        .get_live(tenant_uuid, agent_uuid)
        .await
        .ok()??;
    let schema = agentum_identity_schema::AgentSchema::parse_value(stored.definition).ok()?;
    let dim = schema
        .dimensions
        .iter()
        .find(|d| d.name == agentum_identity_schema::USER_TIER_DIMENSION)?;
    let mut vocab: Vec<String> = Vec::new();
    if let Some(cedar) = dim.cedar.as_ref() {
        if let Some(ev) = cedar.enum_values.as_ref() {
            vocab.extend(ev.iter().cloned());
        }
    }
    if let agentum_identity_schema::Source::Derived { enum_values, .. } = &dim.source {
        if let Some(ev) = enum_values.as_ref() {
            vocab.extend(ev.iter().cloned());
        }
    }
    if vocab.is_empty() {
        return None;
    }
    // De-dup preserving first-seen order (the two sources may overlap).
    let mut seen = std::collections::HashSet::new();
    vocab.retain(|v| seen.insert(v.clone()));
    Some(vocab)
}

/// B2 — resolve the agent's configured **customer dimension** key from its
/// identity model (`identity_models.primary_key`). The customer→user→session
/// spine keys `agent_users.customer_id` off `dimensions[<primary_key>]`; this
/// resolves WHICH dimension that is (schema-driven, never a hardcoded key).
///
/// Returns `None` when the tenant/agent ids are not UUIDs, no identity-model
/// row exists, or the operator has not set a `primary_key` (customer model
/// unconfigured). Best-effort: a DB / parse error degrades to `None` (the
/// `customer_id` is left NULL and the ON-CONFLICT COALESCE fills it on a later
/// session once configured) rather than failing the enclosing evaluate call.
pub(crate) async fn resolve_customer_dimension_key(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> Option<String> {
    let tenant_uuid = uuid::Uuid::parse_str(tenant_id).ok()?;
    let agent_uuid = uuid::Uuid::parse_str(agent_id).ok()?;
    let model = crate::routes::identity_models::load_identity_model_for_agent(
        state,
        tenant_uuid,
        agent_uuid,
    )
    .await
    .ok()??;
    model.primary_key.filter(|k| !k.is_empty())
}

/// B2 — extract the customer id from the resolved `dimensions` map given the
/// agent's customer dimension key (`identity_model.primary_key`). Pure:
/// returns `dimensions[primary_key]` when present and non-empty. Returns `None`
/// when the key is empty/absent or its value is empty, so the ON-CONFLICT
/// COALESCE leaves any later-known customer free to fill (fill-once, no clobber).
pub(crate) fn extract_customer_id(
    dimensions: Option<&std::collections::BTreeMap<String, String>>,
    primary_key: Option<&str>,
) -> Option<String> {
    let key = primary_key.filter(|k| !k.is_empty())?;
    dimensions
        .and_then(|d| d.get(key))
        .map(String::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// BUG-A — derive the end-user tier from the SDK-forwarded `dimensions` map so
/// the session path stamps `agent_users.tier` instead of dropping it. Mirrors
/// `audit_ingest::resolve_event_user_tier`: a non-empty `dimensions["user_tier"]`
/// is the agent-forwarded tier — B1 enum-validates it via [`validate_user_tier`]
/// (`"agent"` when in-vocab, `"normalized"` when out-of-vocab); an absent user_id
/// is a `no-login` anonymous caller (`inferred`); otherwise unknown (`None,None`,
/// so the ON-CONFLICT COALESCE leaves any later-known tier free to fill).
fn derive_session_user_tier(
    user_id: Option<&str>,
    dimensions: Option<&std::collections::BTreeMap<String, String>>,
    declared_vocab: Option<&[String]>,
) -> (Option<String>, Option<String>) {
    let forwarded = dimensions
        .and_then(|d| d.get("user_tier"))
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let (validated, source) = validate_user_tier(forwarded, declared_vocab);
    if let Some(t) = validated {
        (Some(t), Some(source.to_string()))
    } else if user_id.filter(|u| !u.is_empty()).is_none() {
        (Some("no-login".to_string()), Some("inferred".to_string()))
    } else {
        (None, None)
    }
}

/// Best-effort wrapper around [`upsert_agent_user_inner`]: skips when
/// `user_id` is absent/empty (anonymous SDK session), logs + continues on
/// any Postgres error so the canonical-user write never fails the enclosing
/// session upsert. Called from every success path of
/// `upsert_sdk_session_inner`.
#[allow(clippy::too_many_arguments)] // positional upsert params; P1 added tier/tier_source; B2 added customer_id; US-3b added encrypted_display_name
async fn maybe_upsert_agent_user(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
    session_id: &str,
    user_id: Option<&str>,
    now: &str,
    tier: Option<&str>,
    tier_source: Option<&str>,
    customer_id: Option<&str>,
    encrypted_display_name: Option<&[u8]>,
) {
    let Some(user_id) = user_id.filter(|u| !u.is_empty()) else {
        return;
    };
    if let Err(e) = upsert_agent_user_inner(
        pool,
        tenant_id,
        agent_id,
        session_id,
        user_id,
        now,
        tier,
        tier_source,
        customer_id,
        encrypted_display_name,
    )
    .await
    {
        tracing::warn!(
            agent_id = %agent_id,
            session_id = %session_id,
            error = %e,
            "sdk: canonical agent_user upsert failed (non-fatal)"
        );
    }
}

/// Insert the canonical `agent_users` row for `(tenant, agent, user_id)` and
/// link the session to it. The `agent_user_id` PK is the deterministic
/// `uuid5(NAMESPACE_OID, "tenant:agent:user_id")` — **byte-identical to the
/// `agentum backfill agent-users` one-shot** (`backfill_agent_users.rs:98-101`)
/// so the SDK-direct write path, the R22-proxy path, and the one-shot
/// converge on the same PK and stay idempotent (`ON CONFLICT DO NOTHING`).
///
/// `total_sessions` is seeded to 1 on insert; the R32 materialiser at
/// `lib.rs:1161` maintains the running aggregate thereafter. The session-link
/// UPDATE is guarded by `agent_user_id IS NULL` so it never clobbers a link
/// already written by the gateway/authn path.
#[allow(clippy::too_many_arguments)] // positional upsert params; P1 added tier/tier_source; B2 added customer_id; US-3b added encrypted_display_name
async fn upsert_agent_user_inner(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
    session_id: &str,
    user_id: &str,
    now: &str,
    tier: Option<&str>,
    tier_source: Option<&str>,
    customer_id: Option<&str>,
    // US-3b (R1b): the human-readable display name, ALREADY encrypted under the
    // central-reversible cipher by the caller (which holds `AppState`). Filled
    // once — the `ON CONFLICT` COALESCE keeps a name already recorded and never
    // clobbers it (a later event with a different name is a no-op). `None` on
    // callers with no display value (anonymous / no `display_dimension`).
    encrypted_display_name: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
    let agent_user_id = uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("{tenant_id}:{agent_id}:{user_id}").as_bytes(),
    );

    // P1 (SUC-B2B2B-TIER-REWORK): stamp the end-user tier. `ON CONFLICT` now
    // fills the tier when the existing row has none (COALESCE keeps any tier
    // already recorded) and never clobbers other columns.
    // BUG-C: also bump `last_seen_at` on conflict so an actively-governed user
    // stays inside the R32 materialiser window (`last_seen_at >= CURRENT_DATE -
    // 1 day`). Without this, `last_seen_at` was only ever set at row creation, so
    // a busy multi-day R22 user fell out of the window and its grid aggregates
    // (`total_requests`/`total_tool_calls`) stopped refreshing — the split-brain
    // vs the snapshot-fed heatmap.
    // B2: `customer_id` follows the same fill-once COALESCE discipline as
    // `tier` — the customer→user→session spine fills a NULL when the resolved
    // customer becomes known and never regresses a known customer back to NULL.
    // US-3b (R1b): `encrypted_display_name` follows the same fill-once discipline
    // as `customer_id` — the COALESCE keeps a name already recorded (never
    // regresses to NULL, never clobbers with a later different name). GDPR
    // erasure is a deliberate UPDATE elsewhere, not this path.
    sqlx::query(
        "INSERT INTO agent_users \
         (agent_user_id, tenant_id, agent_id, canonical_user_id, display_name, \
          user_trust, is_anonymous, first_seen_at, last_seen_at, total_sessions, \
          tier, tier_source, customer_id, encrypted_display_name) \
         VALUES (CAST($1 AS UUID), $2, $3, $4, NULL, 'trusted', FALSE, \
                 CAST($5 AS TIMESTAMPTZ), CAST($5 AS TIMESTAMPTZ), 1, \
                 NULLIF($6,''), NULLIF($7,''), NULLIF($8,''), DECODE(NULLIF($9,''), 'hex')) \
         ON CONFLICT (tenant_id, agent_id, canonical_user_id) DO UPDATE SET \
           tier = COALESCE(EXCLUDED.tier, agent_users.tier), \
           tier_source = COALESCE(EXCLUDED.tier_source, agent_users.tier_source), \
           customer_id = COALESCE(agent_users.customer_id, EXCLUDED.customer_id), \
           encrypted_display_name = COALESCE(agent_users.encrypted_display_name, EXCLUDED.encrypted_display_name), \
           last_seen_at = EXCLUDED.last_seen_at",
    )
    .bind(agent_user_id.to_string())
    .bind(tenant_id)
    .bind(agent_id)
    .bind(user_id)
    .bind(now)
    .bind(tier.unwrap_or(""))
    .bind(tier_source.unwrap_or(""))
    .bind(customer_id.unwrap_or(""))
    // US-3b: bind the ciphertext as hex TEXT and `DECODE(...,'hex')` it in SQL.
    // `sqlx::Any` mis-types a bound `None::<Vec<u8>>` as integer-NULL (which
    // Postgres refuses to cast to BYTEA); an empty/absent hex string is the
    // portable NULL. Matches the hex `ENCODE` read path in `users.rs`.
    .bind(encrypted_display_name.map(hex::encode).unwrap_or_default())
    .execute(pool)
    .await?;

    // Link the session to the canonical user — only when a session_id is
    // present. P0a: the row-only materialisation path (audit events attributed
    // to an end-user but carrying no session) passes an empty session_id, so it
    // creates the `agent_users` row above and skips this session-link UPDATE.
    if !session_id.is_empty() {
        sqlx::query(
            "UPDATE sessions SET agent_user_id = CAST($1 AS UUID) \
             WHERE session_id = $2 AND tenant_id = $3 AND agent_user_id IS NULL",
        )
        .bind(agent_user_id.to_string())
        .bind(session_id)
        .bind(tenant_id)
        .execute(pool)
        .await?;
    }

    Ok(())
}

/// P0a — best-effort materialise the canonical `agent_users` row for an end-user
/// that has NO session to link (an audit event attributed to a `user_id` but
/// carrying no `session_id`). Previously these fell through the session-gated
/// materialiser, so the end-user was stamped into audit (with `agent_user_id`)
/// but never became an `agent_users` row — split-brain attribution: present in
/// audit, invisible in `/agents/:id/users`. Spawns its own task; idempotent
/// (`ON CONFLICT DO NOTHING`); a Postgres error logs and never fails the caller.
#[allow(clippy::too_many_arguments)] // positional upsert params; B2 added customer_id; US-3b added encrypted_display_name
pub(crate) fn materialize_agent_user(
    state: &AppState,
    agent_id: &str,
    tenant_id: &str,
    user_id: &str,
    tier: Option<&str>,
    tier_source: Option<&str>,
    customer_id: Option<&str>,
    // US-3b (R1b): display name ALREADY encrypted by the caller (which holds the
    // central cipher). Owned `Vec` so it can move into the spawned task. Fill-once.
    encrypted_display_name: Option<Vec<u8>>,
) {
    if user_id.is_empty() {
        return;
    }
    let pool = state.pool.clone();
    let agent_id = agent_id.to_string();
    let tenant_id = tenant_id.to_string();
    let user_id = user_id.to_string();
    let tier = tier.map(str::to_string);
    let tier_source = tier_source.map(str::to_string);
    let customer_id = customer_id.map(str::to_string);
    tokio::spawn(async move {
        let now = chrono::Utc::now().to_rfc3339();
        // Empty session_id → row-only upsert (no session link).
        if let Err(e) = upsert_agent_user_inner(
            &pool,
            &tenant_id,
            &agent_id,
            "",
            &user_id,
            &now,
            tier.as_deref(),
            tier_source.as_deref(),
            customer_id.as_deref(),
            encrypted_display_name.as_deref(),
        )
        .await
        {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "materialize_agent_user: canonical agent_user upsert failed (non-fatal)"
            );
        }
    });
}

#[derive(Debug, Deserialize)]
pub struct EndSessionRequest {
    pub session_id: String,
}

#[derive(Debug, Serialize)]
pub struct EndSessionResponse {
    pub ok: bool,
}

async fn sdk_end_session(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<OperatorIdentity>,
    Json(body): Json<EndSessionRequest>,
) -> Result<Json<EndSessionResponse>, ApiError> {
    // Role gate is run via `require_sdk_agent` after we resolve the
    // session's agent_id. Validate inputs first.
    if body.session_id.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "session_id must not be empty".into(),
        )));
    }

    // Resolve the session's (agent_id, tenant_id) so we can route through
    // `require_sdk_agent`. An earlier implementation gated only on
    // tenant_id in the SQL `WHERE` clause, which let a scoped key for
    // agent X end any session for agent Y in the same tenant. Looking up
    // the agent_id here lets the unified extractor enforce scope-match.
    //
    // Use `PermissionDenied` (not `NotFound`) for both the missing-row and
    // wrong-tenant cases to avoid leaking which session_ids exist in other
    // tenants — same posture as `verify_agent_in_tenant`.
    let session_row: Option<(String, String)> =
        sqlx::query_as("SELECT agent_id, tenant_id FROM sessions WHERE session_id = $1")
            .bind(&body.session_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)
            .map_err(ApiError)?;
    let (session_agent_id, session_tenant_id) = session_row.ok_or_else(|| {
        ApiError(AgentumError::PermissionDenied(
            "session not found in caller's tenant".into(),
        ))
    })?;
    if session_tenant_id != identity.tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(
            "session not found in caller's tenant".into(),
        )));
    }

    // Bundles role / scope-match / tenant / active-status checks.
    let _agent = require_sdk_agent(&state, &identity, &session_agent_id).await?;

    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "UPDATE sessions SET status = 'ended', ended_at = $1 \
         WHERE session_id = $2 AND tenant_id = $3 AND status = 'active'",
    )
    .bind(&now)
    .bind(&body.session_id)
    .bind(&identity.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)
    .map_err(ApiError)?;
    Ok(Json(EndSessionResponse { ok: true }))
}

// ── POST /sdk/observe-prompt ───────────────────────────────────────────────
//
// Records every outbound LLM prompt the SDK observes (full content, model,
// params, tool declarations, per-user/session attribution) so Agentum can
// run behavior analysis per user across all agents and frameworks.
//
// Auth: identical to `/sdk/evaluate-tool-call` — any `OperatorIdentity`
// (admin / operator / superadmin), which is what the runtime `ak_*` API
// key resolves to. The api_key_middleware sets this Extension.
//
// Storage: a single audit row of type `LlmPromptObserved`. The plaintext
// columns (`agent_id`, `tenant_id`, `session_id`, `user_id`, `request_id`,
// timestamps) are surfaced as top-level row fields for analytics queries;
// prompt content + tool declarations live in the `detail` JSON blob.
//
// **Encryption (R49):** prompt content + tool declarations land in `detail`
// as JSON exactly the way the existing LLM-call audit events do (`LlmCall` /
// `LlmEnd` / `LlmRequestScanned`). DEK-at-rest encryption is now wired in the
// shared `agentum-audit::pipeline` `mask()` step as an opt-in gate
// (`AGENTUM_AUDIT_DETAIL_ENCRYPT=1`, default OFF): when on, the whole post-mask
// `detail` blob is AES-256-GCM-encrypted with the per-tenant DEK and stored as
// an `enc-v1:<dek_version>:<base64(nonce||ct)>` envelope, removing
// ClickHouse-at-rest plaintext for every detail-bearing event including this
// one. No shape change is needed here — the encrypted blob flows through the
// existing `detail` → ClickHouse path. Read-path/dashboard decryption is a
// documented follow-on, which is why the gate is default-off. Per-message
// truncation still guards against unbounded payload size.
//
// Idempotency: an in-process moka SyncCache keyed by `(agent_id, request_id)`
// with 60s TTL stores the last response so a retried submit returns the
// same body without double-inserting.

/// Default per-message truncation cap (bytes). Configurable per call by
/// supplying a different value in future, but the SDK doesn't currently
/// negotiate this — keep it inline.
const DEFAULT_MESSAGE_BYTE_CAP: usize = 8 * 1024;
/// Idempotency TTL — how long to remember a `(agent_id, request_id)` pair
/// after the first successful insert. 60s is the SDK retry-budget ceiling.
const OBSERVE_PROMPT_IDEMPOTENCY_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Maximum number of entries kept in the idempotency cache. At 100k peak
/// QPS for 60s that's 6M; we cap at 64k which covers normal SDK retry
/// volumes without runaway memory. LRU evicts oldest on overflow.
const OBSERVE_PROMPT_IDEMPOTENCY_MAX: u64 = 65_536;

fn observe_prompt_idempotency_cache(
) -> &'static moka::sync::Cache<(String, String), ObservePromptResponse> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<moka::sync::Cache<(String, String), ObservePromptResponse>> =
        OnceLock::new();
    CACHE.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(OBSERVE_PROMPT_IDEMPOTENCY_MAX)
            .time_to_live(OBSERVE_PROMPT_IDEMPOTENCY_TTL)
            .build()
    })
}

#[derive(Debug, Deserialize)]
pub struct ObservePromptMessage {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ObservePromptRequest {
    pub agent_id: String,
    /// UUID v4 generated by the SDK to correlate this prompt with a
    /// downstream `LlmEnd` / `LlmError` row. Required — the SDK is
    /// responsible for stamping this.
    pub request_id: String,
    /// `openai` | `anthropic` | `openai-compatible` | `mcp` | `other`
    pub provider: String,
    pub model: String,
    /// Free-form pass-through. Conventional keys: `temperature`,
    /// `max_tokens`, `stream`. Anything the SDK observed on the outbound
    /// request goes here so analytics can slice on params.
    #[serde(default)]
    pub params: Option<serde_json::Value>,
    pub messages: Vec<ObservePromptMessage>,
    /// JSON array of tool names (or `{name, schema}` objects). Stored as-is.
    #[serde(default)]
    pub tools_advertised: serde_json::Value,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    /// RFC3339 wall-clock from the SDK process. Server-side `server_ts`
    /// is stamped at handler entry; the gap exposes SDK→API transit
    /// latency.
    pub client_ts: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservePromptResponse {
    pub ok: bool,
    pub request_id: String,
}

async fn sdk_observe_prompt(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<OperatorIdentity>,
    Json(body): Json<ObservePromptRequest>,
) -> Result<Json<ObservePromptResponse>, ApiError> {
    let started = std::time::Instant::now();

    if body.agent_id.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "agent_id must not be empty".into(),
        )));
    }
    if body.request_id.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "request_id must not be empty".into(),
        )));
    }
    // Validate request_id is a UUID — the SDK contract is "v4" but we
    // accept any well-formed UUID rather than enforce v4 specifically;
    // a malformed string here is almost certainly a client bug.
    if uuid::Uuid::parse_str(&body.request_id).is_err() {
        return Err(ApiError(AgentumError::Config(
            "request_id must be a valid UUID".into(),
        )));
    }
    if body.provider.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "provider must not be empty".into(),
        )));
    }
    if body.model.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "model must not be empty".into(),
        )));
    }

    // Unified SDK-plane authorisation — role + scope-match + tenant
    // + active-status. Replaces the prior bespoke role check + the
    // `verify_agent_in_tenant` tenant guard.
    let _agent = require_sdk_agent(&state, &identity, &body.agent_id).await?;

    // Idempotency fast path — same (agent_id, request_id) within the TTL
    // window returns the prior response without touching the audit pipeline
    // or the agents row. Keyed BEFORE persistence so transient retries
    // don't tick the request counter twice.
    let idem_key = (body.agent_id.clone(), body.request_id.clone());
    if let Some(cached) = observe_prompt_idempotency_cache().get(&idem_key) {
        tracing::debug!(
            agent_id = %body.agent_id,
            request_id = %body.request_id,
            "sdk/observe-prompt: idempotent retry — returning cached response"
        );
        return Ok(Json(cached));
    }

    // Compute pre-truncation byte total for analytics. Each message's
    // `content` length is summed; non-content fields are ignored since
    // they're typically tiny. This is an *informational* metric — the
    // truncated `messages` is what's stored.
    let prompt_byte_count: u64 = body.messages.iter().map(|m| m.content.len() as u64).sum();

    // Truncate per-message content. We rebuild the messages array as plain
    // serde_json::Value so the audit detail blob does not depend on the
    // request struct. Truncation is byte-level on UTF-8 boundary safe via
    // String::char_indices; never splits a multi-byte sequence.
    let truncated_messages: Vec<serde_json::Value> = body
        .messages
        .iter()
        .map(|m| {
            let truncated = truncate_on_char_boundary(&m.content, DEFAULT_MESSAGE_BYTE_CAP);
            let mut obj = serde_json::Map::with_capacity(4);
            obj.insert(
                "role".to_string(),
                serde_json::Value::String(m.role.clone()),
            );
            obj.insert(
                "content".to_string(),
                serde_json::Value::String(truncated.into_owned()),
            );
            if let Some(n) = &m.name {
                obj.insert("name".to_string(), serde_json::Value::String(n.clone()));
            }
            if m.content.len() > DEFAULT_MESSAGE_BYTE_CAP {
                obj.insert(
                    "content_truncated".to_string(),
                    serde_json::Value::Bool(true),
                );
                obj.insert(
                    "original_byte_count".to_string(),
                    serde_json::Value::Number(serde_json::Number::from(m.content.len())),
                );
            }
            serde_json::Value::Object(obj)
        })
        .collect();

    let server_ts = chrono::Utc::now();

    let detail = serde_json::json!({
        "request_id": body.request_id,
        "provider": body.provider,
        "model": body.model,
        "params": body.params.clone().unwrap_or(serde_json::Value::Null),
        "messages": truncated_messages,
        "tools_advertised": body.tools_advertised.clone(),
        "prompt_byte_count": prompt_byte_count,
        "client_ts": body.client_ts,
        "server_ts": server_ts.to_rfc3339(),
        "source": "sdk_observe_prompt",
        // Echo provider/model at top of detail for fast jq filtering.
    });

    let event = AuditEvent {
        event_type: AuditEventType::LlmPromptObserved,
        tenant_id: identity.tenant_id.clone(),
        agent_id: body.agent_id.clone(),
        session_id: body.session_id.clone().unwrap_or_default(),
        actor: body.agent_id.clone(),
        tool: body.model.clone(),
        resource: body.provider.clone(),
        outcome: "observed".to_string(),
        detail,
        user_id: body.user_id.clone(),
        request_id: Some(body.request_id.clone()),
        operator_email: Some(identity.email.clone()),
        operator_role: Some(identity.role.as_str().to_string()),
        ts: server_ts,
        ..AuditEvent::default()
    };

    state.audit_emitter.emit_blocking(event);

    update_sdk_interception_health(&state, &body.agent_id);

    // SDK-direct session upsert. When the SDK supplies a session_id,
    // materialise / refresh a row in the `sessions` table so the Sessions
    // UI page surfaces SDK-onboarded agents the same way it does
    // gateway-MITM agents. Fire-and-forget; failures must not block
    // observe-prompt's response path.
    if let Some(sid) = body.session_id.as_deref() {
        // ObservePromptRequest carries no `dimensions`, so the only tier we can
        // infer here is the `no-login` fallback for an anonymous caller; a
        // logged-in user's tier is filled by the tier-bearing audit-ingest path
        // (the ON-CONFLICT COALESCE never clobbers an already-recorded tier).
        let (tier, tier_source) = derive_session_user_tier(body.user_id.as_deref(), None, None);
        // ObservePromptRequest carries no `dimensions`, so no customer dimension
        // is resolvable here; `None` leaves `customer_id` for the tier-bearing
        // audit-ingest / evaluate paths to fill (ON-CONFLICT COALESCE fill-once).
        upsert_sdk_session(
            &state,
            &body.agent_id,
            &identity.tenant_id,
            sid,
            body.user_id.as_deref(),
            tier.as_deref(),
            tier_source.as_deref(),
            None,
            // US-3b: SDK evaluate plane — no raw display dim here.
            None,
        );
    }

    let response = ObservePromptResponse {
        ok: true,
        request_id: body.request_id.clone(),
    };
    observe_prompt_idempotency_cache().insert(idem_key, response.clone());

    let elapsed_ms = started.elapsed().as_millis() as u64;
    tracing::info!(
        agent_id = %body.agent_id,
        request_id = %body.request_id,
        provider = %body.provider,
        model = %body.model,
        prompt_byte_count = prompt_byte_count,
        message_count = body.messages.len(),
        latency_ms = elapsed_ms,
        "sdk/observe-prompt"
    );

    Ok(Json(response))
}

/// Truncate `s` to at most `max_bytes` bytes, never splitting a multi-byte
/// UTF-8 character. Returns a `Cow::Borrowed` when no truncation needed.
fn truncate_on_char_boundary(s: &str, max_bytes: usize) -> std::borrow::Cow<'_, str> {
    if s.len() <= max_bytes {
        return std::borrow::Cow::Borrowed(s);
    }
    // Walk char_indices forward, keep the largest cut <= max_bytes that
    // sits on a char boundary.
    let mut cut = 0usize;
    for (i, _) in s.char_indices() {
        if i > max_bytes {
            break;
        }
        cut = i;
    }
    std::borrow::Cow::Owned(s[..cut].to_string())
}

#[cfg(test)]
mod r23_sdk_context_tests {
    use super::{
        describe_sdk_tool_call, sdk_base_context, sdk_program_contexts, EvaluateToolCallRequest,
    };
    use agentum_policy_model::descriptor::DescriptorSet;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;

    fn request(
        tool: &str,
        arguments: Option<Value>,
        server_name: Option<&str>,
    ) -> EvaluateToolCallRequest {
        EvaluateToolCallRequest {
            agent_id: "a1".into(),
            tool_name: tool.into(),
            arguments,
            session_id: Some("s1".into()),
            user_id: None,
            dimensions: None,
            mcp_server_url: None,
            mcp_server_name: server_name.map(str::to_string),
        }
    }

    fn base(
        req: &EvaluateToolCallRequest,
        server: Option<(&str, &str, &str)>,
    ) -> (Value, agentum_llm_filter::Described) {
        let args = req
            .arguments
            .as_ref()
            .filter(|v| !v.is_null())
            .map(|v| v.to_string())
            .unwrap_or_default();
        let d = describe_sdk_tool_call(
            DescriptorSet::builtin(),
            req,
            &args,
            &BTreeMap::new(),
            server,
        );
        let ctx = sdk_base_context(&d.requests[0].context, server.is_some());
        (ctx, d)
    }

    /// `sdk_evaluate_context_complete_and_projected`: the SDK plane sends the
    /// complete v3 context; `arguments` is the capped, masked projection and
    /// `arguments_hash` is over the RAW arguments (HITL grants keep matching).
    #[test]
    fn sdk_evaluate_context_complete_and_projected() {
        let long = "x".repeat(600);
        let raw = json!({ "url": "https://example.com", "note": long, "api_key": "sk-live-123" });
        let req = request("my_fetch_tool", Some(raw.clone()), None);
        let (ctx, _) = base(&req, None);
        assert_eq!(ctx["v"], 3);
        assert_eq!(ctx["plane"], "sdk");
        assert_eq!(ctx["session_id"], "s1");
        assert_eq!(ctx["arguments"]["url"], "https://example.com");
        assert_eq!(ctx["arguments"]["note"].as_str().map(str::len), Some(512));
        assert_eq!(ctx["arguments"]["api_key"], "<redacted>");
        assert!(!ctx.to_string().contains("sk-live-123"), "{ctx}");
        assert_eq!(ctx["arguments_meta"]["present"], true);
        assert_eq!(
            ctx["arguments_hash"].as_str(),
            Some(agentum_policy_model::hash::hash_args(&raw).as_str())
        );
        // Every key a shipped forbid may read is there (D3).
        for key in [
            "bin",
            "files",
            "floor",
            "kube",
            "remote",
            "mcp",
            "descriptor",
        ] {
            assert!(ctx.get(key).is_some(), "{key} missing: {ctx}");
        }
        // Different arguments, different digest (the cache-key hazard).
        let other = request(
            "my_fetch_tool",
            Some(json!({ "url": "https://evil.example" })),
            None,
        );
        let (_, d1) = base(&req, None);
        let (_, d2) = base(&other, None);
        assert_ne!(d1.requests[0].context.digest, d2.requests[0].context.digest);
    }

    /// `sdk_evaluate_null_arguments_ok`: `arguments: null` (and none) is no
    /// arguments, not an error.
    #[test]
    fn sdk_evaluate_null_arguments_ok() {
        for args in [None, Some(Value::Null)] {
            let (ctx, _) = base(&request("Read", args, None), None);
            assert_eq!(ctx["arguments"], json!({}), "{ctx}");
            assert_eq!(ctx["arguments_meta"]["present"], false, "{ctx}");
            assert_eq!(ctx["arguments_hash"], "", "{ctx}");
        }
    }

    /// R21 kept: a call resolved to a registered MCP server names that
    /// server; a name the client merely claims is never a registration.
    #[test]
    fn mcp_server_keys_name_only_a_registered_server() {
        let server = Some(("srv-1", "github", "https://github.example/mcp"));
        let req = request(
            "create_issue",
            Some(json!({ "title": "x" })),
            Some("gh-alias"),
        );
        let (ctx, _) = base(&req, server);
        assert_eq!(ctx["mcp_server_name"], "github");
        assert_eq!(ctx["mcp_server_url"], "https://github.example/mcp");
        assert_eq!(ctx["mcp"]["registered"], true, "{ctx}");
        assert_eq!(ctx["mcp"]["server"], "github", "{ctx}");

        let claim = request("create_issue", None, Some("github"));
        let (ctx, _) = base(&claim, None);
        assert_eq!(ctx["mcp_server_name"], "", "{ctx}");
        assert_eq!(ctx["mcp"]["registered"], false, "{ctx}");
        assert_eq!(ctx["mcp"]["server"], "~github", "{ctx}");
    }

    /// Program requests carry the server name the client claimed only if
    /// central resolved it: unresolved, the flat keys are blank, as on the
    /// base request.
    #[test]
    fn program_requests_never_carry_a_claimed_server_name() {
        let req = request(
            "Bash",
            Some(json!({ "command": "kubectl delete pod x" })),
            Some("github"),
        );
        let (_, d) = base(&req, None);
        let programs = &d.requests[1..];
        assert!(!programs.is_empty(), "a shell command yields programs");
        assert!(
            programs
                .iter()
                .any(|r| r.context.value["mcp_server_name"] == "github"),
            "the describer fills the claim in (the hazard)"
        );
        for (action, ctx, _) in sdk_program_contexts(programs, false) {
            assert_eq!(ctx["mcp_server_name"], "", "{action}: {ctx}");
            assert_eq!(ctx["mcp_server_url"], "", "{action}: {ctx}");
        }
    }

    /// A shell tool yields program requests after the base one.
    #[test]
    fn shell_tool_yields_program_requests() {
        let req = request(
            "Bash",
            Some(json!({ "command": "kubectl delete pod x" })),
            None,
        );
        let (_, d) = base(&req, None);
        let actions: Vec<&str> = d.requests.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(actions[0], "tool:Bash");
        assert!(actions.contains(&"tool:Bash:kubectl:delete"), "{actions:?}");
    }
}

#[cfg(test)]
mod observe_prompt_tests {
    use super::*;

    #[test]
    fn truncate_keeps_short_strings_intact() {
        let s = "hello";
        let out = truncate_on_char_boundary(s, 100);
        assert_eq!(out, "hello");
        assert!(matches!(out, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn truncate_caps_at_byte_limit_on_ascii() {
        let s = "abcdefghij";
        let out = truncate_on_char_boundary(s, 4);
        assert_eq!(out, "abcd");
    }

    #[test]
    fn truncate_respects_utf8_boundaries() {
        // Each emoji is 4 bytes in UTF-8; cap of 5 should yield 1 emoji.
        let s = "🦀🦀🦀";
        let out = truncate_on_char_boundary(s, 5);
        assert_eq!(out.len(), 4);
        assert_eq!(out, "🦀");
    }

    #[test]
    fn observe_prompt_event_type_serializes_to_snake_case() {
        let s = AuditEventType::LlmPromptObserved.to_string();
        assert_eq!(s, "llm_prompt_observed");
    }

    // ── SDK-direct session upsert ──────────────────────────────────────
    //
    // Spins up a Postgres schema with a sessions table that mirrors
    // production columns the upsert path actually touches; mimics the
    // `hijack_tests::fixture` pattern.
    async fn upsert_test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let schema = format!("sdk_session_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::query(
            "CREATE TABLE sessions (\
                session_id    TEXT PRIMARY KEY,\
                tenant_id     TEXT NOT NULL,\
                agent_id      TEXT NOT NULL,\
                jwt_jti       TEXT NOT NULL,\
                source_ip     TEXT,\
                started_at    TEXT NOT NULL,\
                ended_at      TEXT,\
                status        TEXT NOT NULL DEFAULT 'active',\
                heartbeat_at  TEXT,\
                request_count INTEGER DEFAULT 0,\
                directive     TEXT,\
                user_id       TEXT,\
                user_email    TEXT,\
                user_trust    TEXT,\
                workspace_id  TEXT,\
                project_id    TEXT,\
                agent_user_id UUID\
            )",
        )
        .execute(&pool)
        .await
        .expect("create sessions table");
        // Canonical-user registry — mirrors migration columns the
        // `upsert_agent_user_inner` path touches (R57).
        sqlx::query(
            "CREATE TABLE agent_users (\
                agent_user_id     UUID PRIMARY KEY,\
                tenant_id         TEXT NOT NULL,\
                agent_id          TEXT NOT NULL,\
                canonical_user_id TEXT NOT NULL,\
                display_name      TEXT,\
                user_trust        TEXT,\
                is_anonymous      BOOLEAN NOT NULL DEFAULT FALSE,\
                first_seen_at     TIMESTAMPTZ,\
                last_seen_at      TIMESTAMPTZ,\
                total_sessions    BIGINT NOT NULL DEFAULT 0,\
                tier              TEXT,\
                tier_source       TEXT,\
                customer_id       TEXT,\
                encrypted_display_name BYTEA,\
                UNIQUE (tenant_id, agent_id, canonical_user_id)\
            )",
        )
        .execute(&pool)
        .await
        .expect("create agent_users table");
        // Partial unique index on user-bound active rows — same shape as
        // migrations 085 + 190: `sdk-direct` sessions are EXCLUDED so each
        // conversation is its own session (per-conversation), matching prod.
        sqlx::query(
            "CREATE UNIQUE INDEX u_sessions_active_per_user \
             ON sessions (agent_id, tenant_id, user_id) \
             WHERE status='active' AND user_id IS NOT NULL \
               AND (directive IS NULL OR directive <> 'sdk-direct')",
        )
        .execute(&pool)
        .await
        .expect("create partial index");
        pool
    }

    #[tokio::test]
    async fn upsert_sdk_session_inserts_then_updates() {
        let pool = upsert_test_pool().await;
        let agent = "agent-1";
        let tenant = "tenant-1";
        let sid = "sess-aaa";

        // First call — INSERT path.
        upsert_sdk_session_inner(
            &pool, agent, tenant, sid, None, None, None, None, None, None, None,
        )
        .await
        .expect("insert");
        let (count, directive, jti): (i64, String, String) = sqlx::query_as(
            "SELECT request_count, COALESCE(directive,''), jwt_jti FROM sessions \
             WHERE session_id = $1",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .expect("select after insert");
        assert_eq!(count, 1);
        assert_eq!(directive, "sdk-direct");
        assert_eq!(jti, format!("sdk:{sid}"));

        // Second call — UPDATE path; counter should increment.
        upsert_sdk_session_inner(
            &pool, agent, tenant, sid, None, None, None, None, None, None, None,
        )
        .await
        .expect("update");
        let count2: i64 =
            sqlx::query_scalar("SELECT request_count FROM sessions WHERE session_id = $1")
                .bind(sid)
                .fetch_one(&pool)
                .await
                .expect("select after update");
        assert_eq!(count2, 2);
    }

    #[tokio::test]
    async fn upsert_sdk_session_with_user_id_populates_column() {
        let pool = upsert_test_pool().await;
        upsert_sdk_session_inner(
            &pool,
            "agent-2",
            "tenant-1",
            "sess-u1",
            Some("user-42"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("insert with user");
        let user_id: String = sqlx::query_scalar(
            "SELECT COALESCE(user_id,'') FROM sessions WHERE session_id = 'sess-u1'",
        )
        .fetch_one(&pool)
        .await
        .expect("select");
        assert_eq!(user_id, "user-42");
    }

    #[tokio::test]
    async fn upsert_sdk_session_is_per_conversation_not_per_user() {
        // Migration 190: sdk-direct sessions are per-conversation. Two distinct
        // session ids (two chat topics) for the SAME user must yield TWO active
        // session rows, not collapse into one (the pre-190 per-user rotation).
        let pool = upsert_test_pool().await;
        let agent = "agent-convo";
        let tenant = "tenant-1";
        let user = "user-multi";

        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            "tpc_one",
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("first conversation");
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            "tpc_two",
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("second conversation");

        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions \
             WHERE agent_id = $1 AND tenant_id = $2 AND user_id = $3 AND status = 'active'",
        )
        .bind(agent)
        .bind(tenant)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("count active sessions");
        assert_eq!(active, 2, "each conversation must be its own session");

        // Re-touch one conversation: bumps that row (session_id PK dedup),
        // never a third row.
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            "tpc_one",
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("re-touch first conversation");
        let active_after: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions \
             WHERE agent_id = $1 AND tenant_id = $2 AND user_id = $3 AND status = 'active'",
        )
        .bind(agent)
        .bind(tenant)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("count active sessions after re-touch");
        assert_eq!(active_after, 2, "re-touch must not add a session");
        let reqs_one: i64 =
            sqlx::query_scalar("SELECT request_count FROM sessions WHERE session_id = 'tpc_one'")
                .fetch_one(&pool)
                .await
                .expect("request_count for tpc_one");
        assert_eq!(reqs_one, 2, "re-touch bumps the existing conversation row");
    }

    #[tokio::test]
    async fn upsert_agent_user_creates_canonical_row_and_links_session() {
        // R57 — a user-bound SDK session must materialise the canonical
        // `agent_users` row (deterministic uuid5 PK matching the backfill)
        // and link `sessions.agent_user_id`.
        let pool = upsert_test_pool().await;
        let tenant = "tenant-1";
        let agent = "agent-canon";
        let user = "alice@globex-inc";
        let sid = "sess-canon";

        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            sid,
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("insert with user");

        // Deterministic PK — byte-identical to backfill_agent_users.rs.
        let expected = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{tenant}:{agent}:{user}").as_bytes(),
        );

        // Read UUID + Bool columns as TEXT — the `Any` driver can't decode pg
        // UUID or Bool (same constraint the freshness gate hit, see Q4).
        let (au_id, canonical, trust, is_anon): (String, String, String, String) = sqlx::query_as(
            "SELECT CAST(agent_user_id AS TEXT), canonical_user_id, \
                        COALESCE(user_trust,''), CAST(is_anonymous AS TEXT) \
                 FROM agent_users WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("select agent_users row");
        assert_eq!(au_id, expected.to_string());
        assert_eq!(canonical, user);
        assert_eq!(trust, "trusted");
        assert_eq!(is_anon.to_ascii_lowercase(), "false");

        // Session linked to the canonical user.
        let linked: Option<String> = sqlx::query_scalar(
            "SELECT CAST(agent_user_id AS TEXT) FROM sessions WHERE session_id = $1",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .expect("select session link");
        assert_eq!(linked, Some(expected.to_string()));

        // Idempotent: a second user-bound session for the same user does not
        // duplicate the registry row (ON CONFLICT DO NOTHING).
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            "sess-canon-2",
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("second insert");
        let row_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agent_users WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(row_count, 1);
    }

    #[tokio::test]
    async fn upsert_agent_user_stamps_tier_and_never_clobbers() {
        // P1 — the canonical row carries the agent-forwarded tier; a subsequent
        // upsert with no tier keeps the existing tier (COALESCE never clobbers).
        let pool = upsert_test_pool().await;
        let tenant = "tenant-tier";
        let agent = "agent-tier";
        let user = "bob@globex-inc";
        let now = chrono::Utc::now().to_rfc3339();

        // First write stamps the agent-forwarded tier (empty session_id → row-only).
        upsert_agent_user_inner(
            &pool,
            tenant,
            agent,
            "",
            user,
            &now,
            Some("pro"),
            Some("agent"),
            None,
            None,
        )
        .await
        .expect("first upsert with tier");

        let (tier, source): (String, String) = sqlx::query_as(
            "SELECT COALESCE(tier,''), COALESCE(tier_source,'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select tier after first upsert");
        assert_eq!(tier, "pro");
        assert_eq!(source, "agent");

        // A later upsert with no tier must NOT erase the recorded tier.
        upsert_agent_user_inner(&pool, tenant, agent, "", user, &now, None, None, None, None)
            .await
            .expect("second upsert no tier");
        let (tier, source): (String, String) = sqlx::query_as(
            "SELECT COALESCE(tier,''), COALESCE(tier_source,'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select tier after second upsert");
        assert_eq!(tier, "pro", "existing tier must survive a no-tier upsert");
        assert_eq!(source, "agent");
    }

    #[tokio::test]
    async fn upsert_agent_user_stamps_customer_id_and_never_clobbers() {
        // B2 — the canonical row carries the resolved customer_id; a subsequent
        // upsert with no customer keeps the existing value (fill-once COALESCE
        // never regresses a known customer back to NULL).
        let pool = upsert_test_pool().await;
        let tenant = "tenant-cust";
        let agent = "agent-cust";
        let user = "erin@globex-inc";
        let now = chrono::Utc::now().to_rfc3339();

        // First write stamps the resolved customer (empty session_id → row-only).
        upsert_agent_user_inner(
            &pool,
            tenant,
            agent,
            "",
            user,
            &now,
            None,
            None,
            Some("acme"),
            None,
        )
        .await
        .expect("first upsert with customer_id");

        let customer: String = sqlx::query_scalar(
            "SELECT COALESCE(customer_id,'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select customer_id after first upsert");
        assert_eq!(customer, "acme");

        // A later upsert with no customer must NOT erase the recorded customer.
        upsert_agent_user_inner(&pool, tenant, agent, "", user, &now, None, None, None, None)
            .await
            .expect("second upsert no customer");
        let customer2: String = sqlx::query_scalar(
            "SELECT COALESCE(customer_id,'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select customer_id after second upsert");
        assert_eq!(
            customer2, "acme",
            "existing customer_id must survive a no-customer upsert"
        );
    }

    // US-3b (R1b) — build a central-reversible cipher from a fixed local KMS
    // key so tests can encrypt/decrypt the display name deterministically.
    async fn test_display_cipher() -> agentum_revisions::encryption::PiiCipher {
        let hex = hex::encode([0x5Au8; 32]);
        let kms = agentum_identity::kms::LocalKmsProvider::new(hex);
        agentum_revisions::encryption::PiiCipher::from_kms(&kms)
            .await
            .expect("local kms resolves")
    }

    #[tokio::test]
    async fn upsert_agent_user_encrypts_display_name_and_decrypts_round_trip() {
        // US-3b (a)+(c): an ingest carrying an encrypted display name sets
        // `encrypted_display_name` (non-NULL); decrypting it under the same
        // central cipher yields the original plaintext.
        let pool = upsert_test_pool().await;
        let cipher = test_display_cipher().await;
        let tenant = "tenant-dn";
        let agent = "agent-dn";
        let user = "u-opaque-123";
        let now = chrono::Utc::now().to_rfc3339();

        let enc = agentum_revisions::encryption::encrypt_pii(&cipher, "Alice Example")
            .expect("encrypt display name");
        upsert_agent_user_inner(
            &pool,
            tenant,
            agent,
            "",
            user,
            &now,
            None,
            None,
            None,
            Some(&enc),
        )
        .await
        .expect("upsert with encrypted display name");

        // Read as hex TEXT (matches the production `ENCODE` read; `sqlx::Any`
        // cannot decode a nullable BYTEA directly).
        let stored_hex: String = sqlx::query_scalar(
            "SELECT COALESCE(ENCODE(encrypted_display_name, 'hex'),'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select encrypted_display_name");
        assert!(!stored_hex.is_empty(), "ciphertext must be set (non-empty)");
        let stored = hex::decode(&stored_hex).expect("hex decode");
        let decrypted = agentum_revisions::encryption::decrypt_pii(&cipher, &stored)
            .expect("decrypt round-trips");
        assert_eq!(decrypted, "Alice Example");
    }

    #[tokio::test]
    async fn upsert_agent_user_display_name_is_fill_once() {
        // US-3b (b): a second ingest with a DIFFERENT encrypted name must NOT
        // overwrite the first (COALESCE fill-once).
        let pool = upsert_test_pool().await;
        let cipher = test_display_cipher().await;
        let tenant = "tenant-dn2";
        let agent = "agent-dn2";
        let user = "u-opaque-456";
        let now = chrono::Utc::now().to_rfc3339();

        let enc_first = agentum_revisions::encryption::encrypt_pii(&cipher, "First Name")
            .expect("encrypt first");
        upsert_agent_user_inner(
            &pool,
            tenant,
            agent,
            "",
            user,
            &now,
            None,
            None,
            None,
            Some(&enc_first),
        )
        .await
        .expect("first upsert");

        let enc_second = agentum_revisions::encryption::encrypt_pii(&cipher, "Second Name")
            .expect("encrypt second");
        upsert_agent_user_inner(
            &pool,
            tenant,
            agent,
            "",
            user,
            &now,
            None,
            None,
            None,
            Some(&enc_second),
        )
        .await
        .expect("second upsert");

        let stored_hex: String = sqlx::query_scalar(
            "SELECT COALESCE(ENCODE(encrypted_display_name, 'hex'),'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select encrypted_display_name");
        assert!(!stored_hex.is_empty(), "still set");
        let stored = hex::decode(&stored_hex).expect("hex decode");
        let decrypted =
            agentum_revisions::encryption::decrypt_pii(&cipher, &stored).expect("decrypt");
        assert_eq!(
            decrypted, "First Name",
            "fill-once: the first name must survive a later different-name ingest"
        );
    }

    #[tokio::test]
    async fn upsert_agent_user_no_display_name_leaves_column_null() {
        // US-3b (e): no display value (None) → `encrypted_display_name` stays
        // NULL (exact backward-compat with agents that declare no display dim).
        let pool = upsert_test_pool().await;
        let tenant = "tenant-dn3";
        let agent = "agent-dn3";
        let user = "u-opaque-789";
        let now = chrono::Utc::now().to_rfc3339();

        upsert_agent_user_inner(&pool, tenant, agent, "", user, &now, None, None, None, None)
            .await
            .expect("upsert without display name");

        let stored_hex: String = sqlx::query_scalar(
            "SELECT COALESCE(ENCODE(encrypted_display_name, 'hex'),'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select encrypted_display_name");
        assert!(
            stored_hex.is_empty(),
            "no display value ⇒ encrypted_display_name must stay NULL"
        );
    }

    #[tokio::test]
    async fn display_name_is_gdpr_erasable() {
        // US-3b (f): nulling `encrypted_display_name` erases the human-readable
        // name while the row (and its aggregates) survive.
        let pool = upsert_test_pool().await;
        let cipher = test_display_cipher().await;
        let tenant = "tenant-dn4";
        let agent = "agent-dn4";
        let user = "u-opaque-erase";
        let now = chrono::Utc::now().to_rfc3339();

        let enc = agentum_revisions::encryption::encrypt_pii(&cipher, "Erase Me").expect("encrypt");
        upsert_agent_user_inner(
            &pool,
            tenant,
            agent,
            "",
            user,
            &now,
            None,
            None,
            None,
            Some(&enc),
        )
        .await
        .expect("upsert with name");

        // Article-17 style erasure: deliberate UPDATE to NULL.
        sqlx::query(
            "UPDATE agent_users SET encrypted_display_name = NULL \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .execute(&pool)
        .await
        .expect("erase display name");

        let (stored_hex, row_present): (String, i64) = sqlx::query_as(
            "SELECT COALESCE(ENCODE(encrypted_display_name, 'hex'),''), 1 FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("row still exists after erasure");
        assert_eq!(row_present, 1, "the agent_users row survives erasure");
        assert!(stored_hex.is_empty(), "the display name is erased (NULL)");
    }

    #[test]
    fn derive_session_user_tier_resolves_forwarded_anon_and_unknown() {
        // BUG-A — forwarded `dimensions["user_tier"]` wins (tier_source=agent).
        // B1 — "enterprise" is in the canonical vocab, so it passes through.
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("user_tier".to_string(), "enterprise".to_string());
        let (tier, src) = derive_session_user_tier(Some("alice"), Some(&dims), None);
        assert_eq!(tier.as_deref(), Some("enterprise"));
        assert_eq!(src.as_deref(), Some("agent"));

        // Anonymous (no user_id) → inferred no-login.
        let (tier, src) = derive_session_user_tier(None, None, None);
        assert_eq!(tier.as_deref(), Some("no-login"));
        assert_eq!(src.as_deref(), Some("inferred"));

        // Known user, no forwarded tier → unknown (None,None) so the
        // ON-CONFLICT COALESCE leaves a later-known tier free to fill.
        let (tier, src) = derive_session_user_tier(Some("alice"), None, None);
        assert_eq!(tier, None);
        assert_eq!(src, None);

        // Empty forwarded tier string is ignored (falls through to known-user).
        let mut empty = std::collections::BTreeMap::new();
        empty.insert("user_tier".to_string(), String::new());
        let (tier, src) = derive_session_user_tier(Some("alice"), Some(&empty), None);
        assert_eq!(tier, None);
        assert_eq!(src, None);
    }

    #[test]
    fn derive_session_user_tier_normalizes_out_of_vocab_forwarded() {
        // B1 — a client self-attesting a junk tier must be normalized to the
        // least-privilege default, NOT trusted as `agent` (the G7 fix).
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("user_tier".to_string(), "platinum".to_string());
        let (tier, src) = derive_session_user_tier(Some("mallory"), Some(&dims), None);
        assert_eq!(
            tier.as_deref(),
            Some(agentum_identity_schema::DEFAULT_USER_TIER)
        );
        assert_eq!(src.as_deref(), Some("normalized"));

        // A declared per-agent vocab admits its own values...
        let vocab = vec!["gold".to_string(), "silver".to_string()];
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("user_tier".to_string(), "gold".to_string());
        let (tier, src) = derive_session_user_tier(Some("bob"), Some(&dims), Some(&vocab));
        assert_eq!(tier.as_deref(), Some("gold"));
        assert_eq!(src.as_deref(), Some("agent"));

        // ...and normalizes a value that is canonical but NOT in the tenant vocab.
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("user_tier".to_string(), "free".to_string());
        let (tier, src) = derive_session_user_tier(Some("bob"), Some(&dims), Some(&vocab));
        assert_eq!(
            tier.as_deref(),
            Some(agentum_identity_schema::DEFAULT_USER_TIER)
        );
        assert_eq!(src.as_deref(), Some("normalized"));
    }

    #[test]
    fn extract_customer_id_reads_primary_key_dimension() {
        // B2 — the customer id is `dimensions[<identity_model.primary_key>]`.
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("account_id".to_string(), "acme".to_string());
        assert_eq!(
            extract_customer_id(Some(&dims), Some("account_id")).as_deref(),
            Some("acme")
        );
        // primary_key absent from the dimensions → None (left for a later fill).
        assert_eq!(extract_customer_id(Some(&dims), Some("merchant_id")), None);
        // empty primary_key (customer model unconfigured) → None.
        assert_eq!(extract_customer_id(Some(&dims), Some("")), None);
        // no primary_key resolved → None.
        assert_eq!(extract_customer_id(Some(&dims), None), None);
        // empty dimension value → None (COALESCE leaves any known customer free).
        let mut empty = std::collections::BTreeMap::new();
        empty.insert("account_id".to_string(), String::new());
        assert_eq!(extract_customer_id(Some(&empty), Some("account_id")), None);
        // no dimensions at all → None.
        assert_eq!(extract_customer_id(None, Some("account_id")), None);
    }

    #[test]
    fn validate_user_tier_vocab_matrix() {
        // in-vocab (canonical) → pass-through, source `agent`.
        let (tier, src) = validate_user_tier(Some("free"), None);
        assert_eq!(tier.as_deref(), Some("free"));
        assert_eq!(src, "agent");

        // out-of-vocab (canonical) → normalized to default.
        let (tier, src) = validate_user_tier(Some("platinum"), None);
        assert_eq!(
            tier.as_deref(),
            Some(agentum_identity_schema::DEFAULT_USER_TIER)
        );
        assert_eq!(src, "normalized");

        // absent → None (tier left for later fill).
        let (tier, _src) = validate_user_tier(None, None);
        assert_eq!(tier, None);
        let (tier, _src) = validate_user_tier(Some(""), None);
        assert_eq!(tier, None);

        // declared vocab admits its own value.
        let vocab = vec!["gold".to_string(), "silver".to_string()];
        let (tier, src) = validate_user_tier(Some("gold"), Some(&vocab));
        assert_eq!(tier.as_deref(), Some("gold"));
        assert_eq!(src, "agent");

        // declared vocab normalizes a canonical-but-undeclared value.
        let (tier, src) = validate_user_tier(Some("free"), Some(&vocab));
        assert_eq!(
            tier.as_deref(),
            Some(agentum_identity_schema::DEFAULT_USER_TIER)
        );
        assert_eq!(src, "normalized");
    }

    #[tokio::test]
    async fn upsert_sdk_session_threads_tier_on_session_path() {
        // BUG-A — a user FIRST seen on the session path must get its tier
        // stamped (was dropped: the call passed None,None so the row was
        // created tier=NULL and the audit-ingest fill often never updated it).
        let pool = upsert_test_pool().await;
        let tenant = "tenant-1";
        let agent = "agent-stier";
        let user = "carol@globex-inc";
        let sid = "sess-stier";

        // Fresh INSERT path with a forwarded agent tier.
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            sid,
            Some(user),
            None,
            None,
            Some("scale"),
            Some("agent"),
            None,
            None,
        )
        .await
        .expect("insert with tier on session path");

        let (tier, source): (String, String) = sqlx::query_as(
            "SELECT COALESCE(tier,''), COALESCE(tier_source,'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select tier after session-path insert");
        assert_eq!(tier, "scale", "session-path user must carry its tier");
        assert_eq!(source, "agent");

        // A later session refresh with no tier keeps the recorded tier
        // (COALESCE never clobbers) — proves the fast-path UPDATE branch.
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            sid,
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("refresh with no tier");
        let tier: String = sqlx::query_scalar(
            "SELECT COALESCE(tier,'') FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select tier after refresh");
        assert_eq!(tier, "scale", "no-tier refresh must not erase the tier");
    }

    #[tokio::test]
    async fn upsert_agent_user_bumps_last_seen_on_conflict() {
        // BUG-C — `last_seen_at` must advance on every governed turn so an
        // actively-governed user stays inside the R32 materialiser window.
        // Previously `last_seen_at` was only ever set at row creation.
        let pool = upsert_test_pool().await;
        let tenant = "tenant-1";
        let agent = "agent-ls";
        let user = "dave@globex-inc";
        let old = "2000-01-01T00:00:00+00:00";
        let new = "2030-01-01T00:00:00+00:00";

        upsert_agent_user_inner(&pool, tenant, agent, "", user, old, None, None, None, None)
            .await
            .expect("first upsert");
        upsert_agent_user_inner(&pool, tenant, agent, "", user, new, None, None, None, None)
            .await
            .expect("second upsert bumps last_seen_at");

        let seen: String = sqlx::query_scalar(
            "SELECT CAST(last_seen_at AS TEXT) FROM agent_users \
             WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3",
        )
        .bind(tenant)
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("select last_seen_at");
        assert!(
            seen.starts_with("2030-01-01"),
            "last_seen_at must advance on conflict, got {seen}"
        );
    }

    #[tokio::test]
    async fn touch_interception_health_stamps_last_active() {
        // BUG-B — a governed turn must stamp `agents.last_active` (not just
        // `last_seen_at`). Reuses the session test pool's isolated schema.
        let pool = upsert_test_pool().await;
        sqlx::query(
            "CREATE TABLE agents (\
                agent_id            TEXT PRIMARY KEY,\
                last_seen_at        TEXT,\
                last_active         TEXT,\
                traffic_mode        TEXT NOT NULL DEFAULT 'unknown',\
                request_count_24h   INTEGER NOT NULL DEFAULT 0,\
                request_count_total INTEGER NOT NULL DEFAULT 0\
            )",
        )
        .execute(&pool)
        .await
        .expect("create agents table");
        sqlx::query("INSERT INTO agents (agent_id) VALUES ('agent-la')")
            .execute(&pool)
            .await
            .expect("seed agent row (last_active NULL)");

        touch_interception_health_inner(&pool, "agent-la", 1)
            .await
            .expect("touch interception health");

        let (last_active, last_seen, total): (String, String, i64) = sqlx::query_as(
            "SELECT COALESCE(last_active,''), COALESCE(last_seen_at,''), \
                    request_count_total \
             FROM agents WHERE agent_id = 'agent-la'",
        )
        .fetch_one(&pool)
        .await
        .expect("select agent health");
        assert!(!last_active.is_empty(), "last_active must be stamped");
        assert_eq!(
            last_active, last_seen,
            "last_active and last_seen_at share the governed-turn timestamp"
        );
        assert_eq!(total, 1, "request counter bumped");
    }

    #[tokio::test]
    async fn upsert_agent_user_skips_anonymous_session() {
        // No user_id → no canonical user row written (anonymous SDK session).
        let pool = upsert_test_pool().await;
        upsert_sdk_session_inner(
            &pool,
            "agent-anon",
            "tenant-1",
            "sess-anon",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("insert anonymous");
        let row_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agent_users WHERE agent_id = 'agent-anon'")
                .fetch_one(&pool)
                .await
                .expect("count");
        assert_eq!(row_count, 0);
    }

    #[tokio::test]
    async fn upsert_sdk_session_distinct_conversations_coexist() {
        // Migration 190 (spec change): two distinct session_ids sharing
        // (agent_id, tenant_id, user_id) are sdk-direct, so each is its OWN
        // active session (per-conversation). The second INSERT no longer trips
        // the per-user index (sdk-direct is excluded), so there is NO rotation.
        // Pre-190 this collapsed to a single active row pointing at the latest
        // session_id ("exactly one active row per user"); that behaviour is
        // intentionally gone for chat agents.
        let pool = upsert_test_pool().await;
        let agent = "agent-3";
        let tenant = "tenant-1";
        let user = "user-shared";
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            "sess-A",
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("first");
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            "sess-B",
            Some(user),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("second");
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions WHERE agent_id = $1 AND tenant_id = $2 \
             AND user_id = $3 AND status='active'",
        )
        .bind(agent)
        .bind(tenant)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(
            count, 2,
            "each conversation is its own active session (no per-user rotation)"
        );
        // Both session ids are retained as distinct active rows.
        let both: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions WHERE agent_id = $1 AND user_id = $2 \
             AND status='active' AND session_id IN ('sess-A','sess-B')",
        )
        .bind(agent)
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("both sids");
        assert_eq!(both, 2, "sess-A and sess-B both remain active");
    }

    /// SDK-direct heartbeat upsert path threads `workspace_id` /
    /// `project_id` into the resulting row when the resolver has scope.
    /// Guards the third Postgres `INSERT INTO sessions` site against
    /// silently writing NULL scope (which would make every SDK-onboarded
    /// session invisible to project-scoped operators forever).
    #[tokio::test]
    async fn upsert_sdk_session_populates_workspace_and_project_scope() {
        let pool = upsert_test_pool().await;
        let agent = "agent-ws15";
        let tenant = "tenant-1";
        let sid = "sess-ws15-a";
        let ws_id = "11111111-1111-1111-1111-111111111111";
        let prj_id = "22222222-2222-2222-2222-222222222222";

        // First call writes the row (slow path) — scope columns populate
        // from the resolver-derived values.
        upsert_sdk_session_inner(
            &pool,
            agent,
            tenant,
            sid,
            None,
            Some(ws_id),
            Some(prj_id),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("insert with scope");
        let (got_ws, got_prj): (String, String) = sqlx::query_as(
            "SELECT COALESCE(workspace_id,''), COALESCE(project_id,'') FROM sessions \
             WHERE session_id = $1",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .expect("read back");
        assert_eq!(got_ws, ws_id);
        assert_eq!(got_prj, prj_id);

        // A second call without scope (e.g., resolver miss on refresh)
        // must NOT clear the previously-populated columns. COALESCE in
        // the UPDATE keeps existing values.
        upsert_sdk_session_inner(
            &pool, agent, tenant, sid, None, None, None, None, None, None, None,
        )
        .await
        .expect("update without scope");
        let (got_ws2, got_prj2): (String, String) = sqlx::query_as(
            "SELECT COALESCE(workspace_id,''), COALESCE(project_id,'') FROM sessions \
             WHERE session_id = $1",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .expect("read back 2");
        assert_eq!(got_ws2, ws_id, "scope must survive a no-scope refresh");
        assert_eq!(got_prj2, prj_id, "scope must survive a no-scope refresh");
    }

    /// NULL fallback path. When the resolver returns `None` (agent not
    /// attached to a project), the UPSERT writes SQL NULL for both scope
    /// columns. Guards the NULLIF sentinel handling in the slow path.
    #[tokio::test]
    async fn upsert_sdk_session_null_scope_writes_null_columns() {
        let pool = upsert_test_pool().await;
        let sid = "sess-ws15-null";
        upsert_sdk_session_inner(
            &pool,
            "agent-null",
            "tenant-1",
            sid,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("insert no scope");
        // Both columns should be SQL NULL → COALESCE collapses to ''.
        let (ws, prj): (String, String) = sqlx::query_as(
            "SELECT COALESCE(workspace_id,''), COALESCE(project_id,'') FROM sessions \
             WHERE session_id = $1",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .expect("read back");
        assert!(ws.is_empty(), "no-scope insert leaves workspace_id NULL");
        assert!(prj.is_empty(), "no-scope insert leaves project_id NULL");
    }

    #[test]
    fn idempotency_cache_returns_cached_response() {
        let key = ("agent-x".to_string(), "req-1".to_string());
        let resp = ObservePromptResponse {
            ok: true,
            request_id: "req-1".to_string(),
        };
        observe_prompt_idempotency_cache().insert(key.clone(), resp.clone());
        let cached = observe_prompt_idempotency_cache().get(&key);
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().request_id, "req-1");
    }

    // ── CL-1: /sdk/register bootstrap session JWT ─────────────────────
    //
    // The full Axum route is not exercised here — the slow path requires
    // a real workspace + project + RBAC grant (see the four `#[ignore]`d
    // tier-quota tests in `lib.rs`, blocked on R42-PROJECT-BIND). What
    // CL-1 actually changes is narrow: every successful register response
    // now carries a freshly-minted session JWT produced via the same
    // `issue_session_jwt` call the legacy operator path uses at
    // `routes/agents.rs:540-546`. The tests below pin that contract by
    // driving `AgentPassport` directly with a synthetic Agent.

    fn synthetic_agent_for_jwt() -> agentum_core::models::agent::Agent {
        use agentum_core::models::agent::{Agent, AgentStatus, TrustLevel};
        Agent {
            agent_id: uuid::Uuid::new_v4(),
            tenant_id: "cl1-tenant".to_string(),
            name: "cl1-agent".to_string(),
            owner_email: "owner@example.com".to_string(),
            purpose: "cl1 test".to_string(),
            framework: "custom".to_string(),
            declared_tools: vec![],
            data_classes: vec![],
            trust_level: TrustLevel::Medium,
            status: AgentStatus::Active,
            version: 1,
            public_key_pem: String::new(),
            shared_user_model: false,
            auth_mode: Default::default(),
            capabilities: Default::default(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_active: None,
            workspace_archived_at: None,
            governance_posture: None,
        }
    }

    /// The minted JWT must round-trip via `verify_jwt` to the same
    /// `agent_id` + `tenant_id` the caller registered with. This is the
    /// core SDK consumer contract: `ensure-agent.ts:137` reads the JWT
    /// out of the register response and uses it as the bootstrap bearer;
    /// if the embedded agent_id / tenant_id drift from the row's, every
    /// subsequent /sdk/* call would 401.
    #[test]
    fn cl1_register_session_jwt_round_trips_agent_and_tenant() {
        let passport = agentum_identity::AgentPassport::generate();
        let agent = synthetic_agent_for_jwt();
        let session_id = uuid::Uuid::new_v4().to_string();

        let (jwt, _jti, _claims) = passport
            .issue_session_jwt(&agent, &session_id, vec![], None)
            .expect("issue_session_jwt must succeed for a freshly-registered agent");
        assert!(
            !jwt.is_empty(),
            "register response session_jwt must not be empty"
        );

        let claims = passport
            .verify_jwt(&jwt)
            .expect("the freshly-minted JWT must verify against its own passport");
        assert_eq!(
            claims.agent_id,
            agent.agent_id.to_string(),
            "JWT agent_id must match the registered agent's id"
        );
        assert_eq!(
            claims.tenant_id, agent.tenant_id,
            "JWT tenant_id must match the registered agent's tenant"
        );
        assert_eq!(
            claims.session_id, session_id,
            "JWT session_id must match the per-call UUID"
        );
    }

    /// Idempotent re-register must yield a **fresh** session per call
    /// (matches the legacy operator path behaviour; the spec § Risk
    /// section calls this out explicitly). If we ever reuse a session_id
    /// across register calls, the SDK's bearer would alias a long-lived
    /// session and revocation semantics would silently change.
    #[test]
    fn cl1_register_session_jwt_is_fresh_per_call() {
        let passport = agentum_identity::AgentPassport::generate();
        let agent = synthetic_agent_for_jwt();

        let sid_a = uuid::Uuid::new_v4().to_string();
        let sid_b = uuid::Uuid::new_v4().to_string();
        assert_ne!(sid_a, sid_b, "test sanity: UUIDs collide?");

        let (jwt_a, jti_a, _) = passport
            .issue_session_jwt(&agent, &sid_a, vec![], None)
            .expect("first mint");
        let (jwt_b, jti_b, _) = passport
            .issue_session_jwt(&agent, &sid_b, vec![], None)
            .expect("second mint");

        assert_ne!(
            jwt_a, jwt_b,
            "re-register must mint a different JWT (different session_id + jti)"
        );
        assert_ne!(jti_a, jti_b, "JTIs must be distinct per register call");

        let claims_a = passport.verify_jwt(&jwt_a).expect("verify A");
        let claims_b = passport.verify_jwt(&jwt_b).expect("verify B");
        assert_eq!(claims_a.session_id, sid_a);
        assert_eq!(claims_b.session_id, sid_b);
        assert_ne!(claims_a.session_id, claims_b.session_id);
    }
}

// ── SDK role-allowlist regression tests ────────────────────────────────
//
// Each of the four SDK handlers (`sdk_register`, `sdk_evaluate_tool_call`,
// `sdk_end_session`, `sdk_observe_prompt`) gates entry through the shared
// `sdk_role_allowed` helper. Those four allowlists historically admitted
// Admin/Operator/SuperAdmin but silently excluded Owner, even though every
// other route gated through `require_role!` already accepts Owner via the
// derived `Ord` ranking (`Viewer < Operator < Admin < Owner < SuperAdmin`).
//
// These tests pin the role allowlist used by all four handlers. Because
// `sdk_role_allowed` is the single source of truth at every call site,
// any drift (e.g. an allowlist that accidentally drops Owner or admits
// Viewer) trips here even without a full Postgres/ClickHouse fixture for
// a handler-level call.
#[cfg(test)]
mod role_allowlist_tests {
    use super::*;

    #[test]
    fn sdk_register_allows_owner_role() {
        // Owner must pass the role gate at the entry of `sdk_register`.
        // Earlier the inline allowlist explicitly listed
        // Admin/Operator/SuperAdmin and silently excluded Owner, so tenant
        // owners hit 403 on their own /sdk/register.
        assert!(sdk_role_allowed(&OperatorRole::Owner));
        // Sanity: pre-existing roles still pass.
        assert!(sdk_role_allowed(&OperatorRole::Admin));
        assert!(sdk_role_allowed(&OperatorRole::Operator));
        assert!(sdk_role_allowed(&OperatorRole::SuperAdmin));
    }

    #[test]
    fn sdk_evaluate_tool_call_allows_owner_role() {
        // Owner must pass the role gate at the entry of
        // `sdk_evaluate_tool_call`. Same allowlist drift as sdk_register.
        assert!(sdk_role_allowed(&OperatorRole::Owner));
        assert!(sdk_role_allowed(&OperatorRole::Admin));
        assert!(sdk_role_allowed(&OperatorRole::Operator));
        assert!(sdk_role_allowed(&OperatorRole::SuperAdmin));
    }

    #[test]
    fn sdk_end_session_allows_owner_role() {
        // Owner must pass the role gate at the entry of `sdk_end_session`.
        assert!(sdk_role_allowed(&OperatorRole::Owner));
        assert!(sdk_role_allowed(&OperatorRole::Admin));
        assert!(sdk_role_allowed(&OperatorRole::Operator));
        assert!(sdk_role_allowed(&OperatorRole::SuperAdmin));
    }

    #[test]
    fn sdk_observe_prompt_allows_owner_role() {
        // Owner must pass the role gate at the entry of
        // `sdk_observe_prompt`.
        assert!(sdk_role_allowed(&OperatorRole::Owner));
        assert!(sdk_role_allowed(&OperatorRole::Admin));
        assert!(sdk_role_allowed(&OperatorRole::Operator));
        assert!(sdk_role_allowed(&OperatorRole::SuperAdmin));
    }

    #[test]
    fn sdk_register_still_denies_viewer_role() {
        // Regression — Viewer is never in the SDK allowlist. Only Owner
        // was added; no other tier was loosened. If this assertion ever
        // flips, it means `sdk_role_allowed` accidentally accepted Viewer
        // at every SDK call site.
        assert!(!sdk_role_allowed(&OperatorRole::Viewer));
    }
}

// ── AGN-1b: MCP tool detection (shape OR bundle-known bare name) ────────
//
// The central `/sdk/evaluate-tool-call` handler must route MCP tools PAST the
// Gate-1 declared_tools fence to the MCP server-access grant-fence. Standing up
// the full `AppState` (Postgres + ClickHouse + registry) to drive the handler
// end-to-end is out of reach here, so the load-bearing detection is extracted
// into `tool_is_mcp_shape_or_known` and pinned directly. The grant-fence itself
// keys on the bare `tool_name` (`resolve_mcp_fence_inputs` +
// `apply_mcp_server_access_fence`) and is exercised by the live rig; these
// tests guard the bypass predicate the fix hinges on.
#[cfg(test)]
mod mcp_detection_tests {
    use super::*;
    use std::collections::HashMap;

    fn inventory() -> HashMap<String, String> {
        // Agent's declared MCP inventory: bare protocol tool name → server.
        let mut m = HashMap::new();
        m.insert("read_file".to_string(), "fs-server".to_string());
        m
    }

    #[test]
    fn detects_llm_plane_wire_form() {
        // `{ident}____{tool}____mcp` — recognized by shape, no inventory needed.
        assert!(tool_is_mcp_shape_or_known(
            "abc____read_file____mcp",
            &HashMap::new()
        ));
    }

    #[test]
    fn detects_sdk_wire_form() {
        // `{tool}_mcp_{server}` — recognized by shape, no inventory needed.
        assert!(tool_is_mcp_shape_or_known(
            "read_file_mcp_fs",
            &HashMap::new()
        ));
    }

    #[test]
    fn detects_dify_class_bare_known_name() {
        // Delimiter-less name the agent's MCP inventory knows → treated as MCP
        // so it bypasses Gate-1 and reaches the grant-fence (AGN-1b core case).
        assert!(tool_is_mcp_shape_or_known("read_file", &inventory()));
    }

    #[test]
    fn ignores_bare_unknown_name() {
        // Delimiter-less name NOT in the inventory (a genuine non-MCP tool, or a
        // built-in) → NOT MCP; it stays on the ordinary Gate-1 declared_tools
        // path. No per-framework string rule; detection is purely bundle-driven.
        assert!(!tool_is_mcp_shape_or_known("write_file", &inventory()));
        // And with an empty inventory, a bare name is never MCP.
        assert!(!tool_is_mcp_shape_or_known("read_file", &HashMap::new()));
    }

    // FIX-PE1 — wire-form → server ident recovery for the central plane
    // back-fill (parity with PDP/R22). Agnostic: delimiter + inventory only.
    #[test]
    fn ident_from_llm_plane_wire_form() {
        // `<ident>____<tool>____mcp` → the ident, no inventory needed.
        assert_eq!(
            mcp_server_ident_from_wire("x____read____mcp", &HashMap::new()),
            Some("x".to_string())
        );
    }

    #[test]
    fn ident_from_sdk_stdio_wire_form() {
        // `<tool>_mcp_<server>` → the server, no inventory needed.
        assert_eq!(
            mcp_server_ident_from_wire("read_mcp_y", &HashMap::new()),
            Some("y".to_string())
        );
    }

    #[test]
    fn ident_from_bare_name_via_inventory() {
        // Delimiter-less name known to the agent's inventory → its owning server.
        let mut m = HashMap::new();
        m.insert("read".to_string(), "z".to_string());
        assert_eq!(
            mcp_server_ident_from_wire("read", &m),
            Some("z".to_string())
        );
    }

    #[test]
    fn ident_from_bare_name_empty_inventory_is_none() {
        // Bare name with no inventory entry → not resolvable to a server.
        assert_eq!(mcp_server_ident_from_wire("read", &HashMap::new()), None);
    }

    #[test]
    fn ident_from_non_mcp_tool_is_none() {
        // Plain non-MCP tool → None (stays on the legacy tool:{name} path).
        assert_eq!(
            mcp_server_ident_from_wire("send_email", &HashMap::new()),
            None
        );
    }
}

// ── SDK-route scope-match gap regression tests ─────────────────────────
//
// The four SDK handlers in this file historically authenticated only via
// the role allowlist + tenant equality. None of them honoured
// `OperatorIdentity.agent_scope`, so a scoped api_key minted for agent X
// silently behaved as a tenant-wide key on the SDK plane — the very plane
// the scope was meant to constrain.
//
// The gap is closed by routing the three agent-scoped handlers
// (`/sdk/evaluate-tool-call`, `/sdk/observe-prompt`, `/sdk/end-session`)
// through `require_sdk_agent`, which calls `require_agent_scope_match`,
// and by gating `/sdk/register` per path: the fast (re-register) path
// scope-matches against the resolved agent id, the slow (create) path
// rejects scoped keys outright (SDK-REGISTER-SCOPED-SELF-REREGISTER).
//
// Standing up `AppState` for full handler invocation would require a
// Postgres + ClickHouse + registry fixture per test, so these are
// unit-level tests on the load-bearing primitives. They pin the
// auth-middleware contracts every SDK handler now consumes; any drift
// (e.g. a future refactor that drops the `require_agent_scope_match`
// call inside `require_sdk_agent`, or removes `reject_scoped_key` from
// the `sdk_register` create path) re-opens the gap and trips here.
#[cfg(test)]
mod scope_match_tests {
    use super::*;

    fn identity_with_scope(
        tenant: &str,
        role: OperatorRole,
        agent_scope: Option<&str>,
    ) -> OperatorIdentity {
        OperatorIdentity {
            email: "test@example.com".to_string(),
            role,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: tenant.to_string(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    // ── /sdk/evaluate-tool-call ────────────────────────────────────────
    //
    // The handler now calls `require_sdk_agent`, which calls
    // `require_agent_scope_match` *before* the tenant lookup. A scoped key
    // for agent X with body.agent_id = Y must therefore short-circuit
    // here, regardless of whether the agent exists or shares a tenant.

    #[test]
    fn sdk_evaluate_tool_call_rejects_cross_agent_scoped_key() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, Some("agent-X"));
        let result = require_agent_scope_match(&id, "agent-Y");
        assert!(
            result.is_err(),
            "scoped key for X must not authorise body.agent_id=Y on /sdk/evaluate-tool-call"
        );
    }

    #[test]
    fn sdk_evaluate_tool_call_accepts_matching_scoped_key() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, Some("agent-X"));
        let result = require_agent_scope_match(&id, "agent-X");
        assert!(
            result.is_ok(),
            "scoped key for X must authorise body.agent_id=X on /sdk/evaluate-tool-call"
        );
    }

    // ── /sdk/observe-prompt ────────────────────────────────────────────

    #[test]
    fn sdk_observe_prompt_rejects_cross_agent_scoped_key() {
        let id = identity_with_scope("tenant-1", OperatorRole::Admin, Some("agent-X"));
        let result = require_agent_scope_match(&id, "agent-Y");
        assert!(
            result.is_err(),
            "scoped key for X must not authorise body.agent_id=Y on /sdk/observe-prompt"
        );
    }

    #[test]
    fn sdk_observe_prompt_accepts_matching_scoped_key() {
        let id = identity_with_scope("tenant-1", OperatorRole::Admin, Some("agent-X"));
        let result = require_agent_scope_match(&id, "agent-X");
        assert!(
            result.is_ok(),
            "scoped key for X must authorise body.agent_id=X on /sdk/observe-prompt"
        );
    }

    // ── /sdk/end-session ───────────────────────────────────────────────
    //
    // Earlier, `sdk_end_session` had no agent-scope check at all (and no
    // `verify_agent_in_tenant` either). Now the handler resolves the
    // session's agent_id from the `sessions` table, then routes through
    // `require_sdk_agent` — the same scope-match contract pins.

    #[test]
    fn sdk_end_session_rejects_cross_agent_scoped_key() {
        let id = identity_with_scope("tenant-1", OperatorRole::Owner, Some("agent-X"));
        // The handler resolves session_id → session.agent_id, then calls
        // require_agent_scope_match with that resolved agent_id. If the
        // session belongs to agent Y, the scoped-X key must be refused.
        let result = require_agent_scope_match(&id, "agent-Y");
        assert!(
            result.is_err(),
            "scoped key for X must not end a session belonging to agent Y"
        );
    }

    #[test]
    fn sdk_end_session_accepts_matching_scoped_key() {
        let id = identity_with_scope("tenant-1", OperatorRole::Owner, Some("agent-X"));
        let result = require_agent_scope_match(&id, "agent-X");
        assert!(
            result.is_ok(),
            "scoped key for X must end a session belonging to agent X"
        );
    }

    // ─── declared_tools fence on central SDK plane ─────────────────────────
    //
    // Full handler-level tests need a Cedar engine + Postgres registry. The
    // assertions below pin the inputs and outputs the handler's fence relies
    // on so a refactor that drops the fence or rewires the wire shape trips
    // a regression. The synthetic-decision construction inside
    // `sdk_evaluate_tool_call` mirrors what these tests build.

    #[test]
    fn sdk_evaluate_tool_call_helper_denies_unknown_tool() {
        // `Agent.declared_tools` is `Vec<String>`. Helper must accept the
        // borrow and return the right mismatch.
        let declared = vec!["read_file".to_string(), "list_dir".to_string()];
        let err = agentum_authz::check_declared_tools(&declared, "write_file")
            .expect_err("write_file is not declared");
        assert_eq!(err.tool_name, "write_file");

        // The synthetic AuthzDecision the handler builds must surface the
        // canonical wire deny code.
        let synthetic = agentum_authz::AuthzDecision {
            outcome: agentum_authz::Outcome::Deny,
            rule_id: None,
            reason: Some(format!(
                "tool '{}' is not in agent's declared_tools",
                err.tool_name
            )),
            deny_code: Some(agentum_authz::DenyCode::DeclaredToolsMismatch),
            advice: Vec::new(),
            policy_hash: agentum_authz::POLICY_HASH_NONE,
            decision_source: agentum_authz::DecisionSource::Inproc,
            cache_hit: false,
        };
        let response = decision_to_response(synthetic, DEFAULT_TOOL_CALL_TTL_MS);
        assert_eq!(response.decision, "deny");
        assert_eq!(
            response.deny_code.as_deref(),
            Some("deny_declared_tools_mismatch"),
            "central SDK plane must surface the declared-tools wire deny code"
        );
        assert!(response
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("declared_tools"));
        // Structural deny did not consult Cedar, so the policy_hash is the
        // all-zero sentinel (`POLICY_HASH_NONE`) rather than a real policy
        // version. Hex-encoded that's 64 zeros — the
        // wire JSON still serializes it (the `skip_serializing_if` guard
        // is `String::is_empty`, which the zero-hex is not), but
        // downstream readers know the deny was structural.
        assert_eq!(
            response.policy_hash,
            agentum_authz::policy_hash_hex(&agentum_authz::POLICY_HASH_NONE)
        );
        assert!(response.advice.is_empty());
    }

    #[test]
    fn sdk_evaluate_tool_call_helper_allows_declared_tool() {
        let declared = vec!["read_file".to_string()];
        assert!(agentum_authz::check_declared_tools(&declared, "read_file").is_ok());
    }

    #[test]
    fn sdk_evaluate_tool_call_helper_empty_declared_is_unconstrained() {
        // Empty `declared_tools` (legacy unconstrained agents) must NOT be fenced.
        let declared: Vec<String> = vec![];
        assert!(agentum_authz::check_declared_tools(&declared, "anything").is_ok());
    }

    // ─── W2: posture-aware declared-tools fence (central /sdk/evaluate) ─────
    //
    // The handler branches on `check_declared_tools_with_posture(...,
    // agent.governance_posture)`. Full handler tests need Postgres + ClickHouse;
    // these pin the posture branch shapes the handler relies on so a refactor
    // that drops the posture pivot (or the would-block-observe path) trips.

    #[test]
    fn w2_posture_inherit_is_exact_legacy() {
        use agentum_authz::PostureDecision;
        let declared = vec!["read_file".to_string()];
        // Inherit + declared → Allow; inherit + undeclared → hard Deny (legacy).
        assert_eq!(
            agentum_authz::check_declared_tools_with_posture(&declared, "read_file", None),
            PostureDecision::Allow
        );
        match agentum_authz::check_declared_tools_with_posture(&declared, "write_file", None) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "write_file"),
            other => panic!("inherit must hard-deny undeclared, got {other:?}"),
        }
        // Inherit + EMPTY declared = unconstrained (no fence) — legacy.
        let empty: Vec<String> = vec![];
        assert_eq!(
            agentum_authz::check_declared_tools_with_posture(&empty, "anything", None),
            PostureDecision::Allow
        );
    }

    #[test]
    fn w2_posture_observe_would_block_never_denies() {
        use agentum_authz::PostureDecision;
        use agentum_core::models::agent::GovernancePosture;
        let declared = vec!["read_file".to_string()];
        // Observe + undeclared → WouldDeny (the handler emits a would_block
        // observed audit and PROCEEDS — never returns the synthetic deny).
        match agentum_authz::check_declared_tools_with_posture(
            &declared,
            "write_file",
            Some(GovernancePosture::Observe),
        ) {
            PostureDecision::WouldDeny(m) => assert_eq!(m.tool_name, "write_file"),
            other => panic!("observe must yield WouldDeny, got {other:?}"),
        }
    }

    #[test]
    fn w2_posture_enforce_blocks_undeclared_and_empty() {
        use agentum_authz::PostureDecision;
        use agentum_core::models::agent::GovernancePosture;
        // Enforce + undeclared → Deny.
        let declared = vec!["read_file".to_string()];
        match agentum_authz::check_declared_tools_with_posture(
            &declared,
            "write_file",
            Some(GovernancePosture::Enforce),
        ) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "write_file"),
            other => panic!("enforce must deny undeclared, got {other:?}"),
        }
        // Enforce + EMPTY declared = deny-ALL-tools (the default-deny core).
        let empty: Vec<String> = vec![];
        match agentum_authz::check_declared_tools_with_posture(
            &empty,
            "anything",
            Some(GovernancePosture::Enforce),
        ) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "anything"),
            other => panic!("enforce + empty must deny-all, got {other:?}"),
        }
    }

    // ─── W3: posture-aware MCP server-access fence (central /sdk/evaluate) ──
    //
    // `mcp_fence_should_block` pivots the drift block on the per-agent posture,
    // falling back to the global gateway_mode for `None` (inherit).

    #[test]
    fn w3_mcp_fence_inherit_follows_global_gateway_mode() {
        // None (inherit) → EXACT legacy: follow gateway_mode.
        assert!(
            mcp_fence_should_block(None, "enforce"),
            "inherit + global enforce must block (legacy)"
        );
        assert!(
            !mcp_fence_should_block(None, "observe"),
            "inherit + global observe must NOT block (legacy)"
        );
    }

    #[test]
    fn w3_mcp_fence_enforce_blocks_regardless_of_global() {
        use agentum_core::models::agent::GovernancePosture;
        // Enforce posture blocks even when the global mode is observe.
        assert!(mcp_fence_should_block(
            Some(GovernancePosture::Enforce),
            "observe"
        ));
        assert!(mcp_fence_should_block(
            Some(GovernancePosture::Enforce),
            "enforce"
        ));
    }

    #[test]
    fn w3_mcp_fence_observe_never_blocks_regardless_of_global() {
        use agentum_core::models::agent::GovernancePosture;
        // Observe posture never blocks even when the global mode is enforce.
        assert!(!mcp_fence_should_block(
            Some(GovernancePosture::Observe),
            "enforce"
        ));
        assert!(!mcp_fence_should_block(
            Some(GovernancePosture::Observe),
            "observe"
        ));
    }

    // ── /sdk/register — scoped self-re-register ────────────────────────
    //
    // (SDK-REGISTER-SCOPED-SELF-REREGISTER) The boot-path primitive is
    // re-orderable into two distinct authorisation contracts:
    //
    //   - Fast path (agent already exists by name in tenant): the handler
    //     calls `require_agent_scope_match(&identity, &existing.agent_id)` —
    //     matching the key's `agent_scope` against the *resolved* agent id,
    //     never `body.name`. A scoped key may re-register only its own
    //     agent (idempotent boot); a scoped key for a different agent is
    //     refused; a tenant-scoped key passes.
    //
    //   - Slow path (no existing agent → create): the handler calls
    //     `reject_scoped_key(&identity)` so a scoped key can never mint a
    //     new agent (the genuinely tenant-wide op).
    //
    // Standing up `AppState` for full handler invocation needs a Postgres +
    // ClickHouse + registry fixture, so these pin the two primitives the
    // reordered handler consumes. Any drift (dropping the fast-path
    // scope-match, or removing the slow-path reject) re-opens the gap.

    // Case 1 — agent-scoped key (scope=A) re-registers existing agent A by
    // name → fast path resolves the row to A, scope-match passes → 200.
    #[test]
    fn sdk_register_scoped_key_reregisters_own_existing_agent() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, Some("agent-A"));
        // Fast path matches against the RESOLVED existing agent id, not
        // body.name. The resolved id is the agent the key is scoped to.
        let result = require_agent_scope_match(&id, "agent-A");
        assert!(
            result.is_ok(),
            "scoped key for A must re-register its own existing agent A (idempotent boot)"
        );
    }

    // Case 2 — agent-scoped key (scope=A) registers a name resolving to a
    // DIFFERENT existing agent B → fast path resolves to B, scope-match
    // refuses → 403. Matching against the resolved id (B), never the
    // requested name, closes the name-collision bypass.
    #[test]
    fn sdk_register_scoped_key_cannot_reregister_other_existing_agent() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, Some("agent-A"));
        let result = require_agent_scope_match(&id, "agent-B");
        assert!(
            result.is_err(),
            "scoped key for A must NOT re-register a name resolving to foreign agent B"
        );
    }

    // Case 3 — agent-scoped key (scope=A) registers a brand-new name (no
    // existing agent) → falls through to the slow/create path, which calls
    // `reject_scoped_key` → 403 (a scoped key can never mint a new agent).
    #[test]
    fn sdk_register_scoped_key_cannot_create_new_agent() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, Some("agent-A"));
        let result = reject_scoped_key(&id);
        assert!(
            result.is_err(),
            "scoped key must not mint a new agent on the /sdk/register create path"
        );
    }

    // Case 4 — tenant-scoped key (scope=None) → 200 on both existing and
    // new: `require_agent_scope_match` is a no-op for None (fast path) and
    // `reject_scoped_key` is a no-op for None (slow path).
    #[test]
    fn sdk_register_tenant_wide_key_passes_both_paths() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, None);
        // Fast path (existing agent, any id) — passes.
        assert!(
            require_agent_scope_match(&id, "agent-A").is_ok(),
            "tenant-wide key must re-register any existing agent"
        );
        assert!(
            require_agent_scope_match(&id, "agent-B").is_ok(),
            "tenant-wide key must re-register any existing agent"
        );
        // Slow path (create) — passes.
        assert!(
            reject_scoped_key(&id).is_ok(),
            "tenant-wide key must continue to create new agents on /sdk/register"
        );
    }

    // ── Tenant-wide keys must not regress on any handler ──────────────
    //
    // `require_agent_scope_match` is documented as a no-op when
    // `agent_scope.is_none()` (`auth.rs:240-264`). This pins that
    // invariant — the canonical SDK runtime today uses tenant-wide keys
    // and must keep working.

    #[test]
    fn tenant_wide_key_passes_scope_match_for_any_agent() {
        let id = identity_with_scope("tenant-1", OperatorRole::Operator, None);
        assert!(require_agent_scope_match(&id, "agent-X").is_ok());
        assert!(require_agent_scope_match(&id, "agent-Y").is_ok());
        assert!(require_agent_scope_match(&id, "any-uuid-shape").is_ok());
    }

    // ── dimensions wire-shape + cache-key parity ────────────────────────
    //
    // The handler-level eval path (Cedar engine + Postgres registry + HTTP
    // harness) lives in `crates/agentum-integration-tests/tests/
    // identity_schema_e2e.rs`. These unit tests pin the two surfaces a
    // refactor most easily breaks: (1) the request struct silently drops
    // `dimensions` because of a typo or missing `#[serde(default)]`, or
    // (2) the cache_hash computation diverges between the dim-aware and
    // dim-empty paths so a rollout invalidates every existing entry.

    #[test]
    fn evaluate_tool_call_request_deserialises_dimensions() {
        // Wire shape: SDK posts {agent_id, tool_name, dimensions: {...}}.
        // Must deserialise into the BTreeMap on `body.dimensions`.
        let raw = serde_json::json!({
            "agent_id": "agent-1",
            "tool_name": "search_web",
            "dimensions": {
                "account_id": "acme",
                "environment": "prod",
            }
        });
        let req: EvaluateToolCallRequest =
            serde_json::from_value(raw).expect("request deserialises with dimensions");
        let dims = req.dimensions.expect("dimensions present");
        assert_eq!(dims.get("account_id").map(String::as_str), Some("acme"));
        assert_eq!(dims.get("environment").map(String::as_str), Some("prod"));
    }

    #[test]
    fn evaluate_tool_call_request_dimensions_default_when_absent() {
        // Backward compatibility — legacy SDKs that don't ship dimensions
        // must continue to deserialise. `#[serde(default)]` gates this.
        let raw = serde_json::json!({
            "agent_id": "agent-1",
            "tool_name": "search_web",
        });
        let req: EvaluateToolCallRequest =
            serde_json::from_value(raw).expect("request deserialises without dimensions");
        assert!(req.dimensions.is_none(), "dimensions defaults to None");
    }

    #[test]
    fn evaluate_tool_call_context_hash_parity_with_no_dims() {
        // Cache-rollout invariant: a request with empty dims + empty
        // arguments must hash to `0` (the legacy sentinel) so older cache
        // entries remain hot.
        let arg_string = String::new();
        let dimensions: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        let context_hash = if arg_string.is_empty() && dimensions.is_empty() {
            0
        } else if arg_string.is_empty() {
            agentum_authz::hash_authz_context_with_dims(&[], &dimensions)
        } else {
            agentum_authz::hash_authz_context_with_dims(
                &[("arguments", arg_string.as_str())],
                &dimensions,
            )
        };
        assert_eq!(context_hash, 0);
    }

    #[test]
    fn evaluate_tool_call_context_hash_differs_when_dims_differ() {
        // Two requests with the same arguments but different dim values
        // MUST produce different cache keys. The previous behaviour (hard-
        // coded `dimensions: BTreeMap::new()`) would have collided here.
        let arg_string = String::from(r#"{"q":"hello"}"#);
        let mut dims_a = std::collections::BTreeMap::new();
        dims_a.insert("user_class".to_string(), "paying".to_string());
        let mut dims_b = std::collections::BTreeMap::new();
        dims_b.insert("user_class".to_string(), "anonymous".to_string());
        let h_a = agentum_authz::hash_authz_context_with_dims(
            &[("arguments", arg_string.as_str())],
            &dims_a,
        );
        let h_b = agentum_authz::hash_authz_context_with_dims(
            &[("arguments", arg_string.as_str())],
            &dims_b,
        );
        assert_ne!(
            h_a, h_b,
            "different dimension values must produce different cache keys"
        );
    }
}

#[cfg(test)]
mod pending_operator_tests {
    //! PASS2-ONBOARD-01. Proves the auto-provisioned operator is created in a
    //! NON-loginable pending state and only becomes loginable after approval.
    //!
    //! These tests require a Postgres reachable via `TEST_DATABASE_URL`
    //! (default `postgres://agentum:agentum_secret@localhost:5432/agentum`),
    //! mirroring the `upsert_test_pool` convention in `observe_prompt_tests`.
    use super::*;

    /// The login query as it appears in `routes/auth.rs::operator_verify`
    /// (post PASS2-ONBOARD-01). Returns the bcrypt hash if and only if the
    /// operator is loginable (`is_active = true AND pending_approval = false`).
    /// We replicate it here so the test exercises the actual gate predicate.
    async fn login_lookup_hash(pool: &sqlx::AnyPool, email: &str) -> Option<String> {
        sqlx::query_scalar::<_, String>(
            "SELECT password_hash FROM operators \
             WHERE LOWER(email) = $1 AND is_active = true AND pending_approval = false",
        )
        .bind(email.to_lowercase())
        .fetch_optional(pool)
        .await
        .expect("login lookup")
    }

    async fn operators_test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let schema = format!("pending_op_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        // Mirror the post-migration-171 operators shape.
        sqlx::query(
            "CREATE TABLE operators (\
                operator_id      TEXT NOT NULL PRIMARY KEY,\
                tenant_id        TEXT NOT NULL,\
                email            TEXT NOT NULL,\
                password_hash    TEXT NOT NULL,\
                full_name        TEXT NOT NULL DEFAULT '',\
                role             TEXT NOT NULL DEFAULT 'viewer',\
                is_active        BOOLEAN NOT NULL DEFAULT true,\
                pending_approval BOOLEAN NOT NULL DEFAULT false,\
                created_by       TEXT,\
                created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),\
                updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),\
                UNIQUE(email)\
            )",
        )
        .execute(&pool)
        .await
        .expect("create operators table");
        pool
    }

    #[tokio::test]
    async fn pending_operator_cannot_authenticate_until_approved() {
        let pool = operators_test_pool().await;
        let tenant = "11111111-1111-1111-1111-111111111111";
        let owner = "owner@globex-inc.example";

        // 1. Auto-provision on slow-path register.
        let operator_id = provision_pending_operator_inner(&pool, tenant, owner)
            .await
            .expect("provision")
            .expect("a new operator should be created for a real owner_email");

        // The row exists and is pending.
        let pending: i64 = sqlx::query_scalar(
            "SELECT CASE WHEN pending_approval THEN 1 ELSE 0 END FROM operators WHERE operator_id = $1",
        )
        .bind(&operator_id)
        .fetch_one(&pool)
        .await
        .expect("read pending flag");
        assert_eq!(pending, 1, "auto-provisioned operator must be pending");

        // 2. Login chokepoint refuses the pending operator — fail-CLOSED.
        assert!(
            login_lookup_hash(&pool, owner).await.is_none(),
            "a pending operator MUST NOT be returned by the login query"
        );

        // 3. Approve: flip pending_approval = false (what
        //    `POST /tenant/operators/:id/approve` does) and give it a usable
        //    password hash (what an admin reset-password does).
        let hash = crate::routes::operators::hash_password("approved-pass-123").expect("hash");
        let approved = sqlx::query(
            "UPDATE operators SET pending_approval = false, password_hash = $1 \
             WHERE operator_id = $2 AND pending_approval = true",
        )
        .bind(&hash)
        .bind(&operator_id)
        .execute(&pool)
        .await
        .expect("approve");
        assert_eq!(approved.rows_affected(), 1, "approval should flip one row");

        // 4. Login chokepoint now returns the operator — it CAN authenticate.
        let returned = login_lookup_hash(&pool, owner)
            .await
            .expect("approved operator must be loginable");
        assert!(
            bcrypt::verify("approved-pass-123", &returned).expect("verify"),
            "the stored hash must verify against the approved password"
        );
    }

    #[tokio::test]
    async fn provision_skips_placeholder_and_is_idempotent() {
        let pool = operators_test_pool().await;
        let tenant = "22222222-2222-2222-2222-222222222222";

        // Placeholder owner email never provisions an operator.
        assert!(
            provision_pending_operator_inner(&pool, tenant, SDK_PLACEHOLDER_OWNER_EMAIL)
                .await
                .expect("provision placeholder")
                .is_none(),
            "placeholder owner_email must not auto-provision an operator"
        );
        // Non-address values are also skipped.
        assert!(
            provision_pending_operator_inner(&pool, tenant, "not-an-email")
                .await
                .expect("provision junk")
                .is_none(),
        );

        // First real call provisions; second is a no-op (idempotent).
        let owner = "ops@initech.example";
        assert!(
            provision_pending_operator_inner(&pool, tenant, owner)
                .await
                .expect("first")
                .is_some(),
            "first call should provision"
        );
        assert!(
            provision_pending_operator_inner(&pool, tenant, owner)
                .await
                .expect("second")
                .is_none(),
            "second call for the same email must be a no-op"
        );
        // Exactly one row exists for the owner.
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM operators WHERE LOWER(email) = $1")
                .bind(owner)
                .fetch_one(&pool)
                .await
                .expect("count");
        assert_eq!(count, 1, "idempotent provisioning must not duplicate rows");
    }

    #[tokio::test]
    async fn provisioned_operator_has_inert_credential() {
        // The auto-provisioned row carries an intentionally invalid bcrypt
        // hash; even if the pending gate were bypassed, no password verifies.
        let pool = operators_test_pool().await;
        let tenant = "33333333-3333-3333-3333-333333333333";
        let owner = "alice@umbrella.example";
        let operator_id = provision_pending_operator_inner(&pool, tenant, owner)
            .await
            .expect("provision")
            .expect("created");
        let hash: String =
            sqlx::query_scalar("SELECT password_hash FROM operators WHERE operator_id = $1")
                .bind(&operator_id)
                .fetch_one(&pool)
                .await
                .expect("read hash");
        // bcrypt::verify against the sentinel returns Err (malformed hash) or
        // Ok(false) — never Ok(true). Assert no password can match.
        let verified = bcrypt::verify("anything", &hash).unwrap_or(false);
        assert!(!verified, "auto-provisioned credential must be inert");
    }
}

// One-agent-per-project cardinality guard (`/sdk/register` slow path).
// Exercises `project_has_attached_agent` — the helper the create branch calls
// AFTER the kind-plane check and BEFORE the quota gate, and only once the
// fast-path re-register branch has already returned 200 for an existing agent.
#[cfg(test)]
mod cardinality_guard_tests {
    use super::project_has_attached_agent;

    // Postgres-backed (the `projects` row + the `::uuid` cast in the guard are
    // Postgres semantics). Each test gets its own schema, like
    // `upsert_test_pool`. Surfaces unavailability via `.expect` rather than
    // silently skipping — same posture as the sibling DB-backed tests.
    async fn projects_test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let schema = format!("sdk_cardinality_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        // Minimal `projects` shape — the columns the guard reads plus `kind`,
        // so we can assert kind=endpoint rows behave like any other row at the
        // helper level (the route's kind-plane check is what actually keeps
        // endpoint fleets from reaching the guard; mirrored in migration 108).
        sqlx::query(
            "CREATE TABLE projects (\
                project_id UUID PRIMARY KEY,\
                tenant_id  TEXT NOT NULL,\
                kind       TEXT NOT NULL,\
                agent_id   TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create projects table");
        pool
    }

    async fn seed_project(pool: &sqlx::AnyPool, kind: &str, agent_id: Option<&str>) -> uuid::Uuid {
        let project_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (project_id, tenant_id, kind, agent_id) \
             VALUES ($1::uuid, 't-1', $2, $3)",
        )
        .bind(project_id.to_string())
        .bind(kind)
        .bind(agent_id)
        .execute(pool)
        .await
        .expect("seed project");
        project_id
    }

    // (a) Slow-path CREATE of a NEW agent on a kind=agent project that already
    // has an agent → guard reports "attached" → handler returns 409.
    #[tokio::test]
    async fn agent_project_with_existing_agent_is_attached() {
        let pool = projects_test_pool().await;
        let pid = seed_project(&pool, "agent", Some("agent-already-here")).await;
        assert!(
            project_has_attached_agent(&pool, pid).await.expect("query"),
            "a kind=agent project that already has an agent must report attached \
             so the slow-path create returns 409"
        );
    }

    // (b) Fast-path re-register is keyed on `lookup_by_name` returning the
    // project's OWN existing agent and returns 200 BEFORE this guard runs. At
    // the helper level: a project whose `agent_id` is still NULL (the only
    // state in which the slow-path create is reachable) must NOT be flagged, so
    // the genuine first create proceeds. The fast path never invokes the guard.
    #[tokio::test]
    async fn agent_project_without_agent_is_not_attached() {
        let pool = projects_test_pool().await;
        let pid = seed_project(&pool, "agent", None).await;
        assert!(
            !project_has_attached_agent(&pool, pid).await.expect("query"),
            "a kind=agent project with no bound agent must allow the first \
             slow-path create"
        );
    }

    // (c) kind=endpoint fleets are unaffected: the route's kind-plane check
    // rejects endpoint projects with `ProjectKindMismatch` BEFORE the guard, so
    // multiple agents can attach. The guard itself keys on `agent_id`, not
    // `kind` — confirm it stays NULL-driven and never blanket-blocks an
    // endpoint project that has no `agent_id` set, mirroring the many-agent
    // fleet model from migration 154.
    #[tokio::test]
    async fn endpoint_project_is_unaffected_by_cardinality_guard() {
        let pool = projects_test_pool().await;
        // Endpoint projects keep `projects.agent_id` NULL (fleet membership is
        // tracked via `agents.project_id`, many-to-one — migration 154), so the
        // guard never reports "attached" regardless of how many agents joined.
        let pid = seed_project(&pool, "endpoint", None).await;
        assert!(
            !project_has_attached_agent(&pool, pid).await.expect("query"),
            "endpoint projects must never trip the one-agent-per-project guard"
        );
    }
}
