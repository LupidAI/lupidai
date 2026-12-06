use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use argon2::{
    password_hash::{PasswordHash, PasswordVerifier},
    Argon2,
};

use agentum_core::{
    config::ApiKeyConfig, models::agent::RegisterAgentRequest, AgentumError, SYSTEM_TENANT_ID_STR,
};
use agentum_identity::ProxyTokenClaims;

use crate::{
    error::ApiError,
    middleware::auth::{require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DeviceEnrollRequest {
    pub api_key: String,
    pub machine_id: Option<String>,
    pub machine_hostname: String,
    pub platform: String,
    pub launcher_version: Option<String>,
    pub installed_agents: Vec<String>,
    /// Optional `project_id` this device is enrolling into.
    /// When supplied, the project must exist in the caller's tenant AND
    /// its `kind` must be `endpoint`. On success this is the moment the
    /// project's `kind_locked_at` flips from NULL to NOW() (single
    /// idempotent UPDATE — concurrent enrols are race-safe).
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Workspace that owns `project_id`. Required when
    /// `project_id` is set; sending `project_id` without `workspace_id`
    /// returns 400 `workspace_id_required_with_project_id`. Both `None`
    /// keeps the legacy headless behaviour (no project binding, no RBAC
    /// gate).
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    /// N1: the daemon reports whether it still holds a usable device key.
    /// `Some(false)` (e.g. after a purge / reinstall — central only stores a
    /// hash) re-mints the key; `None` (older daemons) keeps the reuse rule.
    #[serde(default)]
    pub device_key_held: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DeviceEnrollResponse {
    pub device_id: String,
    /// Tenant this device was enrolled into — resolved server-side from the
    /// operator identity or the enrol API key (`enroll_device`). Endpoint
    /// daemons MUST persist this instead of the "tenant-demo" env fallback
    /// (GR-04; shield-side consumption = EP1).
    pub tenant_id: String,
    pub session_jwt: String,
    pub proxy_token: String,
    pub proxy_token_expires_at: String,
    pub tool_policy: serde_json::Value,
    pub approved_mcp_servers: Vec<serde_json::Value>,
    /// H5 — the `agents.agent_id` of the synthetic device-agent
    /// (`device:<hostname>`, `framework = "device"`) this enrol bound to a
    /// project. That is the project-owned agent that carries the
    /// permit-baseline policy, is editable via Revisions, and whose bundle is
    /// served at `GET /api/v1/service/policies/{agent_id}/bundle`. Endpoint
    /// daemons should sync policy for THIS id rather than the
    /// `/launcher/enroll` agent. Omitted (not `null`) for a headless enrol
    /// with no project binding, so the legacy wire shape is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// N1 — durable per-device credential (an `api_keys` row with
    /// `purpose = 'device'`, `role = 'operator'`, `agent_scope` = the synthetic
    /// device-agent above, label `device:<device_id>`). The daemon persists it
    /// (0600) and uses it as `X-Api-Key` for heartbeat, the `/policy/stream`
    /// SSE subscriber and the legacy `?bundle=true` policy pull, so those stop
    /// dying when the short-lived enrol token expires. **Plaintext is shown
    /// exactly once**: present on the enrol that minted the key, omitted (not
    /// `null`) on a re-enrol that found an active key — the daemon keeps its
    /// persisted copy. Also omitted when minting failed (fail-soft; the daemon
    /// falls back to its legacy behaviour and retries on the next enrol).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_api_key: Option<String>,
    /// RFC 3339 expiry of the device credential (`DEVICE_API_KEY_TTL_DAYS`).
    /// Present whenever an active device key exists — including the re-enrol
    /// case where `device_api_key` itself is withheld — so the daemon can
    /// schedule a re-enrol before its persisted key lapses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_api_key_expires_at: Option<String>,
}

/// M5 — text binds for `devices.workspace_id` / `devices.project_id`.
///
/// Returns `(workspace_id, project_id)` as strings; `("", "")` when the enrol
/// has no project binding. The SQL wraps each bind in `NULLIF($n, '')` so the
/// empty string lands as a TEXT-typed NULL (AnyPool infers a bare `None` as an
/// integer NULL). On re-enrol the UPDATE additionally `COALESCE`s against the
/// existing column so a headless re-enrol never clears a prior binding.
pub(crate) fn device_scope_binds(bound_project: Option<(Uuid, Uuid)>) -> (String, String) {
    match bound_project {
        Some((project_id, workspace_id)) => (workspace_id.to_string(), project_id.to_string()),
        None => (String::new(), String::new()),
    }
}

/// `/device/enroll` step 6b (R98): back-link ONLY engine identities sharing the
/// machine_id to the device. `$1` device_id, `$2` updated_at, `$3` machine_id,
/// `$4` tenant_id.
pub(crate) const ENGINE_BACKLINK_SQL: &str = "UPDATE agents SET device_id = $1, updated_at = $2 \
      WHERE machine_id = $3 AND tenant_id = $4 \
        AND identity_kind = 'engine' \
        AND (device_id IS NULL OR device_id <> $1)";

/// R98 — pure ownership rule for a device identity resolved WITHOUT a project
/// context (headless engine enrol). `bound_project` is the existing agent's
/// `project_id` (`""` = unbound / freshly created). A request flag alone may
/// never bind a project-owned device agent; only an enrol carrying that
/// project's context may (see [`ensure_device_agent_project`]).
pub(crate) fn headless_device_bind_allowed(bound_project: &str) -> bool {
    bound_project.trim().is_empty()
}

/// Pure ownership rule with a project context: unbound or already in
/// `project_id` (used by [`ensure_device_agent_project`]).
pub(crate) fn project_device_bind_allowed(bound_project: &str, project_id: Uuid) -> bool {
    bound_project.is_empty() || bound_project.eq_ignore_ascii_case(&project_id.to_string())
}

#[cfg(test)]
mod r98_device_bind_tests {
    use super::*;

    const A: &str = "11111111-1111-1111-1111-111111111111";
    const B: &str = "22222222-2222-2222-2222-222222222222";

    fn uuid(s: &str) -> Uuid {
        Uuid::parse_str(s).expect("test uuid")
    }

    #[test]
    fn project_a_key_cannot_bind_project_b_device_agent() {
        assert!(!project_device_bind_allowed(B, uuid(A)));
    }

    #[test]
    fn same_project_re_enrol_and_unbound_are_allowed() {
        assert!(project_device_bind_allowed(A, uuid(A)));
        assert!(project_device_bind_allowed(&A.to_uppercase(), uuid(A)));
        assert!(project_device_bind_allowed("", uuid(A)));
    }

    #[test]
    fn headless_engine_flag_cannot_bind_a_project_owned_device_agent() {
        assert!(!headless_device_bind_allowed(A));
        assert!(!headless_device_bind_allowed(B));
    }

    #[test]
    fn headless_engine_may_bind_unbound_or_fresh_device_agent() {
        assert!(headless_device_bind_allowed(""));
        assert!(headless_device_bind_allowed("  "));
    }

    #[test]
    fn step_6b_backlink_is_scoped_to_engine_identities() {
        let sql = ENGINE_BACKLINK_SQL;
        assert!(sql.contains("identity_kind = 'engine'"), "{sql}");
        assert!(sql.contains("machine_id = $3"));
        assert!(sql.contains("tenant_id = $4"));
        assert!(!sql.contains("agentum-shield"), "typed, not name-matched");
    }
}

/// R98 — enforce [`headless_device_bind_allowed`] against the DB row. 403 when
/// the `device:<host>` agent belongs to a project and the caller brought no
/// project context.
pub(crate) async fn ensure_device_agent_headless_bindable(
    pool: &sqlx::AnyPool,
    agent_id: &str,
    tenant_id: &str,
) -> Result<(), AgentumError> {
    let bound: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(CAST(project_id AS TEXT), '') FROM agents \
         WHERE agent_id = $1 AND tenant_id = $2",
    )
    .bind(agent_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    if headless_device_bind_allowed(bound.as_deref().unwrap_or("")) {
        Ok(())
    } else {
        Err(AgentumError::PermissionDenied(
            "this machine hostname is enrolled as a device in a project; enrol the engine \
             with that project's enrolment token (or workspace_id + project_id)"
                .into(),
        ))
    }
}

/// Refuse to hand a project-bound enrol the synthetic `device:<host>` agent
/// of a DIFFERENT project. The agent is looked up by name tenant-wide and
/// the hostname is client-supplied, so without this an enrol token for
/// project B could claim (and, on `/device/enroll`, rebind) project A's
/// device agent — its sessions, policy and audit attribution. An unbound
/// agent (no `project_id`) or one already in `project_id` is fine.
pub(crate) async fn ensure_device_agent_project(
    pool: &sqlx::AnyPool,
    agent_id: &str,
    tenant_id: &str,
    project_id: Uuid,
) -> Result<(), AgentumError> {
    // COALESCE: AnyPool cannot decode a NULL text column reliably.
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(CAST(project_id AS TEXT), '') FROM agents \
         WHERE agent_id = $1 AND tenant_id = $2",
    )
    .bind(agent_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    match existing {
        Some(bound) if !project_device_bind_allowed(&bound, project_id) => {
            Err(AgentumError::Conflict(
                "this machine hostname is already enrolled as a device in another project; \
                 unenrol it there (or rename the host) before enrolling it into this project"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<serde_json::Value>,
    pub total: usize,
}

/// Optional filters for `GET /devices`. All three legal shapes:
///   - neither set         → tenant-wide listing (legacy behaviour, no RBAC change).
///   - only `workspace_id` → workspace-scoped (devices that host any agent
///     in the workspace).
///   - both                → project-scoped (devices that host any agent
///     in the project). `project_id` without `workspace_id` is rejected
///     with 400 `workspace_id_required_with_project_id`.
#[derive(Debug, Default, Deserialize)]
pub struct ListDevicesQuery {
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    #[serde(default)]
    pub project_id: Option<Uuid>,
}

/// Body for `PATCH /devices/:device_id` (VG-16). `fleet_id: Some(uuid)`
/// places the device in that fleet; `fleet_id: null` (or the field omitted)
/// clears membership back to "Individual".
#[derive(Debug, Deserialize)]
pub struct SetDeviceFleetRequest {
    #[serde(default)]
    pub fleet_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicyRequest {
    pub allowed_tools: Vec<String>,
    pub blocked_tools: Vec<String>,
    #[serde(default = "default_providers")]
    pub allowed_providers: Vec<String>,
    #[serde(default)]
    pub allowed_mcp_servers: Vec<String>,
    #[serde(default)]
    pub argument_blocklist: Vec<String>,
    #[serde(default)]
    pub force_non_streaming: bool,
}

fn default_providers() -> Vec<String> {
    vec!["openai".into(), "anthropic".into(), "google".into()]
}

/// One device-policy field retired by R23 §8.1, sent with a value other
/// than its default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetiredField {
    /// The request field.
    pub field: &'static str,
    /// The Cedar rule that replaces it.
    pub replacement: &'static str,
}

/// The fields of `body` that R23 retired and that carry a non-default
/// value. Default values (`allowed_tools: ["*"]`, the other lists empty)
/// are accepted so existing callers that send defaults keep working.
pub fn retired_fields(body: &UpdatePolicyRequest) -> Vec<RetiredField> {
    let mut out = Vec::new();
    if body.allowed_tools != ["*"] {
        out.push(RetiredField {
            field: "allowed_tools",
            replacement: "forbid (principal == Agentum::Agent::\"<agent>\", action in Agentum::Action::\"tool\", resource) unless { [\"<tool>\", …].contains(context.tool) };",
        });
    }
    if !body.blocked_tools.is_empty() {
        out.push(RetiredField {
            field: "blocked_tools",
            replacement: "forbid (principal == Agentum::Agent::\"<agent>\", action in [Agentum::Action::\"tool:<tool>\", …], resource);",
        });
    }
    if !body.allowed_mcp_servers.is_empty() {
        out.push(RetiredField {
            field: "allowed_mcp_servers",
            replacement: "forbid (principal == Agentum::Agent::\"<agent>\", action in Agentum::Action::\"tool:mcp:*\", resource) unless { [\"<server>\", …].contains(context.mcp.server) };",
        });
    }
    if !body.argument_blocklist.is_empty() {
        out.push(RetiredField {
            field: "argument_blocklist",
            replacement: "forbid (principal == Agentum::Agent::\"<agent>\", action in Agentum::Action::\"tool\", resource) when { context.arguments_text like \"*<literal>*\" };",
        });
    }
    out
}

#[derive(Debug, Deserialize)]
pub struct DirectiveRequest {
    pub directive: String,
}

#[derive(Debug, Deserialize)]
pub struct DecideAccessRequest {
    pub approved: bool,
    pub reason: Option<String>,
}

/// Soft-check: does the device's self-reported platform fall
/// outside the project's `target_platforms`?
///
/// The daemon writes `devices.platform` as a freeform TEXT (migration 034)
/// so this parser is permissive: any string starting with `linux` is
/// canonicalised to Linux; `darwin` and `macos` map to Macos; `windows`
/// to Windows. Unrecognised strings are treated as mismatch (true) so a
/// bad daemon self-report surfaces a chip rather than silently masquerading
/// as a target match.
///
/// Returns `true` when the device platform is NOT in `project_target_platforms`.
pub(crate) fn detect_os_mismatch(
    project_target_platforms: &[agentum_core::models::project::TargetPlatform],
    device_platform: &str,
) -> bool {
    use agentum_core::models::project::TargetPlatform;
    let normalised = device_platform.to_ascii_lowercase();
    let canonical: Option<TargetPlatform> = if normalised.starts_with("linux") {
        Some(TargetPlatform::Linux)
    } else if normalised == "darwin" || normalised == "macos" {
        Some(TargetPlatform::Macos)
    } else if normalised == "windows" || normalised.starts_with("windows-") {
        Some(TargetPlatform::Windows)
    } else {
        None
    };
    match canonical {
        Some(p) => !project_target_platforms.contains(&p),
        None => true,
    }
}

// ---------------------------------------------------------------------------
// GET /devices
// ---------------------------------------------------------------------------

async fn list_devices(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<ListDevicesQuery>,
) -> Result<Json<DeviceListResponse>, ApiError> {
    // ── Mode-aware param + RBAC gate ────────────────────────────────────
    // 1. DTO consistency: `project_id` without `workspace_id` is a 400 with
    //    the stable `workspace_id_required_with_project_id` code so the
    //    frontend can byte-match. The "neither" and "only-workspace" shapes
    //    fall back to the legacy tenant-role gate; the "both" shape
    //    additionally checks `Action::ProjectDevicesRead` via the same
    //    `effective_actions` resolver every other workspace-aware route uses.
    if params.project_id.is_some() && params.workspace_id.is_none() {
        return Err(ApiError(AgentumError::WorkspaceIdRequiredWithProjectId {
            route: "devices_list",
        }));
    }

    match (params.workspace_id, params.project_id) {
        (Some(ws_id), Some(p_id)) => {
            // Project-scoped — workspace + group RBAC mediates project plane.
            let resource = crate::middleware::scope_access::ResourceRef::Project {
                tenant_id: op.tenant_id.clone(),
                workspace_id: ws_id,
                project_id: p_id,
                cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
                    &state.workspaces_pg_pool,
                    ws_id,
                    &op.tenant_id,
                )
                .await,
            };
            // Scope-aware: an agent-scoped key holds no `ProjectDevicesRead`
            // (confined to its agent's runtime actions) → 403.
            let actions =
                crate::middleware::scope_access::effective_actions_for_op(&state, &op, &resource)
                    .await
                    .map_err(ApiError)?;
            if !actions.contains(&crate::middleware::scope_access::Action::ProjectDevicesRead) {
                return Err(ApiError(AgentumError::PermissionDenied(format!(
                    "devices_list: project.devices.read on project {p_id}"
                ))));
            }
        }
        (Some(_), None) | (None, None) => {
            // Workspace-only and tenant-wide — preserve the historical
            // operator-role gate (devices/list was Operator+ historically).
            require_role(&op, OperatorRole::Operator)?;
            // These branches have no per-project action check (the
            // workspace-only one has no filter at all), so an agent-scoped
            // key — confined to its own agent — has no business here: 403
            // instead of listing devices with its creator's role.
            crate::middleware::auth::reject_scoped_key(&op)?;
        }
        (None, Some(_)) => unreachable!("guarded by the DTO check above"),
    }

    // ── Workspace RBAC on the tenant-wide path ──────────────────────────
    // The `(None, None)` branch is the one cross-workspace leak surface:
    // a scoped Operator in Workspace-A previously saw every device in the
    // tenant. We now resolve the operator's project-plane grants and
    // filter the device query through `agents.project_id` (devices have
    // no `project_id` column; the JOIN is the same shape as the
    // workspace-scoped branch above). Owner / SuperAdmin / TenantAdmin /
    // TenantAuditor return `None` here → the original tenant-only query
    // runs unchanged. An empty allowlist short-circuits to an empty list
    // without issuing SQL.
    let devices_scope_filter = if params.workspace_id.is_none() && params.project_id.is_none() {
        allowed_device_projects_for_op(&state, &op).await?
    } else {
        // Explicit workspace/project params already pass through the
        // `effective_actions` gate above; no additional filtering needed.
        None
    };

    if let Some(ref allowed) = devices_scope_filter {
        if allowed.is_empty() {
            // Scoped operator with zero project-plane grants under the
            // strict default → empty list, kind-leak-safe (no SQL).
            return Ok(Json(DeviceListResponse {
                devices: Vec::new(),
                total: 0,
            }));
        }
    }

    let rows = match (params.workspace_id, params.project_id) {
        (Some(ws_id), Some(p_id)) => {
            // Project-scoped: JOIN through agents → projects to resolve
            // the workspace owner of each agent. `agents` has no
            // `workspace_id` column (workspace is derived via
            // `projects.workspace_id`); `agents` and `devices` have no
            // `deleted_at` columns (only `projects.deleted_at` exists),
            // so we filter soft-deletes on the projects side only.
            // DISTINCT dedupes devices that host >1 agent in the project.
            // EV-BE-DEVICE-ENROL-TOKEN-JOIN — left-JOIN `api_keys` on
            // `d.enrol_token_id = ak.id` so the response can surface
            // `enrol_token_id` + `enrol_token_scope` (mig 136 column
            // `enrol_scope`). LEFT JOIN preserves pre-mig-141 devices
            // whose `enrol_token_id` is NULL (both fields render as None).
            sqlx::query(
                "SELECT DISTINCT d.device_id, d.tenant_id, d.machine_id, \
                 d.machine_hostname, d.platform, d.launcher_version, \
                 d.installed_agents, d.status, d.enrolled_at, \
                 d.last_heartbeat_at, d.policy_version, \
                 d.enrol_token_id, ak.enrol_scope AS enrol_token_scope, ak.label AS enrol_token_label, \
                 d.fleet_id::text AS fleet_id, f.name AS fleet_name, \
                 d.engine_version, d.engine_build_id, d.engine_platform, d.engine_reported_at, \
                 f.engine_target_version AS fleet_engine_target, \
                 f.engine_min_version AS fleet_engine_min, \
                 (SELECT pe.engine_target_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_target, \
                 (SELECT pe.engine_min_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_min \
                 FROM devices d \
                 JOIN agents a ON a.device_id = d.device_id \
                 JOIN projects p ON p.project_id = a.project_id \
                 LEFT JOIN api_keys ak ON ak.id = d.enrol_token_id \
                   AND ak.purpose = 'launcher_enrol' \
                 LEFT JOIN fleets f ON f.id = d.fleet_id \
                 WHERE d.tenant_id = $1 \
                   AND p.workspace_id = $2::uuid \
                   AND a.project_id = $3::uuid \
                   AND p.deleted_at IS NULL \
                 ORDER BY d.enrolled_at DESC",
            )
            .bind(&op.tenant_id)
            .bind(ws_id.to_string())
            .bind(p_id.to_string())
            .fetch_all(&state.pool)
            .await
            .map_err(AgentumError::Database)?
        }
        (Some(ws_id), None) => {
            // Workspace-scoped: same JOIN but only constrain workspace.
            // EV-BE-DEVICE-ENROL-TOKEN-JOIN — see project-scoped branch.
            sqlx::query(
                "SELECT DISTINCT d.device_id, d.tenant_id, d.machine_id, \
                 d.machine_hostname, d.platform, d.launcher_version, \
                 d.installed_agents, d.status, d.enrolled_at, \
                 d.last_heartbeat_at, d.policy_version, \
                 d.enrol_token_id, ak.enrol_scope AS enrol_token_scope, ak.label AS enrol_token_label, \
                 d.fleet_id::text AS fleet_id, f.name AS fleet_name, \
                 d.engine_version, d.engine_build_id, d.engine_platform, d.engine_reported_at, \
                 f.engine_target_version AS fleet_engine_target, \
                 f.engine_min_version AS fleet_engine_min, \
                 (SELECT pe.engine_target_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_target, \
                 (SELECT pe.engine_min_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_min \
                 FROM devices d \
                 JOIN agents a ON a.device_id = d.device_id \
                 JOIN projects p ON p.project_id = a.project_id \
                 LEFT JOIN api_keys ak ON ak.id = d.enrol_token_id \
                   AND ak.purpose = 'launcher_enrol' \
                 LEFT JOIN fleets f ON f.id = d.fleet_id \
                 WHERE d.tenant_id = $1 \
                   AND p.workspace_id = $2::uuid \
                   AND p.deleted_at IS NULL \
                 ORDER BY d.enrolled_at DESC",
            )
            .bind(&op.tenant_id)
            .bind(ws_id.to_string())
            .fetch_all(&state.pool)
            .await
            .map_err(AgentumError::Database)?
        }
        (None, None) => {
            // Scoped operators get a project-filtered JOIN
            // through `agents.device_id`. Owner/SuperAdmin/TenantAdmin
            // /TenantAuditor return `None` from
            // `allowed_project_ids_for_devices` and fall through to the
            // verbatim tenant-only query.
            if let Some(allowed) = devices_scope_filter.as_ref() {
                // Convert the text scope_ids to a comma-separated list of
                // `'uuid'` literals; AnyPool doesn't bind `UUID[]`
                // natively. The set has already been pruned of unparseable
                // entries by the resolver — defence-in-depth: drop any
                // that fail to parse here too.
                let uuids: Vec<String> = allowed
                    .iter()
                    .filter_map(|s| Uuid::parse_str(s).ok().map(|u| u.to_string()))
                    .collect();
                if uuids.is_empty() {
                    // All entries malformed — fail-CLOSED to empty result
                    // rather than running an unfiltered tenant query.
                    return Ok(Json(DeviceListResponse {
                        devices: Vec::new(),
                        total: 0,
                    }));
                }
                // `ANY(string_to_array($2, ','))` casts each text element
                // to uuid via the column's natural cast. The values are
                // sanitised through `Uuid::parse_str` above so the comma
                // join is injection-safe.
                let joined = uuids.join(",");
                // EV-BE-DEVICE-ENROL-TOKEN-JOIN — see project-scoped branch.
                sqlx::query(
                    "SELECT DISTINCT d.device_id, d.tenant_id, d.machine_id, \
                     d.machine_hostname, d.platform, d.launcher_version, \
                     d.installed_agents, d.status, d.enrolled_at, \
                     d.last_heartbeat_at, d.policy_version, \
                     d.enrol_token_id, ak.enrol_scope AS enrol_token_scope, ak.label AS enrol_token_label, \
                     d.fleet_id::text AS fleet_id, f.name AS fleet_name, \
                 d.engine_version, d.engine_build_id, d.engine_platform, d.engine_reported_at, \
                 f.engine_target_version AS fleet_engine_target, \
                 f.engine_min_version AS fleet_engine_min, \
                 (SELECT pe.engine_target_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_target, \
                 (SELECT pe.engine_min_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_min \
                     FROM devices d \
                     JOIN agents a ON a.device_id = d.device_id \
                     JOIN projects p ON p.project_id = a.project_id \
                     LEFT JOIN api_keys ak ON ak.id = d.enrol_token_id \
                       AND ak.purpose = 'launcher_enrol' \
                     LEFT JOIN fleets f ON f.id = d.fleet_id \
                     WHERE d.tenant_id = $1 \
                       AND a.project_id::text = ANY(string_to_array($2, ',')) \
                       AND p.deleted_at IS NULL \
                     ORDER BY d.enrolled_at DESC",
                )
                .bind(&op.tenant_id)
                .bind(&joined)
                .fetch_all(&state.pool)
                .await
                .map_err(AgentumError::Database)?
            } else {
                // Tenant-wide. Reached by TenantAdmin / TenantOwner /
                // TenantAuditor / legacy `OperatorRole::Admin`+.
                // EV-BE-DEVICE-ENROL-TOKEN-JOIN — left-JOIN api_keys via
                // mig-141's `enrol_token_id` column. LEFT JOIN preserves
                // pre-mig-141 rows (NULL enrol_token_id → both fields
                // serialize as null).
                sqlx::query(
                    "SELECT d.device_id, d.tenant_id, d.machine_id, \
                     d.machine_hostname, d.platform, d.launcher_version, \
                     d.installed_agents, d.status, d.enrolled_at, \
                     d.last_heartbeat_at, d.policy_version, \
                     d.enrol_token_id, ak.enrol_scope AS enrol_token_scope, ak.label AS enrol_token_label, \
                     d.fleet_id::text AS fleet_id, f.name AS fleet_name, \
                 d.engine_version, d.engine_build_id, d.engine_platform, d.engine_reported_at, \
                 f.engine_target_version AS fleet_engine_target, \
                 f.engine_min_version AS fleet_engine_min, \
                 (SELECT pe.engine_target_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_target, \
                 (SELECT pe.engine_min_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_min \
                     FROM devices d \
                     LEFT JOIN api_keys ak ON ak.id = d.enrol_token_id \
                       AND ak.purpose = 'launcher_enrol' \
                     LEFT JOIN fleets f ON f.id = d.fleet_id \
                     WHERE d.tenant_id = $1 \
                     ORDER BY d.enrolled_at DESC",
                )
                .bind(&op.tenant_id)
                .fetch_all(&state.pool)
                .await
                .map_err(AgentumError::Database)?
            }
        }
        (None, Some(_)) => unreachable!("guarded by the DTO check above"),
    };

    use sqlx::Row;
    let devices: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let installed_str: String = r.get("installed_agents");
            let installed: serde_json::Value =
                serde_json::from_str(&installed_str).unwrap_or(serde_json::json!([]));
            // EV-BE-DEVICE-ENROL-TOKEN-JOIN — both columns are nullable
            // (column added in mig 141; pre-mig-141 rows + devices not
            // minted from a launcher_enrol token surface as `null`).
            // `try_get::<String, _>` returns `Ok(_)` only on non-NULL,
            // so a NULL `enrol_token_id` round-trips to JSON `null`.
            let enrol_token_id = r.try_get::<String, _>("enrol_token_id").ok();
            let enrol_token_scope = r.try_get::<String, _>("enrol_token_scope").ok();
            // N22 — the enrol token's operator-chosen label (`api_keys.label`,
            // e.g. "device · my-laptop") so the Add-device wizard can match
            // the device it just enrolled by the token it minted.
            let enrol_token_label = r.try_get::<String, _>("enrol_token_label").ok();
            // VG-16 — `fleet_id` (`::text` cast, null round-trips) surfaces the
            // device's fleet membership so the console renders it under the
            // fleet section instead of "Individual"; `fleet_name` is a
            // nice-to-have join so the UI needn't re-fetch the fleet list.
            let fleet_id = r.try_get::<String, _>("fleet_id").ok();
            let fleet_name = r.try_get::<String, _>("fleet_name").ok();
            // R09 (issue #9) — engine version reported by the device + the
            // effective (fleet → project) target / minimum.
            let opt = |c: &str| r.try_get::<String, _>(c).ok().filter(|v| !v.is_empty());
            let engine = engine_status(
                opt("engine_version").as_deref(),
                opt("fleet_engine_target")
                    .or_else(|| opt("project_engine_target"))
                    .as_deref(),
                opt("fleet_engine_min")
                    .or_else(|| opt("project_engine_min"))
                    .as_deref(),
            );
            serde_json::json!({
                "device_id": r.get::<String, _>("device_id"),
                "machine_hostname": r.get::<String, _>("machine_hostname"),
                "platform": r.get::<String, _>("platform"),
                "launcher_version": r.try_get::<String, _>("launcher_version").ok(),
                "installed_agents": installed,
                "status": r.get::<String, _>("status"),
                "enrolled_at": r.get::<String, _>("enrolled_at"),
                "last_heartbeat_at": r.try_get::<String, _>("last_heartbeat_at").ok(),
                "policy_version": r.get::<String, _>("policy_version"),
                "enrol_token_id": enrol_token_id,
                "enrol_token_scope": enrol_token_scope,
                "enrol_token_label": enrol_token_label,
                "fleet_id": fleet_id,
                "fleet_name": fleet_name,
                "engine_version": opt("engine_version"),
                "engine_build_id": opt("engine_build_id"),
                "engine_platform": opt("engine_platform"),
                "engine_reported_at": opt("engine_reported_at"),
                "engine_target_version": engine.target,
                "engine_min_version": engine.minimum,
                "engine_update_available": engine.update_available,
                "engine_below_minimum": engine.below_minimum,
            })
        })
        .collect();

    let total = devices.len();
    Ok(Json(DeviceListResponse { devices, total }))
}

/// Device-route project allowlist, agent-scoped-key aware.
///
/// Wraps `scope_access::allowed_project_ids_for_devices` (which resolves
/// `role_grants` by the caller's email and short-circuits to "unrestricted"
/// on an Admin+ key role). An agent-scoped API key is stored with its
/// creator's email and may carry an Admin role, so it would inherit the
/// creator's device visibility; it is confined to its own agent's runtime
/// actions instead, none of which reads devices → empty allowlist (the
/// callers render that as an empty list / 404). Unscoped callers are
/// unchanged.
pub(crate) async fn allowed_device_projects_for_op(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<std::collections::HashSet<String>>, ApiError> {
    if op.agent_scope.is_some() {
        return Ok(Some(std::collections::HashSet::new()));
    }
    crate::middleware::scope_access::allowed_project_ids_for_devices(
        &state.pool,
        &op.email,
        &op.tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
    .map_err(ApiError)
}

// ---------------------------------------------------------------------------
// Row-level workspace check for `GET /devices/:device_id` + policy GET/PUT.
// Devices have no `project_id` column; the check asserts the device hosts at
// least one agent whose `project_id` lives in the operator's allowlist. A
// miss returns 404 (kind-leak-safe — a scoped operator must NOT learn
// whether a device exists in a foreign workspace).
//
// Returns:
// * `Ok(())` when the operator is unrestricted (`Owner` / `SuperAdmin`
//   / legacy `Admin` / `TenantAuditReadCrossWorkspace`) OR the device
//   intersects the operator's project allowlist.
// * `Err(NotFound)` when the operator is scoped and the device has no
//   agent in any project they hold a grant on. The caller surfaces
//   this as 404; the API-error renderer maps it consistently.
pub(crate) async fn check_device_workspace_visibility(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    device_id: &str,
) -> Result<(), ApiError> {
    let allowed = allowed_device_projects_for_op(state, op).await?;

    let allowed = match allowed {
        // Owner / SuperAdmin / TenantAdmin / TenantAuditor — unrestricted.
        None => return Ok(()),
        Some(set) => set,
    };

    if allowed.is_empty() {
        // Scoped operator, zero project-plane grants → 404 (kind-leak-safe).
        return Err(ApiError(AgentumError::NotFound(
            "device :device_id".to_string(),
        )));
    }

    let uuids: Vec<String> = allowed
        .iter()
        .filter_map(|s| Uuid::parse_str(s).ok().map(|u| u.to_string()))
        .collect();
    if uuids.is_empty() {
        return Err(ApiError(AgentumError::NotFound(
            "device :device_id".to_string(),
        )));
    }
    let joined = uuids.join(",");

    // SELECT 1 ... LIMIT 1 — short-circuits on the first matching agent.
    let hit = sqlx::query(
        "SELECT 1 AS one FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE a.device_id = $1 \
           AND a.project_id::text = ANY(string_to_array($2, ',')) \
           AND p.deleted_at IS NULL \
         LIMIT 1",
    )
    .bind(device_id)
    .bind(&joined)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if hit.is_none() {
        // Device exists in this tenant but the operator's workspace has no
        // agent on it → 404, matching the kind-leak-safe contract.
        return Err(ApiError(AgentumError::NotFound(
            "device :device_id".to_string(),
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /devices/:device_id
// ---------------------------------------------------------------------------

async fn get_device(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Also pull policy_applied_at so the detail header can render scope.
    // EV-BE-DEVICE-ENROL-TOKEN-JOIN — left-JOIN api_keys via mig-141's
    // enrol_token_id column so the detail endpoint can surface
    // enrol_token_id + enrol_token_scope. LEFT JOIN preserves pre-mig-141
    // devices (both fields render as null).
    let row = sqlx::query(
        "SELECT d.device_id, d.tenant_id, d.machine_id, d.machine_hostname, d.platform, \
         d.launcher_version, d.installed_agents, d.status, d.enrolled_at, \
         d.last_heartbeat_at, d.policy_version, d.policy_applied_at, \
         d.enrol_token_id, ak.enrol_scope AS enrol_token_scope, ak.label AS enrol_token_label, \
         d.fleet_id::text AS fleet_id, f.name AS fleet_name, \
                 d.engine_version, d.engine_build_id, d.engine_platform, d.engine_reported_at, \
                 f.engine_target_version AS fleet_engine_target, \
                 f.engine_min_version AS fleet_engine_min, \
                 (SELECT pe.engine_target_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_target, \
                 (SELECT pe.engine_min_version FROM agents ae \
                    JOIN projects pe ON pe.project_id = ae.project_id \
                   WHERE ae.device_id = d.device_id AND ae.framework = 'device' LIMIT 1) \
                   AS project_engine_min \
         FROM devices d \
         LEFT JOIN api_keys ak ON ak.id = d.enrol_token_id \
           AND ak.purpose = 'launcher_enrol' \
         LEFT JOIN fleets f ON f.id = d.fleet_id \
         WHERE d.device_id = $1 AND d.tenant_id = $2",
    )
    .bind(&device_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    // Workspace gate on the tenant-row hit. Scoped operators who don't own
    // any agent on this device get a 404 (NOT 403) so existence in a
    // foreign workspace doesn't leak.
    check_device_workspace_visibility(&state, &op, &device_id).await?;

    // Inline the composite Shield health so the device-detail page does
    // not need a second round-trip to `/devices/:device_id/health`.
    // Authz + visibility are already enforced above; `fetch_health` is
    // a pure data fetch.
    let health =
        crate::routes::device_health::fetch_health(&state, &device_id, &op.tenant_id).await?;

    // D-1 / R-3: what the device enforces (its device agent's live policy +
    // revision) and whether it fetched it. Best-effort: a lookup failure
    // renders as "status unavailable" (null), never as a false "current".
    let enforcement = match device_enforcement(&state, &op.tenant_id, &device_id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(device_id = %device_id, error = %e, "device enforcement lookup failed");
            None
        }
    };

    use sqlx::Row;
    let installed_str: String = row.get("installed_agents");
    let installed: serde_json::Value =
        serde_json::from_str(&installed_str).unwrap_or(serde_json::json!([]));

    Ok(Json(serde_json::json!({
        "device_id": row.get::<String, _>("device_id"),
        "machine_hostname": row.get::<String, _>("machine_hostname"),
        "platform": row.get::<String, _>("platform"),
        "launcher_version": row.try_get::<String, _>("launcher_version").ok(),
        "installed_agents": installed,
        "status": row.get::<String, _>("status"),
        "enrolled_at": row.get::<String, _>("enrolled_at"),
        "last_heartbeat_at": row.try_get::<String, _>("last_heartbeat_at").ok(),
        "policy_version": row.get::<String, _>("policy_version"),
        // EV-BE-DEVICE-ENROL-TOKEN-JOIN — additive fields. NULL columns
        // serialize as JSON null via the Option round-trip.
        "policy_applied_at": row.try_get::<String, _>("policy_applied_at").ok(),
        "enrol_token_id": row.try_get::<String, _>("enrol_token_id").ok(),
        "enrol_token_scope": row.try_get::<String, _>("enrol_token_scope").ok(),
        // N22 — token label for wizard matching (see `list_devices`).
        "enrol_token_label": row.try_get::<String, _>("enrol_token_label").ok(),
        // VG-16 — fleet membership (`::text`, null round-trips) + joined name.
        "fleet_id": row.try_get::<String, _>("fleet_id").ok(),
        "fleet_name": row.try_get::<String, _>("fleet_name").ok(),
        // Task A4 — inline composite Shield health (see
        // docs/superpowers/plans/2026-06-05-audit-and-alert-page-iteration.md
        // §A4). Saves the frontend a follow-up `/devices/:id/health` call.
        "health": health,
        "enforcement": enforcement,
    })))
}

/// D-1 / R-3 — the enforcement state of a device, read from its device agent
/// (`framework = 'device'`, the principal the shield-proxy enforces): the
/// live Cedar policy hash and posture, the live revision, and what central
/// last served the device. `Ok(None)` when the device has no device agent.
pub(crate) async fn device_enforcement(
    state: &Arc<AppState>,
    tenant_id: &str,
    device_id: &str,
) -> Result<Option<serde_json::Value>, AgentumError> {
    // AnyPool cannot decode NULL into Option<String>: COALESCE + flags.
    #[allow(clippy::type_complexity)]
    let row: Option<(String, String, String, i32, String, String, String, i32)> = sqlx::query_as(
        "SELECT agent_id, name, COALESCE(governance_posture, ''), \
                CASE WHEN governance_posture IS NULL THEN 0 ELSE 1 END, \
                COALESCE(bundle_served_at, ''), COALESCE(bundle_served_policy_hash, ''), \
                COALESCE(bundle_served_posture, ''), \
                CASE WHEN bundle_served_posture IS NULL THEN 0 ELSE 1 END \
         FROM agents \
         WHERE device_id = $1 AND tenant_id = $2 AND framework = 'device' \
           AND status <> 'deleted' \
         ORDER BY created_at ASC LIMIT 1",
    )
    .bind(device_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    let Some((
        agent_id,
        agent_name,
        posture,
        has_posture,
        served_at,
        served_hash,
        served_posture,
        has_served_posture,
    )) = row
    else {
        return Ok(None);
    };
    let posture = (has_posture != 0).then_some(posture);
    let served_posture = (has_served_posture != 0).then_some(served_posture);
    let served_at = (!served_at.is_empty()).then_some(served_at);
    let served_hash = (!served_hash.is_empty()).then_some(served_hash);

    let policy_text =
        crate::routes::policies::load_bundle_policy_text(state, tenant_id, &agent_id).await?;
    // Same hash the bundle carries (`policy_hash` of the text, or of "").
    let live_hash = crate::cedar_review::bundle_policy_hash(policy_text.as_deref().unwrap_or(""));
    // Fail-closed: "current" only when both the policy and the posture the
    // device was last served match what is live now.
    let fetched_current = served_hash.as_deref() == Some(live_hash.as_str())
        && served_posture.as_deref() == Some(posture.as_deref().unwrap_or(""));

    let live_revision = match (Uuid::parse_str(tenant_id), Uuid::parse_str(&agent_id)) {
        (Ok(t), Ok(a)) => live_revision_summary(state, t, a).await?,
        _ => None,
    };

    Ok(Some(serde_json::json!({
        "agent_id": agent_id,
        "agent_name": agent_name,
        "governance_posture": posture,
        "has_policy": policy_text.is_some(),
        "policy_hash": policy_text.as_ref().map(|_| live_hash.clone()),
        "bundle_fetched_at": served_at,
        "bundle_policy_hash": served_hash,
        "fetched_current": fetched_current,
        "live_revision": live_revision,
    })))
}

/// `{revision_id, seq, state_changed_at}` of the agent's live revision.
/// `seq` matches the revisions list (1-based, by `submitted_at`).
async fn live_revision_summary(
    state: &Arc<AppState>,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> Result<Option<serde_json::Value>, AgentumError> {
    let pool = &state.workspaces_pg_pool;
    let live = agentum_revisions::dao::agent_revisions::get_live(pool, tenant_id, agent_id)
        .await
        .map_err(|e| AgentumError::Gateway(format!("live revision lookup: {e}")))?;
    let Some(live) = live else {
        return Ok(None);
    };
    let seq: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agent_revisions \
         WHERE tenant_id = $1 AND agent_id = $2 \
           AND (submitted_at < $3 OR (submitted_at = $3 AND revision_id <= $4))",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(live.submitted_at)
    .bind(live.revision_id)
    .fetch_one(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(Some(serde_json::json!({
        "revision_id": live.revision_id,
        "seq": seq,
        "state_changed_at": live.state_changed_at,
    })))
}

// ---------------------------------------------------------------------------
// PATCH /devices/:device_id  {fleet_id}
// ---------------------------------------------------------------------------

/// Resolve the `(project_id, workspace_id)` pairs that host a device, via
/// `agents.device_id → agents.project_id → projects.workspace_id`. Excludes
/// soft-deleted projects and agents with no project binding. A device may
/// host more than one project.
async fn device_hosting_projects(
    state: &Arc<AppState>,
    tenant_id: &str,
    device_id: &str,
) -> Result<Vec<(Uuid, Uuid)>, ApiError> {
    let rows = sqlx::query(
        "SELECT DISTINCT a.project_id::text AS project_id, p.workspace_id::text AS workspace_id \
         FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE a.device_id = $1 AND a.tenant_id = $2 AND p.deleted_at IS NULL",
    )
    .bind(device_id)
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    use sqlx::Row;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let p_text: String = r.get("project_id");
        let w_text: String = r.get("workspace_id");
        if let (Ok(p), Ok(w)) = (Uuid::parse_str(&p_text), Uuid::parse_str(&w_text)) {
            out.push((p, w));
        }
    }
    Ok(out)
}

/// Inline `Action::ProjectDevicesWrite` check at a project scope, mirroring
/// the enrol-token mint gate (`launcher.rs`): resolve the workspace's
/// `cascade_tenant_admins` flag, then the operator's effective actions.
async fn operator_can_write_devices(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<bool, ApiError> {
    let resource = crate::middleware::scope_access::ResourceRef::Project {
        tenant_id: op.tenant_id.clone(),
        workspace_id,
        project_id,
        cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
            &state.workspaces_pg_pool,
            workspace_id,
            &op.tenant_id,
        )
        .await,
    };
    // Scope-aware: an agent-scoped key never writes devices with its
    // creator's grants.
    let actions = crate::middleware::scope_access::effective_actions_for_op(state, op, &resource)
        .await
        .map_err(ApiError)?;
    Ok(actions.contains(&crate::middleware::scope_access::Action::ProjectDevicesWrite))
}

/// `PATCH /devices/:device_id` — set or clear a device's fleet membership
/// (VG-16). Body `{ "fleet_id": "<uuid>" }` places the device in a fleet;
/// `{ "fleet_id": null }` (or `{}`) clears it back to "Individual".
///
/// This route is mounted on the tenant-wide device router (no per-project
/// `scope_access` middleware — the URL has no `project_id`), so RBAC is
/// enforced INLINE against `Action::ProjectDevicesWrite` at the project
/// scope, mirroring the fleets-CRUD gate: a device-move is a device-write
/// concern. The device→project link is derived via
/// `agents.device_id → agents.project_id`.
///
/// Validation: the target fleet must belong to the device's `(tenant,
/// project)` — a fleet whose project does not host this device is rejected
/// with 404, matching `get_device`'s kind-leak-safe foreign-scope contract.
async fn set_device_fleet(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
    Json(req): Json<SetDeviceFleetRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // 1. Device must exist in the caller's tenant. 404 otherwise.
    let exists =
        sqlx::query("SELECT 1 AS one FROM devices WHERE device_id = $1 AND tenant_id = $2")
            .bind(&device_id)
            .bind(&op.tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if exists.is_none() {
        return Err(ApiError(AgentumError::NotFound(
            "device :device_id".to_string(),
        )));
    }

    // 2. The device's hosting projects (via agents.device_id → project_id).
    let hosting = device_hosting_projects(&state, &op.tenant_id, &device_id).await?;

    match req.fleet_id {
        Some(fleet_id) => {
            // 3a. Resolve the target fleet's (project_id, workspace_id) in this
            //     tenant. Unknown fleet → 404.
            let fleet_row = sqlx::query(
                "SELECT f.project_id::text AS project_id, p.workspace_id::text AS workspace_id \
                 FROM fleets f \
                 JOIN projects p ON p.project_id = f.project_id \
                 WHERE f.id = $1::uuid AND f.tenant_id = $2 AND p.deleted_at IS NULL",
            )
            .bind(fleet_id.to_string())
            .bind(&op.tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            .ok_or_else(|| AgentumError::NotFound(format!("fleet {fleet_id}")))?;

            use sqlx::Row;
            let fleet_project = Uuid::parse_str(&fleet_row.get::<String, _>("project_id"))
                .map_err(|e| AgentumError::Database(sqlx::Error::Decode(Box::new(e))))?;
            let fleet_ws = Uuid::parse_str(&fleet_row.get::<String, _>("workspace_id"))
                .map_err(|e| AgentumError::Database(sqlx::Error::Decode(Box::new(e))))?;

            // 3b. The fleet's project MUST host this device — a foreign-project
            //     fleet is rejected with 404 (kind-leak-safe).
            if !hosting.iter().any(|(p, _)| *p == fleet_project) {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "fleet {fleet_id}"
                ))));
            }

            // 3c. Inline RBAC — ProjectDevicesWrite on the fleet's project.
            if !operator_can_write_devices(&state, &op, fleet_ws, fleet_project).await? {
                return Err(ApiError(AgentumError::PermissionDenied(format!(
                    "device_fleet: project.devices.write on project {fleet_project}"
                ))));
            }

            sqlx::query(
                "UPDATE devices SET fleet_id = $1::uuid \
                 WHERE device_id = $2 AND tenant_id = $3",
            )
            .bind(fleet_id.to_string())
            .bind(&device_id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

            Ok(Json(serde_json::json!({
                "device_id": device_id,
                "fleet_id": fleet_id.to_string(),
            })))
        }
        None => {
            // Clear back to Individual. Require ProjectDevicesWrite on at least
            // one hosting project so a scoped operator can't clear a device they
            // don't govern.
            let mut authorized = false;
            for (p, w) in &hosting {
                if operator_can_write_devices(&state, &op, *w, *p).await? {
                    authorized = true;
                    break;
                }
            }
            if !authorized {
                return Err(ApiError(AgentumError::PermissionDenied(
                    "device_fleet: project.devices.write required to clear fleet".to_string(),
                )));
            }

            sqlx::query(
                "UPDATE devices SET fleet_id = NULL \
                 WHERE device_id = $1 AND tenant_id = $2",
            )
            .bind(&device_id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

            Ok(Json(serde_json::json!({
                "device_id": device_id,
                "fleet_id": serde_json::Value::Null,
            })))
        }
    }
}

// ---------------------------------------------------------------------------
// GET /devices/:device_id/policy
// ---------------------------------------------------------------------------

async fn get_device_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Verify device exists and belongs to tenant.
    sqlx::query("SELECT device_id FROM devices WHERE device_id = $1 AND tenant_id = $2")
        .bind(&device_id)
        .bind(&op.tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    // Workspace gate after the tenant-row check. 404 on miss.
    check_device_workspace_visibility(&state, &op, &device_id).await?;

    let policy = load_device_tool_policy(&state.pool, &device_id).await;
    Ok(Json(policy))
}

// ---------------------------------------------------------------------------
// PUT /devices/:device_id/policy
// ---------------------------------------------------------------------------

async fn update_device_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
    Json(body): Json<UpdatePolicyRequest>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse as _;
    require_role(&op, OperatorRole::Operator)?;

    // R23 §8.1: tool lists and Gate-3 argument rules are no longer device
    // settings; they are Cedar rules (see `lupid policy migrate-gate3`).
    let retired = retired_fields(&body);
    if !retired.is_empty() {
        let names: Vec<&str> = retired.iter().map(|r| r.field).collect();
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": format!(
                    "retired device-policy field(s): {} — write the Cedar rule instead",
                    names.join(", ")
                ),
                "code": "retired_field",
                "fields": retired,
            })),
        )
            .into_response());
    }

    // Verify device exists and belongs to tenant.
    let device_row = sqlx::query(
        "SELECT device_id, policy_version FROM devices WHERE device_id = $1 AND tenant_id = $2",
    )
    .bind(&device_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    // Workspace gate after the tenant-row check (404 on miss),
    // PLUS a `ProjectDevicesWrite` action check that ensures the operator
    // holds *write* (not just read) grants. We re-evaluate
    // `effective_actions` against the device's owning project(s) so a
    // ProjectViewer in the right workspace still gets 403 here. Owner /
    // SuperAdmin / legacy `OperatorRole::Admin`+ short-circuit on the
    // first short-circuit inside `allowed_project_ids_for_devices`; the
    // additional write check below is only reached by scoped operators.
    check_device_workspace_visibility(&state, &op, &device_id).await?;

    if op.role < OperatorRole::Admin {
        // Scoped operator (Operator/Viewer header role) — gate the write
        // on `Action::ProjectDevicesWrite`. The operator must hold the
        // action on at least ONE project that owns an agent on this
        // device. Because devices may straddle projects (rare; usually
        // 1:1), we accept the first project that returns the action.
        //
        // SELECT distinct (project_id, workspace_id) for the device's
        // agents; for each, check `effective_actions`. Hitting Postgres
        // multiple times here is fine — the typical case is one project.
        #[derive(sqlx::FromRow)]
        struct DeviceProjectRow {
            project_id: String,
            workspace_id: String,
        }
        let proj_rows: Vec<DeviceProjectRow> = sqlx::query_as::<_, DeviceProjectRow>(
            "SELECT DISTINCT a.project_id::text AS project_id, \
                    p.workspace_id::text AS workspace_id \
             FROM agents a \
             JOIN projects p ON p.project_id = a.project_id \
             WHERE a.device_id = $1 \
               AND a.project_id IS NOT NULL \
               AND p.deleted_at IS NULL",
        )
        .bind(&device_id)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

        if proj_rows.is_empty() {
            // Device has no project-bound agents (legacy device).
            // Fall back to the legacy `OperatorRole::Operator` gate
            // (already passed above); allow the write.
        } else {
            let mut allowed_write = false;
            for r in &proj_rows {
                let ws_id = match Uuid::parse_str(&r.workspace_id) {
                    Ok(u) => u,
                    Err(_) => continue,
                };
                let p_id = match Uuid::parse_str(&r.project_id) {
                    Ok(u) => u,
                    Err(_) => continue,
                };
                let resource = crate::middleware::scope_access::ResourceRef::Project {
                    tenant_id: op.tenant_id.clone(),
                    workspace_id: ws_id,
                    project_id: p_id,
                    cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
                        &state.workspaces_pg_pool,
                        ws_id,
                        &op.tenant_id,
                    )
                    .await,
                };
                let actions = crate::middleware::scope_access::effective_actions_for_op(
                    &state, &op, &resource,
                )
                .await
                .map_err(ApiError)?;
                if actions.contains(&crate::middleware::scope_access::Action::ProjectDevicesWrite) {
                    allowed_write = true;
                    break;
                }
            }
            if !allowed_write {
                return Err(ApiError(AgentumError::PermissionDenied(format!(
                    "update_device_policy: project.devices.write on device {device_id}"
                ))));
            }
        }
    }

    use sqlx::Row;
    let current_version: String = device_row.get("policy_version");

    // Bump version: v0 -> v1, v1 -> v2, etc.
    let version_num: u64 = current_version
        .strip_prefix('v')
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let new_version = format!("v{}", version_num + 1);
    let now_str = Utc::now().to_rfc3339();

    let policy_id = Uuid::new_v4().to_string();

    // Atomically bump the policy: the INSERT (new version row) and the
    // `devices.policy_version` UPDATE must commit together. Without the
    // transaction, a failure between them leaves the device pointing at a
    // policy_version whose row does not exist (or an orphaned policy row the
    // device never adopts), and the next heartbeat sync reads inconsistent
    // state.
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // Insert new policy row.
    sqlx::query(
        "INSERT INTO device_tool_policies \
         (policy_id, device_id, policy_version, allowed_tools, blocked_tools, \
          allowed_providers, allowed_mcp_servers, argument_blocklist, \
          force_non_streaming, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(&policy_id)
    .bind(&device_id)
    .bind(&new_version)
    .bind(serde_json::to_string(&body.allowed_tools).unwrap_or_else(|_| "[\"*\"]".into()))
    .bind(serde_json::to_string(&body.blocked_tools).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&body.allowed_providers).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&body.allowed_mcp_servers).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&body.argument_blocklist).unwrap_or_else(|_| "[]".into()))
    .bind(if body.force_non_streaming { 1i64 } else { 0i64 })
    .bind(&now_str)
    .bind(&now_str)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Update device policy_version — triggers heartbeat policy sync.
    //
    // TODO: `devices.policy_applied_at` (migration 141) is the moment the
    // *launcher* acknowledged this version, NOT the moment it was set here.
    // The natural emission site is the heartbeat handler when the launcher
    // reports back with `policy_version == new_version`, so that change can
    // flow through the heartbeat path without coupling it to the
    // operator-facing policy PUT.
    sqlx::query("UPDATE devices SET policy_version = $1, updated_at = $2 WHERE device_id = $3")
        .bind(&new_version)
        .bind(&now_str)
        .bind(&device_id)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Emit audit event.
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::PolicyUpdated,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "update_device_policy".into(),
            resource: format!("device://{device_id}"),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "device_id": device_id,
                "from_version": current_version,
                "to_version": new_version,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(device_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "device_id": device_id,
        "policy_version": new_version,
        "updated": true,
    }))
    .into_response())
}

// ---------------------------------------------------------------------------
// POST /devices/:device_id/directive
// ---------------------------------------------------------------------------

async fn send_directive(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
    Json(body): Json<DirectiveRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Validate directive value.
    let valid_directives = ["pause", "resume", "terminate"];
    if !valid_directives.contains(&body.directive.as_str()) {
        return Err(ApiError(AgentumError::Config(format!(
            "invalid directive '{}': must be one of {:?}",
            body.directive, valid_directives
        ))));
    }

    // Verify device exists and belongs to tenant.
    let device_row = sqlx::query(
        "SELECT device_id, machine_hostname FROM devices WHERE device_id = $1 AND tenant_id = $2",
    )
    .bind(&device_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    use sqlx::Row;
    let machine_hostname: String = device_row.get("machine_hostname");

    // Find all active sessions for agents on this device.
    // Link: devices.machine_hostname -> agents.machine_hostname -> sessions.agent_id
    //
    // The agents sub-query MUST be tenant-scoped: `machine_hostname` is not
    // globally unique (many hosts are "localhost" / "ubuntu" / a laptop name),
    // so an un-scoped join would let a Tenant-A operator drive directives
    // (including `terminate`) into Tenant-B sessions whose agents happen to
    // share a hostname. The device row above is already tenant-checked; bind
    // the same `op.tenant_id` here so the session UPDATE can never cross tenants.
    let result = sqlx::query(
        "UPDATE sessions SET directive = $1 \
         WHERE agent_id IN ( \
             SELECT agent_id FROM agents WHERE machine_hostname = $2 AND tenant_id = $3 \
         ) AND status = 'active'",
    )
    .bind(&body.directive)
    .bind(&machine_hostname)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let affected = result.rows_affected();

    // If directive is terminate, also update device status.
    if body.directive == "terminate" {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            "UPDATE devices SET status = 'disconnected', updated_at = $1 WHERE device_id = $2",
        )
        .bind(&now_str)
        .bind(&device_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

        // N1 — `terminate` is the device-decommission path: burn the durable
        // device credential so a terminated host can no longer heartbeat /
        // subscribe / pull bundles. `pause` is reversible and keeps the key.
        // A later re-enrol (with a fresh enrol token) mints a new one.
        match revoke_device_api_keys(&state.pool, &op.tenant_id, &device_id).await {
            Ok(n) if n > 0 => state.db_api_key_cache.invalidate_all(),
            Ok(_) => {}
            Err(e) => {
                return Err(ApiError(AgentumError::Database(e)));
            }
        }
    } else if body.directive == "resume" {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query("UPDATE devices SET status = 'active', updated_at = $1 WHERE device_id = $2")
            .bind(&now_str)
            .bind(&device_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    } else if body.directive == "pause" {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query("UPDATE devices SET status = 'paused', updated_at = $1 WHERE device_id = $2")
            .bind(&now_str)
            .bind(&device_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    }

    // Emit audit event.
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "send_device_directive".into(),
            resource: format!("device://{device_id}"),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.3,
            detail: serde_json::json!({
                "device_id": device_id,
                "machine_hostname": machine_hostname,
                "directive": body.directive,
                "sessions_affected": affected,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(device_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "device_id": device_id,
        "directive": body.directive,
        "sessions_affected": affected,
    })))
}

// ---------------------------------------------------------------------------
// GET /devices/:device_id/access-requests
// ---------------------------------------------------------------------------

async fn list_access_requests(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Verify device belongs to tenant.
    sqlx::query("SELECT device_id FROM devices WHERE device_id = $1 AND tenant_id = $2")
        .bind(&device_id)
        .bind(&op.tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    let rows = sqlx::query(
        "SELECT request_id, device_id, requested_by, mcp_server_name, tool_name, \
         reason, status, decided_by, decided_at, created_at \
         FROM mcp_access_requests WHERE device_id = $1 ORDER BY created_at DESC",
    )
    .bind(&device_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    use sqlx::Row;
    let requests: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "request_id": r.get::<String, _>("request_id"),
                "device_id": r.get::<String, _>("device_id"),
                "requested_by": r.get::<String, _>("requested_by"),
                "mcp_server_name": r.get::<String, _>("mcp_server_name"),
                "tool_name": r.try_get::<String, _>("tool_name").ok(),
                "reason": r.get::<String, _>("reason"),
                "status": r.get::<String, _>("status"),
                "decided_by": r.try_get::<String, _>("decided_by").ok(),
                "decided_at": r.try_get::<String, _>("decided_at").ok(),
                "created_at": r.get::<String, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(requests))
}

// ---------------------------------------------------------------------------
// POST /devices/:device_id/access-requests/:request_id/decide
// ---------------------------------------------------------------------------

async fn decide_access_request(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((device_id, request_id)): Path<(String, String)>,
    Json(body): Json<DecideAccessRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Verify device belongs to tenant.
    sqlx::query("SELECT device_id FROM devices WHERE device_id = $1 AND tenant_id = $2")
        .bind(&device_id)
        .bind(&op.tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| AgentumError::NotFound("device :device_id".to_string()))?;

    // Verify request exists and belongs to this device, and is still pending.
    let req_row = sqlx::query(
        "SELECT request_id, status FROM mcp_access_requests \
         WHERE request_id = $1 AND device_id = $2",
    )
    .bind(&request_id)
    .bind(&device_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound("access request :request_id".to_string()))?;

    use sqlx::Row;
    let current_status: String = req_row.get("status");
    if current_status != "pending" {
        return Err(ApiError(AgentumError::Conflict(format!(
            "request already {current_status}"
        ))));
    }

    let new_status = if body.approved { "approved" } else { "denied" };
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        "UPDATE mcp_access_requests SET status = $1, decided_by = $2, decided_at = $3 \
         WHERE request_id = $4",
    )
    .bind(new_status)
    .bind(&op.email)
    .bind(&now_str)
    .bind(&request_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Emit audit event.
    let event_type = if body.approved {
        agentum_core::models::audit::AuditEventType::ApprovalGranted
    } else {
        agentum_core::models::audit::AuditEventType::ApprovalDenied
    };

    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "decide_mcp_access".into(),
            resource: format!("device://{device_id}/access-request/{request_id}"),
            outcome: new_status.into(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "request_id": request_id,
                "device_id": device_id,
                "decision": new_status,
                "reason": body.reason,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(device_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "request_id": request_id,
        "status": new_status,
        "decided_by": op.email,
    })))
}

/// Device-enrol kind gate. The device handshake accepts:
///   - `Endpoint` — on-VM / on-laptop device enrollment (the original path).
///   - `Infra` — K8s / cluster fleet enrollment (W3-S3). One project → N agent
///     members (1:N, inherited from migration 154); the `kind_locked_at` flip
///     is already kind-agnostic.
///
/// `Agent`-kind (R22/PDP sidecar) enrols through `/launcher/enroll`, not the
/// device handshake, so it stays rejected here. Any other kind is a
/// `ProjectKindMismatch`.
fn device_enrol_kind_accepted(kind: agentum_core::models::project::ProjectKind) -> bool {
    use agentum_core::models::project::ProjectKind;
    matches!(kind, ProjectKind::Endpoint | ProjectKind::Infra)
}

// ---------------------------------------------------------------------------
// POST /device/enroll
// ---------------------------------------------------------------------------

async fn enroll_device(
    State(state): State<Arc<AppState>>,
    operator: Option<Extension<OperatorIdentity>>,
    enrol_token: Option<Extension<crate::middleware::auth::EnrolTokenAuth>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<DeviceEnrollRequest>,
) -> Result<(StatusCode, Json<DeviceEnrollResponse>), ApiError> {
    // N22 — the raw enrol credential used for token attribution
    // (`devices.enrol_token_id`). Prefer the body field; fall back to the
    // `X-API-Key` header the auth middleware authenticated with, so a daemon
    // that sends the key only as a header still gets its device stamped with
    // the minting token on BOTH first-create and re-enrol.
    let body = DeviceEnrollRequest {
        api_key: enrol_credential_for_attribution(&body.api_key, &headers),
        ..body
    };
    // 1. Resolve caller identity. See launcher::enroll for rationale — this
    //    accepts both YAML-configured and DB-provisioned API keys by trusting
    //    the middleware-attached identity when present. `human_op` is `Some`
    //    only when a privileged human operator is present
    //    (Admin/Operator/SuperAdmin); the config-API-key path leaves it `None`
    //    and falls back to `verify_enroll_api_key` for the tenant binding.
    // Operator RANK or above (shared with `/launcher/enroll`): the old
    // equality list refused `Owner`, the tenant root.
    let human_op: Option<OperatorIdentity> = match operator.as_deref() {
        Some(op) if crate::routes::launcher::enrol_role_allowed(&op.role) => Some(op.clone()),
        _ => None,
    };
    // Device enrolment is an enrol-token / operator operation: it creates a
    // device row and its synthetic agent and mints a device key. An
    // agent-scoped key (an SDK runtime key, or a device key — which resumes
    // via `/device/session`, never re-enrols) has no business here, and on
    // the headless branch no project RBAC would stop it acting with its
    // creator's role. 403 before any lookup or write.
    if let Some(op) = human_op.as_ref() {
        crate::middleware::auth::reject_scoped_key(op)?;
    }
    let tenant_id_owned: String = match &human_op {
        Some(op) => op.tenant_id.clone(),
        None => {
            let matched_key =
                verify_enroll_api_key(&body.api_key, &state.api_keys).ok_or_else(|| {
                    ApiError(AgentumError::PermissionDenied("invalid api_key".into()))
                })?;
            matched_key
                .tenant_id
                .clone()
                .unwrap_or_else(|| SYSTEM_TENANT_ID_STR.to_string())
        }
    };
    let tenant_id: &str = &tenant_id_owned;

    // An enrol token authenticates as its minter's email, so the project RBAC
    // below would otherwise resolve the MINTER's grants on whatever project
    // the body names. A project-scoped token may only enrol into its own
    // project (or omit it and be auto-bound to it below); an unscoped token
    // may only enrol headless. Same rule as `/launcher/enroll`.
    if let Some(Extension(tok)) = enrol_token.as_ref() {
        let token_project =
            crate::routes::launcher::enrol_token_project_scope(&state.pool, &tok.key_id, tenant_id)
                .await?;
        crate::routes::launcher::enrol_token_body_scope_allowed(
            token_project.as_ref(),
            body.project_id,
            body.workspace_id,
        )?;
    }

    // Capture the `api_keys.id` of the launcher_enrol token that minted
    // this device (when one applies). The YAML/HMAC config path returns
    // `None`; human operator path (no launcher_enrol bearer) also returns
    // `None`. The FK column is nullable per migration 141 — `None` is a
    // legal write.
    // `enrol_token_id` is the FK persisted on `devices`. The token's project
    // scope (`token_scope`) is used below (C3-EP-3 G1) to auto-bind the
    // device-agent when the daemon omits `--project-id` but the launcher
    // token was minted against a project.
    // VG-16 — `token_fleet_id` carries the enrol-time fleet placement (set on
    // first-create only, below); `token_enrol_scope` (`"single"`/`"fleet"`)
    // drives the post-commit single-use revocation.
    let resolved_token = resolve_enrol_token_id(&state.pool, &body.api_key, tenant_id).await;
    let enrol_token_id: Option<String> = resolved_token.as_ref().map(|t| t.id.clone());
    let token_scope: Option<(String, String)> = resolved_token.as_ref().and_then(|t| {
        match (t.workspace_id.clone(), t.project_id.clone()) {
            (Some(w), Some(p)) => Some((w, p)),
            _ => None,
        }
    });
    let token_fleet_id: Option<String> = resolved_token.as_ref().and_then(|t| t.fleet_id.clone());
    let token_enrol_scope: Option<String> =
        resolved_token.as_ref().and_then(|t| t.enrol_scope.clone());

    // Input validation.
    if body.machine_hostname.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "machine_hostname must not be empty".into(),
        )));
    }
    if body.platform.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "platform must not be empty".into(),
        )));
    }

    // ── Mode-aware enrol guard ───────────────────────────────────────────
    // When the caller supplies a `project_id`, they MUST also declare the
    // owning `workspace_id` so the resolver can verify the operator holds
    // the per-workspace/project RBAC grant. Order of guards:
    //   1. DTO consistency: project_id Some + workspace_id None → 400
    //      `workspace_id_required_with_project_id`.
    //   2. Tenant + workspace + kind lookup: 404 on cross-tenant /
    //      cross-workspace / unknown project (never the kind sentinel).
    //   3. Workspace + group RBAC: when an OperatorIdentity is present
    //      (the human-operator path), the operator must hold
    //      `Action::WorkspaceProjectEnrol` at the project scope via the
    //      `effective_actions` resolver. 403 on miss. The pure API-key
    //      path (config-file enrol key, no `human_op`) skips this check
    //      because there is no operator identity to resolve actions for —
    //      tenant-binding is already enforced upstream by the API-key
    //      tenant match (`matched_key.tenant_id`).
    //   4. Kind plane check: device requires `ProjectKind::Endpoint`;
    //      400 with `project_kind_mismatch` otherwise. `/device/enroll`
    //      IS the lock-flip moment — see the `lock_kind_after_enrol` call
    //      at the end of the handler.
    // Tracks the (project_id, workspace_id) this device binds to, so step 3
    // below can link the synthetic device-agent into the project (the
    // project-scoped device list JOINs agents.device_id → devices.device_id and
    // agents.project_id → projects.project_id; without this link the device
    // enrols but never surfaces under the project — EV-BE-DEVICE-ENROL-TOKEN-JOIN).
    let mut bound_project: Option<(Uuid, Uuid)> = None;
    if let Some(p) = body.project_id {
        // The daemon's project-enrol command carries only `--project-id`
        // (project_id is globally unique). When `workspace_id` is omitted,
        // resolve the owning workspace from the project row rather than
        // rejecting — keeps the single-flag deploy command working.
        let ws_id = match body.workspace_id {
            Some(w) => w,
            None => crate::routes::projects::resolve_project_workspace_for_enrol(
                &state.pool,
                p,
                tenant_id,
            )
            .await?
            .ok_or_else(|| ApiError(AgentumError::NotFound(format!("project {p}"))))?,
        };

        match crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
            &state.pool,
            ws_id,
            p,
            tenant_id,
        )
        .await?
        {
            None => {
                return Err(ApiError(AgentumError::NotFound(format!("project {p}"))));
            }
            Some(kind) => {
                // Step 3 — workspace + group RBAC, only when a human
                // OperatorIdentity is present. The pure API-key path has no
                // operator → cannot resolve effective_actions.
                if let Some(op) = &human_op {
                    let resource = crate::middleware::scope_access::ResourceRef::Project {
                        tenant_id: tenant_id.to_string(),
                        workspace_id: ws_id,
                        project_id: p,
                        cascade_tenant_admins:
                            crate::routes::projects::lookup_cascade_for_workspace(
                                &state.workspaces_pg_pool,
                                ws_id,
                                tenant_id,
                            )
                            .await,
                    };
                    // `tenant_id` is `op.tenant_id` on this path, so the
                    // scope-aware resolver is a drop-in (agent-scoped keys
                    // are refused above in any case).
                    let actions = crate::middleware::scope_access::effective_actions_for_op(
                        &state, op, &resource,
                    )
                    .await
                    .map_err(ApiError)?;
                    if !actions
                        .contains(&crate::middleware::scope_access::Action::WorkspaceProjectEnrol)
                    {
                        return Err(ApiError(AgentumError::PermissionDenied(format!(
                            "device_enroll: workspace.project.enrol on project {p}"
                        ))));
                    }
                }

                // Step 4 — kind plane check. Accept Endpoint (on-VM device
                // enrol) OR Infra (K8s/cluster fleet enrol, W3-S3); any other
                // kind stays a ProjectKindMismatch.
                if !device_enrol_kind_accepted(kind) {
                    return Err(ApiError(AgentumError::ProjectKindMismatch {
                        project_id: p.to_string(),
                        requested_kind: "endpoint_or_infra",
                        project_kind: serde_json::to_value(kind)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_else(|| format!("{kind:?}")),
                        route: "device_enroll",
                    }));
                }
                bound_project = Some((p, ws_id));
            }
        }
    } else if let Some((ws_text, proj_text)) = &token_scope {
        // C3-EP-3 G1 — the daemon omitted `--project-id` but the launcher
        // token (`launcher_enrol`) was minted against a project scope. Route
        // the token's project/workspace through the SAME validation+binding
        // path the explicit `body.project_id` branch uses: the kind=Endpoint
        // check + kind-lock still apply. The pure API-key launcher path has
        // no human operator, so the WorkspaceProjectEnrol RBAC step is
        // intentionally skipped (mirrors the API-key branch above) — the
        // token's tenant binding is already enforced upstream.
        let ws_id = Uuid::parse_str(ws_text)
            .map_err(|e| ApiError(AgentumError::Database(sqlx::Error::Decode(Box::new(e)))))?;
        let p = Uuid::parse_str(proj_text)
            .map_err(|e| ApiError(AgentumError::Database(sqlx::Error::Decode(Box::new(e)))))?;

        match crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
            &state.pool,
            ws_id,
            p,
            tenant_id,
        )
        .await?
        {
            None => {
                return Err(ApiError(AgentumError::NotFound(format!("project {p}"))));
            }
            Some(kind) => {
                if !device_enrol_kind_accepted(kind) {
                    return Err(ApiError(AgentumError::ProjectKindMismatch {
                        project_id: p.to_string(),
                        requested_kind: "endpoint_or_infra",
                        project_kind: serde_json::to_value(kind)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_else(|| format!("{kind:?}")),
                        route: "device_enroll",
                    }));
                }
                bound_project = Some((p, ws_id));
            }
        }
    }

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let installed_agents_json =
        serde_json::to_string(&body.installed_agents).unwrap_or_else(|_| "[]".to_string());

    // Enrol soft-check: compute `os_mismatch` against the project's
    // `target_platforms`. Returns `false` when the caller did not bind a
    // `project_id` (legacy headless enrol — no constraint) or the project
    // row predates the platform constraint (TEXT[] column is NULL — no
    // constraint declared yet). We read the array via
    // `array_to_string(target_platforms, ',')` because the handler pool is
    // `sqlx::AnyPool`, which has no native Postgres TEXT[] decoder; the
    // INSERT side uses the reciprocal `string_to_array($N, ',')` (see
    // `crates/agentum-api/src/routes/projects.rs:1010`).
    let os_mismatch: bool = if let Some(p) = body.project_id {
        let csv: Option<String> = sqlx::query_scalar(
            "SELECT array_to_string(target_platforms, ',') \
             FROM projects WHERE project_id = $1::uuid",
        )
        .bind(p.to_string())
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        match csv {
            Some(joined) if !joined.is_empty() => {
                let parsed: Vec<agentum_core::models::project::TargetPlatform> = joined
                    .split(',')
                    .filter_map(|s| {
                        // Deserialize via serde_json by quoting the token;
                        // mirrors the lowercase serde repr of TargetPlatform.
                        serde_json::from_str::<agentum_core::models::project::TargetPlatform>(
                            &format!("\"{}\"", s.trim()),
                        )
                        .ok()
                    })
                    .collect();
                // No parseable entries => corrupt row; treat as no constraint.
                if parsed.is_empty() {
                    false
                } else {
                    detect_os_mismatch(&parsed, &body.platform)
                }
            }
            _ => false, // project row with NULL target_platforms — no constraint.
        }
    } else {
        false // headless enrol — no project binding, no constraint.
    };

    // M5 — persist the project binding on the `devices` row itself (not only
    // on the synthetic agent), for first-enrol AND re-enrol.
    let (scope_ws_bind, scope_proj_bind) = device_scope_binds(bound_project);

    // Ownership pre-check BEFORE any write: if this hostname's `device:<host>`
    // agent already exists, the caller must be allowed to bind it (same rule
    // as step 3 below), so a refused enrol leaves no `devices` row behind.
    if let Ok(existing) = state
        .registry
        .lookup_by_name(&format!("device:{}", body.machine_hostname), tenant_id)
        .await
    {
        if existing.tenant_id == tenant_id {
            let agent_id = existing.agent_id.to_string();
            match bound_project {
                Some((proj_id, _ws_id)) => {
                    ensure_device_agent_project(&state.pool, &agent_id, tenant_id, proj_id).await?;
                }
                None => {
                    ensure_device_agent_headless_bindable(&state.pool, &agent_id, tenant_id)
                        .await?;
                }
            }
        }
    }

    // 2. Find existing device by machine_id or create a new one.
    let device_id: String;
    // VG-16 — enrol-time fleet placement happens only on the INSERT branch
    // below so a re-enrol of the same machine_id never null-clobbers a fleet.
    // (N14: single-scope token revocation is no longer gated on first-create —
    // see the burn at the end of the handler.)

    if let Some(ref machine_id) = body.machine_id {
        // Try to find existing device by machine_id + tenant.
        let existing = sqlx::query(
            "SELECT device_id, policy_version FROM devices \
             WHERE machine_id = $1 AND tenant_id = $2",
        )
        .bind(machine_id)
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

        if let Some(row) = existing {
            use sqlx::Row;
            device_id = row.get("device_id");
            let _policy_version: String = row.get("policy_version");

            // Update existing device record. Refresh `enrol_token_id` ONLY
            // when we resolved a launcher enrol token bearer (re-enrol via
            // YAML key preserves prior attribution). Split into two UPDATEs
            // so a NULL bind doesn't clobber a prior attribution.
            if let Some(ref tok) = enrol_token_id {
                // Refresh os_mismatch on re-enrol (operator may have fixed
                // the install script or the project's target_platforms changed). Cheap
                // to recompute on every enrol since the lookup is one indexed SELECT.
                sqlx::query(
                    "UPDATE devices SET machine_hostname = $1, platform = $2, \
                     launcher_version = $3, installed_agents = $4, updated_at = $5, \
                     status = 'active', enrol_token_id = $6, os_mismatch = $7, \
                     workspace_id = COALESCE(NULLIF($8, ''), workspace_id), \
                     project_id = COALESCE(NULLIF($9, ''), project_id) \
                     WHERE device_id = $10",
                )
                .bind(&body.machine_hostname)
                .bind(&body.platform)
                .bind(body.launcher_version.as_deref())
                .bind(&installed_agents_json)
                .bind(&now_str)
                .bind(tok)
                .bind(os_mismatch)
                .bind(&scope_ws_bind)
                .bind(&scope_proj_bind)
                .bind(&device_id)
                .execute(&state.pool)
                .await
                .map_err(AgentumError::Database)?;
            } else {
                // Refresh os_mismatch on re-enrol (operator may have fixed
                // the install script or the project's target_platforms changed). Cheap
                // to recompute on every enrol since the lookup is one indexed SELECT.
                sqlx::query(
                    "UPDATE devices SET machine_hostname = $1, platform = $2, \
                     launcher_version = $3, installed_agents = $4, updated_at = $5, \
                     status = 'active', os_mismatch = $6, \
                     workspace_id = COALESCE(NULLIF($7, ''), workspace_id), \
                     project_id = COALESCE(NULLIF($8, ''), project_id) \
                     WHERE device_id = $9",
                )
                .bind(&body.machine_hostname)
                .bind(&body.platform)
                .bind(body.launcher_version.as_deref())
                .bind(&installed_agents_json)
                .bind(&now_str)
                .bind(os_mismatch)
                .bind(&scope_ws_bind)
                .bind(&scope_proj_bind)
                .bind(&device_id)
                .execute(&state.pool)
                .await
                .map_err(AgentumError::Database)?;
            }
        } else {
            // New device.
            device_id = Uuid::new_v4().to_string();

            // Persist `os_mismatch` on the new row. Column was added by
            // migration 143 with `NOT NULL DEFAULT FALSE`. VG-16 — set
            // `fleet_id` from the enrol token on this first create (NULL when
            // the token carries none); a re-enrol takes the UPDATE branch above
            // and never touches `fleet_id`.
            sqlx::query(
                "INSERT INTO devices \
                 (device_id, tenant_id, machine_id, machine_hostname, platform, \
                  launcher_version, installed_agents, enrolled_at, enrol_token_id, \
                  os_mismatch, fleet_id, workspace_id, project_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, '')::uuid, \
                  NULLIF($12, ''), NULLIF($13, ''))",
            )
            .bind(&device_id)
            .bind(tenant_id)
            .bind(machine_id)
            .bind(&body.machine_hostname)
            .bind(&body.platform)
            .bind(body.launcher_version.as_deref())
            .bind(&installed_agents_json)
            .bind(&now_str)
            .bind(enrol_token_id.as_deref())
            .bind(os_mismatch)
            .bind(token_fleet_id.as_deref().unwrap_or("")) // None→"" so NULLIF→uuid NULL (AnyPool typed-NULL fix)
            .bind(&scope_ws_bind)
            .bind(&scope_proj_bind)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
        }
    } else {
        // No machine_id — always create a new device.
        device_id = Uuid::new_v4().to_string();

        // Persist `os_mismatch` on the new row (see note above). VG-16 — set
        // `fleet_id` from the enrol token on this first create.
        sqlx::query(
            "INSERT INTO devices \
             (device_id, tenant_id, machine_id, machine_hostname, platform, \
              launcher_version, installed_agents, enrolled_at, enrol_token_id, \
              os_mismatch, fleet_id, workspace_id, project_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, '')::uuid, \
              NULLIF($12, ''), NULLIF($13, ''))",
        )
        .bind(&device_id)
        .bind(tenant_id)
        .bind(Option::<&str>::None)
        .bind(&body.machine_hostname)
        .bind(&body.platform)
        .bind(body.launcher_version.as_deref())
        .bind(&installed_agents_json)
        .bind(&now_str)
        .bind(enrol_token_id.as_deref())
        .bind(os_mismatch)
        .bind(token_fleet_id.as_deref().unwrap_or("")) // None→"" so NULLIF→uuid NULL (AnyPool typed-NULL fix)
        .bind(&scope_ws_bind)
        .bind(&scope_proj_bind)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    // 3. Create a synthetic "device agent" so the gateway infrastructure works
    //    (proxy_token requires an agent_id).
    let device_agent_name = format!("device:{}", body.machine_hostname);
    let agent = match state
        .registry
        .lookup_by_name(&device_agent_name, tenant_id)
        .await
    {
        Ok(existing) if existing.tenant_id == tenant_id => existing,
        _ => {
            let req = RegisterAgentRequest {
                name: device_agent_name,
                owner_email: "device@agentum.local".into(),
                purpose: format!("Device agent for {}", body.machine_hostname),
                framework: "device".into(),
                declared_tools: vec![],
                data_classes: vec![],
                trust_level: None,
                policy_profile: None,
                shared_user_model: false,
                auth_mode: Default::default(),
                capabilities: Default::default(),
                mint_scoped_key: None,
                scoped_key_expires_at: None,
            };
            let (agent, _enc_key) = state.registry.register(req, tenant_id).await?;
            agent
        }
    };

    // Ownership check on the tenant-wide name lookup above (the hostname is
    // client-supplied). With a project context the agent must be that
    // project's (or unbound); WITHOUT one it must be unbound — a headless
    // enrol can never take over (sessions, policy, audit attribution of) a
    // project's `device:<host>` agent. Same rule as /launcher/enroll (R98).
    match bound_project {
        Some((proj_id, _ws_id)) => {
            ensure_device_agent_project(
                &state.pool,
                &agent.agent_id.to_string(),
                tenant_id,
                proj_id,
            )
            .await?;
        }
        None => {
            ensure_device_agent_headless_bindable(
                &state.pool,
                &agent.agent_id.to_string(),
                tenant_id,
            )
            .await?;
        }
    }

    // 3b. Bind the synthetic device-agent into its project + device so the
    //     project-scoped device list surfaces this device. The list query
    //     JOINs agents.device_id → devices.device_id and agents.project_id →
    //     projects.project_id; without setting both, a project-enrolled device
    //     never appears under its project (EV-BE-DEVICE-ENROL-TOKEN-JOIN).
    if let Some((proj_id, _ws_id)) = bound_project {
        sqlx::query(
            "UPDATE agents SET project_id = $1::uuid, device_id = $2, updated_at = $3 \
             WHERE agent_id = $4 AND tenant_id = $5",
        )
        .bind(proj_id.to_string())
        .bind(&device_id)
        .bind(&now_str)
        .bind(agent.agent_id.to_string())
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    // 4. Create a session for the device agent.
    let session_uuid = Uuid::new_v4();
    let session_id = session_uuid.to_string();

    let passport = state
        .registry
        .get_passport_for_agent(&agent.agent_id)
        .await?;

    let (jwt, jwt_jti, _claims) = passport.issue_session_jwt(&agent, &session_id, vec![], None)?;

    // Resolve project scope so the device-enroll session row carries
    // workspace/project tags. Endpoint-plane agents typically have no
    // project assignment in v1 (projects are limited to SDK-onboarded
    // agents); resolver returns `None` and the columns stay NULL.
    let scope = state
        .agent_resolver
        .resolve(&agent.agent_id.to_string())
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    let (dev_ws_id, dev_prj_id): (Option<String>, Option<String>) = scope
        .as_ref()
        .map(|s| {
            (
                Some(s.workspace_id.to_string()),
                Some(s.project_id.to_string()),
            )
        })
        .unwrap_or((None, None));

    // Persist the session.
    match state
        .sessions
        .start(
            &agent.agent_id,
            &session_uuid,
            &jwt_jti,
            None,
            tenant_id,
            None,
            None,
            None,
            None,
            dev_ws_id.as_deref(),
            dev_prj_id.as_deref(),
        )
        .await
    {
        Ok(_) => {}
        Err(e) => {
            let _ = state
                .blocklist
                .revoke(&jwt_jti, "device_enroll_session_start_failed")
                .await;
            return Err(ApiError(e));
        }
    }

    // 5. Generate encrypted proxy_token.
    let proxy_ttl_secs: i64 = 3600; // 1 hour
    let expires_at = now.timestamp() + proxy_ttl_secs;
    let proxy_claims = ProxyTokenClaims {
        agent_id: agent.agent_id,
        tenant_id: tenant_id.to_string(),
        session_id: session_uuid,
        issued_at: now.timestamp(),
        expires_at,
    };
    let proxy_token = state.encryptor.proxy_token_encrypt(&proxy_claims)?;
    let proxy_token_expires_at = chrono::DateTime::from_timestamp(expires_at, 0)
        .unwrap_or(now)
        .to_rfc3339();

    // 6. Store device_id on the agent record for heartbeat lookups.
    let agent_id_str = agent.agent_id.to_string();
    sqlx::query(
        "UPDATE agents SET machine_id = $1, machine_hostname = $2, platform = $3, \
         launcher_version = $4, device_id = $5, updated_at = $6 WHERE agent_id = $7",
    )
    .bind(body.machine_id.as_deref())
    .bind(&body.machine_hostname)
    .bind(&body.platform)
    .bind(body.launcher_version.as_deref())
    .bind(&device_id)
    .bind(&now_str)
    .bind(&agent_id_str)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // 6b. Back-link the engine's launcher-enrol identity to the same
    //     device_id. The heartbeat handler at `routes/launcher.rs` looks up
    //     `(SELECT device_id FROM agents WHERE agent_id = $1)` keyed by the
    //     *launcher* session's agent_id — without this back-link the
    //     sub-select returns NULL and `devices.last_heartbeat_at` never
    //     updates. Shield runs two enrolments back-to-back:
    //       - `/launcher/enroll` → R98: resolves to THIS `device:<host>` agent
    //         (stamped in step 6 above), so nothing to bridge; pre-R98 it
    //         minted the tenant-wide "agentum-shield" row
    //       - `/device/enroll`   → the synthetic "device:<host>" agent
    //     R98: restricted to `identity_kind = 'engine'` rows (the legacy
    //     shield row a deployed daemon still heartbeats through from its
    //     enrollment cache). Other agents that merely share the machine_id
    //     (SDK-Lite launchers, other projects' agents) are NOT stamped — that
    //     made them leak into this device's views and attribution.
    if let Some(mid) = body.machine_id.as_deref() {
        if !mid.is_empty() {
            sqlx::query(ENGINE_BACKLINK_SQL)
                .bind(&device_id)
                .bind(&now_str)
                .bind(mid)
                .bind(tenant_id)
                .execute(&state.pool)
                .await
                .map_err(AgentumError::Database)?;
        }
    }

    // 6c. VG-17-S3 — auto-provision a permit-baseline Cedar policy for this
    //     device's synthetic device-agent (the black-hole guard that must exist
    //     before VG-17-S4 flips the endpoint fail-OPEN branches to deny). Keyed
    //     on the EXACT `agent.agent_id` the VG-17-S2 device-bundle route resolves
    //     (`framework = 'device'`, this device's `device_id` stamped above).
    //     Idempotent (only seeds when the agent has no policy) + fail-soft (a
    //     provision failure never fails an otherwise-successful enrol).
    apply_device_baseline_policy(&state, tenant_id, &agent_id_str, &device_id).await;

    // 7. Load tool policy for this device (or return default).
    let tool_policy = load_device_tool_policy(&state.pool, &device_id).await;

    // 8. Load approved MCP servers for this device.
    let approved_mcp_servers = load_approved_mcp_servers(&state.pool, &device_id).await;

    // Flip `kind_locked_at` on first successful endpoint enrol. Single SQL
    // UPDATE guarded by `WHERE kind_locked_at IS NULL` is race-safe against
    // concurrent enrols: the first wins, all later calls are no-ops.
    if let Some(p) = body.project_id {
        agentum_core::models::project::lock_kind_after_enrol(&state.pool, p).await?;
    }

    // N1 — mint (or re-use) the durable per-device credential. Runs after the
    // device row + synthetic agent are committed so the key can be scoped to
    // the exact `agent_id` the bundle route checks. Fail-soft: a mint failure
    // yields `(None, None)` and the enrol still succeeds.
    let (device_api_key, device_api_key_expires_at) = ensure_device_api_key(
        &state,
        tenant_id,
        &device_id,
        &agent_id_str,
        body.device_key_held,
    )
    .await;

    // VG-16 / N14 — single-scope enrol-token revocation. A `single`-scope
    // enrol token is a one-shot credential: it must be burned on the FIRST
    // SUCCESSFUL enrol that used it, so a leaked token can't enrol an
    // unbounded fleet and the wizard's "auto-revoked the moment the device
    // checks in" promise holds. This runs AFTER the device row committed
    // above and is fail-soft (a revoke failure must not fail an otherwise-
    // successful enrol).
    //
    // N14: this used to be gated on `created_new_device`, which left the token
    // live for its full TTL whenever the machine already had a `devices` row
    // (re-install / re-enrol of the same machine_id). A re-enrol is still a
    // successful consumption of the token, so it burns too. The daemon no
    // longer needs the enrol token after this call — it uses the durable
    // device key above for heartbeat / SSE / policy pulls. The
    // `enrol_scope = 'single'` predicate in the UPDATE is defence-in-depth:
    // `fleet`-scope tokens are never revoked here.
    if token_enrol_scope.as_deref() == Some("single") {
        if let Some(ref tok_id) = enrol_token_id {
            match burn_single_scope_enrol_token(&state.pool, tok_id).await {
                Ok(true) => {
                    // Drop the cached (un-revoked) key so the next auth re-reads
                    // the revoked row and rejects a second enrol with a 401.
                    state.db_api_key_cache.invalidate_all();
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(
                        token_id = %tok_id,
                        error = %e,
                        "single-scope enrol-token revoke failed (fail-soft)"
                    );
                }
            }
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(DeviceEnrollResponse {
            device_id,
            // GR-04 (api half): return the authoritative tenant so endpoint
            // daemons stop falling back to the hardcoded "tenant-demo".
            tenant_id: tenant_id_owned.clone(),
            session_jwt: jwt,
            proxy_token,
            proxy_token_expires_at,
            tool_policy,
            approved_mcp_servers,
            // H5 — surface the project-bound synthetic device-agent id.
            agent_id: enrol_response_agent_id(bound_project.is_some(), &agent_id_str),
            device_api_key,
            device_api_key_expires_at,
        }),
    ))
}

/// N14 — burn a `single`-scope launcher enrol token after the enrol that
/// consumed it succeeded. Returns `Ok(true)` when this call flipped the row
/// to revoked, `Ok(false)` when it was already revoked or is not
/// `single`-scope (the `enrol_scope = 'single'` predicate is defence-in-depth
/// so a `fleet` token can never be burned through this path). The caller
/// owns cache invalidation.
pub(crate) async fn burn_single_scope_enrol_token(
    pool: &sqlx::AnyPool,
    token_id: &str,
) -> Result<bool, sqlx::Error> {
    let now = Utc::now().to_rfc3339();
    let res = sqlx::query(
        "UPDATE api_keys SET revoked_at = $1 \
         WHERE id = $2 AND enrol_scope = 'single' AND revoked_at IS NULL",
    )
    .bind(&now)
    .bind(token_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

// ---------------------------------------------------------------------------
// N1 — durable per-device credential
// ---------------------------------------------------------------------------

/// `api_keys.purpose` discriminator for the durable per-device credential.
/// Sibling of `'agent'` (operator/admin/SDK keys) and `'launcher_enrol'`
/// (one-shot enrol tokens). `api_keys.purpose` carries no CHECK constraint
/// (migration 144), so no schema change is needed for the new value.
pub(crate) const DEVICE_API_KEY_PURPOSE: &str = "device";

/// Lifetime of a freshly minted device credential. Long-lived by design (the
/// whole point is to outlive the 1h enrol token); a re-enrol within the last
/// `DEVICE_API_KEY_RENEW_WINDOW_DAYS` days — or after expiry — mints a fresh
/// key so a well-behaved daemon never observes a lapse. Explicit rotation
/// (operator-driven, or the daemon re-enrolling on a 401) is a follow-up.
pub(crate) const DEVICE_API_KEY_TTL_DAYS: i64 = 365;

/// When an active device key has less than this many days left, a re-enrol
/// revokes it and mints a replacement instead of re-using it.
pub(crate) const DEVICE_API_KEY_RENEW_WINDOW_DAYS: i64 = 30;

/// `api_keys.email` for device credentials (the column is `NOT NULL`; the
/// synthetic device-agent uses the same owner address).
const DEVICE_API_KEY_EMAIL: &str = "device@agentum.local";

/// `api_keys.created_by` / audit actor for device credentials.
const DEVICE_API_KEY_ACTOR: &str = "system:device_enroll";

/// Label of the device credential row. The partial unique index
/// `idx_api_keys_tenant_label_active (tenant_id, label) WHERE revoked_at IS
/// NULL` therefore guarantees at most ONE active device key per device —
/// which is also why [`ensure_device_api_key`] must revoke a stale row before
/// inserting its replacement.
pub(crate) fn device_api_key_label(device_id: &str) -> String {
    format!("device:{device_id}")
}

/// An active (`revoked_at IS NULL`, not yet expired) device credential row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveDeviceApiKey {
    pub id: String,
    /// `api_keys.agent_scope` — the synthetic device-agent the key is bound to.
    pub agent_scope: Option<String>,
    /// RFC 3339 expiry (normalised from the DB's TEXT cast).
    pub expires_at: Option<String>,
}

/// Look up the active device credential for `(tenant_id, device_id)`, if any.
/// Expired rows are excluded (the caller sweeps them via
/// [`revoke_expired_device_api_keys`]).
pub(crate) async fn find_active_device_api_key(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<Option<ActiveDeviceApiKey>, sqlx::Error> {
    use sqlx::Row;
    let label = device_api_key_label(device_id);
    let row = sqlx::query(
        "SELECT id, agent_scope, CAST(expires_at AS TEXT) AS expires_at \
         FROM api_keys \
         WHERE tenant_id = $1 AND purpose = $2 AND label = $3 \
           AND revoked_at IS NULL \
           AND (expires_at IS NULL OR expires_at > now()) \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(DEVICE_API_KEY_PURPOSE)
    .bind(&label)
    .fetch_optional(pool)
    .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    Ok(Some(ActiveDeviceApiKey {
        id: r.try_get::<String, _>("id")?,
        agent_scope: r
            .try_get::<Option<String>, _>("agent_scope")
            .unwrap_or(None),
        expires_at: r
            .try_get::<Option<String>, _>("expires_at")
            .unwrap_or(None)
            .map(|s| {
                crate::middleware::auth::parse_db_timestamp(&s)
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or(s)
            }),
    }))
}

/// Revoke device credentials for this device that have EXPIRED but were never
/// revoked. Needed before minting a replacement because the active-label
/// unique index treats an expired-but-unrevoked row as still occupying the
/// label. Returns the number of rows revoked.
pub(crate) async fn revoke_expired_device_api_keys(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<u64, sqlx::Error> {
    let now = Utc::now().to_rfc3339();
    let label = device_api_key_label(device_id);
    let res = sqlx::query(
        "UPDATE api_keys SET revoked_at = $1 \
         WHERE tenant_id = $2 AND purpose = $3 AND label = $4 \
           AND revoked_at IS NULL \
           AND expires_at IS NOT NULL AND expires_at <= now()",
    )
    .bind(&now)
    .bind(tenant_id)
    .bind(DEVICE_API_KEY_PURPOSE)
    .bind(&label)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Revoke EVERY active device credential for `(tenant_id, device_id)`,
/// regardless of expiry. Used when a device is decommissioned (`terminate`
/// directive) and before re-minting a key whose `agent_scope` no longer
/// matches the device's synthetic agent. Returns the number of rows revoked.
/// The caller owns `db_api_key_cache` invalidation.
pub(crate) async fn revoke_device_api_keys(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<u64, sqlx::Error> {
    let now = Utc::now().to_rfc3339();
    let label = device_api_key_label(device_id);
    // R07: also revoke keys still inside their rotation grace window
    // (`device:<id>#rotated:<key_id>`), so terminate cuts EVERY live key.
    let res = sqlx::query(
        "UPDATE api_keys SET revoked_at = $1 \
         WHERE tenant_id = $2 AND purpose = $3 \
           AND (label = $4 OR label LIKE $5) AND revoked_at IS NULL",
    )
    .bind(&now)
    .bind(tenant_id)
    .bind(DEVICE_API_KEY_PURPOSE)
    .bind(&label)
    .bind(format!("{label}#rotated:%"))
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Outcome of [`mint_device_api_key`]. `plaintext` is surfaced exactly once.
pub(crate) struct MintedDeviceApiKey {
    pub key_id: String,
    pub plaintext: String,
    pub expires_at: chrono::DateTime<Utc>,
}

/// Insert a fresh `purpose = 'device'` `api_keys` row bound to the device's
/// synthetic agent. `role = 'operator'` is the lowest role that clears every
/// route the daemon needs: `/sessions/:id/heartbeat` (any authenticated key),
/// `/policy/stream` (tenant-filtered, no role gate), and
/// `GET /policies/:agent_id?bundle=true` (`Viewer` + `require_agent_scope_match`,
/// satisfied by `agent_scope = agent_id`). Same plaintext alphabet / Argon2
/// settings / fingerprint as every other `api_keys` row so
/// `middleware::auth::verify_db_api_key` accepts it unchanged.
///
/// Callers must have cleared any active row for this label first (see
/// [`ensure_device_api_key`]) or the active-label unique index rejects the
/// insert. Does NOT invalidate `db_api_key_cache` or emit audit — the
/// orchestrator does.
pub(crate) async fn mint_device_api_key(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    agent_id: &str,
) -> Result<MintedDeviceApiKey, ApiError> {
    let plaintext = crate::routes::admin_keys::generate_plaintext_key();
    let hash = crate::routes::admin_keys::argon2_hash(&plaintext)?;
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
    let key_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let expires_at = now + chrono::Duration::days(DEVICE_API_KEY_TTL_DAYS);
    let label = device_api_key_label(device_id);

    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
          agent_scope, expires_at, label, key_fingerprint, purpose) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CAST($9 AS TIMESTAMPTZ), $10, $11, $12)",
    )
    .bind(&key_id)
    .bind(tenant_id)
    .bind(OperatorRole::Operator.as_str())
    .bind(DEVICE_API_KEY_EMAIL)
    .bind(&hash)
    .bind(DEVICE_API_KEY_ACTOR)
    .bind(now.to_rfc3339())
    .bind(agent_id)
    .bind(expires_at.to_rfc3339())
    .bind(&label)
    .bind(&fingerprint)
    .bind(DEVICE_API_KEY_PURPOSE)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(MintedDeviceApiKey {
        key_id,
        plaintext,
        expires_at,
    })
}

/// Decide whether an existing active device key can be re-used for this
/// enrol. Pure so it is unit-testable: re-use requires the key to be bound to
/// the CURRENT synthetic agent (a hostname change re-creates the agent, and a
/// key scoped to the old one would fail `require_agent_scope_match` on the
/// bundle route) and to have more than [`DEVICE_API_KEY_RENEW_WINDOW_DAYS`]
/// of life left.
pub(crate) fn device_api_key_is_reusable(
    existing: &ActiveDeviceApiKey,
    agent_id: &str,
    now: chrono::DateTime<Utc>,
) -> bool {
    if existing.agent_scope.as_deref() != Some(agent_id) {
        return false;
    }
    match existing
        .expires_at
        .as_deref()
        .and_then(crate::middleware::auth::parse_db_timestamp)
    {
        // No expiry → reusable forever.
        None => existing.expires_at.is_none(),
        Some(exp) => exp - now > chrono::Duration::days(DEVICE_API_KEY_RENEW_WINDOW_DAYS),
    }
}

/// N1 — keep the active device key only while it is reusable AND the daemon
/// has not reported losing its plaintext (`device_key_held == Some(false)`,
/// e.g. after a purge / reinstall). Older daemons omit the field (`None`)
/// and keep the plain reuse rule.
pub(crate) fn keep_existing_device_key(reusable: bool, device_key_held: Option<bool>) -> bool {
    reusable && device_key_held != Some(false)
}

/// N1 orchestrator — returns `(plaintext, expires_at)` for the response:
///
/// * first enrol (no active key)            → `(Some(plaintext), Some(exp))`
/// * re-enrol, active key still good        → `(None, Some(exp))` (plaintext
///   is shown once; the daemon keeps its persisted copy)
/// * re-enrol, key expired / near expiry /
///   bound to a different agent             → revoke + re-mint → `(Some, Some)`
/// * any DB error                           → `(None, None)`, logged (fail-soft)
pub(crate) async fn ensure_device_api_key(
    state: &AppState,
    tenant_id: &str,
    device_id: &str,
    agent_id: &str,
    device_key_held: Option<bool>,
) -> (Option<String>, Option<String>) {
    // 1. Sweep expired-but-unrevoked rows so the label is free.
    if let Err(e) = revoke_expired_device_api_keys(&state.pool, tenant_id, device_id).await {
        tracing::warn!(%tenant_id, %device_id, error = %e,
            "device enroll: expired device-key sweep failed (fail-soft)");
        return (None, None);
    }

    // 2. Re-use an active key when it is still bound to this agent and not
    //    about to lapse.
    let existing = match find_active_device_api_key(&state.pool, tenant_id, device_id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(%tenant_id, %device_id, error = %e,
                "device enroll: active device-key lookup failed (fail-soft)");
            return (None, None);
        }
    };
    if let Some(existing) = existing {
        // Re-use only while the daemon still holds the plaintext; a daemon
        // that reports it lost it (reinstall) gets a fresh key below.
        if keep_existing_device_key(
            device_api_key_is_reusable(&existing, agent_id, Utc::now()),
            device_key_held,
        ) {
            return (None, existing.expires_at);
        }
        // Stale binding or inside the renew window: revoke, then re-mint.
        if let Err(e) = revoke_device_api_keys(&state.pool, tenant_id, device_id).await {
            tracing::warn!(%tenant_id, %device_id, key_id = %existing.id, error = %e,
                "device enroll: stale device-key revoke failed (fail-soft)");
            return (None, None);
        }
        state.db_api_key_cache.invalidate_all();
    }

    // 3. Mint.
    let minted = match mint_device_api_key(&state.pool, tenant_id, device_id, agent_id).await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(%tenant_id, %device_id, %agent_id, error = %e.0,
                "device enroll: device-key mint failed (fail-soft)");
            return (None, None);
        }
    };
    state.db_api_key_cache.invalidate_all();

    let expires_at_rfc = minted.expires_at.to_rfc3339();
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::ApiKeyMinted,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: DEVICE_API_KEY_ACTOR.into(),
            tool: "mint_device_api_key".into(),
            resource: format!("api_key://{}", minted.key_id),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.2,
            detail: serde_json::json!({
                "key_id": minted.key_id,
                "minted_role": OperatorRole::Operator.as_str(),
                "purpose": DEVICE_API_KEY_PURPOSE,
                "label": device_api_key_label(device_id),
                "agent_scope": agent_id,
                "device_id": device_id,
                "expires_at": expires_at_rfc,
            }),
            resource_id: Some(minted.key_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    tracing::info!(%tenant_id, %device_id, %agent_id, key_id = %minted.key_id,
        "device enroll: durable device api key minted");
    (Some(minted.plaintext), Some(expires_at_rfc))
}

/// H5 — the `agent_id` returned in [`DeviceEnrollResponse`]: the synthetic
/// device-agent's id when this enrol bound the device to a project, else
/// `None` (headless enrol keeps the legacy response shape).
pub(crate) fn enrol_response_agent_id(project_bound: bool, agent_id: &str) -> Option<String> {
    project_bound.then(|| agent_id.to_string())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// VG-17-S3 — auto-provision a permit-baseline Cedar policy for a freshly
/// enrolled device's synthetic device-agent (the black-hole guard that must
/// exist before VG-17-S4 flips the endpoint MCP/ws.connect fail-OPEN branches
/// to deny-under-Enforce).
///
/// **Principal contract (load-bearing).** The policy is written keyed on
/// `agent_id` — the `agents.agent_id` of the synthetic `device:<host>` agent
/// (`framework = "device"`) that `enroll_device` stamps as the device's primary
/// principal. That is the EXACT agent the VG-17-S2 device-bundle route resolves
/// (`GET /service/devices/:device_id/bundle`, which selects
/// `WHERE device_id = $1 AND tenant_id = $2 ORDER BY (framework = 'device') DESC`)
/// and the one VG-17-S4's deny-audit keys on. A principal mismatch here =
/// silent deny-all = the black-hole this slice exists to prevent.
///
/// **Idempotent (mirrors the SDK/endpoint default-policy "first register"
/// guard).** Seeds the baseline ONLY when the agent has no `cedar_policies`
/// row. A re-enrol therefore never duplicates the baseline nor clobbers an
/// operator-authored policy installed via `PUT /policies/:agent_id`.
///
/// **Not enforce-suppressed (unlike `apply_default_policy`).** The SDK/endpoint
/// register-time default is suppressed under `gateway_mode == "enforce"` so it
/// can't shadow a tighter operator rule. This baseline is the opposite concern:
/// enforce mode is EXACTLY when VG-17-S4's flip would black-hole a
/// policy-less device, so the permit-baseline must be written regardless of
/// gateway mode. It only ever lands when no policy already exists, so it still
/// cannot shadow an operator edit.
///
/// Uses the endpoint-kind default template (LLM-layer permit: prompt / tool /
/// mcp) so the shape matches the endpoint plane. Fail-soft: a baseline-provision
/// failure is logged and swallowed so it never fails an otherwise-successful
/// enrol (the device can still pull a bundle once an operator installs a policy).
pub(crate) async fn apply_device_baseline_policy(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    device_id: &str,
) {
    // Idempotency guard: only seed when the agent has no policy row. A re-enrol
    // (or a re-run after an operator edit) takes the early return and never
    // clobbers an existing policy. `get_policy` returns `Ok(None)` for a
    // policy-less agent.
    match state.policy.store().get_policy(tenant_id, agent_id).await {
        Ok(Some(_)) => {
            tracing::debug!(
                %tenant_id,
                %agent_id,
                %device_id,
                "device enroll: agent already has a policy; permit-baseline not re-seeded"
            );
            return;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(
                %tenant_id, %agent_id, %device_id, error = %e,
                "device enroll: policy lookup failed; permit-baseline not seeded (fail-soft)"
            );
            return;
        }
    }

    // Endpoint-kind default template: an LLM-layer permit (prompt / tool / mcp)
    // pinned to this synthetic device-agent's UUID.
    let rendered = match agentum_policy_bundle::render_endpoint_default_policy(agent_id) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                %tenant_id, %agent_id, %device_id, error = %e,
                "device enroll: endpoint default template render failed (fail-soft)"
            );
            return;
        }
    };
    if let Err(e) = state.policy.validate_policy_syntax(&rendered) {
        tracing::warn!(
            %tenant_id, %agent_id, %device_id, error = %e,
            "device enroll: permit-baseline failed Cedar validation (fail-soft)"
        );
        return;
    }
    if let Err(e) =
        crate::policy_validation::validate_policy_for_agent(state, tenant_id, agent_id, &rendered)
            .await
    {
        tracing::warn!(
            %tenant_id, %agent_id, %device_id, error = %e,
            "device enroll: permit-baseline refused by policy schema validation (fail-soft)"
        );
        return;
    }

    if let Err(e) = crate::cedar_policy_write::write_cedar_policy(
        state.policy.store(),
        tenant_id,
        agent_id,
        &rendered,
        "endpoint_default_permit",
        None,
        Some("system:device_enroll"),
    )
    .await
    {
        tracing::warn!(
            %tenant_id, %agent_id, %device_id, error = %e,
            "device enroll: permit-baseline write failed (fail-soft)"
        );
        return;
    }

    // Cross-replica reload: the `cedar_policies` DB trigger (migration 094) fires
    // `pg_notify('agentum_policy_reload', tenant_id)` on the write above, so peers
    // pick up the baseline. We still reload THIS process's engine so the bundle
    // route serves the new permit immediately. Per-tenant for non-system tenants;
    // global for the system tenant (mirrors `apply_default_policy`).
    let reload_result = if tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
        state.policy.reload_tenant(tenant_id).await
    } else {
        state.policy.reload().await
    };
    if let Err(e) = reload_result {
        tracing::warn!(
            %tenant_id, %agent_id, %device_id, error = %e,
            "device enroll: permit-baseline written but reload failed (fail-soft)"
        );
        // The write + NOTIFY still landed; peers/next-pull will see it.
    }

    // Invalidate the API-layer policy cache + bump generation, same as
    // `apply_default_policy`, so cached decisions re-evaluate against the
    // freshly-seeded baseline.
    state.policy_cache.invalidate_all();
    state
        .policy_generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    // Audit the auto-provision.
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::PolicyUpdated,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: "system:device_enroll".into(),
            tool: "auto_provision_device_baseline".into(),
            resource: format!("device://{device_id}"),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.0,
            detail: serde_json::json!({
                "device_id": device_id,
                "agent_id": agent_id,
                "policy_profile": "endpoint_default_permit",
                "reason": "vg-17-s3-black-hole-guard",
            }),
            resource_id: Some(device_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    tracing::info!(
        %tenant_id,
        %agent_id,
        %device_id,
        "device enroll: permit-baseline policy auto-provisioned for synthetic device agent"
    );
}

/// Load the latest tool policy for a device, or return a permissive default.
async fn load_device_tool_policy(pool: &sqlx::AnyPool, device_id: &str) -> serde_json::Value {
    let row = sqlx::query(
        "SELECT policy_version, allowed_tools, blocked_tools, allowed_providers, \
         allowed_mcp_servers, argument_blocklist, force_non_streaming \
         FROM device_tool_policies WHERE device_id = $1 \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await;

    match row {
        Ok(Some(r)) => {
            use sqlx::Row;
            serde_json::json!({
                "policy_version": r.get::<String, _>("policy_version"),
                "allowed_tools": serde_json::from_str::<serde_json::Value>(
                    &r.get::<String, _>("allowed_tools")
                ).unwrap_or(serde_json::json!(["*"])),
                "blocked_tools": serde_json::from_str::<serde_json::Value>(
                    &r.get::<String, _>("blocked_tools")
                ).unwrap_or(serde_json::json!([])),
                "allowed_providers": serde_json::from_str::<serde_json::Value>(
                    &r.get::<String, _>("allowed_providers")
                ).unwrap_or(serde_json::json!(["openai","anthropic","google"])),
                "allowed_mcp_servers": serde_json::from_str::<serde_json::Value>(
                    &r.get::<String, _>("allowed_mcp_servers")
                ).unwrap_or(serde_json::json!([])),
                "argument_blocklist": serde_json::from_str::<serde_json::Value>(
                    &r.get::<String, _>("argument_blocklist")
                ).unwrap_or(serde_json::json!([])),
                "force_non_streaming": r.get::<i64, _>("force_non_streaming") != 0,
            })
        }
        _ => {
            // Default permissive policy.
            serde_json::json!({
                "policy_version": "v0",
                "allowed_tools": ["*"],
                "blocked_tools": [],
                "allowed_providers": ["openai", "anthropic", "google"],
                "allowed_mcp_servers": [],
                "argument_blocklist": [],
                "force_non_streaming": false,
            })
        }
    }
}

/// Load approved MCP server configurations for a device.
async fn load_approved_mcp_servers(
    pool: &sqlx::AnyPool,
    device_id: &str,
) -> Vec<serde_json::Value> {
    let rows = sqlx::query(
        "SELECT request_id, mcp_server_name, tool_name, status, decided_at \
         FROM mcp_access_requests WHERE device_id = $1 AND status = 'approved'",
    )
    .bind(device_id)
    .fetch_all(pool)
    .await;

    match rows {
        Ok(rs) => {
            use sqlx::Row;
            rs.iter()
                .map(|r| {
                    serde_json::json!({
                        "request_id": r.get::<String, _>("request_id"),
                        "mcp_server_name": r.get::<String, _>("mcp_server_name"),
                        "tool_name": r.try_get::<String, _>("tool_name").ok(),
                        "approved_at": r.try_get::<String, _>("decided_at").ok(),
                    })
                })
                .collect()
        }
        Err(_) => vec![],
    }
}

/// EV-BE-DEVICE-ENROL-TOKEN-JOIN — resolve the `api_keys.id` of a
/// launcher-enrol token from the plaintext `body.api_key`. Returns `None`
/// when:
///   * `raw_key` is empty (no body-borne attribution).
///   * The fingerprint matches no row in `api_keys` with
///     `purpose='launcher_enrol'` AND `tenant_id` matches the caller AND
///     `revoked_at IS NULL`.
///   * The DB lookup errors (we never want to fail the device enrol just
///     because the attribution lookup tripped — the column was added
///     additively and tolerates NULL).
///
/// Resolves `api_keys.id` for the launcher enrol token that minted this
/// enrolment so we can persist the FK (`devices.enrol_token_id` per
/// migration 141). YAML/HMAC config keys, non-`launcher_enrol` DB keys,
/// and keys whose tenant does not match the resolved `tenant_id` all
/// return `None` (the `tenant_id` predicate is defence-in-depth so a
/// fingerprint collision can never return a foreign-tenant token id).
///
/// Timing: the lookup is a single indexed read against the partial index
/// `idx_api_keys_fingerprint` (mig 048); no Argon2 verify is performed
/// here because the auth middleware already accepted the request — we
/// just need to attribute it. A fingerprint collision (2^64 space) on a
/// row belonging to a different tenant is filtered by the `tenant_id`
/// predicate.
/// Resolved attributes of a matched `launcher_enrol` token, consumed by
/// [`enroll_device`]. `workspace_id`/`project_id` are the text scope
/// columns written by `mint_enrol_token` (`launcher.rs`, migration 136) —
/// `Some` only when the token was minted against a project scope; the
/// API-key launcher path uses them to auto-bind the device-agent to its
/// project (C3-EP-3 G1) even when the daemon omits `--project-id`.
/// `fleet_id` (migration 209) carries the optional enrol-time fleet
/// placement; `enrol_scope` (`"single"` | `"fleet"` | `None`) drives the
/// post-commit single-use revocation (VG-16).
pub(crate) struct ResolvedEnrolToken {
    pub(crate) id: String,
    pub(crate) workspace_id: Option<String>,
    pub(crate) project_id: Option<String>,
    pub(crate) fleet_id: Option<String>,
    pub(crate) enrol_scope: Option<String>,
}

#[cfg(test)]
mod n22_attribution_tests {
    use super::enrol_credential_for_attribution;
    use axum::http::HeaderMap;

    #[test]
    fn body_key_wins_when_present() {
        let mut h = HeaderMap::new();
        h.insert("X-API-Key", "hdr-key".parse().expect("hv"));
        assert_eq!(enrol_credential_for_attribution("body-key", &h), "body-key");
    }

    #[test]
    fn falls_back_to_x_api_key_header() {
        let mut h = HeaderMap::new();
        h.insert("X-API-Key", " hdr-key ".parse().expect("hv"));
        assert_eq!(enrol_credential_for_attribution("", &h), "hdr-key");
        assert_eq!(enrol_credential_for_attribution("  ", &h), "hdr-key");
    }

    #[test]
    fn empty_when_neither_present() {
        let h = HeaderMap::new();
        assert_eq!(enrol_credential_for_attribution("", &h), "");
    }
}

/// N22 — pick the raw enrol credential to attribute a device enrol to:
/// the JSON `api_key` when non-empty, else the `X-API-Key` header value.
/// Returns `""` when neither is present (→ no attribution, same as before).
pub(crate) fn enrol_credential_for_attribution(
    body_api_key: &str,
    headers: &axum::http::HeaderMap,
) -> String {
    if !body_api_key.trim().is_empty() {
        return body_api_key.to_string();
    }
    headers
        .get("X-API-Key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or_default()
        .to_string()
}

/// Resolve the matched `launcher_enrol` token for a raw enrol key.
pub(crate) async fn resolve_enrol_token_id(
    pool: &sqlx::AnyPool,
    raw_key: &str,
    tenant_id: &str,
) -> Option<ResolvedEnrolToken> {
    if raw_key.is_empty() {
        return None;
    }
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(raw_key);
    let row = sqlx::query(
        "SELECT id::text AS id, workspace_id::text AS workspace_id, \
                project_id::text AS project_id, fleet_id::text AS fleet_id, enrol_scope \
         FROM api_keys \
         WHERE key_fingerprint = $1 \
           AND tenant_id = $2 \
           AND purpose = 'launcher_enrol' \
           AND revoked_at IS NULL \
         LIMIT 1",
    )
    .bind(&fingerprint)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    use sqlx::Row;
    let id = row.try_get::<String, _>("id").ok()?;
    let workspace_id = row
        .try_get::<Option<String>, _>("workspace_id")
        .ok()
        .flatten();
    let project_id = row
        .try_get::<Option<String>, _>("project_id")
        .ok()
        .flatten();
    let fleet_id = row.try_get::<Option<String>, _>("fleet_id").ok().flatten();
    let enrol_scope = row
        .try_get::<Option<String>, _>("enrol_scope")
        .ok()
        .flatten();
    Some(ResolvedEnrolToken {
        id,
        workspace_id,
        project_id,
        fleet_id,
        enrol_scope,
    })
}

/// Verify the raw API key against all configured Argon2 hashes.
/// Returns the matching config entry if the key is valid and has admin/operator role.
fn verify_enroll_api_key<'a>(
    raw_key: &str,
    configs: &'a [ApiKeyConfig],
) -> Option<&'a ApiKeyConfig> {
    let argon2 = Argon2::default();
    let mut found: Option<&ApiKeyConfig> = None;

    for cfg in configs {
        let Ok(parsed) = PasswordHash::new(&cfg.key_hash) else {
            continue;
        };
        // Iterate all entries to avoid timing side-channels that leak position.
        if argon2.verify_password(raw_key.as_bytes(), &parsed).is_ok()
            && found.is_none()
            && (cfg.role == "admin" || cfg.role == "operator")
        {
            found = Some(cfg);
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/devices", get(list_devices))
        // PATCH shares the path with GET; `set_device_fleet` gates
        // `Action::ProjectDevicesWrite` inline (VG-16).
        .route(
            "/devices/:device_id",
            get(get_device).patch(set_device_fleet),
        )
        .route(
            "/devices/:device_id/health",
            get(crate::routes::device_health::get_health),
        )
        .route(
            "/devices/:device_id/policy",
            get(get_device_policy).put(update_device_policy),
        )
        .route("/devices/:device_id/directive", post(send_directive))
        .route(
            "/devices/:device_id/access-requests",
            get(list_access_requests),
        )
        .route(
            "/devices/:device_id/access-requests/:request_id/decide",
            post(decide_access_request),
        )
        .route("/device/enroll", post(enroll_device))
        // R07 (issue #7 / WS2) — device-key-authenticated session + renewal.
        .route("/device/session", post(device_session))
        .route("/device/key/renew", post(renew_device_key))
}

// ---------------------------------------------------------------------------
// R07 (issue #7 / WS2) — device credential lifecycle
// ---------------------------------------------------------------------------

/// How long a key replaced by `/device/key/renew` keeps authenticating, so
/// every endpoint process (daemon, shield-proxy, shippers — all re-read the
/// key file per request) has switched before the old key stops working.
pub(crate) const DEVICE_KEY_ROTATION_GRACE_HOURS: i64 = 24;

/// R07 — the device scope of the caller, or 403 when the request was not
/// authenticated with a per-device key.
fn require_device_scope(
    scope: Option<Extension<crate::middleware::DeviceScope>>,
    op: &OperatorIdentity,
) -> Result<crate::middleware::DeviceScope, ApiError> {
    let Some(Extension(scope)) = scope else {
        return Err(ApiError(AgentumError::PermissionDenied(
            "this route requires a per-device credential".into(),
        )));
    };
    // Defence in depth: the scope came from the same api_keys row as `op`.
    if op.agent_scope.as_deref() != Some(scope.agent_id.as_str()) {
        return Err(ApiError(AgentumError::PermissionDenied(
            "device credential agent scope mismatch".into(),
        )));
    }
    Ok(scope)
}

/// `POST /device/session` — a fresh engine session for the device's own
/// agent, authenticated by the device key alone.
///
/// The engine calls this on every start once it holds a device key, instead
/// of re-running `/launcher/enroll` with the (single-use, long since burned)
/// enrol token — so a restart never logs `ENROLLMENT FAILED` and never needs
/// a new token. A suspended / quarantined / decommissioned agent gets 403: a
/// restart must not mint a session for an agent central has stopped.
async fn device_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    scope: Option<Extension<crate::middleware::DeviceScope>>,
) -> Result<(StatusCode, Json<crate::routes::launcher::EnrollResponse>), ApiError> {
    let scope = require_device_scope(scope, &op)?;
    let agent_uuid = Uuid::parse_str(&scope.agent_id).map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "device credential carries a malformed agent scope".into(),
        ))
    })?;
    let agent = state.registry.lookup(&agent_uuid).await?;
    if agent.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(
            "device credential tenant mismatch".into(),
        )));
    }
    if !device_session_allowed(&agent.status) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "device agent is {:?}; no session issued",
            agent.status
        ))));
    }
    let sess = crate::routes::launcher::issue_engine_session(&state, &agent, &op.tenant_id).await?;
    tracing::info!(
        device_id = %scope.device_id,
        agent_id = %scope.agent_id,
        "device session issued from the device key (no re-enrol)"
    );
    Ok((
        StatusCode::OK,
        Json(crate::routes::launcher::EnrollResponse {
            agent_id: scope.agent_id,
            tenant_id: op.tenant_id.clone(),
            session_id: sess.session_id,
            session_jwt: sess.session_jwt,
            proxy_token: sess.proxy_token,
            proxy_token_expires_at: sess.proxy_token_expires_at,
            audit_api_key: None,
            refresh_token: None,
            engine_config: None,
            signature: None,
        }),
    ))
}

/// R09 (issue #9) — a device's engine version against its effective policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct EngineStatus {
    pub target: Option<String>,
    pub minimum: Option<String>,
    /// The device runs an older version than the target.
    pub update_available: bool,
    /// The device runs a version below the required minimum.
    pub below_minimum: bool,
}

/// R09 — compare `current` with `target` / `minimum` using the engine version
/// ordering. An unparseable or missing current version is treated as "unknown"
/// (both flags false) rather than guessed.
pub(crate) fn engine_status(
    current: Option<&str>,
    target: Option<&str>,
    minimum: Option<&str>,
) -> EngineStatus {
    use agentum_core::engine_version::EngineVersion;
    let cur = current.and_then(EngineVersion::parse);
    let older_than = |other: Option<&str>| match (&cur, other.and_then(EngineVersion::parse)) {
        (Some(c), Some(o)) => *c < o,
        _ => false,
    };
    EngineStatus {
        target: target.map(str::to_string),
        minimum: minimum.map(str::to_string),
        update_available: older_than(target),
        below_minimum: older_than(minimum),
    }
}

/// R07 — only a live agent gets a session on restart.
pub(crate) fn device_session_allowed(status: &agentum_core::models::agent::AgentStatus) -> bool {
    use agentum_core::models::agent::AgentStatus;
    matches!(
        status,
        AgentStatus::Active | AgentStatus::Provisioning | AgentStatus::Inactive
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct RenewDeviceKeyRequest {
    /// Rotate even when the key is not yet inside the renew window (operator
    /// / incident-driven rotation). Default false.
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Serialize)]
pub struct RenewDeviceKeyResponse {
    /// `true` when a new key was minted (plaintext returned once).
    pub renewed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_api_key: Option<String>,
    /// Expiry of the key the device should now hold.
    pub device_api_key_expires_at: Option<String>,
    /// When the previous key stops authenticating (`renewed` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_key_valid_until: Option<String>,
}

/// `POST /device/key/renew` — the device renews its own key with that key.
///
/// Outside the renew window (more than `DEVICE_API_KEY_RENEW_WINDOW_DAYS`
/// left) and without `force` this is a no-op that reports the current expiry,
/// so the engine can call it on a timer. Otherwise the current key is moved
/// to a rotated label with a short grace expiry and a fresh key is minted
/// under the canonical `device:<id>` label.
async fn renew_device_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    scope: Option<Extension<crate::middleware::DeviceScope>>,
    headers: axum::http::HeaderMap,
    body: Option<Json<RenewDeviceKeyRequest>>,
) -> Result<Json<RenewDeviceKeyResponse>, ApiError> {
    let scope = require_device_scope(scope, &op)?;
    let force = body.map(|Json(b)| b.force).unwrap_or(false);
    let tenant_id = op.tenant_id.as_str();
    let current = find_active_device_api_key(&state.pool, tenant_id, &scope.device_id)
        .await
        .map_err(AgentumError::Database)?;
    let Some(current) = current else {
        // The caller authenticated, so its key is live — it can only be a
        // rotated key inside its grace window. Do not mint a second lineage.
        return Err(ApiError(AgentumError::PermissionDenied(
            "this device key was already rotated; use the current key".into(),
        )));
    };
    // Only the CURRENT key may renew. A key already rotated out keeps
    // authenticating through its grace window, but must never be able to
    // rotate the live key away (a leaked old key would otherwise take over
    // the lineage).
    let presented = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !caller_is_active_device_key(&state.pool, &current.id, presented)
        .await
        .map_err(AgentumError::Database)?
    {
        return Err(ApiError(AgentumError::PermissionDenied(
            "this device key was already rotated; use the current key".into(),
        )));
    }
    if !force && device_api_key_is_reusable(&current, &scope.agent_id, Utc::now()) {
        return Ok(Json(RenewDeviceKeyResponse {
            renewed: false,
            device_api_key: None,
            device_api_key_expires_at: current.expires_at,
            previous_key_valid_until: None,
        }));
    }
    let grace_until =
        rotate_out_device_api_key(&state.pool, tenant_id, &scope.device_id, &current.id)
            .await
            .map_err(AgentumError::Database)?;
    let minted =
        mint_device_api_key(&state.pool, tenant_id, &scope.device_id, &scope.agent_id).await?;
    state.db_api_key_cache.invalidate_all();
    tracing::info!(
        device_id = %scope.device_id,
        old_key_id = %current.id,
        new_key_id = %minted.key_id,
        forced = force,
        "device API key renewed by the device"
    );
    Ok(Json(RenewDeviceKeyResponse {
        renewed: true,
        device_api_key: Some(minted.plaintext),
        device_api_key_expires_at: Some(minted.expires_at.to_rfc3339()),
        previous_key_valid_until: Some(grace_until.to_rfc3339()),
    }))
}

/// R07 — true when `presented` (the raw `X-API-Key`) is the active device key
/// `key_id` (fingerprint match against the stored row).
pub(crate) async fn caller_is_active_device_key(
    pool: &sqlx::AnyPool,
    key_id: &str,
    presented: &str,
) -> Result<bool, sqlx::Error> {
    if presented.is_empty() {
        return Ok(false);
    }
    let stored: Option<String> =
        sqlx::query_scalar("SELECT key_fingerprint FROM api_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let fp = crate::middleware::auth::compute_api_key_fingerprint(presented);
    Ok(stored.is_some_and(|s| crate::middleware::auth::constant_time_str_eq(&s, &fp)))
}

/// R07 — move the active device key `key_id` out of the canonical label (the
/// partial unique index allows one active `device:<id>` row) to
/// `device:<id>#rotated:<key_id>`, capping its expiry at now + grace. Returns
/// the grace deadline.
pub(crate) async fn rotate_out_device_api_key(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    key_id: &str,
) -> Result<chrono::DateTime<Utc>, sqlx::Error> {
    let grace = Utc::now() + chrono::Duration::hours(DEVICE_KEY_ROTATION_GRACE_HOURS);
    sqlx::query(
        "UPDATE api_keys SET label = $1, \
             expires_at = LEAST(COALESCE(expires_at, CAST($2 AS TIMESTAMPTZ)), CAST($2 AS TIMESTAMPTZ)) \
         WHERE id = $3 AND tenant_id = $4 AND purpose = $5 AND revoked_at IS NULL",
    )
    .bind(format!("{}#rotated:{key_id}", device_api_key_label(device_id)))
    .bind(grace.to_rfc3339())
    .bind(key_id)
    .bind(tenant_id)
    .bind(DEVICE_API_KEY_PURPOSE)
    .execute(pool)
    .await?;
    Ok(grace)
}

#[cfg(test)]
mod tests {
    //! `GET /devices?workspace_id&project_id` filter tests.
    //!
    //! Pure-logic invariants live here: action-enum membership, plane
    //! derivation, role coverage, structured-error code for the
    //! DTO-consistency 400, and JSON parsing of the query DTO. The
    //! full HTTP-level happy/sad paths (live JOINs against Postgres
    //! across devices ↔ agents ↔ projects) require a real `AppState`
    //! and a populated DB — those scenarios are marked `#[ignore]`
    //! and run under the integration tier, mirroring the style in
    //! `middleware/scope_access.rs`.
    use super::*;
    use crate::middleware::scope_access::{Action, ALL_ACTIONS};
    use agentum_core::models::role_grant::{Role, ScopeKind};

    #[test]
    fn gr04_enroll_response_carries_tenant_id() {
        // GR-04 (api half): the wire shape must surface the enrolling
        // tenant so endpoint daemons stop falling back to "tenant-demo".
        let resp = DeviceEnrollResponse {
            device_id: "dev-1".into(),
            tenant_id: "t-1".into(),
            session_jwt: "jwt".into(),
            proxy_token: "ptok".into(),
            proxy_token_expires_at: "2026-01-01T00:00:00Z".into(),
            tool_policy: serde_json::json!({}),
            approved_mcp_servers: vec![],
            agent_id: None,
            device_api_key: None,
            device_api_key_expires_at: None,
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(v["tenant_id"], "t-1");
        // H5 — headless enrol keeps the legacy wire shape: no `agent_id` key.
        assert!(v.get("agent_id").is_none());
        // N1 — no device key minted → both fields omitted (not `null`).
        assert!(v.get("device_api_key").is_none());
        assert!(v.get("device_api_key_expires_at").is_none());
    }

    #[test]
    fn h5_enroll_response_carries_bound_device_agent_id() {
        let resp = DeviceEnrollResponse {
            device_id: "dev-1".into(),
            tenant_id: "t-1".into(),
            session_jwt: "jwt".into(),
            proxy_token: "ptok".into(),
            proxy_token_expires_at: "2026-01-01T00:00:00Z".into(),
            tool_policy: serde_json::json!({}),
            approved_mcp_servers: vec![],
            agent_id: enrol_response_agent_id(true, "agent-b"),
            device_api_key: Some("ak_secret".into()),
            device_api_key_expires_at: Some("2027-01-01T00:00:00Z".into()),
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(v["agent_id"], "agent-b");
        // N1 — first-enrol shape carries the plaintext + expiry.
        assert_eq!(v["device_api_key"], "ak_secret");
        assert_eq!(v["device_api_key_expires_at"], "2027-01-01T00:00:00Z");
    }

    /// N1 — re-enrol shape: an active key exists, so the plaintext is withheld
    /// but the expiry is still surfaced for the daemon's renewal scheduling.
    #[test]
    fn n1_enroll_response_reenrol_withholds_plaintext_but_keeps_expiry() {
        let resp = DeviceEnrollResponse {
            device_id: "dev-1".into(),
            tenant_id: "t-1".into(),
            session_jwt: "jwt".into(),
            proxy_token: "ptok".into(),
            proxy_token_expires_at: "2026-01-01T00:00:00Z".into(),
            tool_policy: serde_json::json!({}),
            approved_mcp_servers: vec![],
            agent_id: None,
            device_api_key: None,
            device_api_key_expires_at: Some("2027-01-01T00:00:00Z".into()),
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        assert!(v.get("device_api_key").is_none());
        assert_eq!(v["device_api_key_expires_at"], "2027-01-01T00:00:00Z");
    }

    #[test]
    fn h5_enrol_response_agent_id_only_when_project_bound() {
        assert_eq!(
            enrol_response_agent_id(true, "agent-b").as_deref(),
            Some("agent-b")
        );
        assert_eq!(enrol_response_agent_id(false, "agent-b"), None);
    }

    #[test]
    fn m5_device_scope_binds_project_bound() {
        let p = Uuid::parse_str("11111111-1111-1111-1111-111111111111").expect("uuid");
        let w = Uuid::parse_str("22222222-2222-2222-2222-222222222222").expect("uuid");
        let (ws, proj) = device_scope_binds(Some((p, w)));
        assert_eq!(ws, w.to_string());
        assert_eq!(proj, p.to_string());
    }

    #[test]
    fn m5_device_scope_binds_headless_is_empty_for_nullif() {
        assert_eq!(device_scope_binds(None), (String::new(), String::new()));
    }

    #[test]
    fn ws_mc_11_devices_read_action_is_in_all_actions() {
        // Without ALL_ACTIONS membership the resolver silently never
        // grants the action even if a role-map says yes.
        assert!(
            ALL_ACTIONS.contains(&Action::ProjectDevicesRead),
            "ProjectDevicesRead missing from ALL_ACTIONS — resolver will never grant it"
        );
    }

    #[test]
    fn ws_mc_11_devices_read_action_is_project_plane() {
        // Plane is derived from the `Project*` debug-name prefix; this
        // is the contract `Action::plane()` enforces. The resolver
        // gates `(ScopeKind::Project, ResourceRef::Project)` separately
        // from workspace-plane grants, so mis-classifying the plane
        // breaks the cascade.
        assert_eq!(Action::ProjectDevicesRead.plane(), ScopeKind::Project);
    }

    #[test]
    fn ws_mc_11_project_admin_can_read_devices() {
        let set = crate::middleware::scope_access::resolve_actions_for_role(Role::ProjectAdmin);
        assert!(
            set.contains(&Action::ProjectDevicesRead),
            "ProjectAdmin missing ProjectDevicesRead — operator tier must see device fleet"
        );
    }

    #[test]
    fn ws_mc_11_project_editor_can_read_devices() {
        let set = crate::middleware::scope_access::resolve_actions_for_role(Role::ProjectEditor);
        assert!(
            set.contains(&Action::ProjectDevicesRead),
            "ProjectEditor missing ProjectDevicesRead — editor tier must see device fleet"
        );
    }

    #[test]
    fn ws_mc_11_project_viewer_can_read_devices() {
        // Devices read is read-only forensics — every project-plane role
        // (Admin/Editor/Viewer) must see it, including Viewer.
        let set = crate::middleware::scope_access::resolve_actions_for_role(Role::ProjectViewer);
        assert!(
            set.contains(&Action::ProjectDevicesRead),
            "ProjectViewer missing ProjectDevicesRead — viewers must see device list (read-only)"
        );
    }

    #[test]
    fn ws_mc_11_missing_workspace_id_error_carries_stable_code() {
        // DTO consistency: `project_id` Some + `workspace_id` None
        // → `WorkspaceIdRequiredWithProjectId`. The route tag must be
        // the canonical handler name so the frontend / SDK can
        // byte-match on it. The API-error renderer at
        // `crates/agentum-api/src/error.rs` maps this to 400 + code
        // `workspace_id_required_with_project_id`.
        let err = AgentumError::WorkspaceIdRequiredWithProjectId {
            route: "devices_list",
        };
        let msg = err.to_string();
        assert!(
            msg.contains("devices_list"),
            "error message must carry route tag for SDK error parsing: got {msg}"
        );
    }

    #[test]
    fn ws_mc_11_list_devices_query_parses_three_legal_shapes() {
        // Round-trip via JSON (`serde_json`) rather than urlencoded
        // because `serde_urlencoded` isn't a direct dependency of this
        // crate; the JSON shape proves the `#[serde(default)] +
        // Option<Uuid>` wiring is correct for all three legal request
        // shapes the handler dispatches on.

        // Tenant-wide (legacy).
        let q: ListDevicesQuery = serde_json::from_str("{}").unwrap();
        assert!(q.workspace_id.is_none());
        assert!(q.project_id.is_none());

        // Workspace-only.
        let ws = Uuid::new_v4();
        let q: ListDevicesQuery =
            serde_json::from_str(&format!(r#"{{"workspace_id":"{ws}"}}"#)).unwrap();
        assert_eq!(q.workspace_id, Some(ws));
        assert!(q.project_id.is_none());

        // Both — happy path for project-scoped listing.
        let p = Uuid::new_v4();
        let q: ListDevicesQuery =
            serde_json::from_str(&format!(r#"{{"workspace_id":"{ws}","project_id":"{p}"}}"#))
                .unwrap();
        assert_eq!(q.workspace_id, Some(ws));
        assert_eq!(q.project_id, Some(p));
    }

    // ── Live-DB scenarios (require populated Postgres) ────────────────────
    //
    // The pure-logic invariants above pin the action vocabulary / plane /
    // role coverage / error code, and the integration tier exercises the
    // actual JOIN + DISTINCT shape, the cross-workspace-empty case, and the
    // soft-delete filter. Stubs are kept here so a future integration sweep
    // can flesh them out alongside the existing live-DB tests in
    // `middleware/scope_access.rs`.

    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn ws_mc_11_list_with_project_id_returns_devices_in_project_only() {}

    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn ws_mc_11_list_with_cross_workspace_project_returns_empty_or_403() {}

    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn ws_mc_11_list_with_workspace_only_returns_workspace_devices() {}

    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn ws_mc_11_list_without_params_returns_all_tenant_devices() {}

    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn ws_mc_11_list_dedupes_devices_with_multiple_agents_in_same_project() {}

    #[test]
    #[ignore = "requires live Postgres + populated devices/agents/projects"]
    fn ws_mc_11_list_excludes_soft_deleted_agents_and_devices() {}

    // ── Workspace RBAC on `/devices` no-param, detail, policy ─────────────
    //
    // The pure-logic invariants (action enum membership, plane, role
    // coverage for `ProjectDevicesWrite`) live in
    // `middleware/scope_access.rs` alongside the helper. Full HTTP-level
    // scenarios (Workspace-A operator sees only Workspace-A; cross-WS
    // detail → 404 not 403; viewer in own workspace → 403 on PUT policy;
    // TenantAdmin sees all) require a live AppState + multi-workspace
    // fixture and live under the integration tier; the stubs below pin
    // the test checklist into this file so a reviewer can map the
    // scenarios to the code.

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_devices_list_no_params_workspace_a_operator_sees_only_workspace_a() {}

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_devices_list_tenant_admin_sees_all() {}

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_device_detail_cross_workspace_returns_404() {}

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_device_policy_get_cross_workspace_returns_404() {}

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_device_policy_put_cross_workspace_returns_404() {}

    #[test]
    #[ignore = "requires live Postgres + multi-workspace fixture"]
    fn ws_mc_12_device_policy_put_viewer_role_returns_403_in_own_workspace() {}

    // ── `detect_os_mismatch` pure-parser invariants ───────────────────────
    //
    // The helper is permissive on the device-platform side (daemon writes
    // freeform TEXT per migration 034) and treats unrecognised strings as
    // mismatch so a bad self-report surfaces a chip rather than silently
    // matching a target. These four tests pin the canonical mapping.

    #[test]
    fn os_mismatch_linux_device_in_linux_only_project_is_false() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux];
        assert!(!detect_os_mismatch(&target, "linux"));
    }

    #[test]
    fn os_mismatch_macos_device_in_linux_only_project_is_true() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux];
        assert!(detect_os_mismatch(&target, "darwin"));
        assert!(detect_os_mismatch(&target, "macos"));
    }

    #[test]
    fn os_mismatch_unrecognised_string_is_true() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux];
        assert!(detect_os_mismatch(&target, "some-weird-os"));
        assert!(detect_os_mismatch(&target, ""));
    }

    #[test]
    fn os_mismatch_linux_variant_strings_match() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux];
        assert!(!detect_os_mismatch(&target, "linux"));
        assert!(!detect_os_mismatch(&target, "linux-x86_64"));
        assert!(!detect_os_mismatch(&target, "linux-arch"));
    }

    #[test]
    fn os_mismatch_multi_target_project_accepts_each_listed_platform() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux, TargetPlatform::Macos];
        assert!(!detect_os_mismatch(&target, "linux"));
        assert!(!detect_os_mismatch(&target, "darwin"));
        // Windows is still a mismatch on a Linux+Macos project.
        assert!(detect_os_mismatch(&target, "windows"));
    }

    #[test]
    fn os_mismatch_windows_device_in_linux_only_project_is_true() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux];
        assert!(detect_os_mismatch(&target, "windows"));
        assert!(detect_os_mismatch(&target, "windows-11"));
    }

    #[test]
    fn os_mismatch_case_insensitive_linux_matches() {
        use agentum_core::models::project::TargetPlatform;
        let target = vec![TargetPlatform::Linux];
        // Helper does to_ascii_lowercase; confirm the contract.
        assert!(!detect_os_mismatch(&target, "LINUX"));
        assert!(!detect_os_mismatch(&target, "Linux"));
        assert!(!detect_os_mismatch(&target, "LiNuX-x86_64"));
    }

    // ── C3-EP-3 G1 — `resolve_enrol_token_id` carries the token's project
    //    scope so the API-key launcher path can auto-bind without a body
    //    project_id. DB-gated; skips cleanly when Postgres is unreachable.

    async fn pg_any_or_skip() -> Option<sqlx::AnyPool> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
        agentum_core::install_db_drivers();
        match sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(p) => {
                if sqlx::query("SELECT 1 FROM api_keys LIMIT 1")
                    .execute(&p)
                    .await
                    .is_err()
                {
                    eprintln!("[c3-ep-3] api_keys table missing — skipping");
                    return None;
                }
                Some(p)
            }
            Err(e) => {
                eprintln!("[c3-ep-3] Postgres unreachable: {e} — skipping");
                None
            }
        }
    }

    /// G1 — a project-scoped `launcher_enrol` token resolves to its
    /// `(id, workspace_id, project_id)`. This is the scope the enroll
    /// handler uses to auto-bind the device-agent when `body.project_id`
    /// is omitted (the API-key launcher case).
    #[tokio::test]
    async fn resolve_enrol_token_id_carries_project_scope() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let raw_key = format!("c3ep3-{}", uuid::Uuid::new_v4().simple());
        let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&raw_key);
        let id = uuid::Uuid::new_v4().to_string();
        let workspace_id = uuid::Uuid::new_v4();
        let project_id = uuid::Uuid::new_v4();
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant_id)
        .bind(format!("c3ep3-{}", &tenant_id[..8]))
        .execute(&pool)
        .await;
        sqlx::query(
            "INSERT INTO api_keys \
               (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
                key_fingerprint, purpose, workspace_id, project_id) \
             VALUES ($1, $2, 'operator', 'c3ep3@example.com', '', 'c3ep3@example.com', now(), \
                     $3, 'launcher_enrol', $4::uuid, $5::uuid)",
        )
        .bind(&id)
        .bind(&tenant_id)
        .bind(&fingerprint)
        .bind(workspace_id.to_string())
        .bind(project_id.to_string())
        .execute(&pool)
        .await
        .expect("insert scoped launcher_enrol token");

        let resolved = resolve_enrol_token_id(&pool, &raw_key, &tenant_id).await;

        let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1")
            .bind(&id)
            .execute(&pool)
            .await;

        let tok = resolved.expect("token must resolve");
        assert_eq!(tok.id, id);
        assert_eq!(
            tok.workspace_id.as_deref(),
            Some(workspace_id.to_string().as_str())
        );
        assert_eq!(
            tok.project_id.as_deref(),
            Some(project_id.to_string().as_str())
        );
    }

    /// G1 — a `launcher_enrol` token minted WITHOUT a project scope
    /// (workspace_id/project_id NULL — the legacy headless case) resolves
    /// to `(id, None, None)`, so the enroll handler binds nothing. This is
    /// the no-bind safety the legacy YAML/headless path relies on.
    #[tokio::test]
    async fn resolve_enrol_token_id_unscoped_binds_nothing() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let raw_key = format!("c3ep3u-{}", uuid::Uuid::new_v4().simple());
        let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&raw_key);
        let id = uuid::Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant_id)
        .bind(format!("c3ep3u-{}", &tenant_id[..8]))
        .execute(&pool)
        .await;
        sqlx::query(
            "INSERT INTO api_keys \
               (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
                key_fingerprint, purpose) \
             VALUES ($1, $2, 'operator', 'c3ep3u@example.com', '', 'c3ep3u@example.com', now(), \
                     $3, 'launcher_enrol')",
        )
        .bind(&id)
        .bind(&tenant_id)
        .bind(&fingerprint)
        .execute(&pool)
        .await
        .expect("insert unscoped launcher_enrol token");

        let resolved = resolve_enrol_token_id(&pool, &raw_key, &tenant_id).await;

        let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1")
            .bind(&id)
            .execute(&pool)
            .await;

        let tok = resolved.expect("token must resolve");
        assert_eq!(tok.id, id);
        assert!(
            tok.workspace_id.is_none(),
            "unscoped token must carry no workspace"
        );
        assert!(
            tok.project_id.is_none(),
            "unscoped token must carry no project"
        );
    }

    // ── VG-16 — device→fleet write path ───────────────────────────────────

    #[test]
    fn vg16_set_device_fleet_request_parses_uuid_null_and_absent() {
        // `{ "fleet_id": "<uuid>" }` → Some.
        let f = Uuid::new_v4();
        let req: SetDeviceFleetRequest =
            serde_json::from_str(&format!(r#"{{"fleet_id":"{f}"}}"#)).unwrap();
        assert_eq!(req.fleet_id, Some(f));

        // `{ "fleet_id": null }` → None (clear back to Individual).
        let req: SetDeviceFleetRequest = serde_json::from_str(r#"{"fleet_id":null}"#).unwrap();
        assert!(req.fleet_id.is_none());

        // `{}` (field omitted) → None (also clears — the only field is fleet_id).
        let req: SetDeviceFleetRequest = serde_json::from_str("{}").unwrap();
        assert!(req.fleet_id.is_none());
    }

    #[test]
    fn vg16_project_devices_write_is_project_plane_and_in_all_actions() {
        use crate::middleware::scope_access::{Action, ALL_ACTIONS};
        use agentum_core::models::role_grant::ScopeKind;
        assert!(
            ALL_ACTIONS.contains(&Action::ProjectDevicesWrite),
            "ProjectDevicesWrite missing from ALL_ACTIONS — resolver will never grant it"
        );
        assert_eq!(Action::ProjectDevicesWrite.plane(), ScopeKind::Project);
    }

    #[test]
    fn vg16_devices_write_role_coverage() {
        use crate::middleware::scope_access::{resolve_actions_for_role, Action};
        use agentum_core::models::role_grant::Role;
        // Admin + Editor can move devices between fleets; Viewer must not.
        assert!(resolve_actions_for_role(Role::ProjectAdmin).contains(&Action::ProjectDevicesWrite));
        assert!(
            resolve_actions_for_role(Role::ProjectEditor).contains(&Action::ProjectDevicesWrite)
        );
        assert!(
            !resolve_actions_for_role(Role::ProjectViewer).contains(&Action::ProjectDevicesWrite),
            "ProjectViewer must NOT carry ProjectDevicesWrite (read-only tier)"
        );
    }

    /// VG-16 — a `fleet`-scope `launcher_enrol` token carrying a `fleet_id`
    /// resolves to that fleet + its `enrol_scope`, so `enroll_device` can
    /// place the device and skip the single-use revoke.
    #[tokio::test]
    async fn resolve_enrol_token_id_carries_fleet_and_scope() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let raw_key = format!("vg16-{}", uuid::Uuid::new_v4().simple());
        let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&raw_key);
        let id = uuid::Uuid::new_v4().to_string();
        let workspace_id = uuid::Uuid::new_v4();
        let project_id = uuid::Uuid::new_v4();
        let fleet_id = uuid::Uuid::new_v4();
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant_id)
        .bind(format!("vg16-{}", &tenant_id[..8]))
        .execute(&pool)
        .await;
        sqlx::query(
            "INSERT INTO api_keys \
               (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
                key_fingerprint, purpose, enrol_scope, workspace_id, project_id, fleet_id) \
             VALUES ($1, $2, 'operator', 'vg16@example.com', '', 'vg16@example.com', now(), \
                     $3, 'launcher_enrol', 'fleet', $4::uuid, $5::uuid, $6::uuid)",
        )
        .bind(&id)
        .bind(&tenant_id)
        .bind(&fingerprint)
        .bind(workspace_id.to_string())
        .bind(project_id.to_string())
        .bind(fleet_id.to_string())
        .execute(&pool)
        .await
        .expect("insert fleet-scoped launcher_enrol token");

        let resolved = resolve_enrol_token_id(&pool, &raw_key, &tenant_id).await;

        let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1")
            .bind(&id)
            .execute(&pool)
            .await;

        let tok = resolved.expect("token must resolve");
        assert_eq!(tok.id, id);
        assert_eq!(tok.fleet_id.as_deref(), Some(fleet_id.to_string().as_str()));
        assert_eq!(tok.enrol_scope.as_deref(), Some("fleet"));
    }

    // ── N1 — durable per-device credential ────────────────────────────────

    #[test]
    fn n1_reinstalled_daemon_gets_a_fresh_key() {
        assert!(keep_existing_device_key(true, Some(true)));
        assert!(
            keep_existing_device_key(true, None),
            "older daemons keep reuse"
        );
        assert!(
            !keep_existing_device_key(true, Some(false)),
            "lost plaintext → re-mint"
        );
        assert!(!keep_existing_device_key(false, Some(true)));
        assert!(!keep_existing_device_key(false, None));
    }

    #[test]
    fn n1_device_api_key_label_is_device_prefixed() {
        assert_eq!(device_api_key_label("abc"), "device:abc");
    }

    /// Pure reuse decision: bound to the current agent + comfortably before
    /// expiry → reusable; wrong agent / inside renew window / expired → not.
    #[test]
    fn n1_device_api_key_reuse_decision() {
        let now = Utc::now();
        let far = (now + chrono::Duration::days(DEVICE_API_KEY_TTL_DAYS)).to_rfc3339();
        let soon =
            (now + chrono::Duration::days(DEVICE_API_KEY_RENEW_WINDOW_DAYS - 1)).to_rfc3339();
        let past = (now - chrono::Duration::days(1)).to_rfc3339();
        let key = |scope: &str, exp: Option<String>| ActiveDeviceApiKey {
            id: "k".into(),
            agent_scope: Some(scope.into()),
            expires_at: exp,
        };
        assert!(device_api_key_is_reusable(
            &key("agent-b", Some(far.clone())),
            "agent-b",
            now
        ));
        assert!(device_api_key_is_reusable(
            &key("agent-b", None),
            "agent-b",
            now
        ));
        assert!(
            !device_api_key_is_reusable(&key("agent-old", Some(far.clone())), "agent-b", now),
            "key scoped to a different agent must be re-minted"
        );
        assert!(
            !device_api_key_is_reusable(&key("agent-b", Some(soon)), "agent-b", now),
            "key inside the renew window must be re-minted"
        );
        assert!(!device_api_key_is_reusable(
            &key("agent-b", Some(past)),
            "agent-b",
            now
        ));
        // Unparseable expiry is treated as not reusable (fail towards re-mint).
        assert!(!device_api_key_is_reusable(
            &key("agent-b", Some("garbage".into())),
            "agent-b",
            now
        ));
    }

    async fn n1_seed_tenant(pool: &sqlx::AnyPool, prefix: &str) -> String {
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant_id)
        .bind(format!("{prefix}-{}", &tenant_id[..8]))
        .execute(pool)
        .await;
        tenant_id
    }

    async fn n1_count_device_keys(pool: &sqlx::AnyPool, tenant_id: &str, device_id: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM api_keys WHERE tenant_id = $1 AND purpose = 'device' AND label = $2",
        )
        .bind(tenant_id)
        .bind(device_api_key_label(device_id))
        .fetch_one(pool)
        .await
        .expect("count")
    }

    async fn n1_cleanup(pool: &sqlx::AnyPool, tenant_id: &str) {
        let _ = sqlx::query("DELETE FROM api_keys WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    /// First enrol mints exactly one `purpose='device'` row scoped to agent B;
    /// a re-enrol finds it active + reusable and does NOT mint a second one.
    #[tokio::test]
    async fn n1_device_key_minted_once_and_reused_on_reenrol() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "n1a").await;
        let device_id = uuid::Uuid::new_v4().to_string();
        let agent_b = uuid::Uuid::new_v4().to_string();

        // First enrol: nothing active yet.
        assert!(find_active_device_api_key(&pool, &tenant_id, &device_id)
            .await
            .expect("find")
            .is_none());
        let minted = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_b)
            .await
            .expect("mint");
        assert!(minted.plaintext.starts_with("ak_"));

        // Re-enrol: active key found, bound to agent B, reusable → no re-mint.
        let existing = find_active_device_api_key(&pool, &tenant_id, &device_id)
            .await
            .expect("find")
            .expect("active key after mint");
        assert_eq!(existing.id, minted.key_id);
        assert_eq!(existing.agent_scope.as_deref(), Some(agent_b.as_str()));
        assert!(existing.expires_at.is_some(), "TTL must be persisted");
        assert!(device_api_key_is_reusable(&existing, &agent_b, Utc::now()));
        assert_eq!(n1_count_device_keys(&pool, &tenant_id, &device_id).await, 1);

        // Row-level contract the auth middleware relies on.
        let (role, purpose): (String, String) =
            sqlx::query_as("SELECT role, purpose FROM api_keys WHERE id = $1")
                .bind(&minted.key_id)
                .fetch_one(&pool)
                .await
                .expect("row");
        assert_eq!(role, "operator");
        assert_eq!(purpose, DEVICE_API_KEY_PURPOSE);

        n1_cleanup(&pool, &tenant_id).await;
    }

    /// The minted plaintext authenticates through the real DB-key verifier as
    /// an `Operator` scoped to agent B — i.e. it passes
    /// `require_agent_scope_match` for the bundle route of agent B and is
    /// rejected for any other agent.
    #[tokio::test]
    async fn n1_device_key_authenticates_as_operator_scoped_to_agent_b() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "n1b").await;
        let device_id = uuid::Uuid::new_v4().to_string();
        let agent_b = uuid::Uuid::new_v4().to_string();
        let minted = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_b)
            .await
            .expect("mint");

        let (key_id, identity) =
            crate::middleware::auth::verify_db_api_key(&minted.plaintext, &pool)
                .await
                .expect("verify query")
                .expect("device key must authenticate");
        assert_eq!(key_id, minted.key_id);
        assert_eq!(identity.role, OperatorRole::Operator);
        assert_eq!(identity.tenant_id, tenant_id);
        assert_eq!(identity.agent_scope.as_deref(), Some(agent_b.as_str()));
        assert!(identity.expires_at.is_some());
        assert!(require_role(&identity, OperatorRole::Viewer).is_ok());
        assert!(require_role(&identity, OperatorRole::Operator).is_ok());
        assert!(crate::middleware::auth::require_agent_scope_match(&identity, &agent_b).is_ok());
        assert!(
            crate::middleware::auth::require_agent_scope_match(&identity, "some-other-agent")
                .is_err(),
            "device key must not operate on another agent"
        );

        n1_cleanup(&pool, &tenant_id).await;
    }

    /// R06 — the full verifier recognises a device key as a per-device service
    /// credential (scope from the row), and a non-device DB key as not one.
    #[tokio::test]
    async fn r06_device_key_resolves_device_scope() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "r06a").await;
        let device_id = uuid::Uuid::new_v4().to_string();
        let agent_id = uuid::Uuid::new_v4().to_string();
        let minted = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_id)
            .await
            .expect("mint");

        let m = crate::middleware::auth::verify_db_api_key_full(&minted.plaintext, &pool)
            .await
            .expect("verify query")
            .expect("device key must authenticate");
        assert_eq!(m.identity.tenant_id, tenant_id);
        assert_eq!(
            m.device,
            Some(crate::middleware::DeviceScope {
                device_id: device_id.clone(),
                agent_id: agent_id.clone(),
            })
        );

        // After revoke the key no longer verifies at all.
        revoke_device_api_keys(&pool, &tenant_id, &device_id)
            .await
            .expect("revoke");
        assert!(
            crate::middleware::auth::verify_db_api_key_full(&minted.plaintext, &pool)
                .await
                .expect("verify query")
                .is_none(),
            "revoked device key must not authenticate"
        );

        n1_cleanup(&pool, &tenant_id).await;
    }

    /// R07 — rotation keeps the old key working (same device scope) through
    /// its grace window, makes the new key the active one, and terminate
    /// revokes BOTH.
    #[tokio::test]
    async fn r07_rotation_grace_then_terminate_revokes_all() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "r07a").await;
        let device_id = uuid::Uuid::new_v4().to_string();
        let agent_id = uuid::Uuid::new_v4().to_string();
        let old = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_id)
            .await
            .expect("mint old");

        let grace = rotate_out_device_api_key(&pool, &tenant_id, &device_id, &old.key_id)
            .await
            .expect("rotate out");
        assert!(grace > Utc::now());
        assert!(
            find_active_device_api_key(&pool, &tenant_id, &device_id)
                .await
                .expect("lookup")
                .is_none(),
            "after rotate-out the canonical label is free"
        );
        let new = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_id)
            .await
            .expect("mint new (canonical label must be free)");
        let active = find_active_device_api_key(&pool, &tenant_id, &device_id)
            .await
            .expect("lookup")
            .expect("new key active");
        assert_eq!(active.id, new.key_id);

        let scope = Some(crate::middleware::DeviceScope {
            device_id: device_id.clone(),
            agent_id: agent_id.clone(),
        });
        for (name, plaintext) in [("old", &old.plaintext), ("new", &new.plaintext)] {
            let m = crate::middleware::auth::verify_db_api_key_full(plaintext, &pool)
                .await
                .expect("verify")
                .unwrap_or_else(|| panic!("{name} key must authenticate"));
            assert_eq!(m.device, scope, "{name} key keeps the device scope");
        }
        // The old key's expiry is capped at the grace deadline.
        let old_m = crate::middleware::auth::verify_db_api_key_full(&old.plaintext, &pool)
            .await
            .expect("verify")
            .expect("old");
        let old_exp = old_m.identity.expires_at.expect("old key has an expiry");
        assert!(old_exp <= grace + chrono::Duration::seconds(1));
        assert!(old_exp < new.expires_at);

        // Only the CURRENT key may renew — the rotated one may not.
        assert!(
            caller_is_active_device_key(&pool, &new.key_id, &new.plaintext)
                .await
                .expect("fp")
        );
        assert!(
            !caller_is_active_device_key(&pool, &new.key_id, &old.plaintext)
                .await
                .expect("fp")
        );
        assert!(!caller_is_active_device_key(&pool, &new.key_id, "")
            .await
            .expect("fp"));

        assert_eq!(
            revoke_device_api_keys(&pool, &tenant_id, &device_id)
                .await
                .expect("revoke"),
            2,
            "terminate must revoke the active AND the rotated key"
        );
        for plaintext in [&old.plaintext, &new.plaintext] {
            assert!(
                crate::middleware::auth::verify_db_api_key_full(plaintext, &pool)
                    .await
                    .expect("verify")
                    .is_none()
            );
        }
        n1_cleanup(&pool, &tenant_id).await;
    }

    #[test]
    fn r09_engine_status_flags() {
        let s = engine_status(Some("2.0.0"), Some("2.1.0"), Some("2.0.5"));
        assert!(s.update_available && s.below_minimum);
        let s = engine_status(Some("2.1.0"), Some("2.1.0"), Some("2.0.5"));
        assert!(!s.update_available && !s.below_minimum);
        let s = engine_status(Some("2.2.0"), Some("2.1.0"), None);
        assert!(!s.update_available, "newer than target is not an update");
        let s = engine_status(None, Some("2.1.0"), Some("2.0.0"));
        assert!(
            !s.update_available && !s.below_minimum,
            "unknown version is not guessed"
        );
        let s = engine_status(Some("garbage"), Some("2.1.0"), None);
        assert!(!s.update_available);
        assert_eq!(s.target.as_deref(), Some("2.1.0"));
    }

    #[test]
    fn r07_only_live_agents_get_a_restart_session() {
        use agentum_core::models::agent::AgentStatus;
        assert!(device_session_allowed(&AgentStatus::Active));
        assert!(device_session_allowed(&AgentStatus::Provisioning));
        assert!(device_session_allowed(&AgentStatus::Inactive));
        assert!(!device_session_allowed(&AgentStatus::Suspended));
        assert!(!device_session_allowed(&AgentStatus::Quarantined));
        assert!(!device_session_allowed(&AgentStatus::Decommissioned));
    }

    /// Decommission path: `revoke_device_api_keys` flips the active row to
    /// revoked, after which it is neither "active" nor accepted by the verifier.
    #[tokio::test]
    async fn n1_device_key_revoked_on_device_terminate() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "n1c").await;
        let device_id = uuid::Uuid::new_v4().to_string();
        let agent_b = uuid::Uuid::new_v4().to_string();
        let minted = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_b)
            .await
            .expect("mint");

        let n = revoke_device_api_keys(&pool, &tenant_id, &device_id)
            .await
            .expect("revoke");
        assert_eq!(n, 1);
        assert!(find_active_device_api_key(&pool, &tenant_id, &device_id)
            .await
            .expect("find")
            .is_none());
        assert!(
            crate::middleware::auth::verify_db_api_key(&minted.plaintext, &pool)
                .await
                .expect("verify query")
                .is_none()
        );
        // Idempotent.
        assert_eq!(
            revoke_device_api_keys(&pool, &tenant_id, &device_id)
                .await
                .expect("revoke again"),
            0
        );

        n1_cleanup(&pool, &tenant_id).await;
    }

    /// An expired-but-unrevoked row still occupies the active-label unique
    /// index; the sweep must free it so a replacement can be minted.
    #[tokio::test]
    async fn n1_expired_device_key_is_swept_then_reminted() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "n1d").await;
        let device_id = uuid::Uuid::new_v4().to_string();
        let agent_b = uuid::Uuid::new_v4().to_string();
        let stale_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO api_keys \
               (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
                agent_scope, expires_at, label, key_fingerprint, purpose) \
             VALUES ($1, $2, 'operator', 'device@agentum.local', '', 'test', now(), \
                     $3, now() - interval '1 day', $4, 'deadbeefdeadbeef', 'device')",
        )
        .bind(&stale_id)
        .bind(&tenant_id)
        .bind(&agent_b)
        .bind(device_api_key_label(&device_id))
        .execute(&pool)
        .await
        .expect("insert expired device key");

        // Expired → not "active".
        assert!(find_active_device_api_key(&pool, &tenant_id, &device_id)
            .await
            .expect("find")
            .is_none());
        // Without the sweep, the unique index would reject a second active label.
        assert_eq!(
            revoke_expired_device_api_keys(&pool, &tenant_id, &device_id)
                .await
                .expect("sweep"),
            1
        );
        let minted = mint_device_api_key(&pool, &tenant_id, &device_id, &agent_b)
            .await
            .expect("re-mint after sweep");
        assert_ne!(minted.key_id, stale_id);
        assert_eq!(n1_count_device_keys(&pool, &tenant_id, &device_id).await, 2);

        n1_cleanup(&pool, &tenant_id).await;
    }

    // ── N14 — single-scope enrol token burns on ANY successful enrol ──────

    /// The burn helper revokes a `single`-scope token independently of whether
    /// the device row was created or updated (the old `created_new_device`
    /// gate is gone), is idempotent, and never touches a `fleet` token.
    #[tokio::test]
    async fn n14_single_scope_token_burns_once_and_fleet_token_never() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = n1_seed_tenant(&pool, "n14").await;
        let single_id = uuid::Uuid::new_v4().to_string();
        let fleet_id = uuid::Uuid::new_v4().to_string();
        for (id, scope) in [(&single_id, "single"), (&fleet_id, "fleet")] {
            sqlx::query(
                "INSERT INTO api_keys \
                   (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
                    key_fingerprint, purpose, enrol_scope) \
                 VALUES ($1, $2, 'operator', 'n14@example.com', '', 'n14@example.com', now(), \
                         $3, 'launcher_enrol', $4)",
            )
            .bind(id)
            .bind(&tenant_id)
            .bind(format!("{:016x}", rand::random::<u64>()))
            .bind(scope)
            .execute(&pool)
            .await
            .expect("insert enrol token");
        }

        // Simulates the re-enrol case: no `created_new_device` gate, the token
        // still burns on the first successful enrol that used it.
        assert!(burn_single_scope_enrol_token(&pool, &single_id)
            .await
            .expect("burn"));
        let revoked: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM api_keys WHERE id = $1")
                .bind(&single_id)
                .fetch_one(&pool)
                .await
                .expect("row");
        assert!(
            revoked.is_some(),
            "single-scope token must be revoked after use"
        );
        // Second call is a no-op.
        assert!(!burn_single_scope_enrol_token(&pool, &single_id)
            .await
            .expect("burn again"));

        // Defence-in-depth predicate: a fleet token is never burned here.
        assert!(!burn_single_scope_enrol_token(&pool, &fleet_id)
            .await
            .expect("fleet burn"));
        let fleet_revoked: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM api_keys WHERE id = $1")
                .bind(&fleet_id)
                .fetch_one(&pool)
                .await
                .expect("row");
        assert!(fleet_revoked.is_none());

        n1_cleanup(&pool, &tenant_id).await;
    }
}

/// Agent-scoped API keys are stored with their creator's email; the device
/// routes must not hand them the creator's device visibility or write
/// grants. Unscoped keys behave exactly as before.
#[cfg(test)]
mod agent_scoped_key_device_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    fn is_forbidden<T: std::fmt::Debug>(r: &Result<T, ApiError>) -> bool {
        matches!(r, Err(ApiError(AgentumError::PermissionDenied(_))))
    }

    fn query(workspace_id: Option<Uuid>, project_id: Option<Uuid>) -> ListDevicesQuery {
        ListDevicesQuery {
            workspace_id,
            project_id,
        }
    }

    #[tokio::test]
    async fn list_devices_refuses_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("list_devices_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let shapes = [
            (Some(fx.workspace_id), Some(fx.endpoint_project_id)),
            (Some(fx.workspace_id), None),
            (None, None),
        ];
        for (ws, p) in shapes {
            // Scoped key (role Owner, creator holds TenantOwner +
            // WorkspaceOwner): 403 on every shape.
            let r = list_devices(
                State(state.clone()),
                Extension(fx.scoped_op()),
                Query(query(ws, p)),
            )
            .await;
            assert!(
                is_forbidden(&r),
                "scoped key listed devices ({ws:?},{p:?}): {r:?}"
            );

            // Unscoped creator key: unchanged — sees the device.
            let Json(list) = list_devices(
                State(state.clone()),
                Extension(fx.unscoped_op()),
                Query(query(ws, p)),
            )
            .await
            .expect("unscoped owner key lists devices as before");
            assert!(
                list.devices
                    .iter()
                    .any(|d| d["device_id"] == serde_json::json!(fx.device_id)),
                "unscoped list ({ws:?},{p:?}) lost the device: {:?}",
                list.devices
            );
        }
    }

    #[tokio::test]
    async fn device_detail_and_fleet_writes_refuse_agent_scoped_key() {
        let Some(state) = state_or_skip("device_detail_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;

        // Row-level visibility: 404 for the scoped key (kind-leak-safe, same
        // as an operator with no grants); the creator's key sees it.
        let r = check_device_workspace_visibility(&state, &fx.scoped_op(), &fx.device_id).await;
        assert!(
            matches!(r, Err(ApiError(AgentumError::NotFound(_)))),
            "scoped key saw the device: {r:?}"
        );
        check_device_workspace_visibility(&state, &fx.unscoped_op(), &fx.device_id)
            .await
            .expect("unscoped owner key sees the device as before");

        // Inline `ProjectDevicesWrite` gate behind PATCH /devices/:id.
        assert!(!operator_can_write_devices(
            &state,
            &fx.scoped_op(),
            fx.workspace_id,
            fx.endpoint_project_id
        )
        .await
        .expect("resolve scoped"));
        assert!(operator_can_write_devices(
            &state,
            &fx.unscoped_op(),
            fx.workspace_id,
            fx.endpoint_project_id
        )
        .await
        .expect("resolve unscoped"));
        let r = set_device_fleet(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Path(fx.device_id.clone()),
            Json(SetDeviceFleetRequest { fleet_id: None }),
        )
        .await;
        assert!(is_forbidden(&r), "scoped key cleared the fleet: {r:?}");
        let Json(cleared) = set_device_fleet(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Path(fx.device_id.clone()),
            Json(SetDeviceFleetRequest { fleet_id: None }),
        )
        .await
        .expect("unscoped owner key clears the fleet as before");
        assert_eq!(cleared["fleet_id"], serde_json::Value::Null);
    }
}
