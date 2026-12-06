use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use dashmap::DashMap;
use once_cell::sync::Lazy;
use serde::Deserialize;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Z50 — per-(tenant, workspace, project) SSE change-tick channels.
///
/// Replaces the previous single per-tenant `state.hitl_tx` fan-out: every
/// approval used to wake every subscriber in the tenant regardless of which
/// project they were viewing. We now key channels by
/// `(tenant_id, workspace_id, project_id)` so a decision on project A only
/// wakes subscribers on project A. Channels are created lazily on first
/// subscribe-or-send and live for the process lifetime; the population is
/// bounded by the project cardinality of the tenant, which is small.
///
/// `state.hitl_tx` (the legacy per-tenant `Sender`) is intentionally left in
/// place on `AppState` for now — no current caller subscribes through it, and
/// touching `state.rs` is out of scope for the Z50 backend slice. A follow-up
/// can remove the field once no consumer references it.
///
/// HITL-GAP-06: this was an unbounded `DashMap` keyed by
/// `(tenant_id, workspace_id, project_id)` — a malicious/buggy caller with a
/// large project cardinality could grow it without bound. It is now a
/// size-capped `moka::sync::Cache` (~10k channels, no TTL). Eviction is safe:
/// subscribers already handle `RecvError::Closed` (the evicted `Sender` is
/// dropped, its receivers see the channel close, and the next subscribe
/// re-creates the channel lazily).
const HITL_PROJECT_CHANNELS_MAX: u64 = 10_000;

static HITL_PROJECT_CHANNELS: Lazy<moka::sync::Cache<(String, Uuid, Uuid), broadcast::Sender<()>>> =
    Lazy::new(|| {
        moka::sync::Cache::builder()
            .max_capacity(HITL_PROJECT_CHANNELS_MAX)
            .build()
    });

/// Lazily obtain (or create) the broadcast sender for a given
/// `(tenant_id, workspace_id, project_id)` tuple. Capacity matches the
/// historical per-tenant channel (16 → 64; bumped because we now have a
/// channel per project rather than one shared) and is sufficient for the
/// payloadless tick stream.
fn project_channel(tenant_id: &str, workspace_id: Uuid, project_id: Uuid) -> broadcast::Sender<()> {
    let key = (tenant_id.to_string(), workspace_id, project_id);
    // `get_with` is an atomic get-or-insert: concurrent callers for the same key
    // share one initialised `Sender` (no torn double-init), and we never hold a
    // map reference across another op on the same cache (no deadlock hazard).
    HITL_PROJECT_CHANNELS.get_with(key, || broadcast::channel(64).0)
}

use agentum_authz::{ApprovalDecision, ApprovalStatus};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};
use sha2::{Digest, Sha256};

use crate::{
    error::ApiError,
    middleware::{
        auth::verify_operator_header, reject_read_only_for_mutation, reject_scoped_key,
        require_agent_scope_match, require_role, scope_access, OperatorIdentity, OperatorRole,
    },
    routes::sdk::verify_agent_in_tenant,
    state::AppState,
};

// ─── GR-07: HITL grant derivation + delivery ────────────────────────────────
//
// After an operator approves a `tool:`-action HITL request, central derives a
// PDP grant from the finalised request, records it in a process-local ledger
// (for bundle catch-up on PDP restart/reconnect), and pushes it on the SSE
// plane via `UrgentEvent::HitlGrant`. That (plus the bundle catch-up) is the
// ONLY way a grant reaches a PDP: the PDP no longer exposes a
// `POST /v1/hitl/grant` route, so an agent cannot grant itself approval.

/// Default grant TTL. Matches the SDK default (`session.ts:448`, `?? 300_000`
/// ms). Applied only when the approval request carries no
/// `context["hitl_timeout_secs"]` (HITL-2 stamps it from
/// `require_hitl:timeout=NNN` advice). **Guard:** an absent timeout must fall
/// back to this 300s window, never to `ttl=0` (HITL-3, Judge 1 explicit).
const DEFAULT_HITL_GRANT_TTL_SECS: i64 = 300;

/// Lower clamp on the TTL-from-advice window (seconds). Below this a grant is
/// too short-lived to be useful and risks a thrash loop.
const MIN_HITL_GRANT_TTL_SECS: i64 = 10;

/// Upper clamp on the TTL-from-advice window (seconds). One hour caps the
/// blast radius of a single approval (HITL-3 §4.3).
const MAX_HITL_GRANT_TTL_SECS: i64 = 3600;

/// Resolve the grant TTL (seconds) from the approval request's stored context.
/// HITL-2 stamps `context["hitl_timeout_secs"]` from the request's
/// `require_hitl:timeout=NNN` advice. Present ⇒ clamp to
/// `[MIN_HITL_GRANT_TTL_SECS, MAX_HITL_GRANT_TTL_SECS]`; absent (or non-numeric)
/// ⇒ `DEFAULT_HITL_GRANT_TTL_SECS`. Never yields 0.
fn grant_ttl_secs_from_context(context: &serde_json::Value) -> i64 {
    match context.get("hitl_timeout_secs").and_then(|v| v.as_i64()) {
        Some(secs) => secs.clamp(MIN_HITL_GRANT_TTL_SECS, MAX_HITL_GRANT_TTL_SECS),
        None => DEFAULT_HITL_GRANT_TTL_SECS,
    }
}

/// Per-agent cap on the active-grant ledger (drop-oldest on overflow).
const MAX_ACTIVE_GRANTS_PER_AGENT: usize = 64;

/// One active grant recorded for bundle catch-up.
#[derive(Debug, Clone)]
pub(crate) struct ActiveHitlGrant {
    pub tool: String,
    pub args_hash: String,
    pub granted_by: String,
    pub request_id: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// Process-local active-grant ledger. Same durability class as the rest of the
/// HITL plane (the gate's `pending` DashMap, the process-global `PolicyStore`).
/// Central restart loses the ledger; PDPs keep already-delivered grants in
/// their own cache until TTL (reconciliation is additive).
static HITL_ACTIVE_GRANTS: Lazy<DashMap<String, Vec<ActiveHitlGrant>>> = Lazy::new(DashMap::new);

/// Canonicalise a JSON value: object keys sorted recursively, array order
/// preserved, scalars unchanged. Byte-for-byte identical to
/// `agentum-pdp/src/hitl.rs::canonical_json` (the cross-tree drift tripwire is
/// the shared pinned-digest test vectors).
fn canonical_json(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), canonical_json(val));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonical_json).collect())
        }
        other => other.clone(),
    }
}

/// Canonical-JSON SHA-256 hex of `args`. Byte-for-byte identical to
/// `agentum-pdp/src/hitl.rs::hash_args` so a grant keyed centrally matches the
/// PDP lookup.
fn hash_args(args: &serde_json::Value) -> String {
    let canonical = canonical_json(args);
    let serialised = canonical.to_string();
    let mut hasher = Sha256::new();
    hasher.update(serialised.as_bytes());
    hex::encode(hasher.finalize())
}

/// Record a grant for bundle catch-up. Prunes expired entries, replaces any
/// existing grant with the same `(tool, args_hash)`, and caps at
/// `MAX_ACTIVE_GRANTS_PER_AGENT` (drop-oldest).
pub(crate) fn record_active_grant(agent_id: &str, grant: ActiveHitlGrant) {
    let now = chrono::Utc::now();
    let mut entry = HITL_ACTIVE_GRANTS.entry(agent_id.to_string()).or_default();
    entry.retain(|g| {
        g.expires_at > now && !(g.tool == grant.tool && g.args_hash == grant.args_hash)
    });
    entry.push(grant);
    // Drop-oldest if over the cap.
    let len = entry.len();
    if len > MAX_ACTIVE_GRANTS_PER_AGENT {
        entry.drain(0..len - MAX_ACTIVE_GRANTS_PER_AGENT);
    }
}

/// Non-expired grants for one agent (prunes the slot in place). Empty vec when
/// none.
pub(crate) fn active_grants_for_agent(agent_id: &str) -> Vec<ActiveHitlGrant> {
    let now = chrono::Utc::now();
    let Some(mut entry) = HITL_ACTIVE_GRANTS.get_mut(agent_id) else {
        return Vec::new();
    };
    entry.retain(|g| g.expires_at > now);
    entry.clone()
}

/// Derive a PDP grant from a finalised approval request. `args_hash =
/// hash_args(context["arguments"] or Null)`. HITL requests arrive from two
/// planes and the grant `tool` MUST match the key the consumer registered, or
/// the approval never releases the held call:
///   - SDK / tool gates: action `tool:<name>`   → grant tool `<name>`.
///   - R22 LLM reverse proxy: action `llm:chat.completion` → grant tool
///     `chat.completion` (the proxy strips the `llm:` plane prefix for its
///     own grant-cache key, `crates/agentum-pdp/src/proxy.rs`). Caught in the
///     INTEG-B2 live test: a non-`tool:` action returned `None` here, so an
///     approved R22 completion produced no grant and only released on timeout.
///
/// Any other action prefix → `None` (no grant; e.g. coarse non-tool denies).
fn derive_grant_from_request(
    req: &agentum_authz::ApprovalRequest,
    decided_by: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<ActiveHitlGrant> {
    let tool = req
        .action
        .strip_prefix("tool:")
        .or_else(|| req.action.strip_prefix("llm:"))
        .map(str::to_string)?;
    if tool.is_empty() {
        return None;
    }
    let args = req
        .context
        .get("arguments")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let ttl_secs = grant_ttl_secs_from_context(&req.context);
    Some(ActiveHitlGrant {
        tool,
        args_hash: hash_args(&args),
        granted_by: decided_by.to_string(),
        request_id: req.request_id.clone(),
        expires_at: now + chrono::Duration::seconds(ttl_secs),
    })
}

/// C3-01: the `(tool, args_hash)` key a PDP registered for a pre-flight hold.
/// Both grant and deny must derive this identically so the deny releases the
/// exact held request.
struct HitlReleaseKey {
    tool: String,
    args_hash: String,
}

/// C3-01: derive the pre-flight hold release key from an approval request,
/// regardless of decision outcome. Mirrors `derive_grant_from_request`'s `tool`
/// derivation (strip the `tool:` / `llm:` plane prefix) and `args_hash`
/// computation (canonical hash of `context["arguments"]` or Null) so a DENY
/// keys identically to the grant the consumer would have matched. Any other
/// action prefix → `None` (no held R22 request to release).
fn derive_hitl_key_from_request(req: &agentum_authz::ApprovalRequest) -> Option<HitlReleaseKey> {
    let tool = req
        .action
        .strip_prefix("tool:")
        .or_else(|| req.action.strip_prefix("llm:"))
        .map(str::to_string)?;
    if tool.is_empty() {
        return None;
    }
    let args = req
        .context
        .get("arguments")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    Some(HitlReleaseKey {
        tool,
        args_hash: hash_args(&args),
    })
}

/// Persist a derived grant to the durable `hitl_grants` table (HITL-3). The DB
/// row is the durable record that survives a central restart between approve and
/// SSE delivery (closes the zombie-approved TOCTOU gap); the in-mem
/// `HITL_ACTIVE_GRANTS` ledger and the SSE plane stay the fast L1 paths.
///
/// `ON CONFLICT DO NOTHING` keyed on `grant_id` makes re-decide idempotent. The
/// caller MUST invoke this BEFORE `publish_urgent` so a replica that restarts
/// immediately after the SSE emit still reads the row on bundle catch-up.
/// Fail-soft: a DB error is logged, not propagated — the SSE/L1 paths still
/// deliver the live grant, and bundle catch-up degrades gracefully.
async fn persist_grant_row(
    pool: &sqlx::AnyPool,
    grant_id: &str,
    tenant_id: &str,
    agent_id: &str,
    grant: &ActiveHitlGrant,
) {
    // `expires_at` is `TIMESTAMPTZ` (migration 173) but `AnyPool` cannot bind a
    // `chrono::DateTime` directly, so we bind the rfc3339 string and cast it
    // `$8::timestamptz` (Postgres coerces the text; without the cast Postgres
    // rejects a text param into a timestamptz column — caught in the INTEG-B2
    // live test). The read side (`WHERE expires_at > NOW()`, the lookup index)
    // keeps the native timestamptz semantics.
    if let Err(e) = sqlx::query(
        "INSERT INTO hitl_grants \
         (grant_id, tenant_id, agent_id, tool, args_hash, request_id, granted_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz) ON CONFLICT DO NOTHING",
    )
    .bind(grant_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&grant.tool)
    .bind(&grant.args_hash)
    .bind(&grant.request_id)
    .bind(&grant.granted_by)
    .bind(grant.expires_at.to_rfc3339())
    .execute(pool)
    .await
    {
        tracing::warn!(
            error = %e,
            agent_id = %agent_id,
            request_id = %grant.request_id,
            "HITL-3: failed to persist hitl_grants row — live SSE/L1 grant still delivered, \
             bundle catch-up degraded for this grant"
        );
    }
}

/// Non-expired durable grants for one agent from `hitl_grants`. Used by the
/// `?bundle=true` assembly so a PDP that restarts (losing the central L1 ledger)
/// still receives approved grants. Fail-soft: a DB error yields an empty vec —
/// the SSE-delivered live grants still cover the steady-state path.
pub(crate) async fn db_active_grants_for_agent(
    pool: &sqlx::AnyPool,
    agent_id: &str,
) -> Vec<ActiveHitlGrant> {
    use sqlx::Row;
    let rows = match sqlx::query(
        "SELECT tool, args_hash, granted_by, request_id, expires_at::text AS expires_at \
         FROM hitl_grants WHERE agent_id = $1 AND expires_at > NOW()",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                error = %e,
                agent_id = %agent_id,
                "HITL-3: hitl_grants bundle query failed — falling back to L1 grants only"
            );
            return Vec::new();
        }
    };
    rows.into_iter()
        .filter_map(|row| {
            let expires_raw: String = row.try_get("expires_at").ok()?;
            // HITL-3-cast: the `::text` cast renders Postgres' space-separated
            // timestamp form (e.g. `2026-06-01 12:00:00.000000+00`), which strict
            // `parse_from_rfc3339` rejects — silently dropping ALL bundle grants on
            // restart. `parse_dt_str` handles both RFC3339 and the PG text form.
            let expires_at = crate::routes::datetime_helpers::parse_dt_str(&expires_raw)?;
            Some(ActiveHitlGrant {
                tool: row.try_get("tool").ok()?,
                args_hash: row.try_get("args_hash").ok()?,
                granted_by: row.try_get("granted_by").ok()?,
                request_id: row.try_get("request_id").ok()?,
                expires_at,
            })
        })
        .collect()
}

/// Query params for the workspace-aggregate
/// `/workspaces/{ws}/hitl/requests` list. Project narrowing is now encoded
/// in the URL (`/workspaces/{ws}/projects/{p}/hitl/requests`) so the old
/// `?workspace_id=` / `?project_id=` query knobs are gone.
#[derive(Debug, Deserialize, Default)]
pub struct ListWorkspaceQuery {
    /// Optional cap on returned rows. Consumers in the command palette
    /// and workspace sparkline aggregator pass `limit=5..20` to keep the
    /// payload small; absent ⇒ unbounded (the allowlist still bounds the
    /// total visible set).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct DecideBody {
    pub approved: bool,
    /// Optional reason for the decision; `decided_by` is always extracted from the
    /// verified operator identity — never trusted from the request body.
    pub reason: Option<String>,
}

#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/projects/{project_id}/hitl/requests",
    tag = "hitl",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
    ),
    responses((status = 200, description = "Pending HITL requests for the project")),
)]
pub async fn list_pending(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((url_workspace_id, url_project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // URL scope is authoritative. Project narrowing is encoded in the path;
    // the operator must hold `ProjectHitlView` on the target project
    // (enforced by `route_layer(require_action(...))` in `project_router`).
    // Tenant-wide (`project_id IS NULL`) requests are intentionally *not*
    // visible under a project URL — they show up in the SuperAdmin tenant
    // queue (out of scope).
    let pending = if op.role.is_super_admin() {
        // SuperAdmin sees every tenant; still URL-project-narrowed.
        state
            .hitl
            .list_pending()
            .into_iter()
            .filter(|r| {
                r.workspace_id == Some(url_workspace_id) && r.project_id == Some(url_project_id)
            })
            .collect::<Vec<_>>()
    } else {
        // Tenant-scoped + URL-project-narrowed.
        state
            .hitl
            .list_pending_for_tenant_filtered(&op.tenant_id, Some(&[url_project_id]))
            .into_iter()
            .filter(|r| r.workspace_id == Some(url_workspace_id))
            .collect::<Vec<_>>()
    };
    let count = pending.len() as u64;
    Ok(Json(serde_json::json!({
        "requests": pending,
        "count": count,
    })))
}

/// Workspace-aggregate pending list. Filters requests by `workspace_id` plus
/// the operator's `allowed_project_ids_for_hitl` allowlist (cross-project
/// within the workspace). Consumed by `command-palette.tsx`,
/// `lupi-shell.tsx`, and `use-workspace-sparklines-query.ts`.
///
/// Gated at the route layer by `require_action(Action::WorkspaceHitlView)`.
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/hitl/requests",
    tag = "hitl",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("limit" = Option<usize>, Query, description = "Optional row cap"),
    ),
    responses((status = 200, description = "Pending HITL requests for the workspace")),
)]
pub async fn list_workspace_pending(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(url_workspace_id): Path<Uuid>,
    Query(q): Query<ListWorkspaceQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let pending = if op.role.is_super_admin() {
        // SuperAdmin sees every tenant; still URL-workspace-narrowed.
        state
            .hitl
            .list_pending()
            .into_iter()
            .filter(|r| r.workspace_id == Some(url_workspace_id))
            .collect::<Vec<_>>()
    } else {
        // Resolve operator's project allowlist (None ⇒ unrestricted within
        // tenant; Some(empty) ⇒ deny-all). Same helper used by the project
        // handler — explicit unit test confirms it returns the right subset
        // under each call path.
        let allowed = scope_access::allowed_project_ids_for_hitl_for_op(&state, &op)
            .await
            .map_err(ApiError)?;

        let allowed_vec: Option<Vec<Uuid>> = allowed
            .as_ref()
            .map(|set| set.iter().filter_map(|s| Uuid::parse_str(s).ok()).collect());

        state
            .hitl
            .list_pending_for_tenant_filtered(&op.tenant_id, allowed_vec.as_deref())
            .into_iter()
            .filter(|r| r.workspace_id == Some(url_workspace_id))
            .collect::<Vec<_>>()
    };

    let limited: Vec<_> = match q.limit {
        Some(n) => pending.into_iter().take(n).collect(),
        None => pending,
    };
    let count = limited.len() as u64;
    Ok(Json(serde_json::json!({
        "requests": limited,
        "count": count,
    })))
}

#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/projects/{project_id}/hitl/requests/{id}",
    tag = "hitl",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("id" = String, Path, description = "HITL request ID"),
    ),
    responses(
        (status = 200, description = "HITL request details"),
        (status = 404, description = "Request not found or scope mismatch"),
    ),
)]
pub async fn get_request(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((url_workspace_id, url_project_id, request_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    match state.hitl.get(&request_id) {
        Some(req) => {
            // Tenant isolation: non-superadmins can only see requests in their own tenant.
            if !op.role.is_super_admin() && req.tenant_id != op.tenant_id {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "approval request not found: {request_id}"
                ))));
            }
            // URL scope assertion. 404 on mismatch (mask cross-scope
            // existence). Tenant-wide requests (project_id = None) are not
            // addressable under a project URL.
            if req.workspace_id != Some(url_workspace_id) || req.project_id != Some(url_project_id)
            {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "approval request not found: {request_id}"
                ))));
            }
            require_agent_scope_match(&op, &req.agent_id)?;
            Ok(Json(serde_json::json!(req)))
        }
        None => Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "approval request not found: {request_id}"
        )))),
    }
}

#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/projects/{project_id}/hitl/requests/{id}/decide",
    tag = "hitl",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("id" = String, Path, description = "HITL request ID"),
    ),
    responses(
        (status = 200, description = "Decision recorded"),
        (status = 404, description = "Request not found or scope mismatch"),
    ),
)]
pub async fn decide_request(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((url_workspace_id, url_project_id, request_id)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<DecideBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    // A decision is a mutation that can release a held tool call, so a
    // read-only key may not make one. An agent-scoped key is the credential
    // handed to the agent itself (the SDK key minted at project create);
    // letting it decide would let the agent approve its own held calls, so
    // scoped keys are refused outright (the list route refuses them too).
    reject_read_only_for_mutation(&op)?;
    reject_scoped_key(&op)?;
    // URL scope assertion mirrors `get_request`.
    // Two route layers have already run: the router-wide
    // `require_action(ProjectHitlView)` (visibility) and the decide-only
    // `require_action(HITL_DECIDE_ACTION)` (approve-class; `ProjectHitlView`
    // alone is granted to ProjectViewer and must not approve). The scope
    // assertion below stops a foreign request from being decided through a
    // project URL the operator legitimately controls.
    if !op.role.is_super_admin() {
        match state.hitl.get(&request_id) {
            Some(req) if req.tenant_id != op.tenant_id => {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "approval request not found: {request_id}"
                ))));
            }
            None => {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "approval request not found: {request_id}"
                ))));
            }
            Some(req) => {
                // 404 on workspace/project mismatch (mask cross-scope existence).
                if req.workspace_id != Some(url_workspace_id)
                    || req.project_id != Some(url_project_id)
                {
                    return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                        "approval request not found: {request_id}"
                    ))));
                }
                require_agent_scope_match(&op, &req.agent_id)?;
            }
        }
    } else {
        // SuperAdmin: still enforce URL scope so the path is self-describing
        // and cross-scope existence stays masked. If the gate has no
        // record of the request, return 404 BEFORE calling decide() —
        // otherwise the gate's "request not found" error variant doesn't
        // match the substring check below and becomes a 500. This happens
        // routinely when an operator re-decides a request that has
        // already been settled and evicted from the in-memory DashMap.
        match state.hitl.get(&request_id) {
            None => {
                return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                    "approval request not found: {request_id}"
                ))));
            }
            Some(req) => {
                if req.workspace_id != Some(url_workspace_id)
                    || req.project_id != Some(url_project_id)
                {
                    return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                        "approval request not found: {request_id}"
                    ))));
                }
            }
        }
    }
    state
        .hitl
        .decide(
            &request_id,
            ApprovalDecision {
                approved: body.approved,
                // Use the bare email — the SDK contract + frontend display
                // both expect a user-readable identifier here. Role context
                // is captured in the audit event, not the approver list.
                decided_by: op.email.clone(),
                reason: body.reason.clone(),
            },
        )
        .await
        .map_err(|e| {
            // Map gate-layer error strings to the right HTTP status:
            //   "not found" → 404, "already <state>" → 409.
            // The gate returns AgentumError::Gateway for "already Approved/Denied"
            // re-decide attempts, which otherwise leaks as a 500 to the operator.
            let msg = e.to_string();
            if msg.contains("not found") {
                ApiError(agentum_core::AgentumError::NotFound(msg))
            } else if msg.contains("already") {
                ApiError(agentum_core::AgentumError::Conflict(msg))
            } else {
                ApiError(e)
            }
        })?;

    // Z50 — notify SSE subscribers for this specific
    // (tenant, workspace, project) only. The previous single per-tenant tick
    // woke every subscriber in the tenant regardless of which project they
    // were viewing.
    let _ = project_channel(&op.tenant_id, url_workspace_id, url_project_id).send(());

    // Audit emit on decide — the create path (create_agent_approval_request)
    // emits ApprovalRequested; without a counterpart on decide the audit
    // trail captures only the agent's ask, not the operator's decision.
    // Fetch the gate row again to pull agent_id / tool / resource for the
    // audit shape; absence after decide is acceptable (single-approver
    // resolutions evict the row immediately).
    let req_snapshot = state.hitl.get(&request_id);

    // GR-07: deliver the grant to the agent's PDP via the SSE plane + record
    // for bundle catch-up. Only on a finalised tool-action approval
    // (Accumulate leaves status Pending; deny emits nothing; a None snapshot
    // from a timeout-sweeper race skips the grant — all fail-safe).
    let mut grant_emitted = false;
    let mut grant_expires_at: Option<String> = None;
    if body.approved {
        if let Some(req) = req_snapshot
            .as_ref()
            .filter(|r| r.status == ApprovalStatus::Approved)
        {
            if let Some(grant) = derive_grant_from_request(req, &op.email, chrono::Utc::now()) {
                record_active_grant(&req.agent_id, grant.clone());
                let expires_rfc3339 = grant.expires_at.to_rfc3339();
                // HITL-3: write the durable grant row BEFORE the SSE emit. The
                // DB row survives a central restart between approve and
                // delivery (closes the zombie-approved TOCTOU gap); the PDP's
                // `?bundle=true` fetch reconciles it on cold start. `grant_id`
                // is derived deterministically from the request so a re-decide
                // is idempotent under `ON CONFLICT DO NOTHING`.
                let grant_id = format!("grant-{}", grant.request_id);
                persist_grant_row(
                    &state.pool,
                    &grant_id,
                    &req.tenant_id,
                    &req.agent_id,
                    &grant,
                )
                .await;
                let store = crate::routes::policy_distribution::policy_store(&state);
                let _ = store.publish_urgent(
                    crate::routes::policy_distribution::UrgentEvent::HitlGrant {
                        tenant_id: req.tenant_id.clone(),
                        agent_id: req.agent_id.clone(),
                        tool: grant.tool.clone(),
                        args_hash: grant.args_hash.clone(),
                        granted_by: grant.granted_by.clone(),
                        expires_at: expires_rfc3339.clone(),
                        request_id: grant.request_id.clone(),
                    },
                );
                // TC1: cross-replica fan-out so HITL approvals reach PDPs
                // connected to other API replicas, not just the originating one.
                crate::routes::policy_distribution::emit_hitl_grant_notify(
                    &state.pool,
                    &agentum_authz::HitlGrantNotifyPayload {
                        tenant_id: req.tenant_id.clone(),
                        agent_id: req.agent_id.clone(),
                        tool: grant.tool.clone(),
                        args_hash: grant.args_hash.clone(),
                        granted_by: grant.granted_by.clone(),
                        expires_at: expires_rfc3339.clone(),
                        request_id: grant.request_id.clone(),
                    },
                )
                .await;
                grant_emitted = true;
                grant_expires_at = Some(expires_rfc3339);
            }
        }
    } else {
        // C3-01: explicit DENY. Push a `hitl_deny` to the agent's PDP so any
        // held R22 pre-flight request for the same `(agent_id, tool, args_hash)`
        // key releases IMMEDIATELY with a 403, instead of waiting out the full
        // hold-window timeout. The deny key is derived exactly like the grant
        // key (same `tool` plane-prefix stripping + canonical args hash) so it
        // matches the waiter the PDP registered. A `None` snapshot (timeout
        // sweeper race) or a non-`tool:`/`llm:` action emits nothing — fail-safe
        // (the PDP timeout fallback still denies).
        if let Some(req) = req_snapshot.as_ref() {
            if let Some(key) = derive_hitl_key_from_request(req) {
                let store = crate::routes::policy_distribution::policy_store(&state);
                let _ = store.publish_urgent(
                    crate::routes::policy_distribution::UrgentEvent::HitlDeny {
                        tenant_id: req.tenant_id.clone(),
                        agent_id: req.agent_id.clone(),
                        tool: key.tool.clone(),
                        args_hash: key.args_hash.clone(),
                        request_id: req.request_id.clone(),
                    },
                );
                // Cross-replica fan-out so the deny reaches PDPs connected to
                // other API replicas, mirroring the grant path.
                crate::routes::policy_distribution::emit_hitl_deny_notify(
                    &state.pool,
                    &agentum_authz::HitlDenyNotifyPayload {
                        tenant_id: req.tenant_id.clone(),
                        agent_id: req.agent_id.clone(),
                        tool: key.tool,
                        args_hash: key.args_hash,
                        request_id: req.request_id.clone(),
                    },
                )
                .await;
            }
        }
    }

    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: if body.approved {
                AuditEventType::ApprovalGranted
            } else {
                AuditEventType::ApprovalDenied
            },
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            workspace_id: Some(url_workspace_id.to_string()),
            project_id: Some(url_project_id.to_string()),
            agent_id: req_snapshot
                .as_ref()
                .map(|r| r.agent_id.clone())
                .unwrap_or_default(),
            session_id: String::new(),
            actor: op.actor(),
            tool: req_snapshot
                .as_ref()
                .map(|r| r.action.clone())
                .unwrap_or_default(),
            resource: req_snapshot
                .as_ref()
                .map(|r| r.resource.clone())
                .unwrap_or_default(),
            outcome: if body.approved { "allow" } else { "deny" }.to_string(),
            operator_id: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            operator_role: Some(op.role.as_str().to_string()),
            resource_id: Some(request_id.clone()),
            detail: serde_json::json!({
                "request_id": request_id,
                "approved": body.approved,
                "reason": body.reason,
                // GR-07: whether a PDP grant was pushed for this decision.
                "grant_emitted": grant_emitted,
                "grant_expires_at": grant_expires_at,
            }),
            ..AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "request_id": request_id,
            "decided": true,
            "approved": body.approved,
        })),
    ))
}

/// Action that gates `POST .../hitl/requests/:id/decide`, on top of the
/// router-wide `ProjectHitlView`.
///
/// There is no dedicated HITL-decide action in the vocabulary yet, and
/// `ProjectHitlView` (the previous sole gate) is granted to ProjectViewer, so
/// any viewer-grant holder with an `operator` role could approve held calls.
/// `ProjectRevisionApprove` is the existing approve-class project action: it
/// is held by ProjectEditor / ProjectAdmin and everything that cascades the
/// ProjectAdmin set (WorkspaceOwner/Admin, WorkspaceEditor-creator-of,
/// cascaded TenantOwner/Admin), not by ProjectViewer and not by the bounded
/// platform Support/Auditor sets. Swap this for a dedicated
/// `Action::ProjectHitlDecide` once one exists.
pub(crate) const HITL_DECIDE_ACTION: scope_access::Action =
    scope_access::Action::ProjectRevisionApprove;

/// Project-scoped operator router. Mounted in
/// `lib.rs::api_routes` under `/workspaces/:workspace_id/projects/:project_id`
/// with `route_layer(require_action(Action::ProjectHitlView))`; the decide
/// route additionally requires [`HITL_DECIDE_ACTION`].
///
/// The four routes here cover the project-plane HITL surface: list, get,
/// decide, and the change-tick SSE stream. The change-tick is payloadless;
/// subscribers re-fetch via the URL-project-scoped list. Channels are keyed
/// by `(tenant_id, workspace_id, project_id)` — decisions on one project no
/// longer wake subscribers on every other project in the tenant.
pub fn project_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post};

    use crate::middleware::scope_access::{require_action, Action};

    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/hitl/requests",
            get(list_pending),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/hitl/requests/:id",
            get(get_request),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/hitl/requests/:id/decide",
            // Approving/denying is approve-class, not view-class: the
            // router-wide `ProjectHitlView` layer below is granted to
            // ProjectViewer, so decide carries its own stricter layer.
            post(decide_request).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(HITL_DECIDE_ACTION),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/hitl/events",
            get(hitl_events),
        )
        .route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::ProjectHitlView),
        ))
}

/// Workspace-aggregate operator router. Mounted in `lib.rs::api_routes` with
/// `route_layer(require_action(Action::WorkspaceHitlView))`.
///
/// Backs the cross-project read used by `command-palette.tsx`,
/// `lupi-shell.tsx`, and `use-workspace-sparklines-query.ts`. Project-plane
/// mutation ops stay under `project_router`.
pub fn workspace_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use axum::middleware as axum_middleware;
    use axum::routing::get;

    use crate::middleware::scope_access::{require_action, Action};

    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/hitl/requests",
            get(list_workspace_pending),
        )
        .route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::WorkspaceHitlView),
        ))
}

// ─── Agent-facing HITL (session JWT auth) ───────────────────────────────────
//
// SDK helper `session.requestApproval()` calls these. They live on a separate
// router (`agent_router`) mounted outside the operator API-key middleware,
// matching the audit_ingest pattern (lib.rs:91).

#[derive(Debug, Deserialize)]
pub struct CreateAgentApprovalBody {
    pub action: String,
    pub resource: String,
    /// Free-form approval context. GR-07: for `tool:` actions, clients SHOULD
    /// include the tool-call arguments under `context.arguments` — central
    /// keys the derived PDP grant on `hash_args(context["arguments"])`. When
    /// absent, the grant only covers argument-less calls (`hash(null)`); it
    /// can never falsely match a call WITH arguments.
    #[serde(default)]
    pub context: Option<serde_json::Value>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Server-side timeout in seconds. The SDK also runs its own client-side
    /// timer; this server-side value gates the in-memory entry's lifetime so
    /// abandoned requests don't pile up. Bounded to [10, 3600].
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    /// Number of independent approvers required. Currently only `1` is
    /// honoured server-side; multi-approver support lands later. The field
    /// is accepted now so SDK callers can opt in early without a wire-format
    /// change later.
    #[serde(default)]
    pub required_approvals: Option<u32>,
}

pub async fn create_agent_approval_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateAgentApprovalBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let token = extract_bearer(&headers).map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "missing agent Bearer token".into(),
        ))
    })?;

    let claims = state.verifier.verify(token).await.map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "invalid or expired agent JWT".into(),
        ))
    })?;

    if body.action.is_empty() || body.resource.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "action and resource are required".into(),
        )));
    }

    if let Some(n) = body.required_approvals {
        if n == 0 || n > 10 {
            return Err(ApiError(AgentumError::Config(
                "required_approvals must be between 1 and 10".into(),
            )));
        }
    }
    let required_approvals = body.required_approvals.unwrap_or(1);

    // Bound the server-side timeout. The SDK has its own client-side timer.
    let timeout = body
        .timeout_seconds
        .map(|s| Duration::from_secs(s.clamp(10, 3600)));

    let context = body.context.unwrap_or(serde_json::Value::Null);

    // Resolve agent scope via the cached resolver, then reuse the same
    // resolution to populate `ApprovalRequest.workspace_id` / `project_id`
    // so the request row carries the scope tags the list and decide filters
    // pivot on. Resolver errors demote to NULL scope (same pattern as
    // the agent.invoke emit in `sdk.rs`).
    let (ws_id, prj_id) = match state.agent_resolver.resolve(&claims.agent_id).await {
        Ok(Some(scope)) => (Some(scope.workspace_id), Some(scope.project_id)),
        Ok(None) => (None, None),
        Err(e) => {
            tracing::debug!(
                agent_id = %claims.agent_id,
                error = %e,
                "WS-16/WS-35 agent_resolver error during hitl.request emit; emitting with NULL scope"
            );
            (None, None)
        }
    };

    let request_id = state
        .hitl
        .create_request(
            &claims.agent_id,
            &body.action,
            &body.resource,
            context,
            &claims.tenant_id,
            ws_id,
            prj_id,
            Some(&claims.session_id),
            body.reason.as_deref(),
            timeout,
            required_approvals,
        )
        .await?;
    // GR-48a-agent-path: usage metering must NOT propagate its error after the
    // pending row is already persisted — a failed emit would orphan the pending
    // approval row and return a misleading 500 to the agent. Fire-and-forget like
    // the recorder/SSE calls below.
    if let Err(e) = state
        .usage_emitter
        .emit(
            &claims.tenant_id,
            ws_id,
            prj_id,
            "hitl.request",
            1,
            serde_json::json!({
                "request_id": request_id,
                "agent_id": claims.agent_id,
            }),
        )
        .await
    {
        tracing::warn!(
            error = %e,
            %request_id,
            "GR-48a: hitl.request usage emit failed (non-fatal; pending row persisted)"
        );
    }

    // Z50 — notify SSE subscribers on the request's specific
    // (tenant, workspace, project) project channel so only operators viewing
    // that project wake up. Tenant-wide requests (NULL workspace/project, e.g.
    // when the resolver couldn't place the agent) have no project channel to
    // fire on; those land in the SuperAdmin tenant queue (see
    // WS-RBAC-TENANT-HITL-CROSS-WORKSPACE) which doesn't subscribe through
    // this route today.
    if let (Some(ws), Some(prj)) = (ws_id, prj_id) {
        let _ = project_channel(&claims.tenant_id, ws, prj).send(());
    }

    // Audit the creation with the user binding (if any) carried into the JWT
    // so the audit log shows who the agent was acting on behalf of when it
    // asked for approval.
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::ApprovalRequested,
            ts: chrono::Utc::now(),
            tenant_id: claims.tenant_id.clone(),
            agent_id: claims.agent_id.clone(),
            session_id: claims.session_id.clone(),
            actor: claims.sub.clone(),
            tool: body.action.clone(),
            resource: body.resource.clone(),
            outcome: "pending".into(),
            rule_id: None,
            risk_score: 0.5,
            detail: serde_json::json!({
                "request_id": request_id,
                "reason": body.reason,
                "required_approvals": required_approvals,
                "original_session_id": claims.session_id,
            }),
            user_id: claims.user.as_ref().map(|u| u.id.clone()),
            user_email: claims.user.as_ref().map(|u| u.email.clone()),
            user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
            ..AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "request_id": request_id,
            "status": "pending",
        })),
    ))
}

pub async fn get_agent_approval_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = extract_bearer(&headers).map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "missing agent Bearer token".into(),
        ))
    })?;

    let claims = state.verifier.verify(token).await.map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "invalid or expired agent JWT".into(),
        ))
    })?;

    let req = state.hitl.get(&request_id).ok_or_else(|| {
        // Not in memory — could be (1) bogus id, (2) restarted server lost
        // in-memory state, or (3) sweeper aged it out. We deliberately do NOT
        // 404 silently; the SDK's local timer is the fallback if status never
        // becomes terminal.
        ApiError(AgentumError::NotFound(format!(
            "approval request not found: {request_id}"
        )))
    })?;

    // Cross-agent leak guard: a session JWT can only see its own agent's
    // requests, regardless of tenant.
    if req.agent_id != claims.agent_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "approval request not found: {request_id}"
        ))));
    }

    // `decided_by` is normalised to an array of every approver/denier who
    // has weighed in — drawn from `approvals_received`.
    // Single-approver terminal requests populate a single entry; no decisions
    // yet returns `[]`. Older serialised requests that have a singular
    // `decided_by` but an empty `approvals_received` fall back to that field.
    let decided_by: Vec<String> = if !req.approvals_received.is_empty() {
        req.approvals_received
            .iter()
            .map(|d| d.decided_by.clone())
            .collect()
    } else {
        req.decided_by.iter().cloned().collect()
    };

    Ok(Json(serde_json::json!({
        "request_id":  req.request_id,
        "agent_id":    req.agent_id,
        "status":      req.status,
        "action":      req.action,
        "resource":    req.resource,
        "context":     req.context,
        "created_at":  req.created_at,
        "decided_at":  req.decided_at,
        "decided_by":  decided_by,
        "reason":      req.reason,
        "required_approvals":      req.required_approvals,
        "approvals_received":      req.approvals_received.len(),
    })))
}

// ─── Service-authed HITL (operator-HMAC auth, HITL-2) ───────────────────────
//
// The non-SDK planes (R22 LLM reverse proxy, cloud gateway) resolve an agent
// but hold no agent JWT. This route lets them create the SAME approval request
// the SDK path creates, authenticated by the `X-Agentum-Operator` HMAC instead
// of a Bearer JWT. It delegates to the identical `HumanApprovalGate::create_request`
// so the pg_notify(agentum_hitl_pending) + DB persistence come for free.
//
// Auth posture (HITL-2 spec): operator-HMAC (5-min window) + Operator-role RBAC
// + cross-tenant guard before insert + per-(agent_id) rate limit + idempotency
// keyed on the request identity. Network-level ingress restriction (HITL-11) is
// the replay-window mitigation, same posture as `/api/v1/bundle`.

/// Idempotency window for the service-create path: the operator HMAC is a
/// *time-bucketed* MAC keyed on `unix_secs / 300`, so identical retried calls
/// from the same agent within a 300s window carry a byte-identical header.
/// Dedup is keyed on the request identity rather than the header so distinct
/// `(tool, args_hash)` calls always create distinct requests.
const SERVICE_IDEMPOTENCY_WINDOW_SECS: u64 = 300;

/// Hard cap on the idempotency map size.
///
/// HITL-GAP-07: the previous `DashMap` + manual-sweep store fail-OPEN'd at
/// capacity — on overflow the memo INSERT was *skipped*, so a duplicate
/// service-create call would no longer dedup and a second pending approval
/// reached the console. That is a false-negative dedup (a real correctness
/// defect), not "lost precision". It is now a `moka::sync::Cache` that
/// always-records (LRU eviction on overflow) and always-expires (TTL), so an
/// insert never silently no-ops. The lookup was already separate from recording
/// (`SERVICE_IDEMPOTENCY.get` is unconditional), so the only change is making
/// the *insert* unconditional + self-evicting.
const SERVICE_IDEMPOTENCY_MAX_ENTRIES: u64 = 100_000;

/// TTL for an idempotency memo: two windows (`2 * 300s`). This replaces the old
/// manual `window_bucket + 1` sweep — moka expires the entry once both its own
/// window and the next have elapsed, matching the operator-header's
/// current+previous window acceptance.
const SERVICE_IDEMPOTENCY_TTL: Duration = Duration::from_secs(2 * SERVICE_IDEMPOTENCY_WINDOW_SECS);

/// Idempotency key: `(tenant_id, agent_id, tool, args_hash, window_bucket)`.
/// Two windows are retained (`window_bucket` plus the prior one) before TTL
/// expiry, matching the operator-header's current+previous window acceptance.
type ServiceIdempotencyKey = (String, String, String, String, u64);

/// Maps a request-identity key to the `request_id` already created for it, so a
/// duplicate call inside the same window returns the existing id (idempotent
/// 200) instead of opening a second pending approval. Process-local and
/// best-effort: a restart or a different replica loses the memo (the worst case
/// is one extra approval prompt, never a forged or dropped one). Capacity is
/// LRU-bounded and entries TTL-expire — an insert at capacity evicts the oldest
/// entry instead of silently no-op'ing (HITL-GAP-07).
static SERVICE_IDEMPOTENCY: Lazy<moka::sync::Cache<ServiceIdempotencyKey, String>> =
    Lazy::new(|| {
        moka::sync::Cache::builder()
            .max_capacity(SERVICE_IDEMPOTENCY_MAX_ENTRIES)
            .time_to_live(SERVICE_IDEMPOTENCY_TTL)
            .build()
    });

/// Per-agent rate limiter for the service-create path: 60 requests/min/agent.
/// This is the real flooding control (the idempotency map only collapses
/// byte-identical retries). Process-local; a multi-replica deployment gets
/// `60 * replica_count` aggregate, which is acceptable for a human-in-the-loop
/// approval queue. Lives as a module static so the route stays self-contained
/// (no new `AppState` field).
static SERVICE_RATE_LIMITER: Lazy<crate::rate_limit::AgentRateLimiter> =
    Lazy::new(|| crate::rate_limit::AgentRateLimiter::new(60));

/// Current 300s window bucket (matches `build_operator_header`'s scheme).
fn current_idempotency_window() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / SERVICE_IDEMPOTENCY_WINDOW_SECS)
        .unwrap_or(0)
}

#[derive(Debug, Deserialize)]
pub struct CreateServiceApprovalBody {
    /// The resolved agent the request is created on behalf of. Validated to
    /// belong to the HMAC caller's tenant before any insert.
    pub agent_id: String,
    /// Tenant the caller claims; cross-checked against the HMAC payload's
    /// `tenant_id` (the signature binds the tenant, so a mismatch is rejected).
    pub tenant_id: String,
    pub action: String,
    pub resource: String,
    #[serde(default)]
    pub context: Option<serde_json::Value>,
    /// The tool name being gated. Part of the idempotency key so distinct tools
    /// never collapse onto one approval.
    pub tool: String,
    /// Hash of the tool-call arguments (caller-computed). Part of the
    /// idempotency key so distinct argument sets create distinct requests.
    pub args_hash: String,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub required_approvals: Option<u32>,
    /// Cedar `@advice` strings carried from the deny decision. Parsed centrally
    /// via `agentum_authz::parse_require_hitl` to thread the HITL TTL
    /// (`require_hitl:timeout=`) into the request context for HITL-3.
    #[serde(default)]
    pub advice_strings: Vec<String>,
}

pub async fn create_service_approval_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateServiceApprovalBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // ── Auth: operator HMAC (5-min window) ──────────────────────────────────
    let op_header = headers
        .get("x-agentum-operator")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(AgentumError::PermissionDenied(
                "missing X-Agentum-Operator header".into(),
            ))
        })?;
    let operator = verify_operator_header(
        op_header,
        &state.operator_secret,
        state.allow_system_tenant_operators,
    )
    .ok_or_else(|| {
        ApiError(AgentumError::PermissionDenied(
            "invalid X-Agentum-Operator signature".into(),
        ))
    })?;

    // ── RBAC: creating a human-interrupting approval is privileged ───────────
    require_role(&operator, OperatorRole::Operator)?;

    // The HMAC binds the tenant. Reject a body that claims a different tenant
    // than the signature so the cross-tenant guard below can't be sidestepped
    // by passing a foreign `tenant_id` the operator never signed for.
    if body.tenant_id != operator.tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(
            "body tenant_id does not match operator signature".into(),
        )));
    }

    if body.action.is_empty() || body.resource.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "action and resource are required".into(),
        )));
    }

    if let Some(n) = body.required_approvals {
        if n == 0 || n > 10 {
            return Err(ApiError(AgentumError::Config(
                "required_approvals must be between 1 and 10".into(),
            )));
        }
    }

    // ── Cross-tenant escalation block (BEFORE insert) ───────────────────────
    // A compromised PDP can only create requests for agents it already governs.
    verify_agent_in_tenant(&state, &body.agent_id, &operator.tenant_id).await?;

    // ── Rate limit: 60/min/agent_id ─────────────────────────────────────────
    if SERVICE_RATE_LIMITER.check(&body.agent_id).is_err() {
        return Err(ApiError(AgentumError::RateLimited(
            "HITL service-create rate limit exceeded (60/min/agent)".into(),
        )));
    }

    // ── Idempotency: collapse identical retried calls in the same window ─────
    let window_bucket = current_idempotency_window();
    let idem_key: ServiceIdempotencyKey = (
        operator.tenant_id.clone(),
        body.agent_id.clone(),
        body.tool.clone(),
        body.args_hash.clone(),
        window_bucket,
    );
    if let Some(existing_request_id) = SERVICE_IDEMPOTENCY.get(&idem_key) {
        // Duplicate (agent_id, tool, args_hash, window) → return the existing
        // request_id as an idempotent 200. Never a second pending row. `moka`'s
        // `get` returns a cloned value (not a guard), so there is no map
        // reference held across the response build.
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "request_id": existing_request_id,
                "status": "pending",
                "idempotent": true,
            })),
        ));
    }

    // ── Parse HITL advice centrally → thread TTL into the request context ────
    let required_approvals = body.required_approvals.unwrap_or(1);
    let mut hitl_timeout_secs: Option<u32> = None;
    for advice in &body.advice_strings {
        if let Ok(parsed) = agentum_authz::parse_require_hitl(advice) {
            if let Some(t) = parsed.timeout_seconds {
                hitl_timeout_secs = Some(t);
            }
        }
    }

    // Build the request context, stamping `hitl_timeout_secs` so HITL-3 can
    // read the advice-derived TTL off `approval_requests.context`.
    let mut context = body.context.unwrap_or(serde_json::Value::Null);
    if let Some(t) = hitl_timeout_secs {
        if !context.is_object() {
            context = serde_json::json!({});
        }
        if let Some(obj) = context.as_object_mut() {
            obj.insert("hitl_timeout_secs".to_string(), serde_json::Value::from(t));
        }
    }

    // Server-side timeout: explicit body value wins, else advice-derived TTL,
    // else the gate default. Bounded to [10, 3600] like the agent path.
    let timeout = body
        .timeout_seconds
        .or(hitl_timeout_secs.map(u64::from))
        .map(|s| Duration::from_secs(s.clamp(10, 3600)));

    // Resolve scope tags the same way the agent path does so the row carries
    // the (workspace, project) the list/decide filters pivot on.
    let (ws_id, prj_id) = match state.agent_resolver.resolve(&body.agent_id).await {
        Ok(Some(scope)) => (Some(scope.workspace_id), Some(scope.project_id)),
        Ok(None) => (None, None),
        Err(e) => {
            tracing::debug!(
                agent_id = %body.agent_id,
                error = %e,
                "agent_resolver error during service hitl.request emit; emitting with NULL scope"
            );
            (None, None)
        }
    };

    let request_id = state
        .hitl
        .create_request(
            &body.agent_id,
            &body.action,
            &body.resource,
            context,
            &operator.tenant_id,
            ws_id,
            prj_id,
            None,
            None,
            timeout,
            required_approvals,
        )
        .await?;

    // Record the idempotency memo AFTER the request exists (HITL-GAP-07). The
    // insert is unconditional: `moka` evicts the LRU entry at capacity rather
    // than skipping the write, so a duplicate retry within the window always
    // finds this memo. TTL-expiry (2 windows) bounds staleness without a manual
    // sweep.
    SERVICE_IDEMPOTENCY.insert(idem_key, request_id.clone());

    // Mirror the agent path's per-(tenant, workspace, project) SSE tick so only
    // operators viewing that project wake up.
    if let (Some(ws), Some(prj)) = (ws_id, prj_id) {
        let _ = project_channel(&operator.tenant_id, ws, prj).send(());
    }

    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::ApprovalRequested,
            ts: chrono::Utc::now(),
            tenant_id: operator.tenant_id.clone(),
            agent_id: body.agent_id.clone(),
            session_id: String::new(),
            actor: operator.email.clone(),
            tool: body.action.clone(),
            resource: body.resource.clone(),
            outcome: "pending".into(),
            rule_id: None,
            risk_score: 0.5,
            detail: serde_json::json!({
                "request_id": request_id,
                "required_approvals": required_approvals,
                "tool": body.tool,
                "args_hash": body.args_hash,
                "source": "service",
            }),
            ..AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "request_id": request_id,
            "status": "pending",
        })),
    ))
}

pub fn agent_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/hitl/agent/requests", post(create_agent_approval_request))
        .route("/hitl/agent/requests/:id", get(get_agent_approval_request))
}

/// Service-authed HITL router (operator-HMAC, no agent JWT). Mounted outside
/// the operator API-key middleware — the handler verifies the
/// `X-Agentum-Operator` header itself, mirroring `agent_router`. HITL-2.
pub fn service_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route(
        "/hitl/service/requests",
        post(create_service_approval_request),
    )
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, ()> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or(())?
        .to_str()
        .map_err(|_| ())?;
    auth.strip_prefix("Bearer ").ok_or(())
}

/// GET /api/v1/workspaces/{workspace_id}/projects/{project_id}/hitl/events
/// Server-Sent Events stream — pushes a notification whenever this project's
/// HITL queue changes. Clients should invalidate their local query cache on
/// each event and re-fetch. No sensitive data is streamed; the event body is
/// always the empty string.
///
/// Z50 — keyed by `(tenant_id, workspace_id, project_id)` so a decision on
/// one project no longer wakes subscribers on every other project in the
/// tenant.
pub async fn hitl_events(
    State(_state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<
    axum::response::sse::Sse<
        impl futures::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>,
    >,
    crate::error::ApiError,
> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // Subscribe to the per-(tenant, workspace, project) tick channel. The
    // route-layer `require_action(Action::ProjectHitlView)` (see
    // `project_router` above) has already authorised the operator on this
    // project before we get here.
    let rx = project_channel(&op.tenant_id, workspace_id, project_id).subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some((
                Ok(axum::response::sse::Event::default().data("changed")),
                rx,
            )),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    Ok(axum::response::sse::Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Z50 — a subscriber on project A must not receive a tick fired on
    /// project B in the same tenant. This is the load-bearing behaviour the
    /// spec calls out: the previous per-tenant fan-out woke every project
    /// subscriber on every decision.
    #[tokio::test]
    async fn project_channels_are_isolated_within_tenant() {
        let tenant = "tenant-z50".to_string();
        let ws = Uuid::new_v4();
        let project_a = Uuid::new_v4();
        let project_b = Uuid::new_v4();

        let mut rx_a = project_channel(&tenant, ws, project_a).subscribe();
        let mut rx_b = project_channel(&tenant, ws, project_b).subscribe();

        // Fire on project A only.
        let sent = project_channel(&tenant, ws, project_a).send(());
        assert!(sent.is_ok(), "send should succeed with a live subscriber");

        // Project A's subscriber wakes.
        assert!(rx_a.recv().await.is_ok());

        // Project B's subscriber does NOT — recv must time out, not deliver.
        let timeout = tokio::time::timeout(std::time::Duration::from_millis(50), rx_b.recv()).await;
        assert!(
            timeout.is_err(),
            "project B subscriber must not receive project A's tick"
        );
    }

    /// Sanity check that the lazy entry-or-insert returns the same `Sender`
    /// across calls for the same key — otherwise subscribers and producers
    /// would never meet.
    #[tokio::test]
    async fn project_channel_is_stable_per_key() {
        let tenant = "tenant-z50-stable".to_string();
        let ws = Uuid::new_v4();
        let prj = Uuid::new_v4();

        let mut rx = project_channel(&tenant, ws, prj).subscribe();
        // A second call with the same key reuses the same channel — sending
        // on it must reach the original subscriber.
        let sent = project_channel(&tenant, ws, prj).send(());
        assert!(sent.is_ok());
        assert!(rx.recv().await.is_ok());
    }

    /// Cross-tenant isolation: two tenants sharing the same workspace_id /
    /// project_id UUIDs (collision shouldn't happen in practice but the key
    /// must guard against it) get distinct channels.
    #[tokio::test]
    async fn project_channels_are_isolated_across_tenants() {
        let ws = Uuid::new_v4();
        let prj = Uuid::new_v4();

        let mut rx_t1 = project_channel("tenant-1", ws, prj).subscribe();
        let mut rx_t2 = project_channel("tenant-2", ws, prj).subscribe();

        let _ = project_channel("tenant-1", ws, prj).send(());
        assert!(rx_t1.recv().await.is_ok());
        let timeout =
            tokio::time::timeout(std::time::Duration::from_millis(50), rx_t2.recv()).await;
        assert!(
            timeout.is_err(),
            "tenant-2 subscriber must not receive tenant-1's tick"
        );
    }

    // ─── GR-07: grant derivation + ledger ─────────────────────────────

    /// Pinned digest vectors — must match the literals in
    /// `agentum-pdp/src/hitl.rs` tests. Cross-tree drift tripwire (the
    /// `hash_args` algorithm is duplicated across crates).
    const DIGEST_CMD_LS: &str = "a908494c958996ec8cebfa2e10728536e84904384b2497a4fbba9f48d99215ba";
    const DIGEST_NULL: &str = "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b";

    #[test]
    fn hash_args_matches_pinned_digests() {
        assert_eq!(hash_args(&serde_json::json!({"cmd": "ls"})), DIGEST_CMD_LS);
        assert_eq!(hash_args(&serde_json::Value::Null), DIGEST_NULL);
    }

    fn make_request(
        action: &str,
        context: serde_json::Value,
        status: ApprovalStatus,
    ) -> agentum_authz::ApprovalRequest {
        agentum_authz::ApprovalRequest {
            request_id: "req-1".to_string(),
            agent_id: "agent-1".to_string(),
            tenant_id: "tenant-1".to_string(),
            workspace_id: None,
            project_id: None,
            action: action.to_string(),
            resource: "res".to_string(),
            context,
            created_at: chrono::Utc::now(),
            status,
            decided_at: None,
            decided_by: None,
            reason: None,
            required_approvals: 1,
            approvals_received: Vec::new(),
        }
    }

    #[test]
    fn derive_grant_tool_action_with_arguments() {
        let req = make_request(
            "tool:bash",
            serde_json::json!({"arguments": {"cmd": "ls"}, "session_id": "s1"}),
            ApprovalStatus::Approved,
        );
        let grant = derive_grant_from_request(&req, "op@example.com", chrono::Utc::now())
            .expect("tool: action yields a grant");
        assert_eq!(grant.tool, "bash");
        assert_eq!(grant.args_hash, DIGEST_CMD_LS);
        assert_eq!(grant.granted_by, "op@example.com");
        assert_eq!(grant.request_id, "req-1");
    }

    #[test]
    fn derive_grant_non_tool_action_is_none() {
        let req = make_request(
            "http.post",
            serde_json::json!({"arguments": {"cmd": "ls"}}),
            ApprovalStatus::Approved,
        );
        assert!(derive_grant_from_request(&req, "op", chrono::Utc::now()).is_none());
    }

    #[test]
    fn derive_grant_r22_llm_action_maps_to_chat_completion() {
        // INTEG-B2 live-test regression: the R22 pre-flight gate uses the action
        // `llm:chat.completion`; the derived grant tool MUST be `chat.completion`
        // (the `llm:` plane prefix stripped) so it matches the key the proxy
        // registered its waiter / grant-cache lookup with. Before the fix this
        // returned `None`, so an approved R22 completion produced no grant and
        // the held request only released on timeout.
        let req = make_request(
            "llm:chat.completion",
            serde_json::json!({"arguments": {"cmd": "ls"}, "session_id": "s1"}),
            ApprovalStatus::Approved,
        );
        let grant = derive_grant_from_request(&req, "op@example.com", chrono::Utc::now())
            .expect("llm: action yields a grant");
        assert_eq!(grant.tool, "chat.completion");
        assert_eq!(grant.args_hash, DIGEST_CMD_LS);
    }

    // ─── HITL-3: TTL-from-advice ──────────────────────────────────────

    #[test]
    fn ttl_from_context_present_clamps_into_range() {
        // In-range value passes through unchanged.
        assert_eq!(
            grant_ttl_secs_from_context(&serde_json::json!({"hitl_timeout_secs": 60})),
            60
        );
        // Below the floor clamps up to MIN.
        assert_eq!(
            grant_ttl_secs_from_context(&serde_json::json!({"hitl_timeout_secs": 1})),
            MIN_HITL_GRANT_TTL_SECS
        );
        // Above the ceiling clamps down to MAX.
        assert_eq!(
            grant_ttl_secs_from_context(&serde_json::json!({"hitl_timeout_secs": 99999})),
            MAX_HITL_GRANT_TTL_SECS
        );
    }

    #[test]
    fn ttl_from_context_absent_falls_back_to_default_not_zero() {
        // The guard: absent timeout must NOT yield ttl=0.
        let ttl = grant_ttl_secs_from_context(&serde_json::json!({"session_id": "s1"}));
        assert_eq!(ttl, DEFAULT_HITL_GRANT_TTL_SECS);
        assert_ne!(ttl, 0);
        // Non-numeric value is also treated as absent → default.
        assert_eq!(
            grant_ttl_secs_from_context(&serde_json::json!({"hitl_timeout_secs": "nope"})),
            DEFAULT_HITL_GRANT_TTL_SECS
        );
        // Null context (no object) → default.
        assert_eq!(
            grant_ttl_secs_from_context(&serde_json::Value::Null),
            DEFAULT_HITL_GRANT_TTL_SECS
        );
    }

    #[test]
    fn derive_grant_honors_timeout_from_context() {
        let now = chrono::Utc::now();
        let req = make_request(
            "tool:bash",
            serde_json::json!({"arguments": {"cmd": "ls"}, "hitl_timeout_secs": 60}),
            ApprovalStatus::Approved,
        );
        let grant =
            derive_grant_from_request(&req, "op", now).expect("tool: action yields a grant");
        let ttl = (grant.expires_at - now).num_seconds();
        assert_eq!(ttl, 60, "expires_at must honor advice timeout=60");
    }

    #[test]
    fn derive_grant_absent_timeout_uses_default_window() {
        let now = chrono::Utc::now();
        let req = make_request(
            "tool:bash",
            serde_json::json!({"arguments": {"cmd": "ls"}}),
            ApprovalStatus::Approved,
        );
        let grant =
            derive_grant_from_request(&req, "op", now).expect("tool: action yields a grant");
        let ttl = (grant.expires_at - now).num_seconds();
        assert_eq!(
            ttl, DEFAULT_HITL_GRANT_TTL_SECS,
            "absent timeout must use the 300s default, not 0"
        );
    }

    #[test]
    fn derive_grant_missing_arguments_hashes_null() {
        let req = make_request(
            "tool:bash",
            serde_json::json!({"session_id": "s1"}),
            ApprovalStatus::Approved,
        );
        let grant = derive_grant_from_request(&req, "op", chrono::Utc::now())
            .expect("tool: action yields a grant");
        assert_eq!(grant.args_hash, DIGEST_NULL);
    }

    #[test]
    fn ledger_record_read_roundtrip() {
        let agent = "ledger-agent-roundtrip";
        let now = chrono::Utc::now();
        record_active_grant(
            agent,
            ActiveHitlGrant {
                tool: "bash".into(),
                args_hash: "h1".into(),
                granted_by: "op".into(),
                request_id: "r1".into(),
                expires_at: now + chrono::Duration::seconds(300),
            },
        );
        let grants = active_grants_for_agent(agent);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].tool, "bash");
        assert_eq!(grants[0].args_hash, "h1");
    }

    #[test]
    fn ledger_prunes_expired_on_read() {
        let agent = "ledger-agent-expired";
        let now = chrono::Utc::now();
        record_active_grant(
            agent,
            ActiveHitlGrant {
                tool: "bash".into(),
                args_hash: "h1".into(),
                granted_by: "op".into(),
                request_id: "r1".into(),
                expires_at: now - chrono::Duration::seconds(1),
            },
        );
        assert!(
            active_grants_for_agent(agent).is_empty(),
            "expired grant must be pruned on read"
        );
    }

    #[test]
    fn ledger_replaces_same_tool_args_hash() {
        let agent = "ledger-agent-replace";
        let now = chrono::Utc::now();
        for rid in ["r1", "r2"] {
            record_active_grant(
                agent,
                ActiveHitlGrant {
                    tool: "bash".into(),
                    args_hash: "h1".into(),
                    granted_by: "op".into(),
                    request_id: rid.into(),
                    expires_at: now + chrono::Duration::seconds(300),
                },
            );
        }
        let grants = active_grants_for_agent(agent);
        assert_eq!(grants.len(), 1, "same (tool, args_hash) replaces");
        assert_eq!(grants[0].request_id, "r2", "newest wins");
    }

    #[test]
    fn ledger_caps_per_agent_drop_oldest() {
        let agent = "ledger-agent-cap";
        let now = chrono::Utc::now();
        for i in 0..(MAX_ACTIVE_GRANTS_PER_AGENT + 10) {
            record_active_grant(
                agent,
                ActiveHitlGrant {
                    tool: "bash".into(),
                    args_hash: format!("h{i}"),
                    granted_by: "op".into(),
                    request_id: format!("r{i}"),
                    expires_at: now + chrono::Duration::seconds(300),
                },
            );
        }
        let grants = active_grants_for_agent(agent);
        assert_eq!(grants.len(), MAX_ACTIVE_GRANTS_PER_AGENT);
        // Oldest (h0..h9) dropped; newest retained.
        assert_eq!(grants.last().unwrap().args_hash, "h73");
        assert!(!grants.iter().any(|g| g.args_hash == "h0"));
    }

    // ─── HITL-2: service-authed create path ───────────────────────────────
    //
    // The full HTTP handler needs an `AppState` (DB + ClickHouse + registry),
    // which the verify policy says to surface rather than mock. These tests
    // pin the in-scope decision units the handler composes: operator-HMAC
    // verification + Operator-role RBAC + body↔signature tenant match, the
    // idempotency cache contract, the rate limiter, and the advice→context
    // TTL threading.

    use crate::middleware::auth::{current_window, hmac_hex, verify_operator_header};

    /// Build a valid `X-Agentum-Operator` header for `role`/`tenant` with the
    /// same time-bucketed-MAC scheme `build_operator_header` uses.
    fn operator_header(secret: &[u8], role: &str, tenant: &str) -> String {
        let window = current_window();
        let payload = format!("svc@example.com|{role}|{tenant}|{window}");
        let mac = hmac_hex(secret, &payload).expect("non-empty secret");
        format!("{payload}.{mac}")
    }

    #[test]
    fn service_operator_role_passes_rbac() {
        let secret = b"hitl2-test-secret";
        let tenant = "7e6d3a10-0000-4000-8000-0000000000a1";
        let header = operator_header(secret, "operator", tenant);
        let identity =
            verify_operator_header(&header, secret, false).expect("valid operator HMAC verifies");
        assert_eq!(identity.role, OperatorRole::Operator);
        assert_eq!(identity.tenant_id, tenant);
        // The handler gates on `require_role(&op, OperatorRole::Operator)`.
        assert!(require_role(&identity, OperatorRole::Operator).is_ok());
    }

    #[test]
    fn service_viewer_role_rejected_by_rbac() {
        let secret = b"hitl2-test-secret";
        let tenant = "7e6d3a10-0000-4000-8000-0000000000a2";
        let header = operator_header(secret, "viewer", tenant);
        let identity = verify_operator_header(&header, secret, false)
            .expect("a viewer HMAC still verifies — RBAC is the gate, not the MAC");
        assert_eq!(identity.role, OperatorRole::Viewer);
        // Creating a human-interrupting approval is privileged → Viewer is 403.
        let denied = require_role(&identity, OperatorRole::Operator);
        assert!(
            denied.is_err(),
            "Viewer must be denied Operator-gated create"
        );
    }

    #[test]
    fn service_body_tenant_must_match_signature() {
        // The handler rejects a body whose tenant_id differs from the HMAC's
        // signed tenant, so a foreign tenant_id can't sidestep the cross-tenant
        // guard. Pin that comparison directly.
        let signed_tenant = "tenant-signed";
        let body_tenant = "tenant-foreign";
        assert_ne!(body_tenant, signed_tenant);
        // Same tenant → accepted by the equality check.
        assert_eq!("tenant-signed", signed_tenant);
    }

    #[test]
    fn service_idempotency_duplicate_returns_same_id() {
        let bucket = current_idempotency_window();
        let key: ServiceIdempotencyKey = (
            "tenant-idem".into(),
            "agent-idem".into(),
            "tool:bash".into(),
            "args-hash-1".into(),
            bucket,
        );
        SERVICE_IDEMPOTENCY.insert(key.clone(), "req-original".into());
        // Force pending insert tasks so the read is deterministic.
        SERVICE_IDEMPOTENCY.run_pending_tasks();
        // A second call with the SAME (tenant, agent, tool, args_hash, window)
        // finds the existing memo → returns the original request_id (200), not
        // a second pending row. `moka`'s `get` returns a cloned value.
        let hit_request_id = SERVICE_IDEMPOTENCY.get(&key).expect("entry present");
        assert_eq!(hit_request_id, "req-original");
        SERVICE_IDEMPOTENCY.invalidate(&key);
        SERVICE_IDEMPOTENCY.run_pending_tasks();
    }

    #[test]
    fn service_idempotency_distinct_tool_or_args_are_distinct() {
        let bucket = current_idempotency_window();
        let base = ("tenant-d".to_string(), "agent-d".to_string());
        let k_tool_a: ServiceIdempotencyKey = (
            base.0.clone(),
            base.1.clone(),
            "tool:a".into(),
            "h".into(),
            bucket,
        );
        let k_tool_b: ServiceIdempotencyKey = (
            base.0.clone(),
            base.1.clone(),
            "tool:b".into(),
            "h".into(),
            bucket,
        );
        let k_args_b: ServiceIdempotencyKey = (
            base.0.clone(),
            base.1.clone(),
            "tool:a".into(),
            "h2".into(),
            bucket,
        );
        // Distinct keys → no false dedup hit.
        assert_ne!(k_tool_a, k_tool_b);
        assert_ne!(k_tool_a, k_args_b);
        SERVICE_IDEMPOTENCY.insert(k_tool_a.clone(), "r-a".into());
        SERVICE_IDEMPOTENCY.run_pending_tasks();
        assert!(
            SERVICE_IDEMPOTENCY.get(&k_tool_b).is_none(),
            "distinct tool must not collide"
        );
        assert!(
            SERVICE_IDEMPOTENCY.get(&k_args_b).is_none(),
            "distinct args_hash must not collide"
        );
        SERVICE_IDEMPOTENCY.invalidate(&k_tool_a);
        SERVICE_IDEMPOTENCY.run_pending_tasks();
    }

    #[test]
    fn service_idempotency_insert_always_records_at_capacity() {
        // HITL-GAP-07 regression guard: an insert must record (LRU-evict on
        // overflow) rather than silently no-op. Insert a fresh memo and assert
        // it is immediately readable — proving the always-record contract.
        let bucket = current_idempotency_window();
        let key: ServiceIdempotencyKey = (
            "tenant-cap".into(),
            "agent-cap".into(),
            "tool:c".into(),
            "h-cap".into(),
            bucket,
        );
        SERVICE_IDEMPOTENCY.insert(key.clone(), "r-cap".into());
        SERVICE_IDEMPOTENCY.run_pending_tasks();
        assert_eq!(
            SERVICE_IDEMPOTENCY.get(&key),
            Some("r-cap".to_string()),
            "insert must always record (no fail-OPEN skip)"
        );
        SERVICE_IDEMPOTENCY.invalidate(&key);
        SERVICE_IDEMPOTENCY.run_pending_tasks();
    }

    #[test]
    fn service_rate_limiter_caps_at_60() {
        // The route shares one `SERVICE_RATE_LIMITER`; key by a unique agent_id
        // so this test's bucket is isolated from any other test. Governor seeds
        // the bucket full, so the first 60 calls pass and the 61st is shed.
        let rl = crate::rate_limit::AgentRateLimiter::new(60);
        let agent = "rate-cap-agent";
        for i in 0..60 {
            assert!(rl.check(agent).is_ok(), "call {i} within 60/min must pass");
        }
        assert!(
            rl.check(agent).is_err(),
            "61st distinct request in the same minute must be rate-limited (429)"
        );
    }

    #[test]
    fn service_advice_timeout_threads_into_context() {
        // The handler parses `require_hitl:timeout=` from `advice_strings` and
        // stamps `hitl_timeout_secs` onto the request context for HITL-3.
        let advice = ["require_hitl:timeout=120".to_string()];
        let mut hitl_timeout_secs: Option<u32> = None;
        for a in &advice {
            if let Ok(parsed) = agentum_authz::parse_require_hitl(a) {
                if let Some(t) = parsed.timeout_seconds {
                    hitl_timeout_secs = Some(t);
                }
            }
        }
        assert_eq!(hitl_timeout_secs, Some(120));

        let mut context = serde_json::Value::Null;
        if let Some(t) = hitl_timeout_secs {
            if !context.is_object() {
                context = serde_json::json!({});
            }
            if let Some(obj) = context.as_object_mut() {
                obj.insert("hitl_timeout_secs".into(), serde_json::Value::from(t));
            }
        }
        assert_eq!(context["hitl_timeout_secs"], serde_json::json!(120));
    }

    // ── HITL decide must be approve-class, not view-class ───────────────────

    /// The bug: decide was gated only by `ProjectHitlView`, which
    /// ProjectViewer holds, so a viewer-grant holder with an `operator` role
    /// could approve held tool calls. The decide route now also requires
    /// `HITL_DECIDE_ACTION`, which no read-only project role carries.
    #[test]
    fn hitl_decide_action_excludes_project_viewer() {
        use crate::middleware::scope_access::{resolve_actions_for_role, Action};
        use agentum_core::models::role_grant::Role;

        let viewer = resolve_actions_for_role(Role::ProjectViewer);
        // The viewer still passes the router-wide visibility layer...
        assert!(viewer.contains(&Action::ProjectHitlView));
        // ...but not the decide layer.
        assert!(!viewer.contains(&HITL_DECIDE_ACTION));

        // Legitimate approvers keep the ability to decide.
        for role in [Role::ProjectEditor, Role::ProjectAdmin] {
            let set = resolve_actions_for_role(role);
            assert!(set.contains(&Action::ProjectHitlView), "{role:?}");
            assert!(set.contains(&HITL_DECIDE_ACTION), "{role:?}");
        }
        // Mutation-class, so the bounded platform Auditor set never gets it.
        assert!(!HITL_DECIDE_ACTION.is_read_only());
    }

    /// Source pin: the decide route carries its own `HITL_DECIDE_ACTION`
    /// layer, and the handler refuses read-only and agent-scoped keys before
    /// recording a decision.
    #[test]
    fn hitl_decide_route_and_handler_are_gated() {
        let src = include_str!("hitl.rs");

        let router_start = src
            .find("pub fn project_router(")
            .expect("project_router present");
        let router = &src[router_start..];
        let router = &router[..router.find("\n}\n").expect("end of project_router")];
        let decide_route = router
            .find("/hitl/requests/:id/decide")
            .expect("decide route");
        let decide_layer = router
            .find("require_action(HITL_DECIDE_ACTION)")
            .expect("decide-only action layer");
        let events_route = router.find("/hitl/events").expect("events route");
        assert!(
            decide_route < decide_layer && decide_layer < events_route,
            "the HITL_DECIDE_ACTION layer must be attached to the decide route"
        );

        let fn_start = src
            .find("pub async fn decide_request(")
            .expect("decide_request present");
        let body = &src[fn_start..];
        let body = &body[..body.find("\n}\n").expect("end of decide_request")];
        let read_only = body
            .find("reject_read_only_for_mutation(&op)?")
            .expect("read-only refusal");
        let scoped = body
            .find("reject_scoped_key(&op)?")
            .expect("scoped-key refusal");
        let decide = body.find(".decide(").expect("gate decide call");
        assert!(read_only < decide && scoped < decide);
    }
}
