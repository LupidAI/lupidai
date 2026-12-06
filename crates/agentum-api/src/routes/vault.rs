//! Vault operator routes — project-scoped.
//!
//! All five routes live under `/workspaces/{ws}/projects/{p}/vault/...` and
//! are gated by `require_action(Action::ProjectVaultRead | ProjectVaultWrite)`
//! via `route_layer(...)` in `api_routes()` (`lib.rs`). The flat
//! per-tenant shapes (`/vault/...`) are gone — the dispatcher returns 404.
//!
//! ## Scope match invariant
//!
//! Every handler validates that the resource it acts on actually lives
//! under the URL's `(workspace_id, project_id)`:
//!
//! - `store_credential` / `issue_credential` — `body.agent_id` is resolved
//!   via `state.agent_resolver` and compared against the URL captures.
//!   Without this, a tenant-correct operator could mint a credential for
//!   an agent in a different project they don't own (the route-layer
//!   `ProjectVaultWrite` check confirms permission on the URL scope but
//!   the request body is opaque to the middleware).
//! - `revoke_lease` (`:lease_id` in path) — uses
//!   `state.vault_lease_resolver` to chain `lease_id → agent_id →
//!   ProjectScope`. Mismatch → 404.
//! - `revoke_agent_leases` (`:agent_id` in path) — uses
//!   `state.agent_resolver` directly. Mismatch → 404.
//! - `list_leases` — narrows the listing to the URL's project. The
//!   optional `agent_id` query filter is still honored, but only if it
//!   resolves into the same project.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        auth::{
            reject_read_only_for_mutation, require_agent_scope_match, require_role,
            OperatorIdentity, OperatorRole,
        },
        scope_access::{require_action, require_project_action_for_agent, Action},
    },
    orchestrator_glue::resolve_actor_pseudonym,
    state::AppState,
};
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::models::project::ProjectScope;
use agentum_core::AgentumError;
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};
use agentum_scylla::ScyllaLeaseStore;

/// AAD for `credentials.encrypted_value` rows.
pub fn aad_for_vault_credential(agent_id: &str, service_name: &str) -> String {
    format!("vault:{agent_id}:{service_name}")
}

#[derive(Debug, Deserialize)]
pub struct IssueRequest {
    pub agent_id: String,
    pub service_name: String,
    /// Optional explicit lease lifetime in seconds. When omitted (or non-positive),
    /// the backend's configured default TTL is used. Ignored when `non_expiring`
    /// is set.
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    /// When true, issue a non-expiring lease (a long-lived service credential
    /// that never auto-expires; revoke it explicitly to stop it). Takes
    /// precedence over `ttl_seconds`.
    #[serde(default)]
    pub non_expiring: bool,
}

#[derive(Debug, Deserialize)]
pub struct StoreCredentialRequest {
    pub agent_id: String,
    pub service_name: String,
    pub secret_value: String,
    #[serde(default = "default_cred_type")]
    pub cred_type: String,
}

fn default_cred_type() -> String {
    "api_key".to_string()
}

#[derive(Debug, Deserialize)]
pub struct ListLeasesQuery {
    pub agent_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    200
}

// ───── Scope-match helpers ──────────────────────────────────────────────────

/// Return `Ok(())` if `scope` matches the URL captures, else 404. The
/// chosen status is 404 (not 403) because cross-project disclosure of
/// resource existence is itself a leak — matches the convention used by
/// `scope_access.rs::resolve_resource_ref` for cross-tenant lookups.
fn assert_scope_matches(
    scope: &ProjectScope,
    workspace_id: Uuid,
    project_id: Uuid,
    label: &str,
    id: &str,
) -> Result<(), ApiError> {
    if scope.workspace_id == workspace_id && scope.project_id == project_id {
        Ok(())
    } else {
        Err(ApiError(AgentumError::NotFound(format!(
            "{label} not found: {id}"
        ))))
    }
}

/// Key-shape gates for the flat `POST /vault/issue`, which returns plaintext:
/// a read-only key cannot mint (issuing is a mutation), and an agent-scoped
/// key may only mint for its own agent. Pure (no lookup), so it runs before
/// the agent is resolved and cannot be used as an existence oracle.
fn flat_issue_key_guard(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
    reject_read_only_for_mutation(op)?;
    require_agent_scope_match(op, agent_id)?;
    Ok(())
}

/// Resolve `agent_id` (UUID-typed) and assert its scope matches the URL.
async fn resolve_agent_into_url_scope(
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
) -> Result<ProjectScope, ApiError> {
    // Validate UUID shape before hitting the resolver.
    Uuid::parse_str(agent_id).map_err(|_| {
        ApiError(AgentumError::InvalidKey(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent not found: {agent_id}"
            )))
        })?;

    assert_scope_matches(&scope, workspace_id, project_id, "agent", agent_id)?;
    Ok(scope)
}

// ───── Audit helper ─────────────────────────────────────────────────────────

/// Build a `CredentialIssued` / `CredentialRevoked` audit event for a vault
/// operation. Callers populate `detail` with lease metadata only — NEVER the
/// plaintext secret value (the `EphemeralCredential.value` field, the
/// `StoreCredentialRequest.secret_value` field, etc. must not appear in the
/// detail JSON). The store-side sanitizer (`sanitize_detail_json`) continues
/// to scrub, but the contract is "emit-site responsibility".
#[allow(clippy::too_many_arguments)]
fn build_vault_audit_event(
    event_type: AuditEventType,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    tool: &str,
    resource: String,
    resource_id: Option<String>,
    detail: serde_json::Value,
) -> AuditEvent {
    AuditEvent {
        event_type,
        tenant_id: op.tenant_id.clone(),
        workspace_id: Some(workspace_id.to_string()),
        project_id: Some(project_id.to_string()),
        agent_id: agent_id.to_string(),
        actor: op.actor(),
        tool: tool.to_string(),
        resource,
        outcome: "success".to_string(),
        operator_id: Some(op.email.clone()),
        operator_email: Some(op.email.clone()),
        operator_role: Some(op.role.as_str().to_string()),
        resource_id,
        detail,
        ..AuditEvent::default()
    }
}

// ───── Handlers ─────────────────────────────────────────────────────────────

/// POST /workspaces/:ws/projects/:p/vault/issue — issue an ephemeral
/// credential for an agent+service pair.
pub async fn issue_credential(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<IssueRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    reject_read_only_for_mutation(&op)?;
    // Body-carried agent_id must live under the URL's (workspace, project).
    let _scope =
        resolve_agent_into_url_scope(&state, workspace_id, project_id, &req.agent_id).await?;

    if req.service_name.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "service_name must not be empty".into(),
        )));
    }
    if req.service_name.len() > 100 {
        return Err(ApiError(AgentumError::Config(
            "service_name must not exceed 100 characters".into(),
        )));
    }

    // Resolve the requested lease lifetime: non-expiring wins, then an explicit
    // positive TTL, otherwise the backend default.
    let duration = if req.non_expiring {
        agentum_vault::LeaseDuration::NonExpiring
    } else if let Some(secs) = req.ttl_seconds.filter(|s| *s > 0) {
        agentum_vault::LeaseDuration::Seconds(secs)
    } else {
        agentum_vault::LeaseDuration::Default
    };

    let cred = state
        .vault
        .issue(&req.agent_id, &req.service_name, &op.tenant_id, duration)
        .await?;
    let non_expiring = cred.is_non_expiring();

    // Dual-write lease to ScyllaDB hot-path store (fire-and-forget).
    // ScyllaDB holds the TTL-bounded hot copy for fast gateway credential checks.
    if let (Ok(lease_uuid), Some(scylla)) = (
        uuid::Uuid::parse_str(&cred.lease_id),
        state.scylla.clone(),
    ) {
        let agent_id = req.agent_id.clone();
        let svc = req.service_name.clone();
        let cred_type = cred.credential_type.clone();
        let backend = cred.backend.clone();
        let expires_at = cred.expires_at;
        // OPEN-02: stamp the owning tenant on the Scylla lease row.
        let lease_tenant = op.tenant_id.clone();
        tokio::spawn(async move {
            let store = ScyllaLeaseStore::new(&scylla);
            if let Err(e) = store
                .insert(
                    &agent_id,
                    lease_uuid,
                    &svc,
                    &cred_type,
                    &backend,
                    expires_at,
                    &lease_tenant,
                )
                .await
            {
                tracing::warn!(error = %e, "ScyllaDB lease insert dual-write failed (non-fatal)");
            }
        });
    }

    // Audit: vault credential issued. Lease metadata only, NEVER `cred.value`.
    state
        .recorder
        .emit(build_vault_audit_event(
            AuditEventType::CredentialIssued,
            &op,
            workspace_id,
            project_id,
            &req.agent_id,
            "vault_issue",
            format!("vault_lease://{}", cred.lease_id),
            Some(cred.lease_id.clone()),
            serde_json::json!({
                "lease_id":        cred.lease_id,
                "service_name":    req.service_name,
                "credential_type": cred.credential_type,
                "backend":         cred.backend,
                "expires_at":      cred.expires_at,
                "non_expiring":    non_expiring,
                "ttl_seconds_requested": req.ttl_seconds,
            }),
        ))
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "lease_id":        cred.lease_id,
            "value":           cred.value,
            "expires_at":      cred.expires_at,
            "credential_type": cred.credential_type,
            "header_name":     cred.header_name,
            "backend":         cred.backend,
            "non_expiring":    non_expiring,
        })),
    ))
}

/// `POST /api/v1/vault/issue` — flat (non-workspace-scoped) variant for
/// process-level callers that don't know workspace/project context.
///
/// The shield daemon (`agentum-shield/src/vault.rs`) hits this route at
/// process launch with only `api_key` + `agent_id`. We resolve the
/// agent's scope from `state.agent_resolver` and delegate to the same
/// core logic the workspace-scoped handler runs.
///
/// Auth (the response carries the plaintext secret, so this is a privileged
/// mint and is gated exactly like the project-scoped twin):
///   * read-only keys are refused (minting a lease is a mutation);
///   * an agent-scoped key may only mint for ITS agent;
///   * the agent must live in the caller's tenant (cross-tenant → 404);
///   * the caller must hold `ProjectVaultWrite` on the agent's project — the
///     same action the `/workspaces/:ws/projects/:p/vault/issue` route layer
///     requires. Without this, any credential in the tenant (a `viewer` key,
///     or a key scoped to a different agent) could mint a lease for any agent
///     and read the secret back.
pub async fn issue_credential_flat(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<IssueRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Credential-shape gates first: they need no lookup and leak nothing
    // about whether `req.agent_id` exists.
    flat_issue_key_guard(&op, &req.agent_id)?;

    // Resolve agent → scope. The resolver returns NotFound if the agent
    // doesn't exist OR is in a different tenant than the operator.
    let scope = state
        .agent_resolver
        .resolve(&req.agent_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent not found: {}",
                req.agent_id
            )))
        })?;

    // Cross-tenant guard: the operator's tenant (from HMAC) must match
    // the agent's tenant. Without this, a tenant operator could mint
    // leases for another tenant's agents by just knowing the UUID.
    if scope.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {}",
            req.agent_id
        ))));
    }

    // Same permission the project-scoped twin enforces at its route layer
    // (`require_action(Action::ProjectVaultWrite)`), resolved against the
    // agent's own project since this URL carries no (workspace, project).
    require_project_action_for_agent(&state, &op, &req.agent_id, Action::ProjectVaultWrite)
        .await
        .map_err(ApiError)?;

    // Delegate to the workspace-scoped handler by reconstructing its
    // Path extractor inputs. Same audit, same Scylla dual-write, same
    // body shape — the flat variant is purely a URL adapter.
    issue_credential(
        State(state),
        Extension(op),
        axum::extract::Path((scope.workspace_id, scope.project_id)),
        Json(req),
    )
    .await
}

/// Request body for `POST /api/v1/vault/resolve`.
#[derive(Debug, Deserialize)]
pub struct ResolveRequest {
    /// Either the full `agentum://SECRET/<lease_id>` placeholder or
    /// just the bare lease UUID. The SDK ships the full placeholder
    /// (transparent to agent code); programmatic callers may pass the
    /// lease id directly.
    pub placeholder: String,
    /// VAULT-V2: the agent the caller is resolving on behalf of. R22 passes
    /// the bound agent's id; when present, the lease MUST belong to this
    /// agent (else 403). Optional for back-compat with callers that rely on
    /// an agent-scoped operator key instead (which is enforced separately).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// VAULT-V5: anti-replay guard for `/vault/resolve` on the operator-HMAC plane.
///
/// When the caller authenticated via `X-Agentum-Operator` (e.g. R22), require
/// the freshness-bound 6-field header form (`...|window|nonce|ts`). The nonce
/// and timestamp are part of the HMAC payload the auth middleware already
/// verified, so they cannot be forged without the operator secret — that is
/// what closes the captured-header replay window on this plaintext-returning
/// route (a separate, unsigned nonce would not: an attacker would mint their
/// own). We additionally require the timestamp fresh ([-10s, +60s]) and the
/// nonce single-use, recorded cross-replica in the shared `audit_replay_nonces`
/// table (namespaced `vault:` so it can never collide with audit-ingest
/// nonces). API-key callers (the SDK) carry no operator header and are governed
/// by key auth — exempt. Fail-CLOSED: a DB error returns `Err`, so no plaintext
/// is returned on an unverifiable nonce.
async fn enforce_resolve_freshness(
    headers: &HeaderMap,
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<(), ApiError> {
    let Some(op_header) = headers
        .get("x-agentum-operator")
        .and_then(|v| v.to_str().ok())
    else {
        // API-key plane (no operator header) — exempt from HMAC anti-replay.
        return Ok(());
    };

    // Payload = everything before the final '.' — already HMAC-verified by the
    // operator auth middleware, so the nonce/ts inside it are trustworthy.
    let payload = op_header.rsplit_once('.').map_or(op_header, |(p, _)| p);
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 6 {
        return Err(ApiError(AgentumError::PermissionDenied(
            "vault resolve requires a freshness-bound operator header (VAULT-V5)".into(),
        )));
    }
    let nonce = parts[4];
    let ts: i64 = parts[5].parse().map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "vault resolve: invalid freshness timestamp".into(),
        ))
    })?;
    uuid::Uuid::parse_str(nonce).map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "vault resolve: invalid freshness nonce".into(),
        ))
    })?;

    let now = chrono::Utc::now().timestamp();
    let age = now - ts;
    if !(-10_i64..=60).contains(&age) {
        return Err(ApiError(AgentumError::PermissionDenied(
            "vault resolve: freshness timestamp outside window".into(),
        )));
    }

    // Single-use, cross-replica. `vault:`-namespaced in the shared table; the
    // existing nonce vacuum task keeps it bounded.
    let nonce_key = format!("vault:{nonce}");
    let res = sqlx::query(
        "INSERT INTO audit_replay_nonces (tenant_id, nonce, expires_at) \
         VALUES ($1, $2, now() + interval '5 minutes') \
         ON CONFLICT (tenant_id, nonce) DO NOTHING",
    )
    .bind(&op.tenant_id)
    .bind(&nonce_key)
    .execute(&state.audit_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::PermissionDenied(
            "vault resolve: nonce replay detected".into(),
        )));
    }
    Ok(())
}

/// `POST /api/v1/vault/resolve` — swap an `agentum://SECRET/<lease_id>`
/// placeholder for the underlying secret value.
///
/// Used by the Agentum Engine (TS SDK fetch interceptor + endpoint
/// shield-proxy MITM body filter) so agents can embed
/// `agentum://SECRET/...` in their HTTP headers and never see the
/// plaintext. The gateway already does this in-process when proxying;
/// this route exposes the same resolver to non-proxied callers.
///
/// Auth: the operator's tenant (HMAC or API key) must match the
/// lease's tenant. `VaultService::resolve_placeholder` enforces this
/// cross-tenant guard (CRITICAL-1). Audit emits `CredentialRead` for
/// every successful resolve.
pub async fn resolve_placeholder_route(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    headers: HeaderMap,
    Json(req): Json<ResolveRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // VAULT-V1: `/vault/resolve` returns a plaintext secret — a privileged
    // read. A read-only key must never turn a lease ID into plaintext, and
    // neither must a below-Operator *tenant* key (the proven viewer oracle:
    // a bare `viewer` role was able to drain any lease). Agent-scoped keys
    // are exempt from the role floor on purpose — VAULT-V2 binds them to
    // their own agent's lease, so a scoped key is self-limiting and the SDK
    // (agent-scoped `X-Api-Key`) keeps working without a tenant-wide role.
    reject_read_only_for_mutation(&op)?;
    if op.agent_scope.is_none() {
        require_role(&op, OperatorRole::Operator)?;
    }

    // VAULT-V5: anti-replay on the operator-HMAC plane. Checked before the rate
    // limiter so a replayed request is rejected without burning rate budget.
    enforce_resolve_freshness(&headers, &state, &op).await?;

    // VAULT-V3: rate-limit on the HMAC-bound `tenant_id`, NOT the
    // self-asserted `operator_email`. Keying on email let a holder of the
    // tenant operator secret reset the bucket by rotating the claimed email
    // (proven live: 15/15). `tenant_id` is inside the signed HMAC payload and
    // cannot be rotated without the secret. 60 resolves/min/tenant is generous
    // given both legitimate callers (R22, SDK) cache resolved values for 5 min.
    let rate_key = op.tenant_id.clone();
    if state.vault_resolve_limiter.check(&rate_key).is_err() {
        return Err(ApiError(AgentumError::RateLimited(op.tenant_id.clone())));
    }

    // Accept either a full placeholder or a bare lease UUID. Normalize
    // to the placeholder form the VaultService expects.
    let placeholder = if req.placeholder.starts_with("agentum://") {
        req.placeholder.clone()
    } else {
        format!("agentum://SECRET/{}", req.placeholder.trim())
    };
    let lease_id = placeholder
        .strip_prefix("agentum://SECRET/")
        .unwrap_or("")
        .trim()
        .to_string();

    // VAULT-V2: bind the resolve to a specific agent BEFORE returning
    // plaintext. The lease maps 1:1 to an owning agent; look that up (tenant-
    // scoped, active-only — `active_lease_target` is its own no-existence-
    // oracle), then enforce two bindings:
    //   - an agent-scoped operator key may only resolve ITS agent's lease;
    //   - if the caller declares `agent_id` (R22 passes the bound agent), the
    //     lease must belong to it.
    // This closes the proven "any tenant operator resolves any agent's lease"
    // hole. `None` (inactive/unknown lease) skips the checks — the resolve
    // below then fails NotFound/expired, so no plaintext escapes either way.
    let lease_agent_id = state.vault.lease_agent_id(&lease_id, &op.tenant_id).await?;
    if let Some(ref owner_agent) = lease_agent_id {
        require_agent_scope_match(&op, owner_agent)?;
        if let Some(ref declared) = req.agent_id {
            if declared != owner_agent {
                return Err(ApiError(AgentumError::PermissionDenied(format!(
                    "vault lease does not belong to declared agent '{declared}'"
                ))));
            }
        }
    }
    // Defense-in-depth observability: an unscoped operator key resolving with
    // no declared agent is the residual unbound path (Operator+ only after V1,
    // rate-limited per tenant after V3). Surface it so it can't pass silently.
    if op.agent_scope.is_none() && req.agent_id.is_none() {
        tracing::warn!(
            tenant_id = %op.tenant_id,
            operator = %op.email,
            lease_id = %lease_id,
            "vault resolve performed by an unbound operator key (no agent scope, no declared agent_id)"
        );
    }

    let value = state
        .vault
        .resolve_placeholder(&placeholder, &op.tenant_id)
        .await?;

    // CredentialRead — separates resolves from CredentialIssued mints so
    // dashboards don't conflate them. VAULT-V4: stamp the OWNING agent_id
    // (was hardcoded empty) so "whose credential was resolved" is answerable
    // from the audit trail. The flat route has no project scope, so
    // workspace_id / project_id stay nil (tenant-aggregate roll-up).
    state
        .recorder
        .emit(AuditEvent {
            event_type: AuditEventType::CredentialRead,
            tenant_id: op.tenant_id.clone(),
            workspace_id: None,
            project_id: None,
            agent_id: lease_agent_id.clone().unwrap_or_default(),
            actor: op.actor(),
            tool: "vault_resolve".to_string(),
            resource: format!("vault_lease://{lease_id}"),
            outcome: "success".to_string(),
            operator_id: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            operator_role: Some(op.role.as_str().to_string()),
            resource_id: Some(lease_id),
            detail: serde_json::json!({}),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({ "value": value })))
}

/// GET /workspaces/:ws/projects/:p/vault/leases — list credential leases
/// for the URL-scoped project. Optional `agent_id` filter narrows
/// further; if supplied, the agent must live under the same
/// (workspace, project).
pub async fn list_leases(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ListLeasesQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = q.limit.clamp(1, 500);

    if let Some(ref agent_id) = q.agent_id {
        // Explicit per-agent listing: resolve and scope-match the agent
        // before reading. The vault service already enforces tenant
        // isolation; the scope-match check adds the project boundary.
        resolve_agent_into_url_scope(&state, workspace_id, project_id, agent_id).await?;
        let leases = state
            .vault
            .list_all_for_agent(agent_id, &op.tenant_id)
            .await?;
        let total = leases.len();
        // Audit: vault credential read (per-agent listing). Lease metadata
        // only (counts, scope filter); `LeaseRecord` rows carry no plaintext.
        state
            .recorder
            .emit(build_vault_audit_event(
                AuditEventType::CredentialRead,
                &op,
                workspace_id,
                project_id,
                agent_id,
                "vault_list_leases",
                format!("vault_lease_list://{agent_id}"),
                None,
                serde_json::json!({
                    "scope":    "agent",
                    "agent_id": agent_id,
                    "total":    total,
                    "limit":    limit,
                }),
            ))
            .await;
        return Ok(Json(
            serde_json::json!({ "leases": leases, "total": total }),
        ));
    }

    // Project-wide listing: pull every agent under the URL scope from
    // Postgres `agents`, then union their leases. `workspaces` and
    // `projects` columns are UUID-typed; `state.pool` is `sqlx::AnyPool`,
    // so cast to TEXT in the comparison to keep the bindings simple.
    let agent_ids: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT a.agent_id \
         FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE p.workspace_id::text = $1 \
           AND a.project_id::text = $2 \
           AND a.tenant_id = $3",
    )
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .bind(&op.tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut leases = Vec::new();
    for aid in &agent_ids {
        if leases.len() as i64 >= limit {
            break;
        }
        let mut for_agent = state.vault.list_all_for_agent(aid, &op.tenant_id).await?;
        leases.append(&mut for_agent);
    }
    let total = leases.len();
    // Honour the limit on the response shape too — the slice above is
    // a soft cap to keep the per-agent loop tractable; trim on the way
    // out for callers that rely on `limit` to bound the response.
    leases.truncate(limit as usize);
    // Audit: vault credential read (project-wide listing). Carries the
    // URL scope and aggregate counts; no per-lease plaintext.
    state
        .recorder
        .emit(build_vault_audit_event(
            AuditEventType::CredentialRead,
            &op,
            workspace_id,
            project_id,
            "",
            "vault_list_leases",
            format!("vault_lease_list://{workspace_id}/{project_id}"),
            None,
            serde_json::json!({
                "scope":       "project",
                "agent_count": agent_ids.len(),
                "total":       total,
                "limit":       limit,
            }),
        ))
        .await;
    Ok(Json(
        serde_json::json!({ "leases": leases, "total": total }),
    ))
}

/// GET /workspaces/:ws/projects/:p/vault/credentials — list the stored
/// credential metadata for the URL-scoped project's agent(s).
///
/// Returns METADATA ONLY (`cred_id`, `service_name`, `cred_type`,
/// `created_at`, `has_secret`, `agent_scope`) — NEVER the secret value.
/// Gated by the same `ProjectVaultRead` action the leases listing uses.
/// An optional `agent_id` query filter narrows to a single agent; if
/// supplied, the agent must live under the same (workspace, project).
pub async fn list_credentials(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ListLeasesQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = q.limit.clamp(1, 500);

    // Resolve the set of agent_ids to enumerate credentials for: either the
    // explicit (scope-matched) filter agent, or every agent under the URL
    // scope. Mirrors `list_leases` exactly.
    let agent_ids: Vec<String> = if let Some(ref agent_id) = q.agent_id {
        resolve_agent_into_url_scope(&state, workspace_id, project_id, agent_id).await?;
        vec![agent_id.clone()]
    } else {
        sqlx::query_scalar::<_, String>(
            "SELECT a.agent_id \
             FROM agents a \
             JOIN projects p ON p.project_id = a.project_id \
             WHERE p.workspace_id::text = $1 \
               AND a.project_id::text = $2 \
               AND a.tenant_id = $3",
        )
        .bind(workspace_id.to_string())
        .bind(project_id.to_string())
        .bind(&op.tenant_id)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?
    };

    let mut credentials = Vec::new();
    for aid in &agent_ids {
        if credentials.len() as i64 >= limit {
            break;
        }
        let mut for_agent = state
            .vault
            .list_credentials_for_agent(aid, &op.tenant_id)
            .await?;
        credentials.append(&mut for_agent);
    }
    credentials.truncate(limit as usize);
    let total = credentials.len();

    // Audit: vault credential read (metadata listing). Carries the URL scope
    // and aggregate counts; no `cred_id`-level secret material is emitted.
    state
        .recorder
        .emit(build_vault_audit_event(
            AuditEventType::CredentialRead,
            &op,
            workspace_id,
            project_id,
            q.agent_id.as_deref().unwrap_or(""),
            "vault_list_credentials",
            format!("vault_credential_list://{workspace_id}/{project_id}"),
            None,
            serde_json::json!({
                "scope":       if q.agent_id.is_some() { "agent" } else { "project" },
                "agent_count": agent_ids.len(),
                "total":       total,
                "limit":       limit,
            }),
        ))
        .await;

    Ok(Json(
        serde_json::json!({ "credentials": credentials, "total": total }),
    ))
}

/// DELETE /workspaces/:ws/projects/:p/vault/leases/:lease_id — revoke a
/// specific lease, gated on the lease actually belonging to
/// `(workspace_id, project_id)`.
pub async fn revoke_lease(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, lease_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_read_only_for_mutation(&op)?;
    let scope = state
        .vault_lease_resolver
        .resolve(&lease_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "lease not found: {lease_id}"
            )))
        })?;

    assert_scope_matches(&scope, workspace_id, project_id, "lease", &lease_id)?;

    // Capture the owning agent before revoking, so we can also clear the Scylla
    // hot-copy the issue path dual-writes (it is partitioned by agent_id).
    let agent_for_scylla: Option<String> =
        sqlx::query_scalar("SELECT agent_id FROM credential_leases WHERE lease_id = $1")
            .bind(&lease_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();

    state.vault.revoke(&lease_id).await?;
    state.vault_lease_resolver.invalidate(&lease_id);

    // Clear the Scylla hot-copy too (non-fatal, fire-and-forget — mirrors the
    // issue dual-write). Matters for non-expiring leases, whose Scylla rows
    // otherwise never auto-expire.
    if let (Some(agent), Ok(lease_uuid), Some(scylla)) = (
        agent_for_scylla.clone(),
        uuid::Uuid::parse_str(&lease_id),
        state.scylla.clone(),
    ) {
        tokio::spawn(async move {
            let store = ScyllaLeaseStore::new(&scylla);
            if let Err(e) = store.revoke(&agent, lease_uuid).await {
                tracing::warn!(error = %e, "ScyllaDB lease revoke (hot-copy cleanup) failed (non-fatal)");
            }
        });
    }

    // Audit: vault credential revoked. Lease metadata only.
    state
        .recorder
        .emit(build_vault_audit_event(
            AuditEventType::CredentialRevoked,
            &op,
            workspace_id,
            project_id,
            agent_for_scylla.as_deref().unwrap_or(""),
            "vault_revoke",
            format!("vault_lease://{lease_id}"),
            Some(lease_id.clone()),
            serde_json::json!({
                "lease_id": lease_id,
                "agent_id": agent_for_scylla,
                "scope":    "single_lease",
            }),
        ))
        .await;

    Ok(Json(
        serde_json::json!({ "revoked": true, "lease_id": lease_id }),
    ))
}

/// POST /workspaces/:ws/projects/:p/vault/credentials — register an
/// encrypted service credential source for an agent.
///
/// Credential-source REGISTRATION is config (revision-gated via
/// `agentum_revisions::propose_and_maybe_apply` with
/// `ProposedDiffClass::VaultCredential`). Vault LEASE issuance and
/// revocation remain runtime-direct operations and are NOT revision-gated;
/// they continue to emit `CredentialIssued` / `CredentialRevoked` audit
/// events from `issue_credential` and `revoke_lease`.
pub async fn store_credential(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<StoreCredentialRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    reject_read_only_for_mutation(&op)?;
    // Body-carried agent_id must live under the URL's (workspace, project).
    // Resolving via `agent_resolver` also catches unknown / cross-tenant
    // agents — we no longer need a second `registry.lookup` round-trip.
    resolve_agent_into_url_scope(&state, workspace_id, project_id, &req.agent_id).await?;

    // Input validation — runs at the handler boundary BEFORE we propose so
    // a malformed register attempt 4xx's without landing an `invalid`
    // revision row.
    if req.service_name.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "service_name must not be empty".into(),
        )));
    }
    if req.service_name.len() > 100 {
        return Err(ApiError(AgentumError::Config(
            "service_name must not exceed 100 characters".into(),
        )));
    }
    if req.secret_value.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "secret_value must not be empty".into(),
        )));
    }
    // Cap at 64 KiB — prevents OOM in the AES-GCM encryption buffer and avoids
    // storing multi-MB blobs in the TEXT column on every read path.
    const MAX_SECRET_BYTES: usize = 65_536;
    if req.secret_value.len() > MAX_SECRET_BYTES {
        return Err(ApiError(AgentumError::Config(format!(
            "secret_value must not exceed {MAX_SECRET_BYTES} bytes"
        ))));
    }
    const VALID_CRED_TYPES: &[&str] = &["api_key", "oauth2", "certificate", "password", "token"];
    if !VALID_CRED_TYPES.contains(&req.cred_type.as_str()) {
        return Err(ApiError(AgentumError::Config(format!(
            "cred_type must be one of: {}",
            VALID_CRED_TYPES.join(", ")
        ))));
    }

    // Encrypt at the handler boundary so the plaintext `secret_value`
    // never crosses into the apply-step struct (which the orchestrator
    // could in principle log or persist context for on the queued path).
    // Bind to (agent_id, service_name) so a row swap across
    // services or across agents surfaces as an AEAD failure.
    let aad = aad_for_vault_credential(&req.agent_id, &req.service_name);
    let encrypted = state
        .registry
        .encryptor()
        .encrypt_with_aad(req.secret_value.as_bytes(), aad.as_bytes())
        .map_err(|e| ApiError(AgentumError::EncryptionError(e.to_string())))?;

    let cred_id = uuid::Uuid::new_v4().to_string();

    // ── Route through Revisions ───────────────────────────────────────
    let tenant_uuid = parse_tenant_uuid_for_vault(&op)?;
    let agent_uuid = Uuid::parse_str(&req.agent_id).map_err(|_| {
        ApiError(AgentumError::InvalidKey(
            "agent_id must be a valid UUID".into(),
        ))
    })?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_vault(&state, tenant_uuid, &op).await?;

    // C3-FIX-3: retain a copy for the queued-apply draft (the value below is
    // moved into the fast-path `StoreCredentialApply`).
    let encrypted_for_draft = encrypted.clone();
    let applied_slot: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = StoreCredentialApply {
        state: state.clone(),
        tenant_id_str: op.tenant_id.clone(),
        cred_id: cred_id.clone(),
        agent_id: req.agent_id.clone(),
        service_name: req.service_name.clone(),
        cred_type: req.cred_type.clone(),
        encrypted,
        applied: applied_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        // F-19: cascade-SOD actor_role from the operator's verified project
        // grant (the URL-pathed `require_action` gate's source), not the
        // self-asserted tenant role on the operator HMAC.
        actor_role: crate::orchestrator_glue::cascade_role_for_project_ids(
            &state,
            &op,
            workspace_id,
            project_id,
        )
        .await,
        diff_class: ProposedDiffClass::VaultCredential,
        // METADATA ONLY. NEVER include the plaintext `secret_value`, the
        // `encrypted` ciphertext, or any AEAD material — the credentials
        // row carries the encrypted blob after apply; the revision row
        // must remain safe to render in the approver UI.
        diff_payload: serde_json::json!({
            "op": "register",
            "cred_id": cred_id,
            "agent_id": req.agent_id,
            "service_name": req.service_name,
            "cred_type": req.cred_type,
            "backend": "encrypted_db",
        }),
        title: format!(
            "Register vault credential: {} ({})",
            req.service_name, req.cred_type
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

    // C3-FIX-3 (F-50): on the queued (two-person) path the on-chain diff_payload
    // omits the ciphertext (security), so persist the full INSERT inputs —
    // including the AES-GCM ciphertext — as an encrypted apply-draft keyed by
    // revision_id. The queued-apply replay reads it back and calls the SAME
    // `apply_store_credential`.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let spec = serde_json::json!({
            "op": "register",
            "tenant_id": op.tenant_id,
            "cred_id": cred_id,
            "agent_id": req.agent_id,
            "service_name": req.service_name,
            "cred_type": req.cred_type,
            "encrypted": encrypted_for_draft,
        });
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            "VaultCredential",
            &spec,
        )
        .await
        .map_err(ApiError)?;
    }

    let detail = if *applied_slot.lock().await {
        serde_json::json!({
            "cred_id": cred_id,
            "agent_id": req.agent_id,
            "service_name": req.service_name,
            "cred_type": req.cred_type,
            "stored": true,
        })
    } else {
        serde_json::json!({
            "cred_id": cred_id,
            "agent_id": req.agent_id,
            "service_name": req.service_name,
            "cred_type": req.cred_type,
            "queued": true,
        })
    };

    Ok((
        StatusCode::CREATED,
        Json(outcome_response_vault(&outcome, detail)),
    ))
}

/// Fast-path apply for `POST .../vault/credentials`. Carries the
/// `credentials` INSERT only — the encrypt happened at the handler
/// boundary so the plaintext `secret_value` is never reachable from this
/// struct. The orchestrator (`propose_and_maybe_apply`) invokes
/// `apply()` on the self-approve fast path; on the queued path a future
/// approver call re-runs this work from the persisted revision context.
struct StoreCredentialApply {
    state: Arc<AppState>,
    tenant_id_str: String,
    cred_id: String,
    agent_id: String,
    service_name: String,
    cred_type: String,
    encrypted: String,
    applied: Arc<TokioMutex<bool>>,
}

#[async_trait::async_trait]
impl ApplyStep for StoreCredentialApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_store_credential(
            &self.state,
            &self.tenant_id_str,
            &self.cred_id,
            &self.agent_id,
            &self.service_name,
            &self.cred_type,
            &self.encrypted,
        )
        .await?;
        *self.applied.lock().await = true;
        Ok(())
    }
}

/// Shared `credentials` INSERT core for `POST .../vault/credentials`. ONE
/// implementation, reached from both the fast-path [`StoreCredentialApply::apply`]
/// and the queued console-edit replay (C3-FIX-3 / F-50). The `encrypted`
/// ciphertext is computed at the handler boundary and (for the queued path)
/// stashed in the encrypted apply-draft, so the replay re-runs this exact INSERT
/// — no SQL drift. Idempotent against re-apply: the `cred_id` minted at propose
/// time is the PK, so a re-run is a unique-violation no-op.
pub(crate) async fn apply_store_credential(
    state: &AppState,
    tenant_id: &str,
    cred_id: &str,
    agent_id: &str,
    service_name: &str,
    cred_type: &str,
    encrypted: &str,
) -> Result<(), AgentumError> {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO credentials (cred_id, tenant_id, agent_id, service_name, cred_type, encrypted_value, last_rotated, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'active')
           ON CONFLICT (cred_id) DO NOTHING"#,
    )
    .bind(cred_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(service_name)
    .bind(cred_type)
    .bind(encrypted)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(())
}

// ───── Revision-routing helpers ─────────────────────────────────────────────
//
// Mirror of the helper trio in `routes::policies` / `routes::mcp_servers` /
// `routes::addons` / `routes::alert_rules` / `routes::schema`.
// Unlike those, vault credentials carry a real `agent_id` + `project_id`
// from the URL+body, so there is no tenant-representative-agent fallback.

/// Parse the operator's tenant_id (a string on `OperatorIdentity`) into a
/// `Uuid`. Revisions tables are FK-typed `UUID`; no `SYSTEM_TENANT_ID_STR`
/// sentinel allowed.
fn parse_tenant_uuid_for_vault(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })
}

/// Resolve the operator's actor pseudonym for the revision row's
/// `submitted_by` column. Mirrors `routes::alert_rules::resolve_op_pseudonym_for_alert_rules`.
async fn resolve_op_pseudonym_for_vault(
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
/// handler-specific detail. Mirrors `routes::alert_rules::outcome_response`.
fn outcome_response_vault(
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

/// POST /workspaces/:ws/projects/:p/vault/revoke-agent/:agent_id — revoke
/// ALL leases for an agent (called by kill-switch flow). The agent must
/// live under the URL's (workspace, project).
pub async fn revoke_agent_leases(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, agent_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_read_only_for_mutation(&op)?;
    let _ = &op; // operator captured for scope checks; rest of handler is internal kill-switch flow.
    resolve_agent_into_url_scope(&state, workspace_id, project_id, &agent_id).await?;
    let count = state.vault.revoke_all_for_agent(&agent_id).await?;

    // Clear the agent's Scylla hot-copy too (the issue path dual-writes it).
    // Non-fatal + fire-and-forget. Without this, a killed agent's leases linger
    // in Scylla — and non-expiring leases would never auto-expire out of it.
    {
        let scylla = state.scylla.clone();
        let agent = agent_id.clone();
        if let Some(scylla) = scylla {
            tokio::spawn(async move {
                let store = ScyllaLeaseStore::new(&scylla);
                if let Err(e) = store.revoke_all_for_agent(&agent).await {
                    tracing::warn!(error = %e, "ScyllaDB bulk lease revoke (hot-copy cleanup) failed (non-fatal)");
                }
            });
        }
    }

    Ok(Json(
        serde_json::json!({ "revoked": count, "agent_id": agent_id }),
    ))
}

/// Project-scoped vault sub-router.
///
/// Mounted at `/workspaces/:workspace_id/projects/:project_id` from
/// `lib.rs::api_routes()` with one `require_action(...)` route_layer per
/// route. The flat `/vault/...` shapes are deliberately gone — the
/// dispatcher returns 404 for backwards-compat callers.
pub fn project_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use axum::middleware as axum_middleware;
    Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/vault/credentials",
            post(store_credential).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectVaultWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/vault/credentials",
            get(list_credentials).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectVaultRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/vault/issue",
            post(issue_credential).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectVaultWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/vault/leases",
            get(list_leases).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectVaultRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/vault/leases/:lease_id",
            delete(revoke_lease).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectVaultWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/vault/revoke-agent/:agent_id",
            post(revoke_agent_leases).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectVaultWrite),
            )),
        )
        // Flat vault/issue route for process-level callers (the shield
        // daemon at launch). No scope_access route layer — the URL carries
        // no project, so `issue_credential_flat` resolves agent_id → scope
        // and enforces the cross-tenant guard, the agent-scope match, the
        // read-only refusal and `ProjectVaultWrite` itself. Auth still goes
        // through the global HMAC/API-key middleware so an unauthenticated
        // request never reaches the handler.
        .route("/vault/issue", post(issue_credential_flat))
        // Flat /vault/resolve for the TS SDK and shield-proxy. Swaps an
        // `agentum://SECRET/<lease_id>` placeholder for the secret
        // value. The cross-tenant guard lives in VaultService.
        .route("/vault/resolve", post(resolve_placeholder_route))
}

#[cfg(test)]
mod tests {
    use crate::middleware::auth::{
        reject_read_only_for_mutation, OperatorIdentity, OperatorRole, PlatformRole,
    };
    use crate::rate_limit::AgentRateLimiter;

    fn op(role: OperatorRole, scope_features: Option<Vec<String>>) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.com".to_string(),
            role,
            platform_role: PlatformRole::default(),
            tenant_id: "tenant-a".to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features,
        }
    }

    fn read_only_op() -> OperatorIdentity {
        op(OperatorRole::Viewer, Some(vec!["read_only".to_string()]))
    }

    fn unrestricted_op() -> OperatorIdentity {
        op(OperatorRole::Admin, None)
    }

    #[test]
    fn resolve_rejects_read_only_key() {
        // VAULT-SEC-1: a read-only operator key must not be able to resolve
        // a placeholder to plaintext. `/vault/resolve` calls the same guard.
        assert!(reject_read_only_for_mutation(&read_only_op()).is_err());
    }

    #[test]
    fn resolve_allows_unrestricted_key() {
        // A normal (non-read-only) operator key still passes the gate.
        assert!(reject_read_only_for_mutation(&unrestricted_op()).is_ok());
    }

    #[test]
    fn resolve_limiter_blocks_after_quota_drain() {
        // VAULT-SEC-1: the per-operator 60/min quota must reject once drained,
        // so a leaked key cannot bulk-drain every lease for the tenant.
        let limiter = AgentRateLimiter::new(60);
        let key = "tenant-a:viewer@example.com";
        for _ in 0..60 {
            assert!(limiter.check(key).is_ok());
        }
        // 61st resolve in the same minute is rejected → 429 at the handler.
        assert!(limiter.check(key).is_err());
    }

    // ── Flat `POST /vault/issue` (returns plaintext) ────────────────────────

    fn scoped_op(agent: &str) -> OperatorIdentity {
        OperatorIdentity {
            agent_scope: Some(agent.to_string()),
            ..op(OperatorRole::Operator, None)
        }
    }

    #[test]
    fn flat_issue_rejects_key_scoped_to_another_agent() {
        // A key handed to agent A must not mint (and read back) agent B's secret.
        let err = super::flat_issue_key_guard(&scoped_op("agent-a"), "agent-b")
            .expect_err("scoped key for agent-a must not issue for agent-b");
        assert!(matches!(
            err.0,
            agentum_core::AgentumError::PermissionDenied(_)
        ));
    }

    #[test]
    fn flat_issue_rejects_read_only_key() {
        let err = super::flat_issue_key_guard(&read_only_op(), "agent-a")
            .expect_err("read-only key must not mint a lease");
        assert!(matches!(
            err.0,
            agentum_core::AgentumError::PermissionDenied(_)
        ));
    }

    #[test]
    fn flat_issue_key_guard_admits_own_agent_and_unscoped_keys() {
        // The shield launcher path: the agent's own scoped key, or an
        // unscoped operator key, still gets past the key-shape gate (the
        // ProjectVaultWrite action check runs after the agent lookup).
        assert!(super::flat_issue_key_guard(&scoped_op("agent-a"), "agent-a").is_ok());
        assert!(super::flat_issue_key_guard(&unrestricted_op(), "agent-a").is_ok());
    }

    /// Source pin: the flat handler must run the key guard and require
    /// `ProjectVaultWrite` on the agent's project BEFORE delegating to the
    /// plaintext-returning `issue_credential`. Before this fix the handler
    /// only compared tenants, so any credential in the tenant could mint.
    #[test]
    fn flat_issue_requires_project_vault_write_before_minting() {
        let src = include_str!("vault.rs");
        let start = src
            .find("pub async fn issue_credential_flat(")
            .expect("issue_credential_flat present");
        let body = &src[start..];
        let end = body.find("\n}\n").expect("end of issue_credential_flat");
        let body = &body[..end];
        let guard = body
            .find("flat_issue_key_guard(&op, &req.agent_id)")
            .expect("key guard call");
        let action = body
            .find("require_project_action_for_agent(&state, &op, &req.agent_id, Action::ProjectVaultWrite)")
            .expect("ProjectVaultWrite check");
        let mint = body.find("issue_credential(").expect("delegation");
        assert!(guard < mint && action < mint, "gates must precede the mint");
    }
}
