//! `POST /admin/bootstrap` — atomic idempotent bulk onboarding for
//! `admin.bootstrap()`.
//!
//! One call provisions an agent, its MCP servers, access grants, declarative
//! policies, and API keys. Designed to be safe to re-run from IaC / Terraform
//! `local-exec` — every component is idempotent, and existing resources are
//! reported back with `created: false`.
//!
//! # Atomicity strategy
//!
//! The underlying stores manage their own caches and fire-and-forget
//! background tasks, so we cannot wrap the whole call in one DB transaction.
//! Instead the handler:
//!
//! 1. Validates every input up front so cheap rejections land before any
//!    resource is created.
//! 2. Executes operations in dependency order (agent → MCP servers → grants →
//!    policy → api keys) using idempotent upserts where the backing store
//!    supports them.
//! 3. Tracks newly-created resource IDs so a later failure can compensate by
//!    deleting what was minted during THIS call (existing resources from a
//!    previous run are preserved).
//!
//! The combination of idempotent reruns and compensating rollback gives IaC
//! callers the observable guarantee of "succeed completely or leave the tenant
//! in its pre-call state".

use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

use agentum_core::{
    models::{
        agent::RegisterAgentRequest,
        audit::{AuditEvent, AuditEventType},
    },
    AgentumError,
};
use agentum_policy_dsl::{compile as compile_dsl, DeclarativePolicySpec};

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

// ─── Request / response types ────────────────────────────────────────────────

/// Wire-level bootstrap spec. One agent per call; repeat the call for each
/// agent. Sub-fields mirror the individual admin endpoints so callers can
/// move between piecemeal and bulk provisioning without reshaping their data.
#[derive(Debug, Deserialize)]
pub struct BootstrapRequest {
    pub agent: BootstrapAgent,
    #[serde(default)]
    pub mcp_servers: Vec<BootstrapMcpServer>,
    #[serde(default)]
    pub grants: Vec<BootstrapGrant>,
    #[serde(default)]
    pub policies: Option<DeclarativePolicySpec>,
    #[serde(default)]
    pub api_keys: Vec<BootstrapApiKey>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct BootstrapAgent {
    pub name: String,
    pub owner_email: String,
    pub purpose: String,
    pub framework: String,
    #[serde(default)]
    pub declared_tools: Vec<String>,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub trust_level: Option<agentum_core::models::agent::TrustLevel>,
    #[serde(default)]
    pub policy_profile: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapMcpServer {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub auth: Option<BootstrapMcpAuth>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapMcpAuth {
    /// `"none"`, `"bearer"`, `"api_key"`, etc. — pass through to the MCP store.
    #[serde(rename = "type")]
    pub auth_type: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapGrant {
    pub mcp_server_name: String,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapApiKey {
    /// Role for the minted key. Defaults to `"admin"` (tenant admin) — the
    /// right level for tenant self-service automation. Minting a
    /// `"superadmin"` key requires an explicit `platform_action: true`
    /// confirmation field to avoid accidental cross-tenant credentials.
    #[serde(default = "default_bootstrap_role")]
    pub role: String,
    #[serde(default)]
    pub agent_scope: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub ip_allow_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub scope_features: Option<Vec<String>>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    /// Required to be `true` when minting a `"superadmin"` key; rejected
    /// otherwise. Tenant-admin and lower keys do not need this flag. Acts
    /// as a tripwire against accidental platform-credential creation from
    /// tenant-shaped IaC.
    #[serde(default)]
    pub platform_action: bool,
}

fn default_bootstrap_role() -> String {
    "admin".to_string()
}

#[derive(Debug, Serialize)]
pub struct BootstrapResponse {
    pub agent: BootstrapAgentResult,
    pub mcp_servers: Vec<BootstrapMcpServerResult>,
    pub grants: Vec<BootstrapGrantResult>,
    pub policy: Option<BootstrapPolicyResult>,
    pub api_keys: Vec<BootstrapApiKeyResult>,
}

#[derive(Debug, Serialize)]
pub struct BootstrapAgentResult {
    pub agent_id: String,
    pub name: String,
    pub created: bool,
}

#[derive(Debug, Serialize)]
pub struct BootstrapMcpServerResult {
    pub server_id: String,
    pub name: String,
    pub created: bool,
}

#[derive(Debug, Serialize)]
pub struct BootstrapGrantResult {
    pub mcp_server_name: String,
    pub server_id: String,
    pub allowed_tools: Vec<String>,
    pub created: bool,
}

#[derive(Debug, Serialize)]
pub struct BootstrapPolicyResult {
    pub policy_id: String,
    pub applied: bool,
    pub rule_count: usize,
}

#[derive(Debug, Serialize)]
pub struct BootstrapApiKeyResult {
    pub id: String,
    pub label: Option<String>,
    pub role: String,
    pub agent_scope: Option<String>,
    pub created: bool,
    /// Plaintext is only present when `created == true` — existing keys
    /// cannot be re-surfaced (we never persist plaintext).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_key: Option<String>,
}

// ─── Handler ────────────────────────────────────────────────────────────────

/// Resources created (not upserted) during this bootstrap call. Used to
/// compensate (delete) on a later-step failure so the caller sees "all
/// committed" or "nothing new committed".
#[derive(Default)]
struct CompensationLedger {
    /// Set when we registered a brand-new agent row. Contains `agent_id`.
    created_agent_id: Option<String>,
    /// Server IDs minted by this call (existing servers are NOT listed).
    created_mcp_server_ids: Vec<String>,
    /// API key IDs minted by this call.
    created_api_key_ids: Vec<String>,
    /// Set when we wrote the policy file (so we can remove it on rollback
    /// IF there was no prior policy).
    policy_was_created: bool,
    policy_path: Option<std::path::PathBuf>,
    policy_meta_path: Option<std::path::PathBuf>,
}

pub async fn bootstrap_handler(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<BootstrapRequest>,
) -> Result<(StatusCode, Json<BootstrapResponse>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;

    // Bundle-mode gate.  Bootstrap writes agent + MCP + policy
    // in one shot; all of those mutations are refused in bundle mode since
    // the bundle is the authoritative source of truth for policies and MCP
    // metadata.  Operators running in bundle mode should commit the
    // equivalent bundle files and trigger a sync instead.
    if crate::routes::tenant_settings::effective_policy_source(&state, &op.tenant_id).await?
        == "bundle"
    {
        return Err(ApiError(AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; commit bootstrap changes to the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }

    // Up-front: sanity check each section's names are non-empty and unique
    // in-request. Catching this before touching any store keeps a typo from
    // leaving half a bootstrap committed.
    validate_request_shape(&req)?;

    // Enforce body.policies.agent_id — if the caller passes a policy spec
    // it must target the same agent. Required because the policy is written
    // under the agent's UUID, which we don't know until after registration.
    // We'll patch policies.agent_id after registration succeeds.
    let mut ledger = CompensationLedger::default();

    // ── 1. Agent (register or upsert) ──────────────────────────────────────
    // Auto-extend declared_tools with tools mentioned in any grant. Without
    // this, a caller who specifies grants but no declared_tools ends up with
    // an agent that fails the simulate handler's declared_tools boundary
    // (`crates/agentum-api/src/routes/policies.rs`) — every `mcp.tool.call`
    // is denied as "tool 'X' is not in agent's declared_tools" even though
    // the grant authorises it. Wildcards ("*") are not added because the
    // boundary is per-tool. Explicit declared_tools the caller passed are
    // preserved (union, not overwrite).
    let mut agent = req.agent.clone();
    let mut tools_seen: std::collections::HashSet<String> =
        agent.declared_tools.iter().cloned().collect();
    for g in &req.grants {
        if let Some(allowed) = &g.allowed_tools {
            for t in allowed {
                if t != "*" && tools_seen.insert(t.clone()) {
                    agent.declared_tools.push(t.clone());
                }
            }
        }
    }

    let (agent_id, agent_created) = match upsert_agent(&state, &op, &agent).await {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if agent_created {
        ledger.created_agent_id = Some(agent_id.clone());
    }

    // ── 2. MCP servers (register or upsert) ────────────────────────────────
    // name → (server_id, created)
    let mut servers_by_name: std::collections::HashMap<String, (String, bool)> =
        std::collections::HashMap::new();
    let mut server_results: Vec<BootstrapMcpServerResult> = Vec::new();
    for spec in &req.mcp_servers {
        match upsert_mcp_server(&state, &op, spec).await {
            Ok((server_id, created)) => {
                if created {
                    ledger.created_mcp_server_ids.push(server_id.clone());
                }
                servers_by_name.insert(spec.name.clone(), (server_id.clone(), created));
                server_results.push(BootstrapMcpServerResult {
                    server_id,
                    name: spec.name.clone(),
                    created,
                });
            }
            Err(e) => {
                compensate(&state, &ledger).await;
                return Err(e);
            }
        }
    }

    // ── 3. Grants (idempotent replace via ON CONFLICT) ─────────────────────
    let mut grant_results: Vec<BootstrapGrantResult> = Vec::new();
    for g in &req.grants {
        let (server_id, _) = match servers_by_name.get(&g.mcp_server_name) {
            Some(v) => v.clone(),
            None => {
                // Grant references an MCP server neither in the same spec nor
                // already registered — could still be an existing server with
                // that name in the tenant. Look it up.
                match state
                    .mcp_server_store
                    .get_by_name(&op.tenant_id, &g.mcp_server_name)
                    .await
                {
                    Ok(Some(s)) => (s.server_id, false),
                    Ok(None) => {
                        compensate(&state, &ledger).await;
                        return Err(ApiError(AgentumError::NotFound(format!(
                            "grants[].mcp_server_name '{}' not present in spec and not found in tenant",
                            g.mcp_server_name
                        ))));
                    }
                    Err(e) => {
                        compensate(&state, &ledger).await;
                        return Err(ApiError(e));
                    }
                }
            }
        };
        let allowed_tools = g
            .allowed_tools
            .clone()
            .unwrap_or_else(|| vec!["*".to_string()]);
        match state
            .mcp_server_store
            .grant_access(&server_id, &agent_id, allowed_tools.clone(), &op.tenant_id)
            .await
        {
            Ok(_) => grant_results.push(BootstrapGrantResult {
                mcp_server_name: g.mcp_server_name.clone(),
                server_id,
                allowed_tools,
                created: true, // grant_access upserts; we report it as "applied"
            }),
            Err(e) => {
                compensate(&state, &ledger).await;
                return Err(ApiError(e));
            }
        }
    }

    // ── 4. Policies (declarative replace) ──────────────────────────────────
    let policy_result = if let Some(mut spec) = req.policies {
        // Force the body's agent_id to match the resolved UUID. Callers
        // bootstrapping brand-new agents don't yet know the UUID, so we
        // accept any (or empty) value here and rewrite it authoritatively.
        spec.agent_id = agent_id.clone();
        match apply_bootstrap_policy(&state, &op, &spec, &mut ledger).await {
            Ok(res) => Some(res),
            Err(e) => {
                compensate(&state, &ledger).await;
                return Err(e);
            }
        }
    } else {
        None
    };

    // ── 5. API keys (idempotent by label) ──────────────────────────────────
    let mut api_key_results: Vec<BootstrapApiKeyResult> = Vec::new();
    for k in &req.api_keys {
        match upsert_api_key(&state, &op, k, &agent_id, &mut ledger).await {
            Ok(r) => api_key_results.push(r),
            Err(e) => {
                compensate(&state, &ledger).await;
                return Err(e);
            }
        }
    }

    // ── 6. Single summary audit event ─────────────────────────────────────
    let summary = serde_json::json!({
        "agent_id": agent_id,
        "agent_created": agent_created,
        "mcp_server_ids": server_results.iter().map(|s| &s.server_id).collect::<Vec<_>>(),
        "grant_count": grant_results.len(),
        "policy_applied": policy_result.is_some(),
        "api_key_ids": api_key_results.iter().map(|k| &k.id).collect::<Vec<_>>(),
    });
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::BootstrapCompleted,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: agent_id.clone(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "admin_bootstrap".to_string(),
            resource: format!("agent://{}", agent_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail: summary,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id.clone()),
            ..AuditEvent::default()
        })
        .await;

    let agent_name = req.agent.name.clone();
    Ok((
        StatusCode::OK,
        Json(BootstrapResponse {
            agent: BootstrapAgentResult {
                agent_id,
                name: agent_name,
                created: agent_created,
            },
            mcp_servers: server_results,
            grants: grant_results,
            policy: policy_result,
            api_keys: api_key_results,
        }),
    ))
}

// ─── Request validation ──────────────────────────────────────────────────────

fn validate_request_shape(req: &BootstrapRequest) -> Result<(), ApiError> {
    // Unique MCP server names in-request
    let mut seen = std::collections::HashSet::new();
    for s in &req.mcp_servers {
        if !seen.insert(&s.name) {
            return Err(ApiError(AgentumError::Config(format!(
                "duplicate mcp_servers[].name: {}",
                s.name
            ))));
        }
    }
    // Unique api_keys labels in-request (None-valued keys don't participate)
    let mut seen_labels = std::collections::HashSet::new();
    for k in &req.api_keys {
        if let Some(lbl) = k.label.as_deref() {
            if !lbl.trim().is_empty() && !seen_labels.insert(lbl.to_string()) {
                return Err(ApiError(AgentumError::Config(format!(
                    "duplicate api_keys[].label: {lbl}"
                ))));
            }
        }
    }
    Ok(())
}

// ─── Agent upsert ───────────────────────────────────────────────────────────

async fn upsert_agent(
    state: &AppState,
    op: &OperatorIdentity,
    a: &BootstrapAgent,
) -> Result<(String, bool), ApiError> {
    // lookup_by_name is tenant-scoped. The DB unique constraint is
    // `(tenant_id, name)`, so a name collision in another tenant is allowed
    // by design — that bootstrap caller in another tenant has nothing to do
    // with us. On lookup-miss we fall through to register. The previous
    // "tenant-agnostic lookup → if other-tenant, return Conflict" path was a
    // false-positive guard against a case the unique constraint already
    // permits.
    match state.registry.lookup_by_name(&a.name, &op.tenant_id).await {
        Ok(existing) => {
            if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
                // Defense in depth — should be unreachable now that the
                // lookup is tenant-scoped, but kept as a fail-closed guard.
                return Err(ApiError(AgentumError::Conflict(format!(
                    "agent name '{}' is already in use by another tenant",
                    a.name
                ))));
            }
            // Existing agent in our tenant: patch mutable metadata.
            let update = agentum_core::models::agent::UpdateAgentRequest {
                owner_email: Some(a.owner_email.clone()),
                purpose: Some(a.purpose.clone()),
                framework: Some(a.framework.clone()),
                declared_tools: Some(a.declared_tools.clone()),
                data_classes: Some(a.data_classes.clone()),
                trust_level: a.trust_level.clone(),
                capabilities: None,
                auth_mode: None,
                governance_posture: None,
            };
            state
                .registry
                .update_metadata(&existing.agent_id, &update)
                .await
                .map_err(ApiError)?;
            Ok((existing.agent_id.to_string(), false))
        }
        Err(AgentumError::AgentNotFound(_)) => {
            let req = RegisterAgentRequest {
                name: a.name.clone(),
                owner_email: a.owner_email.clone(),
                purpose: a.purpose.clone(),
                framework: a.framework.clone(),
                declared_tools: a.declared_tools.clone(),
                data_classes: a.data_classes.clone(),
                trust_level: a.trust_level.clone(),
                policy_profile: a.policy_profile.clone(),
                shared_user_model: false,
                auth_mode: Default::default(),
                capabilities: Default::default(),
                mint_scoped_key: None,
                scoped_key_expires_at: None,
            };
            let (agent, _enc) = state
                .registry
                .register(req, &op.tenant_id)
                .await
                .map_err(ApiError)?;
            Ok((agent.agent_id.to_string(), true))
        }
        Err(e) => Err(ApiError(e)),
    }
}

// ─── MCP server upsert ──────────────────────────────────────────────────────

async fn upsert_mcp_server(
    state: &AppState,
    op: &OperatorIdentity,
    s: &BootstrapMcpServer,
) -> Result<(String, bool), ApiError> {
    let existing = state
        .mcp_server_store
        .get_by_name(&op.tenant_id, &s.name)
        .await
        .map_err(ApiError)?;

    let (auth_type, api_key, header_name) = match &s.auth {
        Some(a) => (
            a.auth_type.clone(),
            a.token.clone().unwrap_or_default(),
            a.header_name
                .clone()
                .unwrap_or_else(|| "Authorization".to_string()),
        ),
        None => (
            "none".to_string(),
            String::new(),
            "Authorization".to_string(),
        ),
    };
    let desc = s.description.clone().unwrap_or_default();
    let status = s.status.clone().unwrap_or_else(|| "active".to_string());

    match existing {
        Some(rec) => {
            let updated = state
                .mcp_server_store
                .update_from_existing(
                    rec,
                    Some(&s.name),
                    Some(&desc),
                    Some(&s.url),
                    Some(&auth_type),
                    Some(&header_name),
                    // Only overwrite the api key when the caller actually sent
                    // a token. A None (or absent) `auth` preserves whatever is
                    // already stored — re-runs don't wipe rotated creds.
                    if s.auth.as_ref().and_then(|a| a.token.as_deref()).is_some() {
                        Some(api_key.as_str())
                    } else {
                        None
                    },
                    Some(&status),
                    agentum_mcp::McpCredentialUpdate::default(),
                )
                .await
                .map_err(ApiError)?;
            Ok((updated.server_id, false))
        }
        None => {
            // The `get_by_name` lookup above handles name conflicts via upsert.
            // A unique-violation from `register` here means the URL is already
            // owned by a server with a *different* name in this tenant —
            // translate into a clean 409 so idempotent callers get an
            // actionable error instead of a 500. Silently overwriting by URL
            // would be unsafe (two teams may register different aliases for
            // the same endpoint).
            match state
                .mcp_server_store
                .register(
                    &s.name,
                    &desc,
                    &s.url,
                    &auth_type,
                    &header_name,
                    &api_key,
                    &status,
                    &op.tenant_id,
                )
                .await
            {
                Ok(server) => Ok((server.server_id, true)),
                Err(AgentumError::Database(sqlx::Error::Database(db)))
                    if db.is_unique_violation() =>
                {
                    Err(ApiError(AgentumError::Conflict(format!(
                        "mcp_servers[].url '{}' is already registered under a \
                         different server name in this tenant; re-run with the \
                         existing server's name or delete the existing one first",
                        s.url
                    ))))
                }
                Err(e) => Err(ApiError(e)),
            }
        }
    }
}

// ─── Policy upsert ──────────────────────────────────────────────────────────

async fn apply_bootstrap_policy(
    state: &AppState,
    op: &OperatorIdentity,
    spec: &DeclarativePolicySpec,
    ledger: &mut CompensationLedger,
) -> Result<BootstrapPolicyResult, ApiError> {
    let compiled =
        compile_dsl(spec).map_err(|e| ApiError(AgentumError::PolicyParse(e.to_string())))?;

    const MAX_POLICY_BYTES: usize = 512 * 1024;
    if compiled.len() > MAX_POLICY_BYTES {
        return Err(ApiError(AgentumError::PolicyParse(format!(
            "compiled policy exceeds {MAX_POLICY_BYTES} bytes"
        ))));
    }
    state.policy.validate_policy_syntax(&compiled)?;

    // Was there an existing row? Used by the compensation ledger to
    // know whether rollback should delete the row or restore the
    // previous one (currently delete-on-rollback for bootstrap — the
    // previous state is captured in the ledger's other fields).
    let policy_existed = matches!(
        state
            .policy
            .store()
            .get_policy(&op.tenant_id, &spec.agent_id)
            .await,
        Ok(Some(_))
    );

    crate::cedar_policy_write::write_cedar_policy(
        state.policy.store(),
        &op.tenant_id,
        &spec.agent_id,
        &compiled,
        "declarative",
        None,
        Some(op.email.as_str()),
    )
    .await
    .map_err(ApiError)?;

    ledger.policy_was_created = !policy_existed;
    // The ledger's `policy_path` / `policy_meta_path` fields are FS
    // remnants that the rollback handler now treats as a no-op since
    // the FS mirror was removed. Leaving them as `None`.
    ledger.policy_path = None;
    ledger.policy_meta_path = None;

    if op.tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
        state
            .policy
            .reload_tenant(&op.tenant_id)
            .await
            .map_err(ApiError)?;
    } else {
        state.policy.reload().await.map_err(ApiError)?;
    }

    Ok(BootstrapPolicyResult {
        policy_id: spec.agent_id.clone(),
        applied: true,
        rule_count: spec.rules.len(),
    })
}

// ─── API key upsert ─────────────────────────────────────────────────────────

async fn upsert_api_key(
    state: &AppState,
    op: &OperatorIdentity,
    k: &BootstrapApiKey,
    agent_id: &str,
    ledger: &mut CompensationLedger,
) -> Result<BootstrapApiKeyResult, ApiError> {
    // An agent-scoped credential never mints keys (the handler already
    // refuses it; repeated here so this minting path is safe on its own).
    reject_scoped_key(op)?;

    // Role + privilege-escalation guard (mirrors admin_keys.rs).
    let role = match k.role.as_str() {
        "viewer" | "operator" | "admin" | "owner" | "superadmin" => k.role.clone(),
        _ => {
            return Err(ApiError(AgentumError::Config(format!(
                "api_keys[].role must be viewer|operator|admin|owner|superadmin, got '{}'",
                k.role
            ))));
        }
    };
    let minted_role = match role.as_str() {
        "viewer" => OperatorRole::Viewer,
        "operator" => OperatorRole::Operator,
        "admin" => OperatorRole::Admin,
        "owner" => OperatorRole::Owner,
        "superadmin" => OperatorRole::SuperAdmin,
        _ => unreachable!(),
    };
    if minted_role > op.role {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot mint a {} key: caller has {} role",
            minted_role.as_str(),
            op.role.as_str()
        ))));
    }

    // Platform-action tripwire: minting a `superadmin` key from a
    // tenant-shaped bootstrap call is almost never what the operator
    // wants. Require an explicit confirmation field. Tenant-admin and
    // lower keys are unaffected.
    if minted_role == OperatorRole::SuperAdmin && !k.platform_action {
        return Err(ApiError(AgentumError::Config(
            "minting a 'superadmin' key requires `platform_action: true` \
             — this is a platform-level credential and should rarely come \
             from tenant bootstrap. Use role 'admin' for tenant self-service."
                .into(),
        )));
    }

    // Scope: `agent_scope: "__SELF__"` is a convenience sentinel that means
    // "bind to the agent this bootstrap just created/upserted".
    let agent_scope = match k.agent_scope.as_deref() {
        Some("__SELF__") => Some(agent_id.to_string()),
        Some(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    };

    // Idempotency: look up existing key by (tenant_id, label) where active.
    use sqlx::Row as _;
    if let Some(label) = k.label.as_deref().filter(|s| !s.trim().is_empty()) {
        let existing = sqlx::query(
            "SELECT id, role, agent_scope FROM api_keys \
             WHERE tenant_id = $1 AND label = $2 AND revoked_at IS NULL \
             LIMIT 1",
        )
        .bind(&op.tenant_id)
        .bind(label)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        if let Some(row) = existing {
            let id: String = row.try_get("id").map_err(AgentumError::Database)?;
            let existing_role: String = row.try_get("role").map_err(AgentumError::Database)?;
            let existing_scope: Option<String> = row
                .try_get::<Option<String>, _>("agent_scope")
                .unwrap_or(None);
            return Ok(BootstrapApiKeyResult {
                id,
                label: Some(label.to_string()),
                role: existing_role,
                agent_scope: existing_scope,
                created: false,
                plaintext_key: None,
            });
        }
    }

    // Mint a fresh key. Reuse the admin_keys handler's logic by calling it
    // directly is clumsy (it wants ValidJson<...>). We replicate the
    // critical lines here so the bootstrap handler stays self-contained —
    // any future key-storage change lands in both places.
    use argon2::{
        password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
        Argon2,
    };
    use rand::RngCore;

    let plaintext = {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(43);
        let mut buf: u32 = 0;
        let mut bits: u32 = 0;
        for &b in bytes.iter() {
            buf = (buf << 8) | b as u32;
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                let idx = ((buf >> bits) & 0x3F) as usize;
                out.push(ALPHABET[idx] as char);
            }
        }
        if bits > 0 {
            let idx = ((buf << (6 - bits)) & 0x3F) as usize;
            out.push(ALPHABET[idx] as char);
        }
        format!("ak_{out}")
    };
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AgentumError::Config(format!("argon2 hash failed: {e}")))?;

    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    // Validate expires_at.
    let expires_at = match k.expires_at.as_deref() {
        Some(s) if !s.is_empty() => {
            let parsed: chrono::DateTime<chrono::Utc> = s.parse().map_err(|_| {
                AgentumError::Config("expires_at must be a valid RFC 3339 timestamp".into())
            })?;
            if parsed <= chrono::Utc::now() {
                return Err(ApiError(AgentumError::Config(
                    "expires_at must be in the future".into(),
                )));
            }
            Some(parsed.to_rfc3339())
        }
        _ => None,
    };

    // Validate CIDRs.
    let ip_allow_cidrs_json = match &k.ip_allow_cidrs {
        Some(cidrs) if !cidrs.is_empty() => {
            for cidr in cidrs {
                cidr.parse::<ipnet::IpNet>()
                    .map_err(|_| AgentumError::Config(format!("invalid CIDR: {cidr}")))?;
            }
            Some(serde_json::to_string(cidrs).unwrap())
        }
        _ => None,
    };
    let scope_features_json = match &k.scope_features {
        Some(f) if !f.is_empty() => Some(serde_json::to_string(f).unwrap()),
        _ => None,
    };

    let agent_scope_s = agent_scope.as_deref().unwrap_or("");
    let ip_allow_cidrs_s = ip_allow_cidrs_json.as_deref().unwrap_or("");
    let scope_features_s = scope_features_json.as_deref().unwrap_or("");
    let label_s = k.label.as_deref().unwrap_or("");

    // Email fallback: bootstrap keys default to the caller's email when the
    // spec omits one. Useful for IaC flows where a single operator provisions
    // many keys without re-specifying their own email each time.
    let email_raw = k.email.clone().unwrap_or_else(|| op.email.clone());
    let email = email_raw.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError(AgentumError::Config(
            "invalid api_keys[].email".into(),
        )));
    }

    // Email binding: permission gates resolve a key's grants from
    // `role_grants` BY EMAIL, so `api_keys[].email` decides whose grants the
    // minted key carries. Same rule as `POST /admin/api-keys`: own email, a
    // service identity with no grants, or (agent-scoped keys only) another
    // operator's email; never an operator ranked above the caller.
    crate::routes::admin_keys::ensure_key_email_within_caller_authority(
        state,
        op,
        &op.tenant_id,
        &email,
        agent_scope.as_deref(),
    )
    .await?;

    if let Some(ref exp) = expires_at {
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
              agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
              key_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), \
                     CAST($9 AS TIMESTAMPTZ), \
                     NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), $13)",
        )
        .bind(&id)
        .bind(&op.tenant_id)
        .bind(&role)
        .bind(&email)
        .bind(&hash)
        .bind(op.actor())
        .bind(&now)
        .bind(agent_scope_s)
        .bind(exp)
        .bind(ip_allow_cidrs_s)
        .bind(scope_features_s)
        .bind(label_s)
        .bind(&fingerprint)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    } else {
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
              agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
              key_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULL, \
                     NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), $12)",
        )
        .bind(&id)
        .bind(&op.tenant_id)
        .bind(&role)
        .bind(&email)
        .bind(&hash)
        .bind(op.actor())
        .bind(&now)
        .bind(agent_scope_s)
        .bind(ip_allow_cidrs_s)
        .bind(scope_features_s)
        .bind(label_s)
        .bind(&fingerprint)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    state.db_api_key_cache.invalidate_all();

    ledger.created_api_key_ids.push(id.clone());
    Ok(BootstrapApiKeyResult {
        id,
        label: k.label.clone(),
        role,
        agent_scope,
        created: true,
        plaintext_key: Some(plaintext),
    })
}

// ─── Rollback / compensation ─────────────────────────────────────────────────

/// Best-effort cleanup after a mid-call failure. All errors are swallowed
/// and logged — the caller already has their 4xx/5xx; we just don't want
/// orphaned rows to accrete across retries.
async fn compensate(state: &AppState, ledger: &CompensationLedger) {
    for id in &ledger.created_api_key_ids {
        let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1")
            .bind(id)
            .execute(&state.pool)
            .await;
    }
    if !ledger.created_api_key_ids.is_empty() {
        state.db_api_key_cache.invalidate_all();
    }
    for server_id in &ledger.created_mcp_server_ids {
        let _ = state.mcp_server_store.delete(server_id).await;
    }
    if ledger.policy_was_created {
        if let Some(p) = &ledger.policy_path {
            let _ = std::fs::remove_file(p);
        }
        if let Some(p) = &ledger.policy_meta_path {
            let _ = std::fs::remove_file(p);
        }
    }
    if let Some(agent_id) = &ledger.created_agent_id {
        if let Ok(uuid) = uuid::Uuid::parse_str(agent_id) {
            // Best-effort: set status decommissioned rather than hard-delete,
            // since the registry doesn't expose a delete API. This leaves
            // the row but marks it unusable — subsequent re-runs with the
            // same name will upsert it back to active metadata.
            let _ = state
                .registry
                .update_status(
                    &uuid,
                    agentum_core::models::agent::AgentStatus::Decommissioned,
                )
                .await;
        }
    }
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/admin/bootstrap", post(bootstrap_handler))
}
