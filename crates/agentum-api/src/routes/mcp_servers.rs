use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    middleware as axum_middleware, Json, Router,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_agent_scope_match, require_role,
        scope_access::{require_action, Action},
        OperatorIdentity, OperatorRole,
    },
    orchestrator_glue::{cascade_role_from_operator, resolve_actor_pseudonym},
    state::AppState,
};
use agentum_core::AgentumError;
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RegisterServerBody {
    pub name: String,
    pub description: Option<String>,
    /// Project scope (MCP-REDESIGN: configure MCPs project-wise). When set, the
    /// freshly-registered server is scoped to this project via `set_project_id`
    /// right after the revisioned register. `None` = tenant-wide (legacy).
    pub project_id: Option<String>,
    pub url: String,
    pub auth_type: Option<String>,
    pub auth_header_name: Option<String>,
    pub api_key: Option<String>,
    pub status: Option<String>,
    // ── OAuth 2.0 client-credentials ──
    // Required when `auth_type == "oauth2_cc"`.  Stored encrypted at rest.
    pub oauth_client_id: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub oauth_token_url: Option<String>,
    pub oauth_scopes: Option<String>,
    // ── External secrets manager ──
    /// `"static"` (default) → use `api_key` field.  Other values
    /// (`"aws_sm"`, `"hashicorp"`, `"azure_kv"`) trigger external resolution
    /// and require `credential_ref`. Mutually exclusive with the OAuth
    /// fields — pick exactly one credential strategy per server.
    pub credential_source: Option<String>,
    pub credential_ref: Option<String>,
    /// Per-server cache TTL (default 300 s). Values <= 0 fall back to default.
    pub credential_cache_ttl_seconds: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateServerBody {
    pub name: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub auth_type: Option<String>,
    pub auth_header_name: Option<String>,
    pub api_key: Option<String>,
    pub status: Option<String>,
    // MCP-CONFIG-1 — in-place credential rotation. Each field is optional;
    // omitting it leaves the stored credential untouched (partial update),
    // so an operator can rotate an OAuth client secret or a vault ARN without
    // DELETE + re-register (which would CASCADE-drop every access grant).
    pub oauth_client_id: Option<String>,
    /// Plaintext OAuth client secret to rotate in. Never echoed back.
    pub oauth_client_secret: Option<String>,
    pub oauth_token_url: Option<String>,
    pub oauth_scopes: Option<String>,
    pub credential_source: Option<String>,
    pub credential_ref: Option<String>,
    pub credential_cache_ttl_seconds: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct GrantAccessBody {
    pub agent_id: String,
    pub allowed_tools: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Refuse MCP server mutations when the tenant's policy source
/// is a GitOps bundle.  MCP server metadata lives in `mcp/<name>.yaml`
/// inside the bundle; API writes would be silently overwritten on the
/// next sync tick anyway, so we fail closed.
async fn enforce_bundle_read_only(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
) -> Result<(), ApiError> {
    if crate::routes::tenant_settings::effective_policy_source(state, &op.tenant_id).await?
        == "bundle"
    {
        return Err(ApiError(AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; commit MCP server metadata to the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "name must not be empty".into(),
        )));
    }
    if name.len() > 255 {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "name must not exceed 255 characters".into(),
        )));
    }
    Ok(())
}

fn validate_url(url: &str) -> Result<(), ApiError> {
    let url = url.trim();
    if url.is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "url must not be empty".into(),
        )));
    }
    // Require explicit http:// or https:// to reject file://, gopher://, etc.
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "url must start with http:// or https://".into(),
        )));
    }
    // Block SSRF targets: loopback, link-local (cloud metadata), and private ranges.
    // RFC 3986: IPv6 hosts are enclosed in brackets, e.g. [::1] or [::ffff:127.0.0.1].
    // We must NOT split on ':' for those addresses because '::' contains colons too.
    let host_and_port = url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("");
    let host = if host_and_port.starts_with('[') {
        // IPv6 bracketed host — keep everything up to and including the closing ']'.
        if let Some(end) = host_and_port.find(']') {
            host_and_port[..=end].to_lowercase()
        } else {
            host_and_port.to_lowercase()
        }
    } else {
        // IPv4 / hostname — strip optional port suffix.
        host_and_port.split(':').next().unwrap_or("").to_lowercase()
    };
    const BLOCKED: &[&str] = &[
        "localhost",
        "127.",
        "0.0.0.0",
        "169.254.", // link-local / cloud metadata (AWS, GCP, Azure)
        "10.",
        "192.168.", // RFC-1918
        "172.16.",
        "172.17.",
        "172.18.",
        "172.19.",
        "172.20.",
        "172.21.",
        "172.22.",
        "172.23.",
        "172.24.",
        "172.25.",
        "172.26.",
        "172.27.",
        "172.28.",
        "172.29.",
        "172.30.",
        "172.31.",
        "[::1]",
        "[::ffff:", // IPv6 loopback / v4-mapped
    ];
    for prefix in BLOCKED {
        if host.starts_with(prefix) {
            return Err(ApiError(agentum_core::AgentumError::Config(
                "url must not target internal or metadata addresses".into(),
            )));
        }
    }
    Ok(())
}

/// Validate an HTTP header name: must be a valid RFC 7230 token.
/// Rejects control characters, colons, and separator bytes that would
/// allow HTTP header-injection / response-splitting attacks.
fn validate_header_name(name: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "auth_header_name must not be empty".into(),
        )));
    }
    // RFC 7230 §3.2.6: token = 1*tchar; reject anything outside printable ASCII
    // and the listed separator characters.
    let invalid = name.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b':' | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
            )
    });
    if invalid {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "auth_header_name contains invalid characters".into(),
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Revision-routing helpers
// ---------------------------------------------------------------------------

/// Parse the operator's tenant_id (a string in `OperatorIdentity`) into a Uuid.
/// The revisions tables are FK-typed `UUID`; no `SYSTEM_TENANT_ID_STR`
/// sentinel allowed.
fn parse_tenant_uuid(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })
}

/// MCP servers are tenant-shared (not per-agent), but the
/// `agent_revisions` table is per-agent (see
/// `agentum_revisions::orchestrator` module docstring: "documented
/// trade-off"). Pick the tenant's first project-scoped agent as the
/// carrier for the revision row. The `manifest_yaml` envelope's
/// `diff_payload` tags the row with `op: "register" | "update" | …` so
/// the future approver UI knows this is an `McpInventory` change and
/// the per-agent linkage is informational, not semantic.
async fn pick_tenant_representative_agent(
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
    // MCP-CONFIG-1 (Bug 2): a fresh tenant with no project-scoped agent has no
    // carrier for the MCP revision row. That is an unprocessable-state
    // condition, not a malformed request — `AgentumError::Config` maps to 422
    // (UNPROCESSABLE_ENTITY) in `error.rs`, which is the correct status here.
    row.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "no project-scoped agent available to carry the MCP revision; \
             create an agent first"
                .into(),
        ))
    })
}

/// Look up the project_id for a given agent. Used by grant/revoke where
/// the agent is the natural revision carrier.
async fn lookup_agent_project(pool: &sqlx::PgPool, agent_id: Uuid) -> Result<Uuid, ApiError> {
    let row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT project_id FROM agents WHERE agent_id = $1::text AND project_id IS NOT NULL",
    )
    .bind(agent_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    row.map(|(p,)| p).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "agent {agent_id} has no project; MCP access grants require a project-scoped agent"
        )))
    })
}

/// Wrap the `orchestrator_glue::resolve_actor_pseudonym` call: the
/// operator session carries `email` but not a true OIDC subject, so we
/// pass the email as the synthetic subject — same convention as
/// `routes::revisions::*`.
async fn resolve_op_pseudonym(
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

/// Build the JSON response body returned by every mutation handler.
/// Merges the `ProposalOutcome` (so the frontend toast pattern works)
/// with optional handler-specific detail captured by the apply step.
fn outcome_response(outcome: &ProposalOutcome, detail: serde_json::Value) -> serde_json::Value {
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

// ---------------------------------------------------------------------------
// Apply-step types for the five mutation handlers.
//
// Each handler's "direct write" path lives inside one of these structs as
// the [`ApplyStep::apply`] impl. The orchestrator
// (`propose_and_maybe_apply`) invokes `apply()` on the fast path AFTER the
// cascade SOD check + state transitions have committed; on the queued
// path it is not invoked here at all — the future approver call drives
// the apply via the existing revisions backbone.
//
// The `result` slot on each struct lets the handler retrieve the produced
// server / access row after the fast-path call so the JSON response can
// still carry the rich detail the legacy direct-PUT shape returned.
// ---------------------------------------------------------------------------

/// Fast-path apply for `POST /mcp/servers`. Captures the request shape
/// plus the [`AppState`] handle needed to call `mcp_server_store.register*`,
/// then stashes the produced [`agentum_mcp::McpServer`] back into `result`.
struct RegisterServerApply {
    state: Arc<AppState>,
    tenant_id: String,
    name: String,
    description: String,
    url: String,
    auth_type: String,
    auth_header_name: String,
    api_key: String,
    status: String,
    // OAuth path
    oauth_client_id: Option<String>,
    oauth_client_secret: Option<String>,
    oauth_token_url: Option<String>,
    oauth_scopes: Option<String>,
    // External-credential path
    uses_external: bool,
    credential_source: String,
    credential_ref: String,
    credential_cache_ttl_seconds: Option<i64>,
    result: Arc<Mutex<Option<agentum_mcp::McpServer>>>,
}

#[async_trait::async_trait]
impl ApplyStep for RegisterServerApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let server = apply_register_server(self).await?;
        *self.result.lock().await = Some(server);
        Ok(())
    }

    async fn propagate(&self) -> Result<(), String> {
        nudge_mcp_bundle_refetch(&self.state, self.tenant_id.clone());
        Ok(())
    }
}

/// Shared `mcp_server_store.register*` core for `POST /mcp/servers`. ONE
/// implementation, reached from both the fast-path [`RegisterServerApply::apply`]
/// and the queued console-edit replay (C3-FIX-3 / F-50). The replay
/// reconstructs a `RegisterServerApply` (sans result slot) from the encrypted
/// apply-draft (the on-chain payload omits api_key / oauth_client_secret) and
/// calls this fn — so the queued path lands byte-identically to the fast path.
async fn apply_register_server(
    s: &RegisterServerApply,
) -> Result<agentum_mcp::McpServer, AgentumError> {
    // The MCP server store owns its own transactional MCP-sync
    // behavior. Keep that as-is — the orchestrator's `pool`
    // arg is for the revision-row transaction, NOT the target table.
    let server = if s.auth_type == agentum_mcp::OAUTH_AUTH_TYPE {
        let client_id = s.oauth_client_id.as_deref().unwrap_or("");
        let client_secret = s.oauth_client_secret.as_deref().unwrap_or("");
        let token_url = s.oauth_token_url.as_deref().unwrap_or("");
        let scopes = s.oauth_scopes.as_deref().unwrap_or("");
        s.state
            .mcp_server_store
            .register_oauth(
                &s.name,
                &s.description,
                &s.url,
                &s.auth_header_name,
                agentum_mcp::OAuthClientCredentials {
                    client_id,
                    client_secret_plain: client_secret,
                    token_url,
                    scopes,
                },
                &s.status,
                &s.tenant_id,
            )
            .await?
    } else if s.uses_external {
        s.state
            .mcp_server_store
            .register_with_external_credential(
                &s.name,
                &s.description,
                &s.url,
                &s.auth_type,
                &s.auth_header_name,
                agentum_mcp::ExternalCredentialBinding {
                    source: &s.credential_source,
                    reference: &s.credential_ref,
                    cache_ttl_seconds: s.credential_cache_ttl_seconds,
                },
                &s.status,
                &s.tenant_id,
            )
            .await?
    } else {
        s.state
            .mcp_server_store
            .register(
                &s.name,
                &s.description,
                &s.url,
                &s.auth_type,
                &s.auth_header_name,
                &s.api_key,
                &s.status,
                &s.tenant_id,
            )
            .await?
    };

    // A new MCP server can change `resource.mcp_server` attribute
    // evaluation in the simulate path once an agent gains access.
    // Flush the outer policy_cache so the next simulate doesn't serve
    // a 1s-stale decision.
    s.state.policy_cache.invalidate_all();
    Ok(server)
}

/// Fast-path apply for `PUT /mcp/servers/:id`.
struct UpdateServerApply {
    state: Arc<AppState>,
    existing: agentum_mcp::McpServer,
    name: Option<String>,
    description: Option<String>,
    url: Option<String>,
    auth_type: Option<String>,
    auth_header_name: Option<String>,
    api_key: Option<String>,
    status: Option<String>,
    // MCP-CONFIG-1 — in-place credential rotation inputs.
    oauth_client_id: Option<String>,
    oauth_client_secret: Option<String>,
    oauth_token_url: Option<String>,
    oauth_scopes: Option<String>,
    credential_source: Option<String>,
    credential_ref: Option<String>,
    credential_cache_ttl_seconds: Option<i64>,
    result: Arc<Mutex<Option<agentum_mcp::McpServer>>>,
}

#[async_trait::async_trait]
impl ApplyStep for UpdateServerApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let server = apply_update_server(self).await?;
        *self.result.lock().await = Some(server);
        Ok(())
    }

    async fn propagate(&self) -> Result<(), String> {
        nudge_mcp_bundle_refetch(&self.state, self.existing.tenant_id.clone());
        Ok(())
    }
}

/// Shared `mcp_server_store.update_from_existing` core for `PUT /mcp/servers/:id`.
/// ONE implementation, reached from both the fast-path [`UpdateServerApply::apply`]
/// and the queued console-edit replay (C3-FIX-3 / F-50). The replay
/// reconstructs an `UpdateServerApply` (re-fetching `existing` by server_id)
/// from the encrypted apply-draft, then calls this fn — no SQL drift.
async fn apply_update_server(
    s: &UpdateServerApply,
) -> Result<agentum_mcp::McpServer, AgentumError> {
    let creds = agentum_mcp::McpCredentialUpdate {
        oauth_client_id: s.oauth_client_id.as_deref(),
        oauth_client_secret_plain: s.oauth_client_secret.as_deref(),
        oauth_token_url: s.oauth_token_url.as_deref(),
        oauth_scopes: s.oauth_scopes.as_deref(),
        credential_source: s.credential_source.as_deref(),
        credential_ref: s.credential_ref.as_deref(),
        credential_cache_ttl_seconds: s.credential_cache_ttl_seconds,
    };
    let server = s
        .state
        .mcp_server_store
        .update_from_existing(
            s.existing.clone(),
            s.name.as_deref(),
            s.description.as_deref(),
            s.url.as_deref(),
            s.auth_type.as_deref(),
            s.auth_header_name.as_deref(),
            s.api_key.as_deref(),
            s.status.as_deref(),
            creds,
        )
        .await?;
    s.state.policy_cache.invalidate_all();
    Ok(server)
}

/// Fast-path apply for `DELETE /mcp/servers/:id`.
struct DeleteServerApply {
    state: Arc<AppState>,
    server_id: String,
    /// GR-12: carried so `propagate` can scope the SchemaChanged SSE tick.
    tenant_id: String,
}

#[async_trait::async_trait]
impl ApplyStep for DeleteServerApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_delete_server(&self.state, &self.server_id).await
    }

    async fn propagate(&self) -> Result<(), String> {
        nudge_mcp_bundle_refetch(&self.state, self.tenant_id.clone());
        Ok(())
    }
}

/// Shared `mcp_server_store.delete` core for `DELETE /mcp/servers/:id`. ONE
/// implementation, reached from both the fast-path [`DeleteServerApply::apply`]
/// and the queued console-edit replay (C3-FIX-3 / F-50).
async fn apply_delete_server(state: &AppState, server_id: &str) -> Result<(), AgentumError> {
    state.mcp_server_store.delete(server_id).await?;
    state.policy_cache.invalidate_all();
    Ok(())
}

/// C3-FIX-3 (F-50): replay a queued `McpInventory` register/update/delete from
/// the encrypted apply-draft `spec`. Reconstructs the SAME fast-path
/// `ApplyStep` (re-fetching `existing` from the store for `update`) and runs
/// the shared apply core — so the queued path lands byte-identically to the
/// fast path. Idempotent: register dedupes on the server's unique `url`
/// (a re-apply surfaces the existing row); delete on a gone row is a no-op.
pub(crate) async fn apply_mcp_inventory_from_spec(
    state: &Arc<AppState>,
    op: &str,
    spec: &serde_json::Value,
) -> Result<(), AgentumError> {
    let s = |k: &str| spec.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let opt = |k: &str| spec.get(k).and_then(|v| v.as_str()).map(str::to_string);
    match op {
        "register" => {
            let step = RegisterServerApply {
                state: state.clone(),
                tenant_id: s("tenant_id").ok_or_else(|| {
                    AgentumError::Config("McpInventory register replay: missing tenant_id".into())
                })?,
                name: s("name").unwrap_or_default(),
                description: s("description").unwrap_or_default(),
                url: s("url").unwrap_or_default(),
                auth_type: s("auth_type").unwrap_or_default(),
                auth_header_name: s("auth_header_name").unwrap_or_else(|| "Authorization".into()),
                api_key: s("api_key").unwrap_or_default(),
                status: s("status").unwrap_or_else(|| "active".into()),
                oauth_client_id: opt("oauth_client_id"),
                oauth_client_secret: opt("oauth_client_secret"),
                oauth_token_url: opt("oauth_token_url"),
                oauth_scopes: opt("oauth_scopes"),
                uses_external: spec
                    .get("uses_external")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                credential_source: s("credential_source").unwrap_or_else(|| "static".into()),
                credential_ref: s("credential_ref").unwrap_or_default(),
                credential_cache_ttl_seconds: spec
                    .get("credential_cache_ttl_seconds")
                    .and_then(|v| v.as_i64()),
                result: Arc::new(Mutex::new(None)),
            };
            let server = apply_register_server(&step).await?;
            // MCP-REDESIGN parity: scope the freshly-registered server to its
            // project (the fast path does this after the orchestrator returns).
            if let Some(pid) = opt("project_id").filter(|p| !p.is_empty()) {
                state
                    .mcp_server_store
                    .set_project_id(&server.server_id, Some(&pid), &step.tenant_id)
                    .await?;
            }
            nudge_mcp_bundle_refetch(state, step.tenant_id.clone());
            Ok(())
        }
        "update" => {
            let server_id = s("server_id").ok_or_else(|| {
                AgentumError::Config("McpInventory update replay: missing server_id".into())
            })?;
            let existing = state.mcp_server_store.get(&server_id).await?;
            let tenant_id = existing.tenant_id.clone();
            let step = UpdateServerApply {
                state: state.clone(),
                existing,
                name: opt("name"),
                description: opt("description"),
                url: opt("url"),
                auth_type: opt("auth_type"),
                auth_header_name: opt("auth_header_name"),
                api_key: opt("api_key"),
                status: opt("status"),
                oauth_client_id: opt("oauth_client_id"),
                oauth_client_secret: opt("oauth_client_secret"),
                oauth_token_url: opt("oauth_token_url"),
                oauth_scopes: opt("oauth_scopes"),
                credential_source: opt("credential_source"),
                credential_ref: opt("credential_ref"),
                credential_cache_ttl_seconds: spec
                    .get("credential_cache_ttl_seconds")
                    .and_then(|v| v.as_i64()),
                result: Arc::new(Mutex::new(None)),
            };
            apply_update_server(&step).await?;
            nudge_mcp_bundle_refetch(state, tenant_id);
            Ok(())
        }
        "delete" => {
            let server_id = s("server_id").ok_or_else(|| {
                AgentumError::Config("McpInventory delete replay: missing server_id".into())
            })?;
            apply_delete_server(state, &server_id).await?;
            if let Some(tid) = s("tenant_id") {
                nudge_mcp_bundle_refetch(state, tid);
            }
            Ok(())
        }
        other => Err(AgentumError::Config(format!(
            "McpInventory replay: unknown op `{other}`"
        ))),
    }
}

/// Fast-path apply for `POST /mcp/servers/:server_id/access`.
struct GrantAccessApply {
    state: Arc<AppState>,
    server_id: String,
    agent_id: String,
    allowed_tools: Vec<String>,
    tenant_id: String,
    result: Arc<Mutex<Option<agentum_mcp::McpServerAccess>>>,
}

#[async_trait::async_trait]
impl ApplyStep for GrantAccessApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let access = self
            .state
            .mcp_server_store
            .grant_access(
                &self.server_id,
                &self.agent_id,
                self.allowed_tools.clone(),
                &self.tenant_id,
            )
            .await?;
        // FIX 3: declare the server in the agent's MCP inventory so the
        // discover→declare→enforce reconciliation flips drift→granted and the
        // Agent module surfaces it. Best-effort — a declaration failure must not
        // fail the access grant that already landed.
        if let Err(e) = self
            .state
            .mcp_server_store
            .declare_server_for_grant(
                &self.agent_id,
                &self.server_id,
                &self.allowed_tools,
                &self.tenant_id,
            )
            .await
        {
            tracing::warn!(
                server_id = %self.server_id,
                agent_id = %self.agent_id,
                error = %e,
                "FIX 3: declare-on-grant failed (grant landed; declaration skipped)"
            );
        }
        self.state.policy_cache.invalidate_all();
        *self.result.lock().await = Some(access);
        Ok(())
    }

    async fn propagate(&self) -> Result<(), String> {
        nudge_mcp_bundle_refetch(&self.state, self.tenant_id.clone());
        Ok(())
    }
}

/// Fast-path apply for `DELETE /mcp/servers/:server_id/access/:agent_id`.
struct RevokeAccessApply {
    state: Arc<AppState>,
    server_id: String,
    agent_id: String,
    /// GR-12: carried so `propagate` can scope the SchemaChanged SSE tick.
    tenant_id: String,
}

#[async_trait::async_trait]
impl ApplyStep for RevokeAccessApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        self.state
            .mcp_server_store
            .revoke_access(&self.server_id, &self.agent_id)
            .await?;
        self.state.policy_cache.invalidate_all();
        Ok(())
    }

    async fn propagate(&self) -> Result<(), String> {
        nudge_mcp_bundle_refetch(&self.state, self.tenant_id.clone());
        Ok(())
    }
}

/// GR-12: fire a SchemaChanged SSE tick after a console fast-path MCP
/// inventory mutation so subscribed PDPs refetch their `EnforcementBundle`
/// (whose `mcp_servers` slice is read from the store per fetch) instead of
/// waiting for the 60s poll backstop. The MCP steps do not invalidate the
/// agent registry (MCP inventory is not on the moka-cached `agents` row),
/// unlike `AgentMetadataApplyStep::propagate`. The hash seed is purely
/// informational — MCP changes are not Cedar-channel mutations — so a fresh
/// per-call UUID stands in for it.
fn nudge_mcp_bundle_refetch(state: &AppState, tenant_id: String) {
    crate::orchestrator_glue::nudge_pdp_bundle_refetch(state, tenant_id, Uuid::new_v4());
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// POST /mcp/servers — Register a new MCP server (Admin only).
///
/// Routes the direct INSERT through Revisions: every change to
/// per-tenant MCP server inventory is a Revision. Owner+ self-approves
/// and the server lands live in one round trip; Operator queues for
/// approval.
pub async fn register_server(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<RegisterServerBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    enforce_bundle_read_only(&state, &op).await?;

    // ── Tier quota gate: max_mcp_servers per tenant ─────────────────────────
    // Resolved against the operator's tenant. Advisory mode emits an audit
    // event and lets registration proceed; strict mode (post-billing) returns
    // 429. Free-tier default is 3 — high enough for evaluation, low enough
    // to surface upgrade conversations.
    {
        let limits =
            crate::routes::tenant_settings::effective_limits(&state, &op.tenant_id).await?;
        let current = crate::routes::quota::count_mcp_servers(&state, &op.tenant_id).await?;
        let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &op.tenant_id)
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let _ = crate::routes::quota::enforce_numeric_quota(
            &state,
            &op.tenant_id,
            &op.actor(),
            Some(&op.email),
            "max_mcp_servers",
            current,
            limits.max_mcp_servers,
            &tier_label,
        )
        .await?;
    }

    validate_name(&body.name)?;
    validate_url(&body.url)?;
    let header_name = body.auth_header_name.as_deref().unwrap_or("Authorization");
    validate_header_name(header_name)?;

    let auth_type = body.auth_type.as_deref().unwrap_or("none");
    let status = body.status.as_deref().unwrap_or("active");
    let description = body.description.as_deref().unwrap_or("");

    // Credential-source validation. Defaults to
    // "static" so callers that don't set the field get the historical
    // wire shape. External sources require a non-empty `credential_ref`
    // and are mutually exclusive with both static `api_key` and OAuth.
    let credential_source = body.credential_source.as_deref().unwrap_or("static").trim();
    if !matches!(
        credential_source,
        "static" | "aws_sm" | "hashicorp" | "azure_kv" | "gcp_sm"
    ) {
        return Err(ApiError(AgentumError::Config(format!(
            "credential_source must be one of: static, aws_sm, hashicorp, azure_kv, gcp_sm (got '{credential_source}')"
        ))));
    }
    let uses_external = credential_source != "static";

    // ── Validate the auth-type-specific shape BEFORE routing through
    //    Revisions so a bad request 4xx's at the API boundary instead of
    //    landing as an `invalid` revision.
    if auth_type == agentum_mcp::OAUTH_AUTH_TYPE {
        if uses_external {
            return Err(ApiError(AgentumError::Config(
                "credential_source must be 'static' for oauth2_cc servers — pick one credential strategy".into(),
            )));
        }
        let client_id = body.oauth_client_id.as_deref().unwrap_or("").trim();
        let client_secret = body.oauth_client_secret.as_deref().unwrap_or("");
        let token_url = body.oauth_token_url.as_deref().unwrap_or("").trim();
        if client_id.is_empty() || client_secret.is_empty() || token_url.is_empty() {
            return Err(ApiError(AgentumError::Config(
                "oauth2_cc auth_type requires oauth_client_id, oauth_client_secret, and oauth_token_url".into(),
            )));
        }
        // SSRF guard on token endpoint (same policy as upstream URL).
        validate_url(token_url)?;
    } else if uses_external {
        let credential_ref = body.credential_ref.as_deref().unwrap_or("").trim();
        if credential_ref.is_empty() {
            return Err(ApiError(AgentumError::Config(format!(
                "credential_source '{credential_source}' requires a non-empty credential_ref"
            ))));
        }
        if body
            .api_key
            .as_deref()
            .map(|k| !k.is_empty())
            .unwrap_or(false)
        {
            return Err(ApiError(AgentumError::Config(
                "api_key must not be set when credential_source is external — the value is fetched on demand".into(),
            )));
        }
    }

    // ── Route through Revisions. The apply step (above) holds the real
    //    `mcp_server_store.register*` call; the orchestrator decides
    //    whether to invoke it (fast path) or queue for approval.
    let tenant_uuid = parse_tenant_uuid(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent(&state.workspaces_pg_pool, tenant_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;

    let result_slot: Arc<Mutex<Option<agentum_mcp::McpServer>>> = Arc::new(Mutex::new(None));
    let apply_step = RegisterServerApply {
        state: state.clone(),
        tenant_id: op.tenant_id.clone(),
        name: body.name.clone(),
        description: description.to_string(),
        url: body.url.clone(),
        auth_type: auth_type.to_string(),
        auth_header_name: header_name.to_string(),
        api_key: body.api_key.clone().unwrap_or_default(),
        status: status.to_string(),
        oauth_client_id: body.oauth_client_id.as_ref().map(|s| s.trim().to_string()),
        oauth_client_secret: body.oauth_client_secret.clone(),
        oauth_token_url: body.oauth_token_url.as_ref().map(|s| s.trim().to_string()),
        oauth_scopes: body.oauth_scopes.clone(),
        uses_external,
        credential_source: credential_source.to_string(),
        credential_ref: body
            .credential_ref
            .as_ref()
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        credential_cache_ttl_seconds: body.credential_cache_ttl_seconds,
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::McpInventory,
        diff_payload: serde_json::json!({
            "op": "register",
            "name": body.name,
            "url": body.url,
            "auth_type": auth_type,
            "status": status,
            "credential_source": credential_source,
            "project_id": body.project_id,
            // NEVER include the api_key / oauth_client_secret here.
        }),
        title: format!("Add MCP server: {}", body.name),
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
    // omits api_key / oauth_client_secret, so persist the full register inputs
    // as an encrypted apply-draft keyed by revision_id. The queued-apply replay
    // reads it back and calls the SAME register store path.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let spec = serde_json::json!({
            "op": "register",
            "tenant_id": op.tenant_id,
            "name": body.name,
            "description": description,
            "url": body.url,
            "auth_type": auth_type,
            "auth_header_name": header_name,
            "api_key": body.api_key.clone().unwrap_or_default(),
            "status": status,
            "oauth_client_id": body.oauth_client_id.as_ref().map(|s| s.trim().to_string()),
            "oauth_client_secret": body.oauth_client_secret,
            "oauth_token_url": body.oauth_token_url.as_ref().map(|s| s.trim().to_string()),
            "oauth_scopes": body.oauth_scopes,
            "uses_external": uses_external,
            "credential_source": credential_source,
            "credential_ref": body.credential_ref.as_ref().map(|s| s.trim().to_string()).unwrap_or_default(),
            "credential_cache_ttl_seconds": body.credential_cache_ttl_seconds,
            "project_id": body.project_id,
        });
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            "McpInventory",
            &spec,
        )
        .await
        .map_err(ApiError)?;
    }

    let registered = result_slot.lock().await.take();
    let detail = if let Some(server) = registered {
        // MCP-REDESIGN: scope the freshly-registered server to the project
        // (configure MCPs project-wise). Additive follow-up to the revisioned
        // register; the revision diff already records the intent (project_id).
        if let Some(pid) = body.project_id.as_deref().filter(|s| !s.is_empty()) {
            state
                .mcp_server_store
                .set_project_id(&server.server_id, Some(pid), &op.tenant_id)
                .await?;
        }
        serde_json::json!({
            "server_id": server.server_id,
            "project_id": body.project_id,
            "name": server.name,
            "url": server.url,
            "auth_type": server.auth_type,
            "status": server.status,
            "has_api_key": !server.api_key_enc.is_empty(),
            "has_oauth_config": server.oauth_client_id.is_some(),
            "oauth_token_url": server.oauth_token_url,
            "oauth_scopes": server.oauth_scopes,
            "credential_source": server.credential_source,
            "credential_ref": server.credential_ref,
            "credential_cache_ttl_seconds": server.credential_cache_ttl_seconds,
            "has_external_credential": server.credential_source != "static",
            "created_at": server.created_at,
        })
    } else {
        serde_json::json!({
            "name": body.name,
            "queued": true,
        })
    };

    // Fast path returns 201 (resource live); queued returns 202 (accepted,
    // pending approval) per the toast contract.
    let status_code = match outcome {
        ProposalOutcome::AppliedLive { .. } => StatusCode::CREATED,
        ProposalOutcome::QueuedAwaitingApproval { .. } => StatusCode::ACCEPTED,
    };
    Ok((status_code, Json(outcome_response(&outcome, detail))))
}

/// Query params for [`list_servers`]. `project_id` is the MCP-REDESIGN
/// project-scope filter (configure/list MCPs project-wise); absent = the full
/// tenant catalogue (legacy behaviour, unchanged).
#[derive(Debug, Deserialize)]
pub struct ListServersQuery {
    pub project_id: Option<String>,
}

/// GET /mcp/servers — List registered MCP servers for the operator's tenant
/// (Viewer+). `?project_id=` narrows to one project (MCP-REDESIGN).
pub async fn list_servers(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListServersQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let all = state.mcp_server_store.list(&op.tenant_id).await?;
    // Optional project-scope filter. Empty `project_id` is treated as "no
    // filter" so a stray `?project_id=` doesn't silently hide everything.
    // A project query returns servers scoped to THIS project AND tenant-wide
    // servers (project_id NULL) — the latter are available to every project's
    // agent, so they must not be orphaned (invisible on every project page).
    // The UI distinguishes them via the `project_id` field (null = tenant-wide).
    let project_filter = q.project_id.as_deref().filter(|s| !s.is_empty());
    let servers: Vec<_> = all
        .into_iter()
        .filter(|s| match project_filter {
            Some(pid) => s.project_id.as_deref() == Some(pid) || s.project_id.is_none(),
            None => true,
        })
        .collect();
    let total = servers.len();

    let items: Vec<_> = servers
        .iter()
        .map(|s| {
            serde_json::json!({
                "server_id": s.server_id,
                "project_id": s.project_id,
                "name": s.name,
                "description": s.description,
                "url": s.url,
                "auth_type": s.auth_type,
                "status": s.status,
                "has_api_key": !s.api_key_enc.is_empty(),
                "has_oauth_config": s.oauth_client_id.is_some(),
                "oauth_token_url": s.oauth_token_url,
                "oauth_scopes": s.oauth_scopes,
                "credential_source": s.credential_source,
                "credential_ref": s.credential_ref,
                "credential_cache_ttl_seconds": s.credential_cache_ttl_seconds,
                "has_external_credential": s.credential_source != "static",
                "created_at": s.created_at,
                "updated_at": s.updated_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "servers": items,
        "total": total,
    })))
}

/// GET /mcp/servers/:id — Get a single MCP server (Viewer+).
pub async fn get_server(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    let server = state.mcp_server_store.get(&id).await?;
    if !op.role.is_super_admin() && server.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "mcp server not found: {id}"
        ))));
    }

    Ok(Json(serde_json::json!({
        "server_id": server.server_id,
        "name": server.name,
        "description": server.description,
        "url": server.url,
        "auth_type": server.auth_type,
        "auth_header_name": server.auth_header_name,
        "status": server.status,
        "has_api_key": !server.api_key_enc.is_empty(),
        "has_oauth_config": server.oauth_client_id.is_some(),
        "oauth_client_id": server.oauth_client_id,
        "oauth_token_url": server.oauth_token_url,
        "oauth_scopes": server.oauth_scopes,
        "oauth_expires_at": server.oauth_expires_at,
        "credential_source": server.credential_source,
        "credential_ref": server.credential_ref,
        "credential_cache_ttl_seconds": server.credential_cache_ttl_seconds,
        "has_external_credential": server.credential_source != "static",
        "created_at": server.created_at,
        "updated_at": server.updated_at,
    })))
}

/// PUT /mcp/servers/:id — Update an MCP server (Admin only).
///
/// Routes through Revisions. See `register_server` for the rationale.
pub async fn update_server(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
    Json(body): Json<UpdateServerBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    enforce_bundle_read_only(&state, &op).await?;

    // Verify ownership before updating — fetch returns NotFound for unknown IDs.
    let existing = state.mcp_server_store.get(&id).await?;
    if !op.role.is_super_admin() && existing.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "mcp server not found: {id}"
        ))));
    }

    if let Some(ref name) = body.name {
        validate_name(name)?;
    }
    if let Some(ref url) = body.url {
        validate_url(url)?;
    }
    if let Some(ref hdr) = body.auth_header_name {
        validate_header_name(hdr)?;
    }

    // Route through Revisions. Apply step (above) owns the
    // `update_from_existing` call so the orchestrator can decide
    // fast-path-apply vs queue-for-approval.
    let tenant_uuid = parse_tenant_uuid(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent(&state.workspaces_pg_pool, tenant_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;

    let server_name_for_title = existing.name.clone();
    let result_slot: Arc<Mutex<Option<agentum_mcp::McpServer>>> = Arc::new(Mutex::new(None));
    let apply_step = UpdateServerApply {
        state: state.clone(),
        existing,
        name: body.name.clone(),
        description: body.description.clone(),
        url: body.url.clone(),
        auth_type: body.auth_type.clone(),
        auth_header_name: body.auth_header_name.clone(),
        api_key: body.api_key.clone(),
        status: body.status.clone(),
        oauth_client_id: body.oauth_client_id.clone(),
        oauth_client_secret: body.oauth_client_secret.clone(),
        oauth_token_url: body.oauth_token_url.clone(),
        oauth_scopes: body.oauth_scopes.clone(),
        credential_source: body.credential_source.clone(),
        credential_ref: body.credential_ref.clone(),
        credential_cache_ttl_seconds: body.credential_cache_ttl_seconds,
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::McpInventory,
        diff_payload: serde_json::json!({
            "op": "update",
            "server_id": id,
            "name": body.name,
            "description": body.description,
            "url": body.url,
            "auth_type": body.auth_type,
            "auth_header_name": body.auth_header_name,
            "status": body.status,
            // Non-secret credential config is safe to surface in the diff so the
            // approver can see a vault re-pointing. Secret material is NEVER
            // included — only a boolean that a rotation is requested.
            "oauth_client_id": body.oauth_client_id,
            "oauth_token_url": body.oauth_token_url,
            "oauth_scopes": body.oauth_scopes,
            "credential_source": body.credential_source,
            "credential_ref": body.credential_ref,
            "credential_cache_ttl_seconds": body.credential_cache_ttl_seconds,
            "oauth_client_secret_rotated": body.oauth_client_secret.is_some(),
            // NEVER include the new api_key or the new oauth_client_secret.
        }),
        title: format!("Update MCP server: {server_name_for_title}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if let Some(server) = result_slot.lock().await.take() {
        serde_json::json!({
            "server_id": server.server_id,
            "name": server.name,
            "description": server.description,
            "url": server.url,
            "auth_type": server.auth_type,
            "auth_header_name": server.auth_header_name,
            "status": server.status,
            "has_api_key": !server.api_key_enc.is_empty(),
            "updated": true,
            "created_at": server.created_at,
            "updated_at": server.updated_at,
        })
    } else {
        serde_json::json!({
            "server_id": id,
            "queued": true,
        })
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

/// DELETE /mcp/servers/:id — Delete an MCP server (Admin only).
///
/// Routes through Revisions.
pub async fn delete_server(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    enforce_bundle_read_only(&state, &op).await?;

    let server = state.mcp_server_store.get(&id).await?;
    if !op.role.is_super_admin() && server.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "mcp server not found: {id}"
        ))));
    }

    // Route through Revisions.
    let tenant_uuid = parse_tenant_uuid(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent(&state.workspaces_pg_pool, tenant_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;

    let server_name_for_title = server.name.clone();
    let apply_step = DeleteServerApply {
        state: state.clone(),
        server_id: id.clone(),
        tenant_id: server.tenant_id.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::McpInventory,
        diff_payload: serde_json::json!({
            "op": "delete",
            "server_id": id,
            "name": server_name_for_title,
        }),
        title: format!("Remove MCP server: {server_name_for_title}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = match outcome {
        ProposalOutcome::AppliedLive { .. } => serde_json::json!({ "deleted": true }),
        ProposalOutcome::QueuedAwaitingApproval { .. } => serde_json::json!({
            "server_id": id,
            "queued": true,
        }),
    };
    Ok(Json(outcome_response(&outcome, detail)))
}

/// POST /mcp/servers/:server_id/access — Grant an agent access to an MCP server (Admin only).
///
/// Routes through Revisions. Unlike register/update/delete
/// (tenant-shared), grant has a natural agent — use it as the carrier.
pub async fn grant_access(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(server_id): Path<String>,
    Json(body): Json<GrantAccessBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &body.agent_id)?;
    reject_read_only_for_mutation(&op)?;
    enforce_bundle_read_only(&state, &op).await?;

    // Validate that agent_id is a well-formed UUID before creating a grant.
    let agent_uuid = uuid::Uuid::parse_str(&body.agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::Config(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Verify the server belongs to this tenant before granting access.
    let server = state.mcp_server_store.get(&server_id).await?;
    if !op.role.is_super_admin() && server.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "mcp server not found: {server_id}"
        ))));
    }

    // Verify the agent belongs to this tenant — prevents an admin from creating
    // cross-tenant access grants that give a foreign agent keys/access to this tenant's servers.
    let agent = state.registry.lookup(&agent_uuid).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {}",
            body.agent_id
        ))));
    }

    let allowed_tools = body.allowed_tools.unwrap_or_else(|| vec!["*".to_string()]);

    // Route through Revisions.
    let tenant_uuid = parse_tenant_uuid(&op)?;
    let project_id = lookup_agent_project(&state.workspaces_pg_pool, agent_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;

    let result_slot: Arc<Mutex<Option<agentum_mcp::McpServerAccess>>> = Arc::new(Mutex::new(None));
    let apply_step = GrantAccessApply {
        state: state.clone(),
        server_id: server_id.clone(),
        agent_id: body.agent_id.clone(),
        allowed_tools: allowed_tools.clone(),
        tenant_id: op.tenant_id.clone(),
        result: result_slot.clone(),
    };

    let server_name_for_title = server.name.clone();
    let agent_name_for_title = agent.agent_id.to_string();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::McpInventory,
        diff_payload: serde_json::json!({
            "op": "grant_access",
            "server_id": server_id,
            "agent_id": body.agent_id,
            "allowed_tools": allowed_tools,
        }),
        title: format!("Grant MCP access: {server_name_for_title} → agent {agent_name_for_title}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if let Some(access) = result_slot.lock().await.take() {
        serde_json::json!({
            "server_id": access.server_id,
            "agent_id": access.agent_id,
            "allowed_tools": access.allowed_tools,
            "created_at": access.created_at,
        })
    } else {
        serde_json::json!({
            "server_id": server_id,
            "agent_id": body.agent_id,
            "queued": true,
        })
    };

    let status_code = match outcome {
        ProposalOutcome::AppliedLive { .. } => StatusCode::CREATED,
        ProposalOutcome::QueuedAwaitingApproval { .. } => StatusCode::ACCEPTED,
    };
    Ok((status_code, Json(outcome_response(&outcome, detail))))
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13 — grant an agent access to one MCP
/// server, ROUTED THROUGH the revisions orchestrator (so `require_two_person`
/// is respected: applied-live or queued `awaiting_approval`) and propagated to
/// the `EnforcementBundle` via the same `GrantAccessApply` step + bundle-nudge
/// that `grant_access` uses.
///
/// This is the orchestrator-routed write the MCP promote endpoint
/// (`agents::promote_mcp_servers_scoped`) calls per promoted server. Caller is
/// responsible for tenant-ownership + scope + observed-validation BEFORE
/// invoking this — it performs the write only. Returns the per-server
/// `ProposalOutcome` so the promote handler can summarise applied-vs-queued.
pub(crate) async fn grant_mcp_access_via_revision(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    server_id: &str,
    agent_uuid: Uuid,
    allowed_tools: Vec<String>,
    title: String,
) -> Result<ProposalOutcome, ApiError> {
    let tenant_uuid = parse_tenant_uuid(op)?;
    let project_id = lookup_agent_project(&state.workspaces_pg_pool, agent_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(state, tenant_uuid, op).await?;

    let result_slot: Arc<Mutex<Option<agentum_mcp::McpServerAccess>>> = Arc::new(Mutex::new(None));
    let apply_step = GrantAccessApply {
        state: state.clone(),
        server_id: server_id.to_string(),
        agent_id: agent_uuid.to_string(),
        allowed_tools: allowed_tools.clone(),
        tenant_id: op.tenant_id.clone(),
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::McpInventory,
        diff_payload: serde_json::json!({
            "op": "grant_access",
            "server_id": server_id,
            "agent_id": agent_uuid.to_string(),
            "allowed_tools": allowed_tools,
            "source": "mcp-promote",
        }),
        title,
    };

    propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))
}

/// DELETE /mcp/servers/:server_id/access/:agent_id — Revoke agent access (Admin only).
///
/// Routes through Revisions. Agent is the natural carrier (same as grant).
pub async fn revoke_access(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((server_id, agent_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &agent_id)?;
    reject_read_only_for_mutation(&op)?;
    enforce_bundle_read_only(&state, &op).await?;

    let server = state.mcp_server_store.get(&server_id).await?;
    if !op.role.is_super_admin() && server.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "mcp server not found: {server_id}"
        ))));
    }

    // Route through Revisions.
    let tenant_uuid = parse_tenant_uuid(&op)?;
    let agent_uuid = Uuid::parse_str(&agent_id)
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a valid UUID".into())))?;
    let project_id = lookup_agent_project(&state.workspaces_pg_pool, agent_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;

    let server_name_for_title = server.name.clone();
    let apply_step = RevokeAccessApply {
        state: state.clone(),
        server_id: server_id.clone(),
        agent_id: agent_id.clone(),
        tenant_id: server.tenant_id.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::McpInventory,
        diff_payload: serde_json::json!({
            "op": "revoke_access",
            "server_id": server_id,
            "agent_id": agent_id,
        }),
        title: format!("Revoke MCP access: {server_name_for_title} → agent {agent_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = match outcome {
        ProposalOutcome::AppliedLive { .. } => serde_json::json!({ "revoked": true }),
        ProposalOutcome::QueuedAwaitingApproval { .. } => serde_json::json!({
            "server_id": server_id,
            "agent_id": agent_id,
            "queued": true,
        }),
    };
    Ok(Json(outcome_response(&outcome, detail)))
}

/// GET /mcp/servers/:server_id/access — List access grants for a server (Viewer+).
pub async fn list_access(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(server_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let server = state.mcp_server_store.get(&server_id).await?;
    if !op.role.is_super_admin() && server.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "mcp server not found: {server_id}"
        ))));
    }

    let access_list = state.mcp_server_store.list_access(&server_id).await?;
    let total = access_list.len();

    let items: Vec<_> = access_list
        .iter()
        .map(|a| {
            serde_json::json!({
                "server_id": a.server_id,
                "agent_id": a.agent_id,
                "allowed_tools": a.allowed_tools,
                "created_at": a.created_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "access": items,
        "total": total,
    })))
}

/// GET /mcp/agents/:agent_id/servers — List MCP servers accessible to an agent (Viewer+).
pub async fn list_agent_servers(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_agent_scope_match(&op, &agent_id)?;

    // Verify the agent belongs to this tenant to prevent cross-tenant IDOR.
    let agent_uuid = uuid::Uuid::parse_str(&agent_id)
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a valid UUID".into())))?;
    let agent = state.registry.lookup(&agent_uuid).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    let server_list = state
        .mcp_server_store
        .list_agent_servers(&agent_id, &op.tenant_id)
        .await?;
    let total = server_list.len();

    let items: Vec<_> = server_list
        .iter()
        .map(|s| {
            serde_json::json!({
                "server_id": s.server_id,
                "name": s.name,
                "description": s.description,
                "url": s.url,
                "auth_type": s.auth_type,
                "status": s.status,
                "has_api_key": !s.api_key_enc.is_empty(),
                "created_at": s.created_at,
                "updated_at": s.updated_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "servers": items,
        "total": total,
    })))
}

/// GET /mcp/agents/:agent_id/declared — List the agent's SELF-DECLARED MCP
/// inventory, reconciled against the operator-managed grant tables (Viewer+).
///
/// MCP-SEE-1: the SEE half. Unlike `list_agent_servers` (which returns only the
/// granted allowlist), this surfaces every server the agent declared via the
/// SDK at `/sdk/register` — including URL-less stdio MCPs — each tagged with an
/// `enforcement_state` (`granted` / `observed-ungoverned` / `revoked`). It is a
/// pure read: it NEVER creates or promotes a `mcp_server_access` grant.
pub async fn list_declared_servers(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Match `list_agent_servers`' guard exactly: Viewer+, agent-scope match,
    // and a tenant ownership check to prevent cross-tenant IDOR.
    require_role(&op, OperatorRole::Viewer)?;
    require_agent_scope_match(&op, &agent_id)?;

    let agent_uuid = uuid::Uuid::parse_str(&agent_id)
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a valid UUID".into())))?;
    let agent = state.registry.lookup(&agent_uuid).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    let declared = state
        .mcp_server_store
        .list_declared_servers_reconciled(&agent_id, &op.tenant_id)
        .await?;
    let total = declared.len();

    let items: Vec<_> = declared
        .iter()
        .map(|d| {
            serde_json::json!({
                "server_name": d.server_name,
                "transport": d.transport,
                "upstream": d.upstream,
                "tools": d.tools,
                "discovered_at": d.discovered_at,
                "enforcement_state": d.enforcement_state,
                "mcp_server_id": d.mcp_server_id,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "declared": items,
        "total": total,
    })))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Flat tenant-scoped router for the MCP server
/// registry + per-agent access grants. Stays flat (NOT nested under
/// `/workspaces/:ws/projects/:p/`) because `mcp_servers` is intentionally
/// tenant-shared by design — multiple agents within a tenant can share a
/// registered upstream MCP server, and per-agent gating is enforced via
/// the `mcp_server_access` table.
///
/// Every read AND write gates on `Action::TenantSettingsWrite`
/// (the slight over-grant on reads is the simplest path; a
/// dedicated `TenantSettingsRead` action is a follow-up RBAC vocabulary
/// item). The handlers retain their pre-existing
/// `require_role(Operator|Admin)` checks as defense-in-depth during the
/// transition (belt-and-braces).
pub fn flat_tenant_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use axum::routing::{delete, get, post, put};
    Router::new()
        // POST /mcp/servers                                  → TenantSettingsWrite
        .route(
            "/mcp/servers",
            post(register_server).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        // GET  /mcp/servers                                  → TenantRead
        // Reads are gated on the read-class `TenantRead` (held by every tenant
        // role incl. Viewer/Operator), not `TenantSettingsWrite` — the registry
        // listing exposes no secret (only `has_api_key` booleans), and gating
        // reads on a write action locked read-only operators out of the registry.
        .route(
            "/mcp/servers",
            get(list_servers).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // GET  /mcp/servers/:id                              → TenantRead
        .route(
            "/mcp/servers/:id",
            get(get_server).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // PUT  /mcp/servers/:id                              → TenantSettingsWrite
        .route(
            "/mcp/servers/:id",
            put(update_server).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        // DEL  /mcp/servers/:id                              → TenantSettingsWrite
        .route(
            "/mcp/servers/:id",
            delete(delete_server).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        // POST /mcp/servers/:server_id/access                → TenantSettingsWrite
        .route(
            "/mcp/servers/:server_id/access",
            post(grant_access).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        // GET  /mcp/servers/:server_id/access                → TenantRead
        .route(
            "/mcp/servers/:server_id/access",
            get(list_access).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // DEL  /mcp/servers/:server_id/access/:revoked_agent  → TenantSettingsWrite
        //
        // The trailing capture MUST NOT be named `:agent_id`: the
        // `require_action` scope extractor (`scope_access::url_scope`) treats
        // any `:agent_id` path segment as an *agent scope* and tries to
        // resolve it as a resource, returning 404 `resource_not_found` for a
        // tenant-plane route like this one. This route is tenant-scoped
        // (TenantSettingsWrite); the agent here is the revoke *target*, not a
        // scope key. `revoke_access` extracts both captures positionally
        // (`Path<(String, String)>`), so the name is internal only.
        .route(
            "/mcp/servers/:server_id/access/:revoked_agent",
            delete(revoke_access).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        // GET  /mcp/agents/:filter_agent/servers             → TenantRead
        //
        // This path is operator-facing only; the agent capture is a filter
        // parameter, not a scope key. It MUST NOT be named `:agent_id` —
        // `scope_access::url_scope` would misread it as an agent scope and
        // resolve_resource_ref would 404 on a tenant-plane route.
        // `list_agent_servers` extracts the capture positionally
        // (`Path<String>`), so the name is internal.
        .route(
            "/mcp/agents/:filter_agent/servers",
            get(list_agent_servers).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        // GET  /mcp/agents/:filter_agent/declared            → TenantRead
        //
        // The SEE half (MCP-SEE-1): the agent's self-declared MCP inventory
        // reconciled against grants. Same `:filter_agent` capture naming and
        // `TenantRead` gate as `/servers` — operator-facing, positional
        // `Path<String>` extraction, never a scope key.
        .route(
            "/mcp/agents/:filter_agent/declared",
            get(list_declared_servers).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantRead),
            )),
        )
}
