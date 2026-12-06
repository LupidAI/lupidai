use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use reqwest::Client;
use tracing::{info, warn};

use agentum_core::AgentumError;

use crate::circuit_breaker::CircuitBreaker;
use crate::enforcer::{McpDecision, McpEnforcerPipeline, McpRequestContext};
use crate::mcp_mitm::McpMitmAdapter;
use crate::protocol::{
    blocked_response, extract_tool_name, McpRequest, METHOD_TOOLS_CALL, METHOD_TOOLS_LIST,
};
use crate::server_store::{
    AccessCheck, ExternalCredentialError, McpServer, McpServerStore, OAuthRefreshError,
    OAUTH_AUTH_TYPE,
};
use crate::session_store::McpSessionStore;
use crate::tenant_settings::{ObserveUnauthBehavior, TenantSettingsResolver};

use agentum_audit::FlightRecorder;
use agentum_core::models::audit::{AuditEvent, AuditEventType};

/// TTL for the tool-call deduplication cache.
///
/// Identical `tools/call` requests arriving within this window are short-circuited:
/// the first response is returned immediately without a second upstream round-trip.
/// 500 ms is short enough to pass through legitimate repeated calls (user-triggered
/// retries) while absorbing agent retry storms caused by transient network errors.
pub const DEDUP_TTL: Duration = Duration::from_millis(500);

/// Shared state for every MCP gateway connection.
#[derive(Clone)]
pub struct McpGatewayState {
    pub pipeline: Arc<McpEnforcerPipeline>,
    pub session_store: Arc<McpSessionStore>,
    pub server_store: Arc<McpServerStore>,
    pub http_client: Arc<Client>,
    /// EWMA circuit breaker — trips on high latency or error rate per upstream URL.
    pub circuit_breaker: Arc<CircuitBreaker>,
    /// When `true`, policy denials block the request (Enforce mode).
    /// When `false`, denials are logged and the request is forwarded (Observe mode).
    pub enforce: bool,
    /// Short-TTL cache for `tools/call` response deduplication.
    ///
    /// Key: `u64` ahash of `(agent_id, upstream_url, method, params)`.
    /// Value: the upstream JSON response.
    ///
    /// On a cache hit (identical request from the same agent within [`DEDUP_TTL`]),
    /// the cached response is returned without executing the tool call again.
    /// This absorbs agent retry storms and duplicate parallel calls.
    pub dedup_cache: Arc<moka::sync::Cache<u64, serde_json::Value>>,
    /// Per-tenant observe-mode override resolver.
    ///
    /// When `None`, every observe-mode fallthrough uses
    /// [`ObserveUnauthBehavior::DEFAULT`] (historical `forward_no_key`).
    /// Production deployments wire this with the API pool so operators can
    /// flip the behavior per tenant via `PUT /admin/tenant-settings/:id`.
    pub tenant_settings: Option<Arc<TenantSettingsResolver>>,
    /// Flight recorder used to emit gateway-side audit events that are
    /// NOT already emitted from inside the enforcer pipeline. Currently
    /// only `McpTokenRefreshFailed`. When `None` (e.g. in
    /// unit tests) the gateway silently skips the audit emission — the
    /// 503 response to the agent is the source of truth.
    pub flight_recorder: Option<Arc<FlightRecorder>>,
    /// `MitmContext` adapter that feeds MCP tool-call events
    /// into the `body_filter::{observe_mcp_tool_call,
    /// scan_mcp_request, scan_mcp_response}` helpers. `None` in
    /// environments that haven't opted into the DLP wiring yet (legacy
    /// deployments); `Some` causes
    /// every `tools/call` to flow through the body_filter helpers.
    pub mitm_adapter: Option<Arc<McpMitmAdapter>>,
    /// External secrets-manager service used by the
    /// credential-injection path. `None` when the deployment uses the
    /// historical static `api_key_enc` only — a server registered with
    /// `credential_source != 'static'` while `vault` is `None` will be
    /// surfaced as a 503 + `mcp_credential_fetch_failed` audit event so
    /// operators see an actionable failure rather than a silent fallthrough.
    pub vault: Option<Arc<agentum_vault::VaultService>>,
}

/// Start the MCP gateway HTTP server on `addr`.
///
/// Agents configure their MCP client to send requests here and include:
/// - `Authorization: Bearer <jwt>` — Agentum session token
/// - `X-Mcp-Upstream-Url: <url>` — the real MCP server endpoint to forward to
pub async fn run_mcp_gateway(addr: SocketAddr, state: McpGatewayState) -> Result<(), AgentumError> {
    let state = Arc::new(state);

    let app = Router::new()
        // Catch-all: agents may POST to /mcp or /mcp/<anything>
        .route("/mcp", post(handle_mcp_request))
        .route("/mcp/*path", post(handle_mcp_request))
        // Limit request bodies to 1 MiB; guards against oversized JSON-RPC payloads.
        .layer(DefaultBodyLimit::max(1_048_576))
        .with_state(state)
        .into_make_service_with_connect_info::<SocketAddr>();

    info!("Agentum MCP gateway listening on {addr}");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| AgentumError::Gateway(format!("MCP gateway bind {addr}: {e}")))?;

    axum::serve(listener, app)
        .await
        .map_err(|e| AgentumError::Gateway(format!("MCP gateway serve: {e}")))
}

/// Handle a single MCP JSON-RPC request: authn → authz → access check → (optional forward).
async fn handle_mcp_request(
    State(state): State<Arc<McpGatewayState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<McpRequest>,
) -> impl IntoResponse {
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let upstream_url = match headers
        .get("x-mcp-upstream-url")
        .and_then(|v| v.to_str().ok())
    {
        Some(u) => u.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(blocked_response(
                    request.id.clone(),
                    "missing X-Mcp-Upstream-Url header",
                )),
            )
                .into_response();
        }
    };

    // SSRF guard: validate the agent-supplied upstream URL before it is ever used.
    // This runs in both Enforce and Observe mode so that policy-denied requests
    // (where resolved_agent_id stays None and the registered-server check is skipped)
    // cannot reach internal addresses via the observe-mode forwarding path.
    if let Err(msg) = validate_upstream_url(&upstream_url) {
        return (
            StatusCode::BAD_REQUEST,
            Json(blocked_response(request.id.clone(), msg)),
        )
            .into_response();
    }

    // Resolve the registered server name BEFORE Cedar evaluation so policies
    // can gate on `context.mcp_server_name`. Returns None
    // if the URL is not registered; in that case no server-gated policy can
    // match and the downstream access check will surface ServerNotRegistered
    // with the canonical diagnostic.
    let mcp_server_name = state
        .server_store
        .server_name_by_url_cached(&upstream_url)
        .await;
    // MCP-REDESIGN Phase 2b item 1: also resolve the canonical server_id so the
    // enforcer can evaluate the canonical `mcp/{server_id}/{tool}` resource
    // (with bare-tool dual-accept). moka-cached, same cross-tenant-safe lookup.
    let mcp_server_id = state
        .server_store
        .server_id_by_url_cached(&upstream_url)
        .await;

    let ctx = McpRequestContext {
        authorization,
        request: request.clone(),
        upstream_url: upstream_url.clone(),
        mcp_server_name,
        mcp_server_id,
    };

    let decision = state.pipeline.enforce(&ctx).await;

    // Track the agent_id and tenant_id for server access checks below.
    let mut resolved_agent_id: Option<String> = None;
    let mut resolved_tenant_id: Option<String> = None;
    let mut resolved_session_id: Option<String> = None;

    match decision {
        McpDecision::Unauthenticated { reason } => {
            // C-4: authentication is required in every mode. Observe mode
            // (global or per-agent posture) relaxes policy denies only;
            // forwarding here would relay anonymous requests to any URL the
            // caller names in `X-Mcp-Upstream-Url`.
            tracing::debug!(peer = %peer, reason, "MCP request without a valid agent credential");
            return (
                StatusCode::UNAUTHORIZED,
                Json(blocked_response(
                    request.id.clone(),
                    "authentication required",
                )),
            )
                .into_response();
        }
        McpDecision::Deny { reason, posture } => {
            // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W7: per-agent posture
            // overrides the gateway's process-wide `enforce` flag.
            //   * Some(Enforce) → BLOCK regardless of the global flag.
            //   * Some(Observe) → FORWARD-with-log regardless of the global flag
            //     (the agent is learning — block nothing, surface the gap).
            //   * None (inherit / NULL) → follow the global `enforce` flag
            //     (EXACT legacy behavior — the vast majority of agents).
            // Parity with Wave 1's A.3 strip logic on the R22/PDP plane.
            let block = posture_overrides_block(posture, state.enforce);
            if block {
                // Return a generic message so policy internals aren't disclosed to the agent.
                tracing::debug!(reason, "MCP policy denied request");
                return (
                    StatusCode::FORBIDDEN,
                    Json(blocked_response(
                        request.id.clone(),
                        "request denied by policy",
                    )),
                )
                    .into_response();
            }
            // Observe / global-observe: log and continue to forward.
            warn!(
                peer = %peer,
                method = %request.method,
                reason,
                ?posture,
                "MCP policy deny (observe — forwarding)"
            );
        }
        McpDecision::Allow {
            agent_id,
            session_id,
            tenant_id,
        } => {
            // Enforce session termination for ALL request types.
            // get() returns Err (NotFound) for brand-new sessions — that means "not yet
            // tracked" which we treat as active. Only a recorded row with status=terminated
            // blocks further forwarding.
            if let Ok(s) = state.session_store.get(&session_id).await {
                if s.status == "terminated" {
                    tracing::debug!(
                        session_id = %session_id,
                        "blocking MCP request for terminated session"
                    );
                    return (
                        StatusCode::FORBIDDEN,
                        Json(blocked_response(
                            request.id.clone(),
                            "session has been terminated",
                        )),
                    )
                        .into_response();
                }
            }
            // Track execution count asynchronously for tools/call only.
            // Discovery methods (tools/list, resources/list) are not counted —
            // but they still get a session row (via `ensure_session`) so a
            // list-only session is terminable; without it the terminated-check
            // above is blind (a missing row reads as active).
            {
                let store = state.session_store.clone();
                let sid = session_id.clone();
                let aid = agent_id.clone();
                let url = upstream_url.clone();
                let tid = tenant_id.clone();
                let is_tool_call = request.method == METHOD_TOOLS_CALL;
                tokio::spawn(async move {
                    let res = if is_tool_call {
                        store.upsert_and_increment(&sid, &aid, &url, &tid).await
                    } else {
                        store.ensure_session(&sid, &aid, &url, &tid).await
                    };
                    if let Err(e) = res {
                        warn!(session_id = %sid, error = %e, "MCP session row write failed");
                    }
                });
            }
            resolved_agent_id = Some(agent_id);
            resolved_tenant_id = Some(tenant_id);
            resolved_session_id = Some(session_id);
        }
    }

    // --- Server access check (always runs — even in Observe mode) ---
    // We use the verified agent_id/tenant_id when available (Cedar Allow), or empty-string
    // fallbacks so that server-level hard controls (ServerDisabled) still fire in Observe mode.
    // The tenant_id scopes the server lookup — without it an agent from tenant-A could access
    // servers registered under tenant-B (IDOR). The empty fallback preserves Observe-mode
    // behavior: URL-only lookup still catches ServerDisabled hard stops.
    let mut allowed_server: Option<McpServer> = None;
    let mut allowed_tools_filter: Option<Vec<String>> = None;
    // Determines how observe-mode fallthrough branches below are
    // handled (forward, block with 401, or forward-with-warning-header).
    // Defaults to `forward_no_key` whenever the tenant is unknown or no
    // override is configured.
    let mut observe_response_header: Option<(HeaderName, HeaderValue)> = None;

    {
        let access_agent_id = resolved_agent_id.as_deref().unwrap_or("");
        let access_tenant_id = resolved_tenant_id.as_deref().unwrap_or("");

        // Extract tool name for tools/call requests
        let tool_name: Option<String> = if request.method == METHOD_TOOLS_CALL {
            request
                .params
                .as_ref()
                .and_then(extract_tool_name)
                .map(|s| s.to_string())
        } else {
            None
        };

        let access_result = state
            .server_store
            .check_access_cached(
                access_agent_id,
                &upstream_url,
                tool_name.as_deref(),
                access_tenant_id,
            )
            .await;
        let access_check = match access_result {
            Ok(check) => check,
            Err(e) => {
                warn!("server access check error: {e}");
                if state.enforce {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(blocked_response(
                            request.id.clone(),
                            "server access check failed",
                        )),
                    )
                        .into_response();
                }
                AccessCheck::ServerNotRegistered
            }
        };

        match access_check {
            AccessCheck::Allowed {
                server,
                allowed_tools,
            } => {
                allowed_tools_filter = Some(allowed_tools);
                allowed_server = Some(server);
            }
            AccessCheck::ServerNotRegistered => {
                if state.enforce {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(blocked_response(
                            request.id.clone(),
                            "MCP server not registered",
                        )),
                    )
                        .into_response();
                }
                match resolve_observe_behavior(&state, resolved_tenant_id.as_deref()).await {
                    ObserveUnauthBehavior::ForwardNoKey => {
                        warn!(
                            peer = %peer,
                            upstream = %upstream_url,
                            behavior = "forward_no_key",
                            "MCP server not registered (observe mode — forwarding without key injection)"
                        );
                    }
                    ObserveUnauthBehavior::Return401 => {
                        warn!(
                            peer = %peer,
                            upstream = %upstream_url,
                            behavior = "return_401",
                            "MCP server not registered (observe mode — blocking with 401 per tenant policy)"
                        );
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(blocked_response(
                                request.id.clone(),
                                "MCP server not registered",
                            )),
                        )
                            .into_response();
                    }
                    ObserveUnauthBehavior::Return200WithWarningHeader => {
                        warn!(
                            peer = %peer,
                            upstream = %upstream_url,
                            behavior = "return_200_with_warning_header",
                            "MCP server not registered (observe mode — forwarding with warning header)"
                        );
                        observe_response_header = Some(observe_unauth_header());
                    }
                }
                // allowed_server stays None → no key injection
            }
            // ServerDisabled always blocks regardless of Observe/Enforce mode.
            // It is an administrative hard-stop, not a policy decision.
            AccessCheck::ServerDisabled => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(blocked_response(
                        request.id.clone(),
                        "MCP server is disabled",
                    )),
                )
                    .into_response();
            }
            AccessCheck::AgentNotAuthorized => {
                if state.enforce {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(blocked_response(
                            request.id.clone(),
                            "Agent does not have access to this MCP server",
                        )),
                    )
                        .into_response();
                }
                match resolve_observe_behavior(&state, resolved_tenant_id.as_deref()).await {
                    ObserveUnauthBehavior::ForwardNoKey => {
                        warn!(
                            peer = %peer,
                            upstream = %upstream_url,
                            behavior = "forward_no_key",
                            "Agent not authorized for MCP server (observe mode — forwarding without key injection)"
                        );
                    }
                    ObserveUnauthBehavior::Return401 => {
                        warn!(
                            peer = %peer,
                            upstream = %upstream_url,
                            behavior = "return_401",
                            "Agent not authorized for MCP server (observe mode — blocking with 401 per tenant policy)"
                        );
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(blocked_response(
                                request.id.clone(),
                                "Agent does not have access to this MCP server",
                            )),
                        )
                            .into_response();
                    }
                    ObserveUnauthBehavior::Return200WithWarningHeader => {
                        warn!(
                            peer = %peer,
                            upstream = %upstream_url,
                            behavior = "return_200_with_warning_header",
                            "Agent not authorized for MCP server (observe mode — forwarding with warning header)"
                        );
                        observe_response_header = Some(observe_unauth_header());
                    }
                }
            }
            AccessCheck::ToolNotAllowed { tool } => {
                if state.enforce {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(blocked_response(
                            request.id.clone(),
                            &format!(
                                "Tool '{}' not allowed for this agent on this MCP server",
                                tool
                            ),
                        )),
                    )
                        .into_response();
                }
                match resolve_observe_behavior(&state, resolved_tenant_id.as_deref()).await {
                    ObserveUnauthBehavior::ForwardNoKey => {
                        warn!(
                            peer = %peer,
                            tool = %tool,
                            upstream = %upstream_url,
                            behavior = "forward_no_key",
                            "Tool not in allow-list (observe mode — forwarding)"
                        );
                    }
                    ObserveUnauthBehavior::Return401 => {
                        warn!(
                            peer = %peer,
                            tool = %tool,
                            upstream = %upstream_url,
                            behavior = "return_401",
                            "Tool not in allow-list (observe mode — blocking with 401 per tenant policy)"
                        );
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(blocked_response(
                                request.id.clone(),
                                &format!(
                                    "Tool '{}' not allowed for this agent on this MCP server",
                                    tool
                                ),
                            )),
                        )
                            .into_response();
                    }
                    ObserveUnauthBehavior::Return200WithWarningHeader => {
                        warn!(
                            peer = %peer,
                            tool = %tool,
                            upstream = %upstream_url,
                            behavior = "return_200_with_warning_header",
                            "Tool not in allow-list (observe mode — forwarding with warning header)"
                        );
                        observe_response_header = Some(observe_unauth_header());
                    }
                }
            }
        }
    }

    // --- Deduplication: short-circuit identical tools/call within 500ms ---
    // Compute the dedup key only for tools/call from authenticated agents.
    // Keys must include agent_id to prevent cross-agent cache pollution.
    let dedup_key = if request.method == METHOD_TOOLS_CALL {
        resolved_agent_id
            .as_deref()
            .map(|aid| compute_dedup_key(aid, &upstream_url, &request))
    } else {
        None
    };
    if let Some(key) = dedup_key {
        if let Some(cached_body) = state.dedup_cache.get(&key) {
            metrics::counter!("agentum_mcp_dedup_hits_total").increment(1);
            tracing::debug!(upstream = %upstream_url, "MCP dedup cache hit — returning cached response");
            if let Some((name, value)) = observe_response_header {
                let mut headers = HeaderMap::new();
                headers.insert(name, value);
                return (StatusCode::OK, headers, Json(cached_body)).into_response();
            }
            return (StatusCode::OK, Json(cached_body)).into_response();
        }
    }

    // --- Circuit breaker check: fail fast if upstream is known to be unhealthy ---
    if !state.circuit_breaker.is_closed(&upstream_url) {
        tracing::warn!(upstream = %upstream_url, "MCP circuit breaker open — failing fast");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(blocked_response(
                request.id.clone(),
                "upstream server temporarily unavailable",
            )),
        )
            .into_response();
    }

    // --- MCP DLP + observability ---
    //
    // Runs only when an MCP MITM adapter is installed. Every
    // `tools/call` (regardless of DLP outcome) emits a
    // `ToolCallObserved`; the request arguments are DLP-scanned. Both are
    // observational: whether the call goes ahead was decided by the
    // enforcer above (Cedar, with the call's arguments in the context —
    // R23: there is no Gate-3 argument blocklist).
    //
    // Re-serialise the parsed `McpRequest` into canonical bytes so
    // the helpers see the exact JSON-RPC payload. Hashes are
    // computed over the canonical form (not the on-wire bytes) so
    // dedup + audit match by semantic content rather than byte-
    // perfect encoding.
    let mcp_body_bytes: Vec<u8> = serde_json::to_vec(&request).unwrap_or_default();
    let mcp_tool_name_for_resp: Option<String> = if request.method == METHOD_TOOLS_CALL {
        request
            .params
            .as_ref()
            .and_then(extract_tool_name)
            .map(|s| s.to_string())
    } else {
        None
    };
    let mcp_tool_call_id_for_resp: String = request
        .id
        .as_ref()
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();

    if let Some(adapter) = state.mitm_adapter.as_ref() {
        let agent_id_str = resolved_agent_id.as_deref().unwrap_or("");
        let tenant_id_str = resolved_tenant_id.as_deref().unwrap_or("");
        let session_id_str = resolved_session_id.as_deref().unwrap_or("");
        let host_str = upstream_url.as_str();

        // Every tools/call: observe.
        agentum_mitm_core::body_filter::observe_mcp_tool_call(
            &mcp_body_bytes,
            adapter.as_ref(),
            agent_id_str,
            session_id_str,
            tenant_id_str,
            host_str,
        );
        // DLP: scan the request arguments for PII / credentials.
        agentum_mitm_core::body_filter::scan_mcp_request(
            &mcp_body_bytes,
            adapter.as_ref(),
            agent_id_str,
            session_id_str,
            tenant_id_str,
            host_str,
        );
    }

    // --- Build and forward the JSON-RPC request to the real MCP server ---
    let mut req_builder = state.http_client.post(&upstream_url).json(&request);

    // Propagate W3C trace context upstream. If the caller
    // (SDK or in-process framework) supplied a `traceparent`, forward it
    // so tool invocations stay on the same trace end-to-end. We do NOT
    // validate the header here; the upstream server is free to parse or
    // ignore it per its own observability posture.
    if let Some(tp) = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        req_builder = req_builder.header("traceparent", tp);
    }
    if let Some(ts) = headers
        .get("tracestate")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        req_builder = req_builder.header("tracestate", ts);
    }

    if let Some(ref server) = allowed_server {
        // If this server's credential is sourced from
        // an external secrets manager, resolve it before the OAuth /
        // static branches below. The `auth_type` still controls how the
        // resolved value is injected (bearer vs api_key vs custom header).
        // OAuth (`oauth2_cc`) and external sourcing are mutually exclusive
        // by design — operators register either one or the other.
        let external_credential_resolved = if server.credential_source != "static"
            && server.auth_type != OAUTH_AUTH_TYPE
        {
            match state.vault.as_ref() {
                Some(vault) => {
                    match state
                        .server_store
                        .resolve_external_credential(server, vault)
                        .await
                    {
                        Ok(secret) => Some(secret),
                        Err(err) => {
                            warn!(
                                server_id = %server.server_id,
                                server_name = %server.name,
                                credential_source = %server.credential_source,
                                error = %err,
                                "external credential fetch failed past grace — returning 503 to agent"
                            );
                            emit_credential_fetch_failed(
                                state.flight_recorder.as_ref(),
                                server,
                                resolved_agent_id.as_deref(),
                                &err,
                            );
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(blocked_response(
                                    request.id.clone(),
                                    "upstream credentials unavailable",
                                )),
                            )
                                .into_response();
                        }
                    }
                }
                None => {
                    // Server registered with an external credential source
                    // but the gateway wasn't wired with a vault service.
                    // Surface as 503 + audit so operators see the
                    // misconfiguration immediately.
                    let err = ExternalCredentialError::MissingConfig(
                        "vault service not configured on gateway".into(),
                    );
                    warn!(
                        server_id = %server.server_id,
                        credential_source = %server.credential_source,
                        "external credential source set but gateway has no vault — 503"
                    );
                    emit_credential_fetch_failed(
                        state.flight_recorder.as_ref(),
                        server,
                        resolved_agent_id.as_deref(),
                        &err,
                    );
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(blocked_response(
                            request.id.clone(),
                            "upstream credentials unavailable",
                        )),
                    )
                        .into_response();
                }
            }
        } else {
            None
        };

        match server.auth_type.as_str() {
            OAUTH_AUTH_TYPE => {
                // OAuth 2.0 client-credentials.
                // Refresh-or-reuse the cached access token; on refresh
                // failure past the 5-minute grace window, emit a
                // `mcp_token_refresh_failed` audit event and return 503
                // so the agent's retry loop knows the upstream is sick
                // (distinct from an upstream-server 5xx, which we map
                // to 502 below). The agent never sees a 401 from us —
                // the whole point of OAuth integration is that the
                // gateway owns the credential lifecycle.
                match state
                    .server_store
                    .resolve_oauth_bearer(server, &state.http_client)
                    .await
                {
                    Ok(token) => {
                        let header_name = if server.auth_header_name.is_empty() {
                            "Authorization"
                        } else {
                            server.auth_header_name.as_str()
                        };
                        req_builder = req_builder.header(header_name, format!("Bearer {}", token));
                    }
                    Err(err) => {
                        warn!(
                            server_id = %server.server_id,
                            server_name = %server.name,
                            error = %err,
                            "OAuth refresh past grace — returning 503 to agent"
                        );
                        emit_token_refresh_failed(
                            state.flight_recorder.as_ref(),
                            server,
                            resolved_agent_id.as_deref(),
                            &err,
                        );
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(blocked_response(
                                request.id.clone(),
                                "upstream credentials unavailable",
                            )),
                        )
                            .into_response();
                    }
                }
            }
            other if other != "none" => {
                // Two key sources for non-OAuth auth_types:
                //   1. external_credential_resolved (external secrets path)
                //   2. decrypted api_key_enc (legacy static path)
                // The static path falls back when the row's credential_source
                // is "static" — which is exactly when external_credential_resolved is None.
                let key_opt = if let Some(ref ext) = external_credential_resolved {
                    Some(ext.clone())
                } else if !server.api_key_enc.is_empty() {
                    state.server_store.decrypt_api_key_cached(server).ok()
                } else {
                    None
                };
                if let Some(key) = key_opt {
                    if other == "bearer" {
                        req_builder =
                            req_builder.header(&server.auth_header_name, format!("Bearer {}", key));
                    } else {
                        req_builder = req_builder.header(&server.auth_header_name, &key);
                    }
                }
            }
            _ => {}
        }
    }

    let forward_start = std::time::Instant::now();
    match req_builder.send().await {
        Ok(resp) => {
            let latency_ms = forward_start.elapsed().as_millis() as u64;
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
            match resp.json::<serde_json::Value>().await {
                Ok(mut body) => {
                    state
                        .circuit_breaker
                        .record_success(&upstream_url, latency_ms);
                    // Filter tools/list response to only allowed tools (vMCP pattern)
                    if request.method == METHOD_TOOLS_LIST {
                        if let Some(ref tools) = allowed_tools_filter {
                            if !tools.iter().any(|t| t == "*") {
                                filter_tools_list(&mut body, tools);
                            }
                        }
                    }
                    // DLP-scan MCP tool-result content on the way
                    // back (observational).
                    if let (Some(adapter), Some(tool_name)) =
                        (state.mitm_adapter.as_ref(), mcp_tool_name_for_resp.as_ref())
                    {
                        if let Ok(body_bytes) = serde_json::to_vec(&body) {
                            agentum_mitm_core::body_filter::scan_mcp_response(
                                &body_bytes,
                                &mcp_tool_call_id_for_resp,
                                tool_name,
                                adapter.as_ref(),
                                resolved_agent_id.as_deref().unwrap_or(""),
                                "",
                                resolved_tenant_id.as_deref().unwrap_or(""),
                                upstream_url.as_str(),
                            );
                        }
                    }
                    // Cache the response for deduplication on identical follow-up calls.
                    if let Some(key) = dedup_key {
                        state.dedup_cache.insert(key, body.clone());
                    }
                    // Attach `X-Agentum-Observe-Unauth: true` when the
                    // observe-mode fallthrough opted into the warning-header behavior.
                    if let Some((name, value)) = observe_response_header {
                        let mut headers = HeaderMap::new();
                        headers.insert(name, value);
                        return (status, headers, Json(body)).into_response();
                    }
                    (status, Json(body)).into_response()
                }
                Err(e) => {
                    state.circuit_breaker.record_error(&upstream_url);
                    warn!("upstream MCP response parse error: {e}");
                    (
                        StatusCode::BAD_GATEWAY,
                        Json(blocked_response(
                            request.id.clone(),
                            "upstream response parse failed",
                        )),
                    )
                        .into_response()
                }
            }
        }
        Err(e) => {
            state.circuit_breaker.record_error(&upstream_url);
            // Log full error internally but return a generic message to avoid leaking
            // infrastructure details (DNS names, ports, TLS errors) to the caller.
            warn!(upstream = %upstream_url, error = %e, "upstream MCP forward error");
            (
                StatusCode::BAD_GATEWAY,
                Json(blocked_response(
                    request.id.clone(),
                    "upstream server unreachable",
                )),
            )
                .into_response()
        }
    }
}

/// Emit a `mcp_credential_fetch_failed` audit event when an external
/// secrets manager fetch for an MCP server exhausts its grace window.
/// Fire-and-forget: the outer 503 response is the
/// source of truth for the agent.
fn emit_credential_fetch_failed(
    recorder: Option<&Arc<FlightRecorder>>,
    server: &McpServer,
    agent_id: Option<&str>,
    err: &ExternalCredentialError,
) {
    let Some(recorder) = recorder else {
        return;
    };
    let detail = serde_json::json!({
        "server_id": server.server_id,
        "server_name": server.name,
        "credential_source": server.credential_source,
        "credential_ref": server.credential_ref.clone().unwrap_or_default(),
        "last_error": err.to_string(),
    });
    let ev = AuditEvent {
        event_type: AuditEventType::McpCredentialFetchFailed,
        tenant_id: server.tenant_id.clone(),
        agent_id: agent_id.unwrap_or("").to_string(),
        actor: "system:mcp-gateway".to_string(),
        tool: server.credential_source.clone(),
        resource: server.url.clone(),
        outcome: "error".to_string(),
        detail,
        resource_id: Some(server.server_id.clone()),
        ..AuditEvent::default()
    }
    .with_default_sensitivity();
    let recorder = recorder.clone();
    tokio::spawn(async move {
        recorder.emit(ev).await;
    });
}

/// Emit a `mcp_token_refresh_failed` audit event when the OAuth refresh
/// for an MCP server exhausts its grace window. Fire-and-forget: the
/// outer 503 response is the source of truth for the agent; audit failure
/// to persist should not block the request path.
fn emit_token_refresh_failed(
    recorder: Option<&Arc<FlightRecorder>>,
    server: &McpServer,
    agent_id: Option<&str>,
    err: &OAuthRefreshError,
) {
    let Some(recorder) = recorder else {
        return;
    };
    let detail = serde_json::json!({
        "server_id": server.server_id,
        "server_name": server.name,
        "token_url": server.oauth_token_url.as_deref().unwrap_or(""),
        "last_error": err.to_string(),
    });
    let ev = AuditEvent {
        event_type: AuditEventType::McpTokenRefreshFailed,
        tenant_id: server.tenant_id.clone(),
        agent_id: agent_id.unwrap_or("").to_string(),
        actor: "system:mcp-gateway".to_string(),
        tool: "oauth2_cc".to_string(),
        resource: server.url.clone(),
        outcome: "error".to_string(),
        detail,
        resource_id: Some(server.server_id.clone()),
        ..AuditEvent::default()
    }
    .with_default_sensitivity();
    // Non-blocking emit — FlightRecorder owns the background pipeline.
    let recorder = recorder.clone();
    tokio::spawn(async move {
        recorder.emit(ev).await;
    });
}

/// Resolve the per-tenant observe-mode override, falling back to
/// [`ObserveUnauthBehavior::DEFAULT`] when the tenant is unknown or no
/// [`TenantSettingsResolver`] is wired (e.g. unit tests).
async fn resolve_observe_behavior(
    state: &McpGatewayState,
    tenant_id: Option<&str>,
) -> ObserveUnauthBehavior {
    let Some(tenant) = tenant_id else {
        return ObserveUnauthBehavior::DEFAULT;
    };
    let Some(resolver) = state.tenant_settings.as_ref() else {
        return ObserveUnauthBehavior::DEFAULT;
    };
    resolver.observe_unauth_behavior(tenant).await
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W7 — does the deciding agent's
/// `governance_posture` cause this denied request to be BLOCKED, overriding the
/// gateway's process-wide `enforce` flag?
///
///   * `Some(Enforce)` → `true` (block) regardless of `global_enforce`.
///   * `Some(Observe)` → `false` (forward-with-log) regardless of
///     `global_enforce` — the agent is learning safely on the gateway plane.
///   * `None` (inherit / NULL) → follow `global_enforce` — EXACT legacy
///     behavior for the vast majority of agents that never adopted the
///     lifecycle.
///
/// Pure so the W7 truth table is unit-testable without an HTTP round-trip.
fn posture_overrides_block(
    posture: Option<agentum_authz::GovernancePosture>,
    global_enforce: bool,
) -> bool {
    use agentum_authz::GovernancePosture;
    match posture {
        Some(GovernancePosture::Enforce) => true,
        Some(GovernancePosture::Observe) => false,
        None => global_enforce,
    }
}

/// Build the `X-Agentum-Observe-Unauth: true` header.  Values are constant
/// so construction is infallible at runtime.
fn observe_unauth_header() -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("x-agentum-observe-unauth"),
        HeaderValue::from_static("true"),
    )
}

/// Compute a stable u64 deduplication key for a `tools/call` request.
///
/// Incorporates `agent_id`, `upstream_url`, `method`, and serialised `params` so
/// that the same logical tool call from the same agent to the same server yields
/// the same key regardless of JSON field order (params are serialised by serde).
fn compute_dedup_key(agent_id: &str, upstream_url: &str, request: &McpRequest) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = ahash::AHasher::default();
    agent_id.hash(&mut hasher);
    upstream_url.hash(&mut hasher);
    request.method.hash(&mut hasher);
    if let Some(params) = &request.params {
        params.to_string().hash(&mut hasher);
    }
    hasher.finish()
}

/// Validate that the upstream URL from X-Mcp-Upstream-Url targets an allowed (non-internal)
/// address. Must be called before any HTTP forwarding — including in Observe mode — so that
/// policy-denied requests cannot route to cloud metadata, loopback, or RFC-1918 addresses.
///
/// The URL is parsed with the WHATWG parser reqwest uses to send the request, so the host
/// checked here is the host the request goes to. A string split disagrees with it on `\`,
/// `?` and `#` in the authority (`http://127.0.0.1\@public.example/`) and misses numeric
/// IPv4 spellings (`http://2130706433/`, `http://0x7f.1/`), which the parser turns into
/// the IPv4 address they name.
///
/// Limits: a domain name is checked as a name, not resolved, so one that resolves to an
/// internal address (or rebinds to one) still passes; registered internal MCP servers are
/// commonly reached by such names, so resolving and refusing here would break them.
fn validate_upstream_url(raw: &str) -> Result<(), &'static str> {
    let url = reqwest::Url::parse(raw).map_err(|_| "upstream URL is not a valid absolute URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("upstream URL must start with http:// or https://");
    }
    let host = url.host_str().ok_or("upstream URL has no host")?;
    if upstream_host_is_internal(host) {
        return Err("upstream URL must not target internal or metadata addresses");
    }
    Ok(())
}

/// `true` when a parsed URL host (`Url::host_str`: IPv6 literals bracketed, IPv4 in
/// dotted-decimal, domains lower-cased) names loopback, private, link-local / metadata,
/// CGNAT, unspecified, broadcast or multicast space, or `localhost`.
fn upstream_host_is_internal(host: &str) -> bool {
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        // Unparseable IPv6 cannot be connected to; refuse rather than guess.
        return match v6.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => ipv6_is_internal(ip),
            Err(_) => true,
        };
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return ipv4_is_internal(v4);
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost")
}

fn ipv4_is_internal(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 0 // 0.0.0.0/8 "this network" (0.0.0.0 reaches the local host)
        || ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254/16: cloud metadata (AWS, GCP, Azure)
        || (a == 100 && (b & 0xc0) == 64) // 100.64/10 CGNAT: Alibaba metadata 100.100.100.200
        || ip.is_broadcast()
        || ip.is_multicast()
}

fn ipv6_is_internal(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    // `::ffff:a.b.c.d` (v4-mapped) and `64:ff9b::a.b.c.d` (NAT64) reach the embedded IPv4.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_is_internal(v4);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let v4 = std::net::Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
        return ipv4_is_internal(v4);
    }
    s[..6] == [0; 6] // ::/96: unspecified, loopback ::1, deprecated v4-compatible
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local (AWS IMDS: fd00:ec2::254)
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

/// Filter a `tools/list` JSON-RPC response to only include tools in `allowed`.
fn filter_tools_list(body: &mut serde_json::Value, allowed: &[String]) {
    if let Some(tools) = body.pointer_mut("/result/tools") {
        if let Some(arr) = tools.as_array() {
            let filtered: Vec<_> = arr
                .iter()
                .filter(|t| {
                    t.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| allowed.iter().any(|a| a == n))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            *tools = serde_json::Value::Array(filtered);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_authz::GovernancePosture;

    // ─── W7 (GOVERNED-CAPABILITY-LIFECYCLE Phase 4) ──────────────────────────
    // The per-agent posture override of the gateway's global `enforce` flag.

    #[test]
    fn w7_enforce_posture_blocks_regardless_of_global_flag() {
        // Enforce → block under BOTH global postures.
        assert!(posture_overrides_block(
            Some(GovernancePosture::Enforce),
            true
        ));
        assert!(posture_overrides_block(
            Some(GovernancePosture::Enforce),
            false
        ));
    }

    #[test]
    fn w7_observe_posture_forwards_even_under_global_enforce() {
        // Observe → forward (do NOT block) even when the gateway is globally
        // in enforce mode — the agent learns safely.
        assert!(!posture_overrides_block(
            Some(GovernancePosture::Observe),
            true
        ));
        assert!(!posture_overrides_block(
            Some(GovernancePosture::Observe),
            false
        ));
    }

    #[test]
    fn w7_inherit_follows_global_flag_exact_legacy() {
        // None (inherit / NULL) → byte-for-byte the legacy behavior: block iff
        // the gateway's global `enforce` flag is set.
        assert!(posture_overrides_block(None, true));
        assert!(!posture_overrides_block(None, false));
    }

    #[test]
    fn ssrf_blocks_loopback() {
        assert!(validate_upstream_url("http://127.0.0.1/rpc").is_err());
        assert!(validate_upstream_url("http://localhost/rpc").is_err());
        assert!(validate_upstream_url("http://127.0.0.1:9000/rpc").is_err());
    }

    #[test]
    fn ssrf_blocks_metadata() {
        assert!(validate_upstream_url("http://169.254.169.254/latest/meta-data/").is_err());
    }

    #[test]
    fn ssrf_blocks_rfc1918() {
        assert!(validate_upstream_url("http://10.0.0.1/rpc").is_err());
        assert!(validate_upstream_url("http://192.168.1.1/rpc").is_err());
        assert!(validate_upstream_url("http://172.16.0.1/rpc").is_err());
        assert!(validate_upstream_url("http://172.31.255.255/rpc").is_err());
    }

    #[test]
    fn ssrf_blocks_ipv6_loopback() {
        assert!(validate_upstream_url("http://[::1]/rpc").is_err());
        assert!(validate_upstream_url("http://[::1]:8080/rpc").is_err());
        assert!(validate_upstream_url("https://[::ffff:127.0.0.1]/rpc").is_err());
    }

    #[test]
    fn ssrf_allows_public_urls() {
        assert!(validate_upstream_url("https://mcp.example.com/rpc").is_ok());
        assert!(validate_upstream_url("http://mcp.example.com:8080/rpc").is_ok());
        assert!(validate_upstream_url("https://203.0.113.1/rpc").is_ok());
    }

    #[test]
    fn ssrf_rejects_non_http_schemes() {
        assert!(validate_upstream_url("file:///etc/passwd").is_err());
        assert!(validate_upstream_url("gopher://example.com/").is_err());
        assert!(validate_upstream_url("ftp://example.com/").is_err());
    }

    /// The host checked is the host the request is sent to. Each of these
    /// connects to a loopback, private, or metadata address once parsed
    /// (reqwest uses the WHATWG parser), but slipped past the old
    /// prefix-on-a-string-split check.
    #[test]
    fn ssrf_blocks_hosts_the_parser_resolves_to_internal_addresses() {
        for url in [
            // `\`, `?` and `#` end the authority; the text after `@` is not the host.
            "http://127.0.0.1\\@mcp.example.com/rpc",
            "http://127.0.0.1?@mcp.example.com/rpc",
            "http://127.0.0.1#@mcp.example.com/rpc",
            "http://169.254.169.254\\@mcp.example.com/latest/meta-data/",
            // Numeric IPv4 spellings.
            "http://2130706433/rpc",
            "http://0x7f.1/rpc",
            "http://0177.0.0.1/rpc",
            "http://0x7f000001/rpc",
            "http://0/rpc",
            "http://0.0.0.0/rpc",
            "http://0xa9fea9fe/latest/meta-data/",
            // Upper case and trailing dots.
            "HTTP://LOCALHOST/rpc",
            "http://localhost./rpc",
            "http://api.localhost/rpc",
            // IPv6 spellings of loopback / v4-mapped, unique-local (AWS IMDS
            // over IPv6 is fd00:ec2::254) and link-local.
            "http://[0:0:0:0:0:0:0:1]/rpc",
            "http://[::]/rpc",
            "http://[::ffff:7f00:1]/rpc",
            "http://[::ffff:169.254.169.254]/rpc",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/rpc",
            // CGNAT range (Alibaba Cloud metadata is 100.100.100.200).
            "http://100.100.100.200/latest/meta-data/",
        ] {
            assert!(validate_upstream_url(url).is_err(), "{url} must be refused");
        }
    }

    /// Userinfo ahead of a public host does not make it internal, and a
    /// public name that only starts like an internal prefix is a name.
    #[test]
    fn ssrf_allows_public_hosts_with_tricky_spellings() {
        for url in [
            "https://127.0.0.1@mcp.example.com/rpc",
            "https://user:pass@mcp.example.com/rpc",
            "https://10.example.com/rpc",
            "https://MCP.Example.com/rpc",
            "https://[2001:4860:4860::8888]/rpc",
            "https://mcp.example.com/rpc?next=http://127.0.0.1/",
        ] {
            assert!(validate_upstream_url(url).is_ok(), "{url} must be allowed");
        }
        assert!(validate_upstream_url("not a url").is_err());
        assert!(validate_upstream_url("http://").is_err());
    }

    // ─── Observe mode still requires the agent's credential ──────────────────

    /// A pool with the one table the JWT verifier loads at construction
    /// (`revocation_blocklist`) plus the audit table the auth-failure event is
    /// written to. Requires Postgres (`TEST_DATABASE_URL`), like the
    /// enforcer's pipeline tests.
    async fn relay_test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)".to_string(),
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)".to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.unwrap();
        }
        pool
    }

    /// An observe-mode (`enforce: false`) gateway whose HTTP client resolves
    /// `relay.test` to `upstream`. `relay.test` is a public-looking name, so
    /// it passes the URL check, exactly as an attacker's own host would.
    async fn observe_gateway(upstream: SocketAddr) -> Arc<McpGatewayState> {
        use agentum_audit::DbAuditStore;
        use agentum_authn::{JwtVerifier, RevocationBlocklist};
        use agentum_authz::{DataClassifier, MemoryPolicyStore, PolicyEngine};
        use agentum_identity::{AgentRegistry, CredentialEncryptor};

        let pool = relay_test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor.clone()));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));
        let policy = Arc::new(
            PolicyEngine::new(Arc::new(MemoryPolicyStore::new()))
                .await
                .unwrap(),
        );
        let recorder = Arc::new(FlightRecorder::new(Arc::new(DbAuditStore::new(
            pool.clone(),
        ))));
        let pipeline = Arc::new(McpEnforcerPipeline::new(
            verifier,
            policy,
            Arc::new(DataClassifier::new()),
            recorder,
            registry,
        ));
        let http_client = Client::builder()
            .no_proxy()
            .resolve("relay.test", upstream)
            .build()
            .unwrap();
        Arc::new(McpGatewayState {
            pipeline,
            session_store: Arc::new(McpSessionStore::new(pool.clone())),
            server_store: Arc::new(McpServerStore::new(pool, encryptor)),
            http_client: Arc::new(http_client),
            circuit_breaker: Arc::new(CircuitBreaker::new()),
            enforce: false,
            dedup_cache: Arc::new(moka::sync::Cache::builder().max_capacity(16).build()),
            tenant_settings: None,
            flight_recorder: None,
            mitm_adapter: None,
            vault: None,
        })
    }

    /// Observe mode skips policy denies; it must not skip authentication.
    /// Without a valid agent token the gateway answers 401 and the upstream
    /// named in `X-Mcp-Upstream-Url` sees nothing — otherwise anyone who can
    /// reach the gateway relays requests to any public URL through it.
    #[tokio::test]
    async fn observe_mode_refuses_requests_without_a_valid_agent_token() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "jsonrpc": "2.0", "id": "1", "result": { "tools": [] } }),
            ))
            .mount(&upstream)
            .await;
        let state = observe_gateway(*upstream.address()).await;
        let upstream_url = format!("http://relay.test:{}/mcp", upstream.address().port());
        let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();

        for authorization in [None, Some("Bearer not-a-jwt"), Some("Basic Zm9vOmJhcg==")] {
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-mcp-upstream-url",
                HeaderValue::from_str(&upstream_url).unwrap(),
            );
            if let Some(value) = authorization {
                headers.insert("authorization", HeaderValue::from_static(value));
            }
            let request = McpRequest {
                jsonrpc: "2.0".into(),
                method: METHOD_TOOLS_LIST.into(),
                params: None,
                id: Some(serde_json::json!("1")),
            };
            let response = handle_mcp_request(
                State(Arc::clone(&state)),
                ConnectInfo(peer),
                headers,
                Json(request),
            )
            .await
            .into_response();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "authorization {authorization:?}"
            );
        }
        let forwarded = upstream.received_requests().await.unwrap_or_default();
        assert!(
            forwarded.is_empty(),
            "unauthenticated requests reached the upstream: {}",
            forwarded.len()
        );
    }
}
