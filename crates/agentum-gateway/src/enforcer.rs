use std::sync::Arc;
use std::time::Instant;

use base64::Engine;

use agentum_audit::FlightRecorder;
use agentum_authn::JwtVerifier;
use agentum_authz::{hash_authz_context, mix_context_fingerprint, DataClassifier, PolicyEngine};
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::SYSTEM_TENANT_ID_STR;
use agentum_identity::{AgentRegistry, CredentialEncryptor};
use tracing::Instrument;

/// Return the Cedar action string for an HTTP method without allocating for
/// the 5 common methods.  Falls back to an owned string for exotic methods.
///
/// `buf` is an out-parameter that owns the fallback allocation; the returned
/// `&str` borrows either a `'static` literal or `buf`.
#[inline]
fn http_action_str<'a>(method: &str, buf: &'a mut String) -> &'a str {
    match method {
        "GET" | "get" => "http.get",
        "POST" | "post" => "http.post",
        "PUT" | "put" => "http.put",
        "DELETE" | "delete" => "http.delete",
        "PATCH" | "patch" => "http.patch",
        other => {
            *buf = format!("http.{}", other.to_lowercase());
            buf.as_str()
        }
    }
}

/// R23 §7: the Cedar context of an `http.<method>` request on the cloud
/// gateway — context v3 for the gateway plane, family `http`.
///
/// The keys the gateway sent before R23 keep their values: `path`,
/// `session_id`, `trust_level`, `session_active` (always `true`: the request
/// passed authentication) and, only when the session is bound to a user,
/// `user` (`{id, email, trust, attributes}`; policies test `context has
/// user`). `http` carries the method (upper-case), the host and the path;
/// the scheme and the port are not known here (`""`, `0`).
///
/// The enforcer keys its decision cache by [`http_context_key`] over the
/// same inputs, and builds this context only on a cache miss.
pub fn http_cedar_context(
    method: &str,
    host: &str,
    path: &str,
    session_id: &str,
    trust_level: &str,
    user: Option<&serde_json::Value>,
) -> agentum_policy_model::context::BuiltContext {
    use agentum_policy_model::context::{self, CallMeta, HttpMeta, Plane};
    let meta = CallMeta {
        session_id,
        trust_level,
        session_active: true,
        user,
        http: Some(HttpMeta {
            method,
            host,
            path,
            ..HttpMeta::default()
        }),
        ..CallMeta::default()
    };
    context::http(Plane::Gateway, &meta)
}

/// The decision-cache key of an HTTP request's context: a hash of every
/// input [`http_cedar_context`] reads. The context is a pure function of
/// them (and of the context version, fixed per build), so two requests
/// with the same key have the same context, and two different contexts
/// never share a key. It lets the enforcer probe the cache without
/// building the context (R23 WP-F, the HTTP hot path).
pub fn http_context_key(
    method: &str,
    host: &str,
    path: &str,
    session_id: &str,
    trust_level: &str,
    user: Option<&serde_json::Value>,
) -> u64 {
    // `serde_json` maps are key-sorted (no `preserve_order`), so the user
    // record renders the same way every time; `None` renders as "".
    let user_text = user.map(serde_json::Value::to_string).unwrap_or_default();
    hash_authz_context(&[
        ("ctx", "v3:http"),
        ("method", method),
        ("host", host),
        ("path", path),
        ("session_id", session_id),
        ("trust_level", trust_level),
        ("user", &user_text),
    ])
}

/// Stable hex digest of a proxied request's "arguments" — method + path. Used
/// as the `args_hash` on the HITL-5 escalation create so central collapses
/// identical retried requests onto a single pending approval (idempotency key
/// `(tenant, agent, tool, args_hash, window)`).
fn hash_request_args(method: &str, path: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b" ");
    hasher.update(path.as_bytes());
    hex::encode(hasher.finalize())
}

/// The result of the enforcer pipeline for a proxied request.
#[derive(Debug)]
pub enum EnforcerDecision {
    Allow {
        agent_id: String,
        session_id: String,
        /// Data classes the agent is cleared for — passed to the response scanner
        /// so authorized agents receive PII unredacted.
        data_classes_cleared: Vec<String>,
        /// Tools the agent is allowed to call — used by the LLM response filter
        /// to block tool calls not in this list.
        declared_tools: Vec<String>,
        /// Tenant that owns this agent.
        tenant_id: String,
        /// Agent trust level (low, medium, high).
        trust_level: String,
        /// The session's user record (`{id, email, trust, attributes}`), as
        /// `context.user` of the request; `None` when the session is not
        /// bound to a user. The response filters send it with tool calls.
        user: Option<serde_json::Value>,
    },
    Deny {
        reason: String,
        status_code: u16,
        /// Extra response headers attached to the 403 the proxy renders.
        /// Empty for every deny except the HITL-5 advisory-escalation path,
        /// which attaches `X-Agentum-Hitl-Request-Id: <id>` on a successful
        /// central create, or `X-Agentum-Deny-Reason: require_hitl_create_failed`
        /// when the create POST fails. `(name, value)` pairs, rendered verbatim.
        headers: Vec<(String, String)>,
    },
}

impl EnforcerDecision {
    /// Construct a plain `Deny` with no extra response headers — the common
    /// case for every deny that is not a HITL escalation.
    #[must_use]
    pub fn deny(reason: impl Into<String>, status_code: u16) -> Self {
        EnforcerDecision::Deny {
            reason: reason.into(),
            status_code,
            headers: Vec::new(),
        }
    }
}

/// Context for a proxied HTTP request evaluated by the enforcer.
pub struct RequestContext {
    pub authorization: Option<String>,       // Bearer JWT
    pub proxy_authorization: Option<String>, // Proxy-Authorization: Basic <base64(token:x)>
    pub user_agent: Option<String>,
    pub body: String,
    pub target_host: String,
    pub method: String,
    pub path: String,
    pub source_ip: Option<String>,
}

/// Who the enforcer treats as the principal of a request.
///
/// * `RequireAuth` — the classic cloud-gateway model. Every request MUST
///   carry either `Proxy-Authorization: Basic <base64(proxy_token:x)>` or
///   `Authorization: Bearer <agent JWT>`. Missing / invalid → 401.
///
/// * `LocalDevice` — the Shield-on-endpoint model. When a
///   request arrives WITHOUT credentials, the enforcer synthesizes a device
///   identity from this config and continues through Cedar + Gate 3 +
///   data-classifier + audit just as if the device itself were the agent.
///   Enables intercepting any AI agent (Claude Code, Codex, Cursor, Cline,
///   Aider, …) without requiring it to enrol with the gateway. Requests
///   that DO carry valid credentials still get their claimed identity —
///   SDK-enrolled agents keep working unchanged. Invalid credentials are
///   always denied, independent of mode.
#[derive(Debug, Clone, Default)]
pub enum EnforcerIdentityMode {
    #[default]
    RequireAuth,
    LocalDevice {
        /// Stable device identifier, usually `/etc/machine-id`. Appears
        /// as the Cedar principal and audit actor for anonymous
        /// traffic: `device:<device_id>`.
        device_id: String,
        /// Tenant this device belongs to. Comes from Shield's
        /// enrollment step and is baked into the daemon's config at
        /// install time.
        tenant_id: String,
        /// Trust level assigned to the device principal — same meaning
        /// as agent trust level (`low`, `medium`, `high`). `medium` is
        /// a sensible default for operator-installed Shield; escalate
        /// with declared cross-device policy.
        trust_level: String,
    },
}

/// Stateless enforcer pipeline: authn → authz → data classification → allow/deny.
pub struct EnforcerPipeline {
    verifier: Arc<JwtVerifier>,
    policy: Arc<PolicyEngine>,
    classifier: Arc<DataClassifier>,
    recorder: Arc<FlightRecorder>,
    encryptor: Arc<CredentialEncryptor>,
    registry: Arc<AgentRegistry>,
    /// Identity resolution mode. `RequireAuth` is the default;
    /// `LocalDevice` adds the Shield-on-endpoint
    /// anonymous-intercept path.
    identity_mode: EnforcerIdentityMode,
    /// HITL-5 advisory-escalation client. `None` disables escalation (no
    /// central URL configured); the gateway then enforces `require_hitl` denies
    /// without creating a central approval request. Wrapped in `Arc` so the
    /// pre-built enforcer can be cloned cheaply across request dispatches.
    hitl_client: Option<Arc<crate::hitl_escalation::GatewayHitlClient>>,
}

impl EnforcerPipeline {
    pub fn new(
        verifier: Arc<JwtVerifier>,
        policy: Arc<PolicyEngine>,
        classifier: Arc<DataClassifier>,
        recorder: Arc<FlightRecorder>,
        encryptor: Arc<CredentialEncryptor>,
        registry: Arc<AgentRegistry>,
    ) -> Self {
        Self::new_with_identity(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor,
            registry,
            EnforcerIdentityMode::RequireAuth,
        )
    }

    /// Same as [`Self::new`] but lets the caller pick the identity mode.
    /// Shield's `run_shield` calls this with `LocalDevice { … }`.
    pub fn new_with_identity(
        verifier: Arc<JwtVerifier>,
        policy: Arc<PolicyEngine>,
        classifier: Arc<DataClassifier>,
        recorder: Arc<FlightRecorder>,
        encryptor: Arc<CredentialEncryptor>,
        registry: Arc<AgentRegistry>,
        identity_mode: EnforcerIdentityMode,
    ) -> Self {
        Self::new_with_identity_and_hitl(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor,
            registry,
            identity_mode,
            None,
        )
    }

    /// Full constructor — like [`Self::new_with_identity`] but also wires the
    /// HITL-5 advisory-escalation client. The cloud gateway passes `Some(...)`
    /// when a central URL is configured; endpoint/Shield deployments pass
    /// `None` (they reach central differently and the gateway here stays
    /// advisory-only by design).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_identity_and_hitl(
        verifier: Arc<JwtVerifier>,
        policy: Arc<PolicyEngine>,
        classifier: Arc<DataClassifier>,
        recorder: Arc<FlightRecorder>,
        encryptor: Arc<CredentialEncryptor>,
        registry: Arc<AgentRegistry>,
        identity_mode: EnforcerIdentityMode,
        hitl_client: Option<Arc<crate::hitl_escalation::GatewayHitlClient>>,
    ) -> Self {
        Self {
            verifier,
            policy,
            classifier,
            recorder,
            encryptor,
            registry,
            identity_mode,
            hitl_client,
        }
    }

    /// Borrow the underlying agent registry. Used by the H2/H1.1
    /// tunnel paths to refresh `declared_tools` from the registry on each
    /// request rather than relying on the value cached in `TunnelMemo` at
    /// CONNECT time. The registry's moka cache makes the lookup ~200ns and
    /// `update_metadata()` invalidates the cache, so live edits via
    /// `PUT /api/v1/agents/:id` propagate immediately to in-flight tunnels.
    pub fn registry(&self) -> &Arc<AgentRegistry> {
        &self.registry
    }

    /// Borrow the underlying Cedar policy engine. Used by the streaming
    /// SSE filter (`llm_filter_sse_stream_impl` in proxy.rs) to build a
    /// sync wrapper around `PolicyEngine::evaluate` for the in-tracker
    /// Gate-2 check that closes the streaming-bypass gap.
    pub fn policy(&self) -> &Arc<PolicyEngine> {
        &self.policy
    }

    /// Full enforcement pipeline for an inbound proxied request.
    ///
    /// # Pipeline stages and Prometheus histograms
    ///
    /// 1. **Pre-auth prep** (sync, before any await): Cedar action from HTTP method.
    /// 2. **AuthN** (`agentum_gateway_authn_duration_ms`): XOR8 blocklist + moka + EdDSA.
    /// 3. **AuthZ** (`agentum_gateway_authz_duration_ms`): Cedar two-phase cache-then-eval.
    /// 4. **Classify** (`agentum_gateway_classify_duration_ms`): Aho-Corasick PII scan.
    /// 5. **Total** (`agentum_gateway_enforce_duration_ms`): end-to-end enforce latency.
    ///
    /// # Tracing
    ///
    /// Each stage emits a child span: `gateway_authn`, `gateway_authz`, `gateway_classify`.
    /// Spans use `future.instrument(span)` (not `span.entered()`) so they are `Send`-safe
    /// across Tokio's multi-thread scheduler.
    pub async fn enforce(&self, req: &RequestContext) -> EnforcerDecision {
        let enforce_start = Instant::now();

        // ── Pre-auth: derive Cedar action from HTTP method (request-derived, no claims) ──
        // Computed before verify() so this sync work does not extend the post-await
        // critical path.  Static-string lookup for the 5 common methods (~2 ns).
        let mut action_str = String::new();
        let action = http_action_str(&req.method, &mut action_str);

        // ── Step 1: AuthN — proxy_token first, JWT Bearer fallback ──────────────
        //
        // Proxy-Authorization (carrying an encrypted proxy_token) takes priority
        // over Authorization: Bearer.  In CONNECT tunnels the proxy_token is
        // threaded from the outer CONNECT request, while the Bearer header on
        // inner requests belongs to the agent's own API authentication (e.g.
        // ChatGPT OAuth, OpenAI API key) and is NOT an Agentum JWT.  Trying
        // the Bearer first would mis-classify it and fail.
        //
        // When no proxy_token is present, the Bearer path still fires (SDK-Lite
        // users who send Agentum JWTs directly).
        // Each variant carries `declared_tools` so the LLM-response filter
        // (gateway proxy → llm_filter::evaluator) has a non-empty allow-list
        // for any caller whose agent identity we can resolve. Empty list =
        // fail-open (filter skips its declared_tools gate); we only fall back
        // to empty when there is no registered agent to look up.
        enum AuthResult {
            Jwt {
                claims: Arc<agentum_identity::AgentClaims>,
                declared_tools: Vec<String>,
            },
            ProxyToken {
                agent_id: String,
                tenant_id: String,
                session_id: String,
                trust_level: String,
                data_classes_cleared: Vec<String>,
                declared_tools: Vec<String>,
            },
        }

        let auth_result: AuthResult;
        // GR-05: when a LocalDevice principal resolves to a registered
        // `agents` row, we fetch it ONCE here and reuse it for both
        // declared_tools and the Cedar context resolution below — no second
        // registry round-trip.
        let mut device_agent: Option<agentum_core::models::agent::Agent> = None;

        if let Some(proxy_token) = extract_proxy_token(&req.proxy_authorization) {
            // Proxy token path (primary for launcher/shield enrolled agents)
            // — decrypt AES-256-GCM token and validate.
            let authn_start = Instant::now();
            match self.encryptor.proxy_token_decrypt(&proxy_token) {
                Ok(claims) if !claims.is_expired() => {
                    // Look up full agent record from registry to get trust_level + data_classes.
                    match self.registry.lookup(&claims.agent_id).await {
                        Ok(agent) => {
                            if agent.status != agentum_core::models::agent::AgentStatus::Active {
                                metrics::histogram!(
                                    "agentum_gateway_authn_duration_ms",
                                    "outcome" => "deny"
                                )
                                .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                                self.recorder.emit_blocking(AuditEvent {
                                    event_type: AuditEventType::AuthFailed,
                                    agent_id: claims.agent_id.to_string(),
                                    session_id: claims.session_id.to_string(),
                                    tenant_id: claims.tenant_id.clone(),
                                    resource: req.target_host.clone(),
                                    outcome: "deny".to_string(),
                                    detail: serde_json::json!({"error": format!("agent not active: {}", agent.status)}),
                                    source_ip: req.source_ip.clone(),
                                    ..AuditEvent::default()
                                });
                                return EnforcerDecision::deny(
                                    format!("agent is not active: {}", agent.status),
                                    403,
                                );
                            }
                            metrics::histogram!(
                                "agentum_gateway_authn_duration_ms",
                                "outcome" => "allow"
                            )
                            .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                            auth_result = AuthResult::ProxyToken {
                                agent_id: claims.agent_id.to_string(),
                                tenant_id: claims.tenant_id.clone(),
                                session_id: claims.session_id.to_string(),
                                trust_level: agent.trust_level.to_string(),
                                data_classes_cleared: agent.data_classes.clone(),
                                declared_tools: agent.declared_tools.clone(),
                            };
                        }
                        Err(e) => {
                            metrics::histogram!(
                                "agentum_gateway_authn_duration_ms",
                                "outcome" => "deny"
                            )
                            .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                            self.recorder.emit_blocking(AuditEvent {
                                event_type: AuditEventType::AuthFailed,
                                tenant_id: SYSTEM_TENANT_ID_STR.to_string(),
                                resource: req.target_host.clone(),
                                outcome: "deny".to_string(),
                                detail: serde_json::json!({"error": format!("agent lookup failed: {e}")}),
                                source_ip: req.source_ip.clone(),
                                ..AuditEvent::default()
                            });
                            return EnforcerDecision::deny(
                                format!("agent lookup failed: {e}"),
                                401,
                            );
                        }
                    }
                }
                Ok(_) => {
                    // Token decrypted but expired
                    metrics::histogram!(
                        "agentum_gateway_authn_duration_ms",
                        "outcome" => "deny"
                    )
                    .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                    self.recorder.emit_blocking(AuditEvent {
                        event_type: AuditEventType::AuthFailed,
                        tenant_id: SYSTEM_TENANT_ID_STR.to_string(),
                        resource: req.target_host.clone(),
                        outcome: "deny".to_string(),
                        detail: serde_json::json!({"error": "proxy token expired"}),
                        source_ip: req.source_ip.clone(),
                        ..AuditEvent::default()
                    });
                    return EnforcerDecision::deny("proxy token expired", 401);
                }
                Err(e) => {
                    metrics::histogram!(
                        "agentum_gateway_authn_duration_ms",
                        "outcome" => "deny"
                    )
                    .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                    self.recorder.emit_blocking(AuditEvent {
                        event_type: AuditEventType::AuthFailed,
                        tenant_id: SYSTEM_TENANT_ID_STR.to_string(),
                        resource: req.target_host.clone(),
                        outcome: "deny".to_string(),
                        detail: serde_json::json!({"error": format!("proxy token invalid: {e}")}),
                        source_ip: req.source_ip.clone(),
                        ..AuditEvent::default()
                    });
                    return EnforcerDecision::deny(format!("proxy token invalid: {e}"), 401);
                }
            }
        } else if let Some(token_str) = req
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
        {
            // JWT Bearer fallback — used by SDK-Lite clients that send Agentum
            // JWTs directly (not via CONNECT tunnel).
            let authn_start = Instant::now();
            match self
                .verifier
                .verify(token_str)
                .instrument(tracing::info_span!("gateway_authn"))
                .await
            {
                Ok(c) => {
                    metrics::histogram!(
                        "agentum_gateway_authn_duration_ms",
                        "outcome" => "allow"
                    )
                    .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                    let declared_tools = c.allowed_tools.clone();
                    auth_result = AuthResult::Jwt {
                        claims: c,
                        declared_tools,
                    };
                }
                Err(e) => {
                    // In LocalDevice mode, the inner request's
                    // `Authorization: Bearer …` is the host app's UPSTREAM
                    // provider key (e.g. `sk-or-…` for OpenRouter, `sk-…` for
                    // OpenAI), not an Agentum JWT. Falling through to the
                    // LocalDevice synthesis lets the gateway behave as a true
                    // Shield for un-enrolled web-app agents (LibreChat, etc.)
                    // that always carry an upstream Bearer token. RequireAuth
                    // mode still 401s — only LocalDevice opts in.
                    if let EnforcerIdentityMode::LocalDevice {
                        device_id,
                        tenant_id,
                        trust_level,
                    } = &self.identity_mode
                    {
                        metrics::histogram!(
                            "agentum_gateway_authn_duration_ms",
                            "outcome" => "local_device_bearer_fallback"
                        )
                        .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                        // TRACE — fires on every request that carries an
                        // upstream provider key (i.e. essentially every chat
                        // turn for un-enrolled web-app agents). At DEBUG it
                        // drowns the log; the fallthrough is the expected
                        // path in LocalDevice mode, not a noteworthy event.
                        tracing::trace!(
                            target_host = %req.target_host,
                            error = %e,
                            "LocalDevice mode: Bearer not an Agentum JWT — \
                             treating as upstream provider key, synthesizing \
                             device principal"
                        );
                        // Resolve the registered agent by name when the
                        // device_id matches one (e.g. LibreChat is registered
                        // as `name = "librechat-instance-1"`). No match → None,
                        // preserving the historical fail-open for genuinely
                        // un-managed devices. The row (when present) is reused
                        // for the Cedar context below (GR-05).
                        device_agent =
                            lookup_agent_for_device(&self.registry, device_id, tenant_id).await;
                        let declared_tools = device_agent
                            .as_ref()
                            .map(|a| a.declared_tools.clone())
                            .unwrap_or_default();
                        auth_result = AuthResult::ProxyToken {
                            agent_id: format!("device:{device_id}"),
                            tenant_id: tenant_id.clone(),
                            session_id: format!("device-session:{device_id}"),
                            trust_level: trust_level.clone(),
                            data_classes_cleared: Vec::new(),
                            declared_tools,
                        };
                    } else {
                        metrics::histogram!(
                            "agentum_gateway_authn_duration_ms",
                            "outcome" => "deny"
                        )
                        .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                        self.recorder.emit_blocking(AuditEvent {
                            event_type: AuditEventType::AuthFailed,
                            tenant_id: SYSTEM_TENANT_ID_STR.to_string(),
                            resource: req.target_host.clone(),
                            outcome: "deny".to_string(),
                            detail: serde_json::json!({
                                "error": e.to_string(),
                                "method": req.method,
                                "path": req.path,
                                "user_agent": req.user_agent,
                            }),
                            source_ip: req.source_ip.clone(),
                            ..AuditEvent::default()
                        });
                        return EnforcerDecision::deny(format!("authentication failed: {e}"), 401);
                    }
                }
            }
        } else if let EnforcerIdentityMode::LocalDevice {
            device_id,
            tenant_id,
            trust_level,
        } = &self.identity_mode
        {
            // Shield-on-endpoint path. No agent credentials
            // were presented — that's expected for a device-level daemon
            // intercepting an arbitrary, un-enrolled AI agent's traffic.
            // Synthesize a device identity so the rest of the pipeline
            // (Cedar → Gate 3 → data classifier → audit) is unchanged.
            // Principal format `device:<device_id>` is what Cedar
            // policies author against for device-scope rules; audit
            // events use the same string so a dashboard can filter
            // device-originated events uniformly.
            metrics::histogram!(
                "agentum_gateway_authn_duration_ms",
                "outcome" => "local_device"
            )
            .record(0.0);
            // No-credential LocalDevice synthesis. Resolve the registered
            // agent by device name; None when un-registered (fail-open). The
            // row (when present) feeds both declared_tools and the Cedar
            // context below (GR-05).
            device_agent = lookup_agent_for_device(&self.registry, device_id, tenant_id).await;
            let declared_tools = device_agent
                .as_ref()
                .map(|a| a.declared_tools.clone())
                .unwrap_or_default();
            auth_result = AuthResult::ProxyToken {
                agent_id: format!("device:{device_id}"),
                tenant_id: tenant_id.clone(),
                session_id: format!("device-session:{device_id}"),
                trust_level: trust_level.clone(),
                data_classes_cleared: Vec::new(),
                declared_tools,
            };
        } else {
            self.recorder.emit_blocking(AuditEvent {
                event_type: AuditEventType::AuthFailed,
                tenant_id: SYSTEM_TENANT_ID_STR.to_string(),
                resource: req.target_host.clone(),
                outcome: "deny".to_string(),
                risk_score: 0.5,
                detail: serde_json::json!({
                    "error": "missing Bearer token or Proxy-Authorization",
                    "method": req.method,
                    "path": req.path,
                    "user_agent": req.user_agent,
                }),
                source_ip: req.source_ip.clone(),
                ..AuditEvent::default()
            });
            return EnforcerDecision::deny("missing Bearer token or Proxy-Authorization", 401);
        };

        // Extract common fields from either auth path.
        let (agent_id, session_id, tenant_id, trust_level_str, data_classes_cleared, user) =
            match &auth_result {
                AuthResult::Jwt { claims, .. } => (
                    claims.agent_id.clone(),
                    claims.session_id.clone(),
                    claims.tenant_id.clone(),
                    claims.trust_level.clone(),
                    claims.data_classes_cleared.clone(),
                    claims.user.clone(),
                ),
                AuthResult::ProxyToken {
                    agent_id,
                    tenant_id,
                    session_id,
                    trust_level,
                    data_classes_cleared,
                    ..
                } => (
                    agent_id.clone(),
                    session_id.clone(),
                    tenant_id.clone(),
                    trust_level.clone(),
                    data_classes_cleared.clone(),
                    None,
                ),
            };

        // ── GR-05: resolve the agent's Cedar entity context post-auth, pre-authz ──
        // Moka-cached (~200 ns hot; 1 Postgres query / agent / 300 s TTL).
        // Fail-CLOSED for authenticated principals whose row is missing;
        // ADR-0008 fail-open preserved for `device:*` principals (the row was
        // already fetched into `device_agent` above — no second round-trip).
        let agent_ctx = match resolve_agent_cedar_context(
            &self.registry,
            &agent_id,
            &tenant_id,
            device_agent.as_ref(),
        )
        .await
        {
            Ok(ctx) => ctx,
            Err((reason, status_code)) => {
                self.recorder.emit_blocking(AuditEvent {
                    event_type: AuditEventType::PolicyDeny,
                    agent_id: agent_id.clone(),
                    tenant_id: tenant_id.clone(),
                    session_id: session_id.clone(),
                    actor: agent_id.clone(),
                    resource: req.target_host.clone(),
                    outcome: "deny".to_string(),
                    detail: serde_json::json!({
                        "reason": reason,
                        // DenyCode::NoPolicy wire form — the agent row that
                        // would carry the policy context is absent.
                        "deny_code": "deny_no_policy",
                    }),
                    user_id: user.as_ref().map(|u| u.id.clone()),
                    user_email: user.as_ref().map(|u| u.email.clone()),
                    user_trust: user.as_ref().map(|u| u.trust.as_str().to_string()),
                    source_ip: req.source_ip.clone(),
                    ..AuditEvent::default()
                });
                return EnforcerDecision::deny(reason, status_code);
            }
        };
        let agent_ctx_fp = agent_ctx.fingerprint();

        // ── Step 2: AuthZ ──────────────────────────────────────────────────────────────────────
        // R23 §7: the complete context v3 of an `http.<method>` request. The
        // legacy keys keep their values (`path`, `session_id`, `trust_level`,
        // `session_active`, `user` when the session is bound to a user); the
        // `http` record and every other fact are present with their defaults,
        // so a rule that reads them never errors on this plane.
        //
        // Cache key: the HTTP context is a pure function of these inputs, so
        // their hash ([`http_context_key`]) stands for the context digest and
        // a cache hit builds no JSON at all; the context is built only on a
        // miss. Mixed with the agent-context fingerprint (GR-05:
        // capability/status/declared_tools changes alter the DecisionKey).
        let user_json = user.as_ref().map(|user| {
            serde_json::json!({
                "id": user.id,
                "email": user.email,
                "trust": user.trust.as_str(),
                "attributes": user.attributes,
            })
        });
        let context_hash = mix_context_fingerprint(
            http_context_key(
                &req.method,
                &req.target_host,
                &req.path,
                &session_id,
                &trust_level_str,
                user_json.as_ref(),
            ),
            agent_ctx_fp,
        );

        let authz_start = Instant::now();
        let authz_span = tracing::info_span!(
            "gateway_authz",
            agent_id = %agent_id,
            action,
        );

        // An HTTP context names no MCP identity, so the key the engine
        // stores the decision under (`mix_mcp_identity`) is `context_hash`.
        let decision = if let Some(cached) = self.policy.check_cached(
            &tenant_id,
            &agent_id,
            action,
            &req.target_host,
            context_hash,
        ) {
            cached
        } else {
            let built = http_cedar_context(
                &req.method,
                &req.target_host,
                &req.path,
                &session_id,
                &trust_level_str,
                user_json.as_ref(),
            );
            let authz_req = agentum_authz::AuthzRequest {
                tenant_id: &tenant_id,
                agent_id: &agent_id,
                action,
                resource: &req.target_host,
                context: built.value,
                context_hash,
                // Gateway has no manifest-resolver yet; empty for v1.
                dimensions: std::collections::BTreeMap::new(),
            };
            let d = self
                .policy
                .evaluate_with_context_cached(&authz_req, Some(&agent_ctx))
                .instrument(authz_span)
                .await;
            // GR-05: background_warm_after_miss REMOVED on this plane. The warm
            // task replays triples through context-blind `evaluate` and its
            // entries can never match fingerprint-bearing keys — pure waste at
            // best, cache poisoning if telemetry were recorded.
            d
        };

        let authz_outcome = if decision.outcome == agentum_authz::Outcome::Allow {
            "allow"
        } else {
            "deny"
        };
        metrics::histogram!(
            "agentum_gateway_authz_duration_ms",
            "outcome" => authz_outcome
        )
        .record(authz_start.elapsed().as_secs_f64() * 1000.0);

        if decision.outcome == agentum_authz::Outcome::Deny {
            // ISS-GW-HITL — wired in HITL-5: when the matched forbid carries
            // `@advice("require_hitl[:params]")`, the gateway is
            // advisory-only by design (GatewayState has no PgPool /
            // HumanApprovalGate and must stay MITM-stateless), so it does NOT
            // block, hold, or run a resume loop. Instead it issues an AWAITED
            // S2S create to central's `POST /api/v1/hitl/service/requests`
            // (HITL-2) and returns the same fail-CLOSED 403 — attaching
            // `X-Agentum-Hitl-Request-Id` so SDK-wired agents can poll for the
            // grant, or `X-Agentum-Deny-Reason: require_hitl_create_failed`
            // (+ WARN) when the create POST fails. See
            // `.claude/plan/issues/HITL-5-gateway-advisory-escalation.md`.
            let mut detail = serde_json::json!({"reason": decision.reason});
            let hitl_advice = if decision.advice.is_empty() {
                None
            } else {
                detail["advice"] = serde_json::json!(decision.advice);
                agentum_authz::HitlAdvice::from_advice(&decision.advice)
            };
            // Capture decision-trace fields BEFORE
            // moving rule_id out of `decision` below.
            let deny_policy_hash = agentum_authz::policy_hash_hex(&decision.policy_hash);
            let deny_advice = decision.advice.clone();
            // Cloned for the HITL-5 escalation POST below — `deny_advice` is
            // moved into the audit event, so we keep an independent copy.
            let advice_for_escalation = decision.advice.clone();
            let deny_decision_source = decision.decision_source.as_str().to_string();
            let deny_cache_hit = decision.cache_hit;
            let deny_rule_id = decision.rule_id;

            let deny_reason = decision
                .reason
                .unwrap_or_else(|| "policy denied".to_string());

            // HITL-5 advisory escalation: only when the deny carried a valid
            // `require_hitl` advice AND an escalation client is configured. The
            // gateway never blocks/holds — it creates the request and returns
            // the same 403 with an informational header.
            let deny_headers = if let (Some(hitl), Some(client)) =
                (hitl_advice.as_ref(), self.hitl_client.as_ref())
            {
                // args_hash collapses identical requests (idempotency key on
                // central is (tenant, agent, tool, args_hash, window)). The
                // gateway has no MCP tool name here, so the Cedar action stands
                // in for `tool`, and the args_hash is derived from method+path.
                let args_hash = hash_request_args(&req.method, &req.path);
                let escalation_ctx = serde_json::json!({
                    "path": req.path,
                    "method": req.method,
                    "plane": "proxy",
                });
                match client
                    .create_service_request(
                        &agent_id,
                        action,
                        &req.target_host,
                        &escalation_ctx,
                        action,
                        &args_hash,
                        hitl.timeout_seconds.map(u64::from),
                        hitl.required_approvals,
                        &advice_for_escalation,
                    )
                    .await
                {
                    Ok(request_id) => {
                        tracing::info!(
                            agent_id = %agent_id,
                            action = action,
                            resource = %req.target_host,
                            request_id = %request_id,
                            "gateway advisory HITL escalation created — returning 403 with X-Agentum-Hitl-Request-Id (advisory-only, no resume loop)"
                        );
                        vec![("X-Agentum-Hitl-Request-Id".to_string(), request_id)]
                    }
                    Err(e) => {
                        tracing::warn!(
                            agent_id = %agent_id,
                            action = action,
                            resource = %req.target_host,
                            error = %e,
                            "gateway advisory HITL escalation create FAILED — returning 403 with X-Agentum-Deny-Reason: require_hitl_create_failed"
                        );
                        vec![(
                            "X-Agentum-Deny-Reason".to_string(),
                            "require_hitl_create_failed".to_string(),
                        )]
                    }
                }
            } else {
                if hitl_advice.is_some() {
                    // require_hitl advice present but no escalation client
                    // configured (central URL unset) — surface why no request
                    // was created, but still enforce the deny.
                    tracing::warn!(
                        agent_id = %agent_id,
                        action = action,
                        resource = %req.target_host,
                        "gateway deny carries require_hitl advice but no HITL escalation client is configured (central URL unset) — enforcing deny without creating a request"
                    );
                }
                Vec::new()
            };

            // HITL-GAP-05: emit PolicyDeny AFTER the escalation POST so the
            // audit row can carry the HITL `request_id` (otherwise it lives only
            // in the `X-Agentum-Hitl-Request-Id` response header and the audit
            // trail cannot correlate a deny with its approval request). On the
            // non-HITL deny path `deny_headers` carries no request-id header, so
            // no `hitl_request_id` key is added — behavior unchanged there. The
            // deny RESPONSE is NOT delayed: the escalation POST was already
            // awaited before the return below, this only reorders the audit emit
            // relative to that already-awaited POST.
            if let Some((_, request_id)) = deny_headers
                .iter()
                .find(|(k, _)| k == "X-Agentum-Hitl-Request-Id")
            {
                detail["hitl_request_id"] = serde_json::json!(request_id);
            }
            self.recorder.emit_blocking(AuditEvent {
                agent_id: agent_id.clone(),
                tenant_id: tenant_id.clone(),
                event_type: AuditEventType::PolicyDeny,
                session_id: session_id.clone(),
                actor: agent_id.clone(),
                resource: req.target_host.clone(),
                outcome: "deny".to_string(),
                rule_id: deny_rule_id,
                policy_hash: deny_policy_hash,
                advice: deny_advice,
                decision_source: deny_decision_source,
                cache_hit: deny_cache_hit,
                detail,
                user_id: user.as_ref().map(|u| u.id.clone()),
                user_email: user.as_ref().map(|u| u.email.clone()),
                user_trust: user.as_ref().map(|u| u.trust.as_str().to_string()),
                source_ip: req.source_ip.clone(),
                ..AuditEvent::default()
            });
            metrics::histogram!(
                "agentum_gateway_enforce_duration_ms",
                "outcome" => "deny"
            )
            .record(enforce_start.elapsed().as_secs_f64() * 1000.0);

            return EnforcerDecision::Deny {
                reason: deny_reason,
                status_code: 403,
                headers: deny_headers,
            };
        }

        // ── Step 3: Data classification ────────────────────────────────────────────────────────
        // Aho-Corasick scan of request body for PII/PHI the agent is not cleared to send.
        // scan_adaptive() skips the full scan after 1000 consecutive clean responses on
        // the same (agent_id, target_host) channel, sampling 1-in-1000 instead.
        // Any PII hit resets the clean streak immediately — no security regression.
        // `scan_adaptive()` is synchronous — `in_scope` is correct here (no await).
        let classify_start = Instant::now();
        let scan = tracing::info_span!("gateway_classify").in_scope(|| {
            self.classifier.scan_adaptive(
                &req.body,
                &data_classes_cleared,
                &agent_id,
                &req.target_host,
            )
        });
        metrics::histogram!("agentum_gateway_classify_duration_ms")
            .record(classify_start.elapsed().as_secs_f64() * 1000.0);

        if scan.should_redact {
            self.recorder.emit_blocking(AuditEvent {
                agent_id: agent_id.clone(),
                tenant_id: tenant_id.clone(),
                event_type: AuditEventType::DataRedacted,
                session_id: session_id.clone(),
                actor: agent_id.clone(),
                outcome: "redacted".to_string(),
                detail: serde_json::json!({"classes": scan.redaction_fields}),
                user_id: user.as_ref().map(|u| u.id.clone()),
                user_email: user.as_ref().map(|u| u.email.clone()),
                user_trust: user.as_ref().map(|u| u.trust.as_str().to_string()),
                source_ip: req.source_ip.clone(),
                ..AuditEvent::default()
            });
        }

        // Record policy version + decision source on
        // the allow path too, so dashboards can compute cache-hit ratio and
        // correlate every allow back to the policy revision that produced it.
        let allow_policy_hash = agentum_authz::policy_hash_hex(&decision.policy_hash);
        let allow_advice = decision.advice.clone();
        let allow_decision_source = decision.decision_source.as_str().to_string();
        let allow_cache_hit = decision.cache_hit;
        self.recorder.emit_blocking(AuditEvent {
            agent_id: agent_id.clone(),
            tenant_id: tenant_id.clone(),
            event_type: AuditEventType::PolicyAllow,
            session_id: session_id.clone(),
            actor: agent_id.clone(),
            resource: req.target_host.clone(),
            outcome: "allow".to_string(),
            rule_id: decision.rule_id,
            policy_hash: allow_policy_hash,
            advice: allow_advice,
            decision_source: allow_decision_source,
            cache_hit: allow_cache_hit,
            user_id: user.as_ref().map(|u| u.id.clone()),
            user_email: user.as_ref().map(|u| u.email.clone()),
            user_trust: user.as_ref().map(|u| u.trust.as_str().to_string()),
            source_ip: req.source_ip.clone(),
            ..AuditEvent::default()
        });

        metrics::histogram!(
            "agentum_gateway_enforce_duration_ms",
            "outcome" => "allow"
        )
        .record(enforce_start.elapsed().as_secs_f64() * 1000.0);

        EnforcerDecision::Allow {
            agent_id,
            session_id,
            data_classes_cleared,
            declared_tools: match &auth_result {
                AuthResult::Jwt { declared_tools, .. } => declared_tools.clone(),
                AuthResult::ProxyToken { declared_tools, .. } => declared_tools.clone(),
            },
            tenant_id,
            trust_level: trust_level_str,
            user: user_json,
        }
    }
}

/// Resolve the registered `agents` row for a synthesised LocalDevice
/// principal, if any.
///
/// In LocalDevice mode the gateway intercepts traffic from un-enrolled
/// web-app agents (LibreChat, Claude Code, etc.) and synthesises a
/// `device:<device_id>` principal. When the operator has registered an
/// `agents` row whose `name` matches the device_id, that record carries the
/// authoritative `declared_tools` list AND the capability flags (GR-05) —
/// the LLM-response filter uses the former to strip undeclared tool calls,
/// and `resolve_agent_cedar_context` projects the latter into the Cedar
/// principal so capability-gated rules match on device traffic too.
///
/// Returns the full `Agent` on match; `None` on miss (preserving the
/// historical fail-open for genuinely un-managed devices). Lookups go
/// through `AgentRegistry::lookup_by_name`, which is backed by a 5-minute
/// moka cache + name index that gets explicitly invalidated on
/// `update_agent`, so operator edits via `PUT /api/v1/agents/:id` propagate
/// to the next CONNECT without a restart.
///
/// `tenant_id` scopes the `lookup_by_name`.
/// Multi-tenant deployments that re-use the same device name across
/// tenants now resolve each tenant's own row; the in-memory name index
/// is keyed on `(tenant_id, name)` so the gateway can never receive the
/// wrong tenant's row.
async fn lookup_agent_for_device(
    registry: &AgentRegistry,
    device_id: &str,
    tenant_id: &str,
) -> Option<agentum_core::models::agent::Agent> {
    match registry.lookup_by_name(device_id, tenant_id).await {
        Ok(agent) => {
            tracing::debug!(
                device_id,
                tenant_id,
                tool_count = agent.declared_tools.len(),
                "LocalDevice: resolved registered agent row for device",
            );
            Some(agent)
        }
        Err(e) => {
            tracing::debug!(
                device_id,
                tenant_id,
                error = %e,
                "LocalDevice: no registered agent for device — fail-open",
            );
            None
        }
    }
}

/// Resolve the agent's Cedar entity context post-auth, pre-authz (GR-05).
///
/// Resolution rules:
/// 1. `agent_id` starts with `"device:"` (LocalDevice synthesis): the row was
///    already fetched once by the caller and is passed in via `device_agent`;
///    found → context from it, miss → `AgentCedarContext::empty()`. ADR-0008
///    device fail-open is LOAD-BEARING — never deny here.
/// 2. `agent_id` parses as a `Uuid`: `registry.lookup(&uuid)` then classify
///    via `agent_cedar_context_from_lookup` (tenant match → context; mismatch
///    → 403; AgentNotFound → 403; infra → 503).
/// 3. Non-UUID, non-device (legacy name-keyed JWT): `lookup_by_name` then the
///    same classification.
///
/// `mcp_servers` / `tool_to_server` stay empty on this plane (actions are
/// `http.*`, resource is `target_host` — no MCP resource attributes apply).
pub(crate) async fn resolve_agent_cedar_context(
    registry: &AgentRegistry,
    agent_id: &str,
    tenant_id: &str,
    device_agent: Option<&agentum_core::models::agent::Agent>,
) -> Result<agentum_authz::AgentCedarContext, (String, u16)> {
    if agent_id.starts_with("device:") {
        // ADR-0008 fail-open: device principals never deny on a missing row.
        return Ok(device_agent
            .map(agentum_authz::agent_cedar_context_from_agent)
            .unwrap_or_else(agentum_authz::AgentCedarContext::empty));
    }

    let lookup = match uuid::Uuid::parse_str(agent_id) {
        Ok(uuid) => registry.lookup(&uuid).await,
        Err(_) => registry.lookup_by_name(agent_id, tenant_id).await,
    };
    agentum_authz::agent_cedar_context_from_lookup(lookup, tenant_id)
}

/// Extract proxy_token from `Proxy-Authorization: Basic <base64(token:x)>` header.
///
/// The Proxy-Authorization header uses HTTP Basic auth encoding where the
/// username is the encrypted proxy_token and the password is "x" (ignored).
/// Returns `None` if the header is absent, malformed, or the token is empty.
fn extract_proxy_token(proxy_auth: &Option<String>) -> Option<String> {
    let value = proxy_auth.as_deref()?;
    let b64 = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let decoded_str = std::str::from_utf8(&decoded).ok()?;
    // Format: "token:x" — extract the username (token) part
    let token = decoded_str.split(':').next()?;
    if token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_audit::DbAuditStore;
    use agentum_authn::RevocationBlocklist;
    use agentum_authz::{PolicyEngine, PolicyStore};
    use agentum_identity::{AgentRegistry, CredentialEncryptor};

    async fn test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE, capabilities TEXT NOT NULL DEFAULT '{}', last_seen_at TEXT, traffic_mode TEXT NOT NULL DEFAULT 'unknown', last_seen_ip TEXT NOT NULL DEFAULT '', request_count_24h INTEGER NOT NULL DEFAULT 0, request_count_total INTEGER NOT NULL DEFAULT 0, auth_mode TEXT NOT NULL DEFAULT 'authenticated' CHECK (auth_mode IN ('public','authenticated')))",
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, jwt_jti TEXT NOT NULL, source_ip TEXT, started_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL DEFAULT 'active')",
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)",
            "CREATE TABLE IF NOT EXISTS projects (project_id UUID PRIMARY KEY, workspace_id UUID, tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '', archetype TEXT NOT NULL DEFAULT '', agent_id TEXT, deleted_at TIMESTAMPTZ, delete_purge_after TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
            // ALTER agents to add project_id column to match production schema.
            // IF NOT EXISTS so re-runs on a warm pool are idempotent.
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS project_id UUID",
            // Migration 202 (`agents.governance_posture`): `agent_select()` /
            // `register()` RETURNING in agentum-identity COALESCE this column, so
            // every lookup errors with 42703 if the harness table lacks it.
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS governance_posture TEXT",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn missing_token_is_denied() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let encryptor_arc = Arc::new(encryptor.clone());
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));
        let policy = Arc::new(PolicyEngine::with_memory_store().await.unwrap());
        let classifier = Arc::new(DataClassifier::new());
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));

        let enforcer = EnforcerPipeline::new(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor_arc,
            registry,
        );

        let ctx = RequestContext {
            authorization: None,
            proxy_authorization: None,
            user_agent: None,
            body: "hello".to_string(),
            target_host: "api.stripe.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/charges".to_string(),
            source_ip: None,
        };

        let decision = enforcer.enforce(&ctx).await;
        assert!(matches!(
            decision,
            EnforcerDecision::Deny {
                status_code: 401,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn invalid_token_is_denied() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let encryptor_arc = Arc::new(encryptor.clone());
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));
        let policy = Arc::new(PolicyEngine::with_memory_store().await.unwrap());
        let classifier = Arc::new(DataClassifier::new());
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));

        let enforcer = EnforcerPipeline::new(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor_arc,
            registry,
        );

        let ctx = RequestContext {
            authorization: Some("Bearer not.a.real.jwt".to_string()),
            proxy_authorization: None,
            user_agent: None,
            body: "".to_string(),
            target_host: "api.openai.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            source_ip: None,
        };

        let decision = enforcer.enforce(&ctx).await;
        assert!(matches!(
            decision,
            EnforcerDecision::Deny {
                status_code: 401,
                ..
            }
        ));
    }

    /// R23 §7: the HTTP context is context v3 and keeps every key, and
    /// value, the gateway sent before R23. Before R23 the context was the
    /// four flat keys only (and `user` when bound).
    #[test]
    fn gateway_http_context_keeps_legacy_keys() {
        let user = serde_json::json!({
            "id": "u-1",
            "email": "ops@example.test",
            "trust": "high",
            "attributes": {"team": "sre"},
        });
        let built = http_cedar_context(
            "post",
            "api.openai.com",
            "/v1/chat/completions",
            "sess-1",
            "medium",
            Some(&user),
        );
        let v = &built.value;
        // Legacy keys, same values.
        assert_eq!(v["path"], "/v1/chat/completions");
        assert_eq!(v["session_id"], "sess-1");
        assert_eq!(v["trust_level"], "medium");
        assert_eq!(v["session_active"], true);
        assert_eq!(v["user"], user);
        // v3.
        assert_eq!(v["v"], 3);
        assert_eq!(v["family"], "http");
        assert_eq!(v["plane"], "gateway");
        assert_eq!(v["http"]["method"], "POST");
        assert_eq!(v["http"]["host"], "api.openai.com");
        assert_eq!(v["http"]["path"], "/v1/chat/completions");
        // Every fact is present, so an unscoped rule never errors here.
        assert_eq!(v["bin"], "");
        assert!(v["arguments"].is_object());
        assert!(v["mcp"].is_object());

        // No user binding: the optional key is absent, as before.
        let anonymous = http_cedar_context("GET", "h", "/", "s", "low", None);
        assert!(anonymous.value.get("user").is_none());

        // The digest covers what Cedar sees: another user, another key.
        let other_user = serde_json::json!({
            "id": "u-2", "email": "dev@example.test", "trust": "low", "attributes": {},
        });
        let other = http_cedar_context(
            "post",
            "api.openai.com",
            "/v1/chat/completions",
            "sess-1",
            "medium",
            Some(&other_user),
        );
        assert_ne!(built.digest, other.digest);

        // The cache key separates exactly what the context separates.
        let key = |path: &str, session: &str, user: Option<&serde_json::Value>| {
            http_context_key("POST", "api.openai.com", path, session, "medium", user)
        };
        let base = key("/v1/chat/completions", "sess-1", Some(&user));
        assert_eq!(base, key("/v1/chat/completions", "sess-1", Some(&user)));
        assert_ne!(
            base,
            key("/v1/chat/completions", "sess-1", Some(&other_user))
        );
        assert_ne!(base, key("/v1/chat/completions", "sess-1", None));
        assert_ne!(base, key("/v1/embeddings", "sess-1", Some(&user)));
        assert_ne!(base, key("/v1/chat/completions", "sess-2", Some(&user)));
    }

    /// Verify that http_action_str returns the correct Cedar action for all
    /// common HTTP methods and the exotic-method fallback path.
    #[test]
    fn http_action_str_all_methods() {
        let mut buf = String::new();
        assert_eq!(http_action_str("GET", &mut buf), "http.get");
        assert_eq!(http_action_str("POST", &mut buf), "http.post");
        assert_eq!(http_action_str("PUT", &mut buf), "http.put");
        assert_eq!(http_action_str("DELETE", &mut buf), "http.delete");
        assert_eq!(http_action_str("PATCH", &mut buf), "http.patch");
        assert_eq!(http_action_str("get", &mut buf), "http.get");
        assert_eq!(http_action_str("OPTIONS", &mut buf), "http.options");
    }

    /// Regression guard: in LocalDevice mode, a request with no
    /// credentials must NOT be 401-denied at the auth gate. It should
    /// flow past auth into Cedar evaluation. (Empty policy set here
    /// means Cedar then denies with 403 — that's not what we're
    /// asserting; we're asserting the request reached the authz stage
    /// at all, i.e. auth no longer short-circuits the pipeline.)
    #[tokio::test]
    async fn local_device_mode_bypasses_auth_on_missing_creds() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let encryptor_arc = Arc::new(encryptor.clone());
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));
        let policy = Arc::new(PolicyEngine::with_memory_store().await.unwrap());
        let classifier = Arc::new(DataClassifier::new());
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));

        let enforcer = EnforcerPipeline::new_with_identity(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor_arc,
            registry,
            EnforcerIdentityMode::LocalDevice {
                device_id: "abc123".into(),
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
                trust_level: "medium".into(),
            },
        );

        let ctx = RequestContext {
            authorization: None,
            proxy_authorization: None,
            user_agent: Some("ClaudeCode/1.0".into()),
            body: "".to_string(),
            target_host: "api.anthropic.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/messages".to_string(),
            source_ip: None,
        };

        let decision = enforcer.enforce(&ctx).await;
        // Key assertion: NOT a 401. It's either 403 (policy denial,
        // because PolicyEngine on /nonexistent is empty = deny-all) or
        // an Allow (if a permit policy were loaded). The 401 would
        // mean the synthesized identity path didn't fire.
        match decision {
            EnforcerDecision::Deny { status_code, .. } => {
                assert_ne!(
                    status_code, 401,
                    "LocalDevice mode must not 401 on missing creds"
                );
            }
            EnforcerDecision::Allow { agent_id, .. } => {
                // If it did flow through to allow, principal must be
                // the synthesized device id — proves the mode wired up.
                assert!(
                    agent_id.starts_with("device:"),
                    "allow path used non-device principal: {agent_id}"
                );
            }
        }
    }

    /// Default mode (RequireAuth) must keep denying anonymous traffic
    /// with 401 — a regression here would silently open the cloud
    /// gateway to unauthenticated calls.
    #[tokio::test]
    async fn require_auth_mode_still_denies_on_missing_creds() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let encryptor_arc = Arc::new(encryptor.clone());
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));
        let policy = Arc::new(PolicyEngine::with_memory_store().await.unwrap());
        let classifier = Arc::new(DataClassifier::new());
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));

        // Explicit RequireAuth — same as `new()` default — to prove
        // the constructor path matches historical behaviour.
        let enforcer = EnforcerPipeline::new_with_identity(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor_arc,
            registry,
            EnforcerIdentityMode::RequireAuth,
        );

        let ctx = RequestContext {
            authorization: None,
            proxy_authorization: None,
            user_agent: None,
            body: "".to_string(),
            target_host: "api.stripe.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/charges".to_string(),
            source_ip: None,
        };

        let decision = enforcer.enforce(&ctx).await;
        assert!(matches!(
            decision,
            EnforcerDecision::Deny {
                status_code: 401,
                ..
            }
        ));
    }

    /// Regression guard for the declared_tools-propagation fix.
    ///
    /// Prior to this fix the gateway returned `declared_tools: vec![]` for
    /// every `AuthResult::ProxyToken` decision (real proxy-tokens AND
    /// LocalDevice synthesised principals), which silently disabled the
    /// LLM-response filter's declared_tools gate (sse.rs:226 short-circuits
    /// when the list is empty). The fix resolves declared_tools by name from
    /// the registry; this test exercises the helper directly so the
    /// behaviour is locked even if the call sites are refactored.
    #[tokio::test]
    async fn helper_resolves_declared_tools_from_registered_device_name() {
        use agentum_core::models::agent::RegisterAgentRequest;
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = AgentRegistry::new(pool.clone(), encryptor);

        let req = RegisterAgentRequest {
            name: "librechat-test-device".to_string(),
            owner_email: "ops@example.test".to_string(),
            purpose: "unit-test".to_string(),
            declared_tools: vec!["firecrawl_scrape".to_string(), "calculator".to_string()],
            data_classes: vec![],
            ..Default::default()
        };
        registry
            .register(req, "tenant-test")
            .await
            .expect("register");

        let agent = lookup_agent_for_device(&registry, "librechat-test-device", "tenant-test")
            .await
            .expect("registered device should resolve to its agent row");
        assert_eq!(
            agent.declared_tools,
            vec!["firecrawl_scrape".to_string(), "calculator".to_string()],
            "registered device should yield its declared_tools verbatim",
        );
    }

    /// Negative case: an un-registered device name must yield an empty list,
    /// preserving the historical fail-open for genuinely un-managed devices
    /// (e.g. Shield intercepting traffic from a host with no Agentum agent
    /// row at all). Operators who want strict enforcement opt in by
    /// registering the device.
    #[tokio::test]
    async fn helper_returns_empty_for_unregistered_device() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = AgentRegistry::new(pool.clone(), encryptor);

        let agent =
            lookup_agent_for_device(&registry, "device-that-does-not-exist", "tenant-test").await;
        assert!(
            agent.is_none(),
            "un-registered device must fail-open with no agent row",
        );
    }

    /// Cache-invalidation guard: editing `declared_tools` via the registry's
    /// `update_agent` path must be visible on the very next helper call. The
    /// registry's moka cache is explicitly invalidated on update; this test
    /// fails if a future change drops that invalidation and lets the
    /// gateway serve stale tool lists.
    #[tokio::test]
    async fn helper_sees_declared_tools_updates_immediately() {
        use agentum_core::models::agent::RegisterAgentRequest;
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = AgentRegistry::new(pool.clone(), encryptor);

        let req = RegisterAgentRequest {
            name: "device-cache-test".to_string(),
            owner_email: "ops@example.test".to_string(),
            purpose: "unit-test".to_string(),
            declared_tools: vec!["initial_tool".to_string()],
            data_classes: vec![],
            ..Default::default()
        };
        let (agent, _) = registry.register(req, "tenant-test").await.unwrap();

        // Warm the cache.
        let tools_v1 = lookup_agent_for_device(&registry, "device-cache-test", "tenant-test")
            .await
            .expect("device row")
            .declared_tools;
        assert_eq!(tools_v1, vec!["initial_tool".to_string()]);

        // Update declared_tools through the same path the API uses
        // (`PUT /api/v1/agents/:id` calls registry.update_metadata).
        let update_req = agentum_core::models::agent::UpdateAgentRequest {
            declared_tools: Some(vec![
                "replacement_tool".to_string(),
                "second_tool".to_string(),
            ]),
            ..Default::default()
        };
        registry
            .update_metadata(&agent.agent_id, &update_req)
            .await
            .expect("update_metadata");

        let tools_v2 = lookup_agent_for_device(&registry, "device-cache-test", "tenant-test")
            .await
            .expect("device row")
            .declared_tools;
        assert_eq!(
            tools_v2,
            vec!["replacement_tool".to_string(), "second_tool".to_string()],
            "registry cache invalidation on update must propagate to helper",
        );
    }

    /// GR-05 test 7: `resolve_agent_cedar_context` classification.
    /// - unknown UUID → `Err((_, 403))` (fail-closed for authenticated
    ///   principals whose row is missing).
    /// - `device:unknown` → `Ok(empty)` (ADR-0008 device fail-open regression
    ///   guard).
    /// - registered device name → context carrying that row's capabilities.
    #[tokio::test]
    async fn resolve_agent_cedar_context_classifies_correctly() {
        use agentum_core::models::agent::{AgentCapabilities, RegisterAgentRequest};
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = AgentRegistry::new(pool.clone(), encryptor);

        // Unknown UUID → fail-closed 403.
        let unknown_uuid = uuid::Uuid::new_v4().to_string();
        let r = resolve_agent_cedar_context(&registry, &unknown_uuid, "tenant-test", None).await;
        assert!(
            matches!(r, Err((_, 403))),
            "unknown registered (UUID) principal must fail closed 403",
        );

        // device:unknown → fail-open empty (ADR-0008). No device_agent row.
        let r = resolve_agent_cedar_context(&registry, "device:unknown", "tenant-test", None).await;
        let ctx = r.expect("device principal must fail OPEN, never deny");
        assert!(
            ctx.capabilities.is_empty() && ctx.status == "active",
            "unknown device must resolve to the empty context",
        );

        // Registered device name → context with that row's capabilities.
        let req = RegisterAgentRequest {
            name: "gr05-device".to_string(),
            owner_email: "ops@example.test".to_string(),
            purpose: "unit-test".to_string(),
            capabilities: AgentCapabilities {
                web_search: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let (agent, _) = registry
            .register(req, "tenant-test")
            .await
            .expect("register");
        let device_agent = lookup_agent_for_device(&registry, "gr05-device", "tenant-test").await;
        let ctx = resolve_agent_cedar_context(
            &registry,
            &format!("device:{}", agent.agent_id),
            "tenant-test",
            device_agent.as_ref(),
        )
        .await
        .expect("registered device resolves to its context");
        assert_eq!(
            ctx.capabilities.get("web_search").and_then(|v| v.as_bool()),
            Some(true),
            "registered device context must carry its capability flags",
        );
    }

    /// GR-05 test 6: capability-gated permit through the full `enforce()`
    /// path on the proxy-token plane. An agent WITH `web_search` is allowed;
    /// an agent WITHOUT is denied 403 — proving capability Cedar is live on
    /// the gateway plane, not silently vacuumed to `Entities::empty()`.
    #[tokio::test]
    async fn enforce_capability_gated_permit_allow_and_deny() {
        use agentum_core::models::agent::{AgentCapabilities, RegisterAgentRequest};
        use agentum_identity::proxy_token::ProxyTokenClaims;

        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let encryptor_arc = Arc::new(encryptor.clone());
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor.clone()));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));

        // Build the engine on a MemoryPolicyStore we keep a handle to so we
        // can install a per-tenant capability-gated permit and reload it.
        let store = Arc::new(agentum_authz::MemoryPolicyStore::new());
        let policy = Arc::new(PolicyEngine::new(store.clone()).await.unwrap());
        let classifier = Arc::new(DataClassifier::new());
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));

        let enforcer = EnforcerPipeline::new(
            verifier,
            policy.clone(),
            classifier,
            recorder,
            encryptor_arc,
            registry.clone(),
        );

        // UUID tenant (memory store requires UUID tenant + agent ids).
        let tenant_id = uuid::Uuid::new_v4().to_string();

        // Register two agents in that tenant: one with web_search, one without.
        let with_cap = registry
            .register(
                RegisterAgentRequest {
                    name: "cap-yes".to_string(),
                    owner_email: "ops@example.test".to_string(),
                    purpose: "unit-test".to_string(),
                    capabilities: AgentCapabilities {
                        web_search: Some(true),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                &tenant_id,
            )
            .await
            .expect("register cap-yes")
            .0;
        let without_cap = registry
            .register(
                RegisterAgentRequest {
                    name: "cap-no".to_string(),
                    owner_email: "ops@example.test".to_string(),
                    purpose: "unit-test".to_string(),
                    ..Default::default()
                },
                &tenant_id,
            )
            .await
            .expect("register cap-no")
            .0;

        // Install a capability-gated permit for the tenant (one row per
        // agent — the memory store is keyed by (tenant, agent)).
        for agent in [&with_cap, &without_cap] {
            store
                .put_policy(agentum_authz::PolicyPutRequest {
                    tenant_id: tenant_id.clone(),
                    agent_id: agent.agent_id.to_string(),
                    cedar_source:
                        r#"permit(principal, action, resource) when { principal.capabilities.contains("web_search") };"#
                            .to_string(),
                    author_mode: "operator".to_string(),
                    source_version: None,
                    last_editor: None,
                })
                .await
                .expect("put_policy");
        }
        policy.reload_tenant(&tenant_id).await.expect("reload");

        let make_ctx = |token: String| RequestContext {
            authorization: None,
            proxy_authorization: Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{token}:x"))
            )),
            user_agent: None,
            body: "hello".to_string(),
            target_host: "api.openai.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            source_ip: None,
        };

        // Mint proxy tokens with the SAME `encryptor` the enforcer holds
        // (it was cloned into `encryptor_arc` above), so decrypt succeeds.
        let now = chrono::Utc::now().timestamp();
        let mint = |agent: &agentum_core::models::agent::Agent| ProxyTokenClaims {
            agent_id: agent.agent_id,
            tenant_id: tenant_id.clone(),
            session_id: uuid::Uuid::new_v4(),
            issued_at: now,
            expires_at: now + 3600,
        };

        let token_yes = encryptor
            .proxy_token_encrypt(&mint(&with_cap))
            .expect("encrypt yes");
        let token_no = encryptor
            .proxy_token_encrypt(&mint(&without_cap))
            .expect("encrypt no");

        let d_yes = enforcer.enforce(&make_ctx(token_yes)).await;
        assert!(
            matches!(d_yes, EnforcerDecision::Allow { .. }),
            "agent WITH web_search must be allowed by the capability-gated permit, got {d_yes:?}",
        );

        let d_no = enforcer.enforce(&make_ctx(token_no)).await;
        assert!(
            matches!(
                d_no,
                EnforcerDecision::Deny {
                    status_code: 403,
                    ..
                }
            ),
            "agent WITHOUT web_search must be denied 403, got {d_no:?}",
        );
    }

    // ── HITL-5: advisory escalation on require_hitl deny ────────────────────

    /// Build an enforcer + registered agent + proxy token over a Cedar policy
    /// source, optionally wiring a HITL escalation client at `central_uri`.
    /// Returns the decision from `enforce` so the HITL-5 tests can assert on
    /// the attached response headers. Requires Postgres (gated like the other
    /// enforcer tests).
    async fn run_enforce_with_policy(
        cedar_source: &str,
        central_uri: Option<&str>,
    ) -> EnforcerDecision {
        use agentum_core::models::agent::RegisterAgentRequest;
        use agentum_identity::proxy_token::ProxyTokenClaims;

        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let encryptor_arc = Arc::new(encryptor.clone());
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor.clone()));
        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist));
        let store = Arc::new(agentum_authz::MemoryPolicyStore::new());
        let policy = Arc::new(PolicyEngine::new(store.clone()).await.unwrap());
        let classifier = Arc::new(DataClassifier::new());
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));

        let tenant_id = uuid::Uuid::new_v4().to_string();
        let agent = registry
            .register(
                RegisterAgentRequest {
                    name: "hitl-agent".to_string(),
                    owner_email: "ops@example.test".to_string(),
                    purpose: "unit-test".to_string(),
                    ..Default::default()
                },
                &tenant_id,
            )
            .await
            .expect("register hitl-agent")
            .0;

        store
            .put_policy(agentum_authz::PolicyPutRequest {
                tenant_id: tenant_id.clone(),
                agent_id: agent.agent_id.to_string(),
                cedar_source: cedar_source.to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        policy.reload_tenant(&tenant_id).await.expect("reload");

        let hitl_client = central_uri.map(|uri| {
            Arc::new(crate::hitl_escalation::GatewayHitlClient::new(
                reqwest::Client::new(),
                crate::hitl_escalation::GatewayHitlConfig {
                    central_url: uri.to_string(),
                    operator_email: "gateway@example.com".to_string(),
                    operator_role: "operator".to_string(),
                    operator_tenant: tenant_id.clone(),
                    operator_secret_bytes: vec![0x42u8; 32],
                },
            ))
        });

        let enforcer = EnforcerPipeline::new_with_identity_and_hitl(
            verifier,
            policy,
            classifier,
            recorder,
            encryptor_arc,
            registry,
            EnforcerIdentityMode::RequireAuth,
            hitl_client,
        );

        let now = chrono::Utc::now().timestamp();
        let token = encryptor
            .proxy_token_encrypt(&ProxyTokenClaims {
                agent_id: agent.agent_id,
                tenant_id: tenant_id.clone(),
                session_id: uuid::Uuid::new_v4(),
                issued_at: now,
                expires_at: now + 3600,
            })
            .expect("encrypt token");

        let ctx = RequestContext {
            authorization: None,
            proxy_authorization: Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{token}:x"))
            )),
            user_agent: None,
            body: "hello".to_string(),
            target_host: "api.openai.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            source_ip: None,
        };

        enforcer.enforce(&ctx).await
    }

    /// A require_hitl deny must AWAIT the central create and attach
    /// `X-Agentum-Hitl-Request-Id` to the 403. Verifies the POST is issued.
    #[tokio::test]
    async fn require_hitl_deny_creates_request_and_attaches_request_id() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/v1/hitl/service/requests"))
            .and(wiremock::matchers::header_exists("x-agentum-operator"))
            .respond_with(
                wiremock::ResponseTemplate::new(201)
                    .set_body_string(r#"{"request_id":"req-abc","status":"pending"}"#),
            )
            .expect(1)
            .mount(&server)
            .await;

        // No permit + a require_hitl forbid → Deny carrying the advice.
        let decision = run_enforce_with_policy(
            r#"@advice("require_hitl") forbid(principal, action, resource);"#,
            Some(&server.uri()),
        )
        .await;

        match decision {
            EnforcerDecision::Deny {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, 403);
                let id = headers
                    .iter()
                    .find(|(k, _)| k == "X-Agentum-Hitl-Request-Id")
                    .map(|(_, v)| v.as_str());
                assert_eq!(
                    id,
                    Some("req-abc"),
                    "403 must carry X-Agentum-Hitl-Request-Id, got headers={headers:?}"
                );
            }
            other => panic!("expected Deny, got {other:?}"),
        }
        // `.expect(1)` on the mock verifies the POST was issued on drop.
    }

    /// When the central create fails (non-2xx), the deny still returns 403 but
    /// carries `X-Agentum-Deny-Reason: require_hitl_create_failed` instead.
    #[tokio::test]
    async fn require_hitl_deny_with_create_failure_attaches_deny_reason() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;

        let decision = run_enforce_with_policy(
            r#"@advice("require_hitl") forbid(principal, action, resource);"#,
            Some(&server.uri()),
        )
        .await;

        match decision {
            EnforcerDecision::Deny {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, 403);
                let reason = headers
                    .iter()
                    .find(|(k, _)| k == "X-Agentum-Deny-Reason")
                    .map(|(_, v)| v.as_str());
                assert_eq!(
                    reason,
                    Some("require_hitl_create_failed"),
                    "failed create must mark the deny, got headers={headers:?}"
                );
            }
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    /// A deny WITHOUT require_hitl advice must NOT escalate — no POST issued,
    /// no extra headers. The mock asserts zero calls.
    #[tokio::test]
    async fn deny_without_require_hitl_does_not_escalate() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(201))
            .expect(0)
            .mount(&server)
            .await;

        // Plain forbid, no advice → Deny with no escalation.
        let decision = run_enforce_with_policy(
            r#"forbid(principal, action, resource);"#,
            Some(&server.uri()),
        )
        .await;

        match decision {
            EnforcerDecision::Deny {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, 403);
                assert!(
                    headers.is_empty(),
                    "non-HITL deny must carry no extra headers, got {headers:?}"
                );
            }
            other => panic!("expected Deny, got {other:?}"),
        }
        // `.expect(0)` verifies no POST was issued on drop.
    }
}
