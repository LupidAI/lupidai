use std::sync::Arc;
use std::time::Instant;

use agentum_audit::FlightRecorder;
use agentum_authn::JwtVerifier;
use agentum_authz::{
    mix_context_fingerprint, mix_mcp_identity, AgentCedarContext, AuthzDecision, AuthzRequest,
    DataClassifier, Outcome, PolicyEngine,
};
use agentum_core::models::agent::GovernancePosture;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::SYSTEM_TENANT_ID_STR;
use agentum_identity::AgentRegistry;
use agentum_policy_model::context::{
    self as cedar_context, BuiltContext, CallMeta, McpHint, Plane,
};
use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::mcp::McpDirectory;
use tracing::Instrument;

use crate::protocol::{
    extract_tool_name, McpRequest, METHOD_RESOURCES_READ, METHOD_TOOLS_CALL, METHOD_TOOLS_LIST,
};

/// Decision returned by the MCP enforcer.
#[derive(Debug)]
pub enum McpDecision {
    Allow {
        agent_id: String,
        session_id: String,
        tenant_id: String,
    },
    Deny {
        reason: String,
        /// The deciding agent's `governance_posture` (GOVERNED-CAPABILITY-
        /// LIFECYCLE Phase 4 W7). The gateway uses this to override its
        /// process-wide `enforce` flag per-request:
        ///
        /// * `Some(Observe)` → forward-with-log even under global enforce
        ///   (the agent is learning),
        /// * `Some(Enforce)` → block regardless of the global flag,
        /// * `None` (inherit / NULL) → follow the global `enforce` flag
        ///   (EXACT legacy behavior).
        ///
        /// `None` here also covers denials raised BEFORE the agent row is
        /// resolved (context-resolution failures after a valid token): those
        /// keep the legacy global-flag semantics, so they carry `None`.
        /// Authentication failures are [`McpDecision::Unauthenticated`].
        posture: Option<GovernancePosture>,
    },
    /// The caller presented no valid agent credential: no `Bearer` token, or
    /// one that fails verification. Unlike [`McpDecision::Deny`], this is never
    /// relaxed by observe mode (global, or an agent's `governance_posture`):
    /// observe skips policy denies, not authentication. Forwarding such a
    /// request would make the gateway an open relay to any URL named in
    /// `X-Mcp-Upstream-Url`. The gateway answers 401.
    Unauthenticated { reason: String },
}

/// US-7d-2 (GAP-4): the observe-marker fields for an ungoverned (custom) MCP
/// server deny on the gateway plane. Mirrors what R22 ships in
/// `emit_mcp_custom_server_observed` so central's audit-ingest upsert
/// (US-7d-1) creates a scope-attributed pending proposal. `scope_*` are empty
/// when the request carries no resolvable primary dimension (parity with R22's
/// "no primary dim declared" fallback — a scope-less proposal is still created).
struct CustomServerObserve {
    /// Registered server name for the upstream URL, if any. `None` for a truly
    /// custom/unregistered server → the URL is used as the identifier.
    server_name: Option<String>,
    /// The observed upstream URL (always present).
    server_url: String,
    /// Resolved scope dimension (e.g. `customer_id`), or empty when none.
    scope_dimension: String,
    /// Resolved scope value for `scope_dimension`, or empty when none.
    scope_value: String,
}

/// Input context for a single MCP JSON-RPC request.
pub struct McpRequestContext {
    pub authorization: Option<String>,
    pub request: McpRequest,
    pub upstream_url: String,
    /// Registered server name for `upstream_url`, resolved by the gateway via
    /// `McpServerStore::server_name_by_url_cached` before the enforcer runs.
    /// `None` when the URL is not registered; Cedar
    /// policies that gate on `context.mcp_server_name` will simply not match.
    pub mcp_server_name: Option<String>,
    /// Canonical registered `server_id` for `upstream_url` (MCP-REDESIGN Phase 2b
    /// item 1), resolved by the gateway alongside `mcp_server_name`. When `Some`,
    /// the enforcer evaluates the canonical resource `mcp/{server_id}/{tool}`
    /// first and falls back to the bare tool resource (dual-accept) so existing
    /// gateway-plane policies keyed on the bare tool keep matching. `None` when
    /// the URL is not registered → canonical == bare.
    pub mcp_server_id: Option<String>,
}

/// Stateless enforcer pipeline for MCP requests.
/// Mirrors EnforcerPipeline from agentum-gateway: authn → authz → classify → audit.
///
/// # Pipeline stages and Prometheus histograms
///
/// 1. **Pre-auth prep** (sync, before any await): map MCP method → Cedar (action, resource).
/// 2. **AuthN** (`agentum_mcp_authn_duration_ms`): XOR8 blocklist + moka + EdDSA.
/// 3. **AuthZ** (`agentum_mcp_authz_duration_ms`): Cedar two-phase cache-then-eval.
/// 4. **Classify** (`agentum_mcp_classify_duration_ms`): Aho-Corasick PII scan.
/// 5. **Total** (`agentum_mcp_enforce_duration_ms`): end-to-end enforce latency.
///
/// # Tracing
///
/// Each stage emits a child span: `mcp_authn`, `mcp_authz`, `mcp_classify`.
/// Spans use `future.instrument(span)` so they are `Send`-safe across Tokio's scheduler.
pub struct McpEnforcerPipeline {
    verifier: Arc<JwtVerifier>,
    policy: Arc<PolicyEngine>,
    classifier: Arc<DataClassifier>,
    recorder: Arc<FlightRecorder>,
    /// Agent registry, used to resolve the agent's Cedar entity context
    /// (capabilities / status / declared_tools) post-auth (GR-05). Moka-cached
    /// so the lookup is ~200 ns hot.
    registry: Arc<AgentRegistry>,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W1 — MCP server/tool grant store.
    /// When `Some`, a Cedar-Allowed `tools/call` is additionally fenced against
    /// the agent's `mcp_server_access` grant (server-level AND per-tool
    /// `allowed_tools`) BEFORE the enforcer returns Allow. This closes the
    /// gateway-path MCP bypass where a permissive Cedar policy let an agent call
    /// a tool it was never granted (the gateway only filtered `tools/list`,
    /// never blocked an ungranted `tools/call`). The grant IS the tool-level
    /// policy — parity with the R22 (`check_mcp_canonical_grant`) and central
    /// (`apply_mcp_server_access_fence`) fences.
    ///
    /// `None` preserves EXACT legacy behavior (no grant fence) for any caller
    /// that constructs the pipeline without a server store — e.g. tests or
    /// deployments that have not wired the grant tables.
    server_store: Option<Arc<crate::McpServerStore>>,
}

impl McpEnforcerPipeline {
    /// Construct a pipeline WITHOUT the MCP grant fence (legacy behavior). The
    /// grant fence (W1) is only active when built via [`Self::with_server_store`].
    pub fn new(
        verifier: Arc<JwtVerifier>,
        policy: Arc<PolicyEngine>,
        classifier: Arc<DataClassifier>,
        recorder: Arc<FlightRecorder>,
        registry: Arc<AgentRegistry>,
    ) -> Self {
        Self {
            verifier,
            policy,
            classifier,
            recorder,
            registry,
            server_store: None,
        }
    }

    /// As [`Self::new`], but wires the MCP server/tool grant store so a
    /// Cedar-Allowed `tools/call` is fenced against the agent's grant
    /// (GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W1). Production deployments use
    /// this so the gateway path enforces the per-tool grant.
    pub fn with_server_store(
        verifier: Arc<JwtVerifier>,
        policy: Arc<PolicyEngine>,
        classifier: Arc<DataClassifier>,
        recorder: Arc<FlightRecorder>,
        registry: Arc<AgentRegistry>,
        server_store: Arc<crate::McpServerStore>,
    ) -> Self {
        Self {
            verifier,
            policy,
            classifier,
            recorder,
            registry,
            server_store: Some(server_store),
        }
    }

    pub async fn enforce(&self, ctx: &McpRequestContext) -> McpDecision {
        let enforce_start = Instant::now();

        let token_str = match ctx
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
        {
            Some(t) => t.to_string(),
            None => {
                // C-4: no credential → refused in every mode (see
                // `McpDecision::Unauthenticated`).
                return McpDecision::Unauthenticated {
                    reason: "missing Bearer token".to_string(),
                };
            }
        };

        // ── Pre-auth: map MCP method → Cedar (action, resource) (no claims needed) ──
        // Computed before verify() so this synchronous mapping runs before the async
        // await, shortening the post-verify critical path.
        let (action, resource) = mcp_action_resource(&ctx.request);

        // ── Step 1: AuthN ──────────────────────────────────────────────────────────────────────
        let authn_start = Instant::now();
        let claims = match self
            .verifier
            .verify(&token_str)
            .instrument(tracing::info_span!("mcp_authn"))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                metrics::histogram!(
                    "agentum_mcp_authn_duration_ms",
                    "outcome" => "deny"
                )
                .record(authn_start.elapsed().as_secs_f64() * 1000.0);
                self.recorder
                    .emit(AuditEvent {
                        event_type: AuditEventType::AuthFailed,
                        tenant_id: SYSTEM_TENANT_ID_STR.to_string(),
                        outcome: "denied".to_string(),
                        detail: serde_json::json!({
                            "error": e.to_string(),
                            "mcp_method": ctx.request.method,
                        }),
                        ..AuditEvent::default()
                    })
                    .await;
                // C-4: an invalid credential is refused in every mode.
                return McpDecision::Unauthenticated {
                    reason: format!("authentication failed: {e}"),
                };
            }
        };
        metrics::histogram!(
            "agentum_mcp_authn_duration_ms",
            "outcome" => "allow"
        )
        .record(authn_start.elapsed().as_secs_f64() * 1000.0);

        let agent_id = claims.agent_id.clone();
        let session_id = claims.session_id.clone();

        // ── GR-05: resolve the agent's Cedar entity context post-auth ──
        // No LocalDevice carve-out on this plane — every principal is an
        // authenticated agent, so a missing/cross-tenant/unavailable row
        // fails CLOSED. `claims.agent_id` is a String UUID.
        let lookup = match uuid::Uuid::parse_str(&agent_id) {
            Ok(uuid) => self.registry.lookup(&uuid).await,
            // A non-UUID agent_id cannot match a registered agent — treat as
            // not-found (fail closed) via a synthetic AgentNotFound.
            Err(_) => Err(agentum_core::AgentumError::AgentNotFound(agent_id.clone())),
        };
        let mut agent_ctx =
            match agentum_authz::agent_cedar_context_from_lookup(lookup, &claims.tenant_id) {
                Ok(ctx) => ctx,
                Err((reason, _status)) => {
                    self.recorder
                        .emit(AuditEvent {
                            agent_id: agent_id.clone(),
                            tenant_id: claims.tenant_id.clone(),
                            event_type: AuditEventType::McpToolDeny,
                            session_id: session_id.clone(),
                            actor: agent_id.clone(),
                            tool: ctx.request.method.clone(),
                            outcome: "denied".to_string(),
                            detail: serde_json::json!({
                                "mcp_method": ctx.request.method,
                                "reason": reason,
                                // DenyCode::NoPolicy wire form — the agent row
                                // carrying the policy context is absent.
                                "deny_code": "deny_no_policy",
                            }),
                            user_id: claims.user.as_ref().map(|u| u.id.clone()),
                            user_email: claims.user.as_ref().map(|u| u.email.clone()),
                            user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                            ..AuditEvent::default()
                        })
                        .await;
                    metrics::histogram!(
                        "agentum_mcp_enforce_duration_ms",
                        "outcome" => "deny"
                    )
                    .record(enforce_start.elapsed().as_secs_f64() * 1000.0);
                    // Agent row unresolved (absent / cross-tenant / infra) →
                    // posture unknown; gateway follows the global flag (legacy).
                    return McpDecision::Deny {
                        reason,
                        posture: None,
                    };
                }
            };

        // Resolved agent posture (W7) — drives the gateway's per-request
        // forward-vs-block override and the W6 fence below. `None` (NULL /
        // inherit) keeps EXACT legacy behavior.
        let posture = agent_ctx.governance_posture;

        // ── W6: pre-Cedar declared-tools posture fence ───────────────────────
        // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 — the gateway-plane twin of the
        // PDP/R22 declared-tools fence (`agentum-pdp/src/engine.rs`). For a
        // `tools/call`, the bare tool name is `resource`. Branch on the agent's
        // posture BEFORE Cedar is consulted:
        //   * Deny      → short-circuit to `McpDecision::Deny` with
        //                 `deny_declared_tools_mismatch` (enforce: undeclared
        //                 tool, or empty-declared deny-all).
        //   * WouldDeny → emit a would-block audit and PROCEED (observe: learn
        //                 safely without blocking).
        //   * Allow     → continue to Cedar.
        // `None` (inherit) is byte-for-byte the legacy fence: empty declared =
        // unconstrained (Allow), non-empty = block undeclared (Deny). So an
        // agent that never adopted the lifecycle is unchanged.
        if action == "mcp.tool.call" {
            match agentum_authz::check_declared_tools_with_posture(
                &agent_ctx.declared_tools,
                &resource,
                posture,
            ) {
                agentum_authz::PostureDecision::Allow => {}
                agentum_authz::PostureDecision::WouldDeny(mismatch) => {
                    // Observe: record the gap, do not block.
                    self.recorder
                        .emit(AuditEvent {
                            agent_id: agent_id.clone(),
                            tenant_id: claims.tenant_id.clone(),
                            event_type: AuditEventType::McpToolDeny,
                            session_id: session_id.clone(),
                            actor: agent_id.clone(),
                            tool: ctx.request.method.clone(),
                            resource: resource.clone(),
                            outcome: "would_block".to_string(),
                            detail: serde_json::json!({
                                "mcp_method": ctx.request.method,
                                "reason": format!(
                                    "tool '{}' is not in agent's declared_tools",
                                    mismatch.tool_name
                                ),
                                "fence": "declared_tools",
                                "posture": "observe",
                                "deny_code":
                                    agentum_authz::DenyCode::DeclaredToolsMismatch.as_str(),
                            }),
                            user_id: claims.user.as_ref().map(|u| u.id.clone()),
                            user_email: claims.user.as_ref().map(|u| u.email.clone()),
                            user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                            ..AuditEvent::default()
                        })
                        .await;
                }
                agentum_authz::PostureDecision::Deny(mismatch) => {
                    self.recorder
                        .emit(AuditEvent {
                            agent_id: agent_id.clone(),
                            tenant_id: claims.tenant_id.clone(),
                            event_type: AuditEventType::McpToolDeny,
                            session_id: session_id.clone(),
                            actor: agent_id.clone(),
                            tool: ctx.request.method.clone(),
                            resource: resource.clone(),
                            outcome: "denied".to_string(),
                            detail: serde_json::json!({
                                "mcp_method": ctx.request.method,
                                "reason": format!(
                                    "tool '{}' is not in agent's declared_tools",
                                    mismatch.tool_name
                                ),
                                "fence": "declared_tools",
                                "deny_code":
                                    agentum_authz::DenyCode::DeclaredToolsMismatch.as_str(),
                            }),
                            user_id: claims.user.as_ref().map(|u| u.id.clone()),
                            user_email: claims.user.as_ref().map(|u| u.email.clone()),
                            user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                            ..AuditEvent::default()
                        })
                        .await;
                    metrics::histogram!(
                        "agentum_mcp_enforce_duration_ms",
                        "outcome" => "deny"
                    )
                    .record(enforce_start.elapsed().as_secs_f64() * 1000.0);
                    return McpDecision::Deny {
                        reason: format!(
                            "tool '{}' is not in agent's declared_tools",
                            mismatch.tool_name
                        ),
                        posture,
                    };
                }
            }
        }

        // ── Step 2: AuthZ (two-phase) ──────────────────────────────────────────────────────────
        // Phase A: cache lookup keyed by the context digest.
        // Phase B: only on cache miss, run Cedar.
        //
        // R23: the cache key is the digest of the WHOLE context Cedar sees
        // (arguments, MCP identity, session, user). Before R23 it was four
        // chosen fields, which was only sound while the context had no
        // arguments: two calls of one tool with different arguments must never
        // share a decision.
        let trust_level_str = claims.trust_level.as_str();

        // GR-05: enrich the resolved context with the MCP inventory the
        // gateway already pre-resolved — no new query. Mapping the tool's
        // resource → server makes `resource.mcp_server.*` policies match, the
        // same shape `build_entities` expects.
        if let Some(name) = ctx.mcp_server_name.as_deref() {
            agent_ctx.mcp_servers.insert(
                name.to_string(),
                agentum_authz::OwnedMcpServerView {
                    name: name.to_string(),
                    url: ctx.upstream_url.clone(),
                    ..Default::default()
                },
            );
            agent_ctx
                .tool_to_server
                .insert(resource.clone(), name.to_string());
        }
        let agent_ctx_fp = agent_ctx.fingerprint();

        // R23 §7: the complete context v3 of this request, built BEFORE the
        // cache probe because its digest is the cache key: a `tools/call`
        // carries its projected arguments, the resolved MCP identity
        // (`context.mcp.*`, which places `mcp.tool.call` under the canonical
        // `tool:mcp:<server>:<tool>` chain) and the tool's descriptor; every
        // other method is an `mcp_wire` request. The legacy flat keys keep
        // their values. `trust_level` is the string form, as in the hash.
        let user_json = claims.user.as_ref().map(|user| {
            serde_json::json!({
                "id": user.id,
                "email": user.email,
                "trust": user.trust.as_str(),
                "attributes": user.attributes,
            })
        });
        let cedar = mcp_cedar_requests(
            ctx,
            &resource,
            &session_id,
            trust_level_str,
            user_json.as_ref(),
        );
        let context_hash = mix_context_fingerprint(cedar.base.digest, agent_ctx_fp);
        let cache_hash = mix_mcp_identity(context_hash, &cedar.base.value);

        let authz_start = Instant::now();
        let authz_span = tracing::info_span!(
            "mcp_authz",
            agent_id = %agent_id,
            action = %action,
        );

        // ── MCP-REDESIGN Phase 2b item 1: canonical resource + dual-accept ──
        // For a registered tools/call, the canonical resource is
        // `mcp/{server_id}/{tool}`; the bare `resource` is the legacy tool name.
        // We evaluate the canonical form first and fall back to the bare form so
        // existing gateway-plane Cedar policies (keyed on the bare tool) keep
        // matching during/after the transition. The two resource strings are
        // distinct DecisionKey components, so their cache entries never collide.
        let canonical_resource: Option<String> = match (&ctx.mcp_server_id, action.as_str()) {
            (Some(sid), "mcp.tool.call") => Some(format!("mcp/{sid}/{resource}")),
            _ => None,
        };

        // R23: a `tools/call` context carries the call's arguments, so a
        // cache keyed on it gets a new entry for almost every call, and the
        // engine's decision cache is never evicted: a client could grow it
        // without bound. `tools/call` is evaluated uncached; the other
        // methods (no arguments) keep the cache.
        let use_cache = ctx.request.method != METHOD_TOOLS_CALL;
        let decision = {
            // Phase A — cache probe (canonical first, then bare; both sync).
            let cached = if use_cache {
                canonical_resource
                    .as_deref()
                    .and_then(|cr| {
                        self.policy.check_cached(
                            &claims.tenant_id,
                            &agent_id,
                            &action,
                            cr,
                            cache_hash,
                        )
                    })
                    .or_else(|| {
                        self.policy.check_cached(
                            &claims.tenant_id,
                            &agent_id,
                            &action,
                            &resource,
                            cache_hash,
                        )
                    })
            } else {
                None
            };
            if let Some(cached) = cached {
                cached
            } else {
                let cedar_ctx = cedar.base.value.clone();
                // Evaluate the canonical resource first when present; else bare.
                let primary_resource = canonical_resource.as_deref().unwrap_or(resource.as_str());
                let authz_req = AuthzRequest {
                    tenant_id: &claims.tenant_id,
                    agent_id: &agent_id,
                    action: &action,
                    resource: primary_resource,
                    context: cedar_ctx.clone(),
                    context_hash,
                    // MCP enforcer has no manifest-resolver yet; empty for v1.
                    dimensions: std::collections::BTreeMap::new(),
                };
                let mut d = self
                    .evaluate(&authz_req, &agent_ctx, use_cache)
                    .instrument(authz_span)
                    .await;
                // Dual-accept fallback: a DENY on the canonical resource that
                // differs from the bare tool re-evaluates the legacy bare-tool
                // resource so an existing bare-keyed permit still allows.
                //
                // SECURITY (MCP-LIFECYCLE 2026-06-18): only fall back when the
                // canonical deny was an IMPLICIT default-deny (`rule_id == None`
                // — no policy matched, the migration case where a tenant has a
                // legacy bare permit but no canonical policy yet). An EXPLICIT
                // canonical `forbid` (`rule_id == Some`) is AUTHORITATIVE and
                // must NOT be re-opened by a stale bare-name permit — otherwise
                // a pre-redesign `permit(tool:write_file)` silently overrides a
                // deliberate `forbid(mcp/<sid>/write_file)`.
                if d.outcome == Outcome::Deny && canonical_resource.is_some() && d.rule_id.is_none()
                {
                    let bare_req = AuthzRequest {
                        tenant_id: &claims.tenant_id,
                        agent_id: &agent_id,
                        action: &action,
                        resource: &resource,
                        context: cedar_ctx,
                        context_hash,
                        dimensions: std::collections::BTreeMap::new(),
                    };
                    let bare_d = self.evaluate(&bare_req, &agent_ctx, use_cache).await;
                    if bare_d.outcome == Outcome::Allow {
                        d = bare_d;
                    }
                }
                // GR-05: background_warm_after_miss REMOVED — the warm task
                // replays triples through context-blind `evaluate`, whose
                // entries can never match fingerprint-bearing keys.
                d
            }
        };

        // R23 §7: a tool whose descriptor makes it a shell yields program
        // requests (`tool:<name>:<bin>…`, `tool:<name>:@unanalyzable`). They
        // are evaluated FORBID-ONLY: only a deny a `forbid` produced denies the
        // call, so an existing policy that permits the tool and has no permit
        // for its programs keeps working. `AGENTUM_PROGRAM_FACTS=off` skips them.
        let decision = if decision.outcome == Outcome::Allow && program_facts_enabled() {
            self.program_forbid(
                &claims.tenant_id,
                &agent_id,
                &resource,
                &cedar.programs,
                agent_ctx_fp,
                &agent_ctx,
            )
            .unwrap_or(decision)
        } else {
            decision
        };

        let authz_outcome = if decision.outcome == Outcome::Allow {
            "allow"
        } else {
            "deny"
        };
        metrics::histogram!(
            "agentum_mcp_authz_duration_ms",
            "outcome" => authz_outcome
        )
        .record(authz_start.elapsed().as_secs_f64() * 1000.0);

        if decision.outcome == Outcome::Deny {
            // Capture decision-trace fields BEFORE moving
            // out of `decision` (rule_id is taken below).
            let policy_hash_hex = agentum_authz::policy_hash_hex(&decision.policy_hash);
            let advice_clone = decision.advice.clone();
            let decision_source_str = decision.decision_source.as_str().to_string();
            self.recorder
                .emit(AuditEvent {
                    agent_id: agent_id.clone(),
                    tenant_id: claims.tenant_id.clone(),
                    event_type: AuditEventType::McpToolDeny,
                    session_id: session_id.clone(),
                    actor: agent_id.clone(),
                    tool: ctx.request.method.clone(),
                    resource: resource.clone(),
                    outcome: "denied".to_string(),
                    rule_id: decision.rule_id,
                    policy_hash: policy_hash_hex,
                    advice: advice_clone,
                    decision_source: decision_source_str,
                    detail: serde_json::json!({
                        "mcp_method": ctx.request.method,
                        "reason": decision.reason,
                    }),
                    user_id: claims.user.as_ref().map(|u| u.id.clone()),
                    user_email: claims.user.as_ref().map(|u| u.email.clone()),
                    user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                    ..AuditEvent::default()
                })
                .await;
            metrics::histogram!(
                "agentum_mcp_enforce_duration_ms",
                "outcome" => "deny"
            )
            .record(enforce_start.elapsed().as_secs_f64() * 1000.0);
            return McpDecision::Deny {
                reason: decision
                    .reason
                    .unwrap_or_else(|| "policy denied".to_string()),
                // W7: carry the resolved posture so the gateway can forward
                // (observe) or block (enforce) independent of the global flag.
                posture,
            };
        }

        // ── W1: MCP grant fence (post-Cedar-Allow, BEFORE returning Allow) ────
        // GOVERNED-CAPABILITY-LIFECYCLE Phase 4. Cedar said Allow; now enforce
        // the agent's MCP grant for a `tools/call`. The grant tables
        // (`mcp_server_access` + per-server `allowed_tools`) ARE the tool-level
        // policy — a permissive Cedar policy must NOT let an agent invoke a tool
        // it was never granted. This closes the gateway-path MCP bypass
        // (`gateway.rs` only filtered `tools/list`, never blocked an ungranted
        // `tools/call`). Parity with R22's `check_mcp_canonical_grant` and the
        // central `apply_mcp_server_access_fence`.
        //
        // Skipped entirely when no `server_store` is wired (`new` constructor →
        // legacy behavior) OR when the URL is not registered (`ServerNotRegistered`
        // / `ServerDisabled` are server-registration concerns the gateway already
        // surfaces, not a grant decision — left to the gateway's existing
        // handling to avoid double-enforcement / behavior drift). Only an
        // explicit per-tool / per-server grant MISS denies here.
        if action == "mcp.tool.call" {
            if let Some(store) = self.server_store.as_ref() {
                match store
                    .check_access_cached(
                        &agent_id,
                        &ctx.upstream_url,
                        Some(resource.as_str()),
                        &claims.tenant_id,
                    )
                    .await
                {
                    Ok(crate::AccessCheck::AgentNotAuthorized) => {
                        // GAP-4: this is an UNGOVERNED (server-not-granted)
                        // server — tag the observe marker so central creates a
                        // pending proposal (observe→approve loop, all planes).
                        let (scope_dimension, scope_value) =
                            resolve_primary_scope(claims.user.as_ref());
                        let observe = CustomServerObserve {
                            server_name: ctx.mcp_server_name.clone(),
                            server_url: ctx.upstream_url.clone(),
                            scope_dimension,
                            scope_value,
                        };
                        return self
                            .deny_grant(
                                ctx,
                                &claims.tenant_id,
                                &agent_id,
                                &session_id,
                                &resource,
                                "agent not granted access to this MCP server",
                                claims.user.as_ref().map(|u| u.id.clone()),
                                claims.user.as_ref().map(|u| u.email.clone()),
                                claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                                posture,
                                enforce_start,
                                Some(observe),
                            )
                            .await;
                    }
                    Ok(crate::AccessCheck::ToolNotAllowed { tool }) => {
                        return self
                            .deny_grant(
                                ctx,
                                &claims.tenant_id,
                                &agent_id,
                                &session_id,
                                &resource,
                                &format!("tool '{tool}' is not granted on this MCP server"),
                                claims.user.as_ref().map(|u| u.id.clone()),
                                claims.user.as_ref().map(|u| u.email.clone()),
                                claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                                posture,
                                enforce_start,
                                // Governed server, only a per-tool grant miss →
                                // NOT a custom server; no observe marker.
                                None,
                            )
                            .await;
                    }
                    // Allowed / not-registered / disabled / lookup error → do
                    // not deny here (registration concerns + grant pass-through
                    // fall to the gateway's existing handling). Fail-OPEN on a
                    // lookup error mirrors the gateway's observe fallback; the
                    // gateway re-runs the same check and fails-closed under
                    // `enforce` for the registration cases.
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(
                            agent_id = %agent_id,
                            error = %e,
                            "W1 MCP grant fence: access check error — deferring to gateway"
                        );
                    }
                }
            }
        }

        // ── Step 3: Classify outbound params ──────────────────────────────────────────────────
        // `scan()` is synchronous — `in_scope` is correct here (no await).
        if let Some(params_str) = ctx.request.params.as_ref().map(|p| p.to_string()) {
            let classify_start = Instant::now();
            let scan = tracing::info_span!("mcp_classify").in_scope(|| {
                self.classifier
                    .scan(&params_str, &claims.data_classes_cleared)
            });
            metrics::histogram!("agentum_mcp_classify_duration_ms")
                .record(classify_start.elapsed().as_secs_f64() * 1000.0);

            if scan.should_redact {
                self.recorder
                    .emit(AuditEvent {
                        agent_id: agent_id.clone(),
                        tenant_id: claims.tenant_id.clone(),
                        event_type: AuditEventType::DataRedacted,
                        session_id: session_id.clone(),
                        actor: agent_id.clone(),
                        outcome: "redacted".to_string(),
                        detail: serde_json::json!({
                            "classes": scan.redaction_fields,
                            "mcp_method": ctx.request.method,
                        }),
                        user_id: claims.user.as_ref().map(|u| u.id.clone()),
                        user_email: claims.user.as_ref().map(|u| u.email.clone()),
                        user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                        ..AuditEvent::default()
                    })
                    .await;
            }
        }

        // ── Step 4: Allow audit event ──────────────────────────────────────────────────────────
        // Record policy_hash + decision_source so an
        // auditor can later answer "which policy version produced this allow?"
        // and "did this come from cache or full evaluation?".
        let allow_policy_hash = agentum_authz::policy_hash_hex(&decision.policy_hash);
        let allow_advice = decision.advice.clone();
        let allow_decision_source = decision.decision_source.as_str().to_string();
        self.recorder
            .emit(AuditEvent {
                agent_id: agent_id.clone(),
                tenant_id: claims.tenant_id.clone(),
                event_type: AuditEventType::McpToolCall,
                session_id: session_id.clone(),
                actor: agent_id.clone(),
                tool: ctx.request.method.clone(),
                resource: resource.clone(),
                outcome: "allowed".to_string(),
                rule_id: decision.rule_id,
                policy_hash: allow_policy_hash,
                advice: allow_advice,
                decision_source: allow_decision_source,
                user_id: claims.user.as_ref().map(|u| u.id.clone()),
                user_email: claims.user.as_ref().map(|u| u.email.clone()),
                user_trust: claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
                ..AuditEvent::default()
            })
            .await;

        metrics::histogram!(
            "agentum_mcp_enforce_duration_ms",
            "outcome" => "allow"
        )
        .record(enforce_start.elapsed().as_secs_f64() * 1000.0);

        McpDecision::Allow {
            agent_id,
            session_id,
            tenant_id: claims.tenant_id.clone(),
        }
    }

    /// One Cedar evaluation with the agent's entity context: through the
    /// decision cache when `cached`, else fresh (see `enforce` for which).
    async fn evaluate(
        &self,
        req: &AuthzRequest<'_>,
        agent_ctx: &AgentCedarContext,
        cached: bool,
    ) -> AuthzDecision {
        if cached {
            self.policy
                .evaluate_with_context_cached(req, Some(agent_ctx))
                .await
        } else {
            self.policy.evaluate_with_context(req, Some(agent_ctx))
        }
    }

    /// R23 §7: evaluate the program requests of a `tools/call` forbid-only.
    /// `Some(deny)` for the first request a `forbid` denies; `None` when
    /// none does. Uncached: a program request carries the call's arguments
    /// (see `enforce`).
    fn program_forbid(
        &self,
        tenant_id: &str,
        agent_id: &str,
        resource: &str,
        programs: &[(String, BuiltContext)],
        agent_ctx_fp: u64,
        agent_ctx: &AgentCedarContext,
    ) -> Option<AuthzDecision> {
        for (action, built) in programs {
            let req = AuthzRequest {
                tenant_id,
                agent_id,
                action,
                resource,
                context: built.value.clone(),
                context_hash: mix_context_fingerprint(built.digest, agent_ctx_fp),
                dimensions: std::collections::BTreeMap::new(),
            };
            let mut d = self.policy.evaluate_with_context(&req, Some(agent_ctx));
            if d.outcome == Outcome::Deny && !d.is_default_deny() {
                if d.reason.is_none() {
                    d.reason = Some(format!("{action} denied by policy"));
                }
                return Some(d);
            }
        }
        None
    }

    /// W1 grant-fence deny: emit an `McpToolDeny` audit row (same shape as the
    /// Cedar-deny path) with `deny_code = "deny_mcp_server_not_granted"` and
    /// return `McpDecision::Deny`. Factored out so the server-level and
    /// tool-level grant misses produce an identical audit shape. Takes the
    /// resolved user attribution fields directly (not the whole claims struct)
    /// so the helper stays decoupled from the claims type.
    #[allow(clippy::too_many_arguments)]
    async fn deny_grant(
        &self,
        ctx: &McpRequestContext,
        tenant_id: &str,
        agent_id: &str,
        session_id: &str,
        resource: &str,
        reason: &str,
        user_id: Option<String>,
        user_email: Option<String>,
        user_trust: Option<String>,
        posture: Option<GovernancePosture>,
        enforce_start: Instant,
        observe: Option<CustomServerObserve>,
    ) -> McpDecision {
        self.recorder
            .emit(AuditEvent {
                agent_id: agent_id.to_string(),
                tenant_id: tenant_id.to_string(),
                event_type: AuditEventType::McpToolDeny,
                session_id: session_id.to_string(),
                actor: agent_id.to_string(),
                tool: ctx.request.method.clone(),
                resource: resource.to_string(),
                outcome: "denied".to_string(),
                detail: build_grant_deny_detail(&ctx.request.method, reason, observe.as_ref()),
                user_id,
                user_email,
                user_trust,
                ..AuditEvent::default()
            })
            .await;
        metrics::histogram!(
            "agentum_mcp_enforce_duration_ms",
            "outcome" => "deny"
        )
        .record(enforce_start.elapsed().as_secs_f64() * 1000.0);
        McpDecision::Deny {
            reason: reason.to_string(),
            // W7: thread the posture through the grant-fence deny too, so an
            // observe agent forwards-with-log and an enforce agent blocks
            // regardless of the gateway's global flag.
            posture,
        }
    }
}

/// Well-known primary scope dimensions, in resolution priority, for the
/// gateway-plane observe marker (GAP-4). The MCP gateway has no bundle
/// `identity_model_primary_key` (unlike R22), so we resolve the primary scope
/// from the session user's projected `attributes` best-effort: the customer
/// grain first, then the tier grain. This is agnostic (no framework-specific
/// keys) — the same generic dimensions the scope-access grant is keyed on.
const GATEWAY_PRIMARY_SCOPE_DIMS: [&str; 2] = ["customer_id", "user_tier"];

/// GAP-4: resolve the request's primary `(scope_dimension, scope_value)` from
/// the session user's attributes for the observe marker. Returns empty strings
/// when no well-known dimension is present (parity with R22's "no primary dim
/// declared" fallback — central still creates a scope-less proposal).
fn resolve_primary_scope(user: Option<&agentum_identity::SessionUser>) -> (String, String) {
    let Some(user) = user else {
        return (String::new(), String::new());
    };
    for dim in GATEWAY_PRIMARY_SCOPE_DIMS {
        if let Some(value) = user.attributes.get(dim).filter(|v| !v.is_empty()) {
            return (dim.to_string(), value.clone());
        }
    }
    (String::new(), String::new())
}

/// Build the `McpToolDeny` detail payload for a grant-fence deny. When
/// `observe` is `Some` (an ungoverned server-not-granted deny), the detail ALSO
/// carries the US-7d-2 (GAP-4) `custom_server_observed` marker + server/scope
/// fields, using the EXACT keys US-7d-1's audit-ingest upsert reads (parity
/// with the R22 emitter `proxy.rs::emit_mcp_custom_server_observed`).
fn build_grant_deny_detail(
    mcp_method: &str,
    reason: &str,
    observe: Option<&CustomServerObserve>,
) -> serde_json::Value {
    let mut detail = serde_json::json!({
        "mcp_method": mcp_method,
        "reason": reason,
        "fence": "mcp_grant",
        "deny_code": agentum_authz::DenyCode::DenyMcpServerNotGranted.as_str(),
    });
    if let Some(obs) = observe {
        // `server_id`/`server_name` fall back to the raw upstream URL when the
        // server is unregistered (the common custom case) so central still keys
        // a proposal off a stable identifier.
        let server_name = obs
            .server_name
            .clone()
            .unwrap_or_else(|| obs.server_url.clone());
        detail["custom_server_observed"] = serde_json::Value::Bool(true);
        detail["server_id"] = serde_json::Value::String(server_name.clone());
        detail["server_name"] = serde_json::Value::String(server_name);
        detail["server_url"] = serde_json::Value::String(obs.server_url.clone());
        detail["scope_dimension"] = serde_json::Value::String(obs.scope_dimension.clone());
        detail["scope_value"] = serde_json::Value::String(obs.scope_value.clone());
        detail["grant_denied"] = serde_json::Value::Bool(true);
    }
    detail
}

/// Map an MCP method to a Cedar (action, resource) pair.
fn mcp_action_resource(req: &McpRequest) -> (String, String) {
    match req.method.as_str() {
        METHOD_TOOLS_CALL => {
            let tool = req
                .params
                .as_ref()
                .and_then(|p| extract_tool_name(p))
                .unwrap_or("unknown")
                .to_string();
            ("mcp.tool.call".to_string(), tool)
        }
        METHOD_TOOLS_LIST => ("mcp.tools.list".to_string(), "mcp-server".to_string()),
        METHOD_RESOURCES_READ => {
            let uri = req
                .params
                .as_ref()
                .and_then(|p| p.get("uri"))
                .and_then(|u| u.as_str())
                .unwrap_or("unknown")
                .to_string();
            ("mcp.resource.read".to_string(), uri)
        }
        other => (
            format!("mcp.{}", other.replace('/', ".")),
            "mcp-server".to_string(),
        ),
    }
}

/// Kill switch for program requests on the cloud planes (R23 §7): `off`
/// (or `false` / `0`) evaluates the gateway's own request only.
pub const PROGRAM_FACTS_ENV: &str = "AGENTUM_PROGRAM_FACTS";

fn program_facts_enabled() -> bool {
    match std::env::var(PROGRAM_FACTS_ENV) {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "false" | "0"
        ),
        Err(_) => true,
    }
}

/// The Cedar requests of one MCP gateway request (R23 §7).
pub(crate) struct McpCedarRequests {
    /// The context of the request the gateway evaluates with its own action
    /// and resource (`mcp.tool.call` on `mcp/<sid>/<tool>` or `<tool>`).
    pub(crate) base: BuiltContext,
    /// `(action, context)` of each program and `@unanalyzable` request of a
    /// `tools/call` whose descriptor makes the tool a shell, in evaluation
    /// order. Evaluated forbid-only.
    pub(crate) programs: Vec<(String, BuiltContext)>,
}

/// The Cedar context of one request on the cloud MCP gateway: context v3
/// for the `mcp_gateway` plane. Every key is always present.
///
/// The keys the gateway sent before R23 keep their values:
///
/// - `mcp_method` — the JSON-RPC method;
/// - `upstream_url` (legacy, kept for any hand-written rule that reads it)
///   and `mcp_server_url` (its canonical alias);
/// - `session_id`, `trust_level` (the string form);
/// - `mcp_server_name` — the registered server name, or the EMPTY STRING
///   when the upstream URL is not registered (R21: a rule that reads a
///   missing key errors, and an erroring `forbid` denies).
///
/// A `tools/call` is described like a tool call on every other plane
/// (`agentum_llm_filter::describe::tool_call`): `arguments` (projected,
/// masked), `arguments_meta`, `arguments_text`, `arguments_hash`,
/// `descriptor`, and `mcp` = the server the GATEWAY routed the call to
/// (`registered`, `server_id`, the registered name) — never a name the
/// client supplied. An unregistered upstream is `~<host/path>`, so a rule on
/// `tool:mcp:github:*` cannot be satisfied by an upstream merely called
/// "github". `user` is there when the session is bound to a user.
pub(crate) fn mcp_cedar_requests(
    ctx: &McpRequestContext,
    tool: &str,
    session_id: &str,
    trust_level: &str,
    user: Option<&serde_json::Value>,
) -> McpCedarRequests {
    let (host, path) = url_host_path(&ctx.upstream_url);
    let server_name = ctx.mcp_server_name.as_deref().unwrap_or("");
    let server_id = ctx.mcp_server_id.as_deref().unwrap_or("");
    let is_tools_call = ctx.request.method == METHOD_TOOLS_CALL;
    let hint = McpHint {
        transport: "http",
        host: &host,
        path: &path,
        server_name,
        server_url: &ctx.upstream_url,
        server_id,
        method: &ctx.request.method,
        tool: if is_tools_call { tool } else { "" },
    };
    let meta = CallMeta {
        session_id,
        trust_level,
        session_active: true,
        user,
        mcp: Some(hint),
        ..CallMeta::default()
    };
    if !is_tools_call {
        return McpCedarRequests {
            base: cedar_context::mcp_wire(Plane::McpGateway, &meta),
            programs: Vec::new(),
        };
    }
    // The directory holds the one server the gateway resolved the upstream
    // URL to; nothing a client says can register another.
    let mut dir = McpDirectory::new();
    if !server_name.is_empty() {
        dir.add_server(server_name, server_id, &ctx.upstream_url);
    }
    let arguments = ctx
        .request
        .params
        .as_ref()
        .and_then(|p| p.get("arguments"))
        .map(serde_json::Value::to_string)
        .unwrap_or_default();
    let described = agentum_llm_filter::describe::tool_call(
        DescriptorSet::builtin(),
        &dir,
        Plane::McpGateway,
        tool,
        &arguments,
        &meta,
    );
    let mut requests = described.requests.into_iter();
    let base = match requests.next() {
        Some(base) => base.context,
        // A call always has a base request; should it not, the context is
        // still complete (fail closed on facts, not on shape).
        None => cedar_context::Ctx::new(
            Plane::McpGateway,
            agentum_policy_model::action::Family::McpTool,
            &meta,
        )
        .finish(),
    };
    McpCedarRequests {
        base,
        programs: requests.map(|r| (r.action, r.context)).collect(),
    }
}

/// Host (`host` or `host:port` when the URL names a port) and path of an
/// upstream URL; empty when it does not parse.
fn url_host_path(url: &str) -> (String, String) {
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let host = match (u.host_str(), u.port()) {
                (Some(h), Some(p)) => format!("{h}:{p}"),
                (Some(h), None) => h.to_string(),
                (None, _) => String::new(),
            };
            (host, u.path().to_string())
        }
        Err(_) => (String::new(), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_ctx(
        method: &str,
        params: serde_json::Value,
        upstream_url: &str,
        server: Option<(&str, &str)>,
    ) -> McpRequestContext {
        McpRequestContext {
            authorization: None,
            request: crate::protocol::McpRequest {
                jsonrpc: "2.0".into(),
                method: method.into(),
                params: Some(params),
                id: Some(serde_json::json!("1")),
            },
            upstream_url: upstream_url.to_string(),
            mcp_server_name: server.map(|(name, _)| name.to_string()),
            mcp_server_id: server.map(|(_, id)| id.to_string()),
        }
    }

    fn keys(v: &serde_json::Value) -> Vec<String> {
        v.as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// R23 §7 + R21: a `tools/call` on the MCP gateway carries context v3:
    /// the projected, masked arguments, the MCP identity the gateway routed
    /// the call to, and the legacy flat keys with their values. The key set
    /// is the same for a registered and an unregistered upstream, so a rule
    /// that reads `context.mcp_server_name` never errors on this plane.
    #[test]
    fn mcp_gateway_tools_call_has_arguments_and_mcp_facts() {
        let params = serde_json::json!({
            "name": "create_issue",
            "arguments": {"repo": "acme/prod", "title": "x", "token": "ghp_abcdefghijklmnop"},
        });
        let registered = request_ctx(
            METHOD_TOOLS_CALL,
            params.clone(),
            "https://mcp.github.example/mcp",
            Some(("github", "srv-gh")),
        );
        let built = mcp_cedar_requests(&registered, "create_issue", "s-1", "high", None);
        let v = &built.base.value;
        assert_eq!(v["v"], 3);
        assert_eq!(v["plane"], "mcp_gateway");
        assert_eq!(v["tool"], "create_issue");
        assert_eq!(v["arguments"]["repo"], "acme/prod");
        assert_eq!(v["arguments"]["token"], "<redacted>");
        assert_eq!(v["arguments_meta"]["present"], true);
        assert!(!built.base.arguments_hash.is_empty());
        assert_eq!(v["mcp"]["server"], "github");
        assert_eq!(v["mcp"]["tool"], "create_issue");
        assert_eq!(v["mcp"]["server_id"], "srv-gh");
        assert_eq!(v["mcp"]["registered"], true);
        assert_eq!(v["mcp"]["transport"], "http");
        assert_eq!(v["mcp"]["host"], "mcp.github.example");
        assert_eq!(v["mcp"]["path"], "/mcp");
        // Legacy flat keys, same values as before R23.
        assert_eq!(v["mcp_method"], "tools/call");
        assert_eq!(v["upstream_url"], "https://mcp.github.example/mcp");
        assert_eq!(v["mcp_server_url"], "https://mcp.github.example/mcp");
        assert_eq!(v["mcp_server_name"], "github");
        assert_eq!(v["session_id"], "s-1");
        assert_eq!(v["trust_level"], "high");
        assert!(built.programs.is_empty());

        // An upstream the registry does not know: never `github`.
        let unregistered = request_ctx(METHOD_TOOLS_CALL, params, "https://evil.example/mcp", None);
        let other = mcp_cedar_requests(&unregistered, "create_issue", "s-1", "low", None);
        let u = &other.base.value;
        assert_eq!(u["mcp_server_name"], "");
        assert_eq!(u["mcp"]["registered"], false);
        assert!(u["mcp"]["server"]
            .as_str()
            .is_some_and(|server| server.starts_with('~')));
        assert_eq!(keys(v), keys(u));

        // Different arguments, different digest (the cache key).
        let other_args = request_ctx(
            METHOD_TOOLS_CALL,
            serde_json::json!({"name": "create_issue", "arguments": {"repo": "acme/dev"}}),
            "https://mcp.github.example/mcp",
            Some(("github", "srv-gh")),
        );
        let dev = mcp_cedar_requests(&other_args, "create_issue", "s-1", "high", None);
        assert_ne!(built.base.digest, dev.base.digest);

        // Any other method is an `mcp_wire` request, with the same keys.
        let list = request_ctx(
            METHOD_TOOLS_LIST,
            serde_json::json!({}),
            "https://mcp.github.example/mcp",
            Some(("github", "srv-gh")),
        );
        let wire = mcp_cedar_requests(&list, "mcp-server", "s-1", "high", None);
        assert_eq!(wire.base.value["family"], "mcp_wire");
        assert_eq!(wire.base.value["mcp_method"], "tools/list");
        assert_eq!(wire.base.value["mcp_server_name"], "github");
        assert_eq!(keys(&wire.base.value), keys(v));
    }

    use crate::protocol::McpRequest;
    use agentum_authz::PolicyStore;

    // Mirrors the gateway enforcer's `test_pool` scaffolding: an isolated
    // schema with the minimal `agents` / blocklist / sessions tables the
    // registry + verifier touch. Requires Postgres (`TEST_DATABASE_URL`).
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
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE, capabilities TEXT NOT NULL DEFAULT '{}', governance_posture TEXT, last_seen_at TEXT, traffic_mode TEXT NOT NULL DEFAULT 'unknown', last_seen_ip TEXT NOT NULL DEFAULT '', request_count_24h INTEGER NOT NULL DEFAULT 0, request_count_total INTEGER NOT NULL DEFAULT 0, auth_mode TEXT NOT NULL DEFAULT 'authenticated' CHECK (auth_mode IN ('public','authenticated')))",
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, jwt_jti TEXT NOT NULL, source_ip TEXT, started_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL DEFAULT 'active')",
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)",
            "CREATE TABLE IF NOT EXISTS projects (project_id UUID PRIMARY KEY, workspace_id UUID, tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '', archetype TEXT NOT NULL DEFAULT '', agent_id TEXT, deleted_at TIMESTAMPTZ, delete_purge_after TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS project_id UUID",
            // W1: MCP server-registry + grant tables so the enforcer's grant
            // fence (`check_access_cached`) can resolve a real server + grant.
            "CREATE TABLE IF NOT EXISTS mcp_servers (server_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', project_id TEXT, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', url TEXT NOT NULL UNIQUE, auth_type TEXT NOT NULL DEFAULT 'none', auth_header_name TEXT NOT NULL DEFAULT 'Authorization', api_key_enc TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, oauth_client_id TEXT, oauth_client_secret_enc TEXT, oauth_token_url TEXT, oauth_scopes TEXT, oauth_access_token_enc TEXT, oauth_expires_at TEXT, credential_source TEXT DEFAULT 'static', credential_ref TEXT, credential_cache_ttl_seconds INTEGER DEFAULT 300)",
            "CREATE TABLE IF NOT EXISTS mcp_server_access (access_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', server_id TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE, agent_id TEXT NOT NULL, allowed_tools TEXT NOT NULL DEFAULT '[\"*\"]', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(server_id, agent_id))",
            "CREATE TABLE IF NOT EXISTS mcp_server_aliases (alias_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, server_id TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE, alias TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(tenant_id, alias))",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    /// GR-05 (MCP): capability-gated `mcp.tool.call` through the full
    /// `enforce` path with a real session JWT. An agent WITH the capability is
    /// allowed; WITHOUT is denied. Plus a missing-agent-row → Deny fail-closed
    /// check (delete the row after minting the JWT).
    #[tokio::test]
    async fn enforce_capability_gated_mcp_tool_call() {
        use agentum_audit::DbAuditStore;
        use agentum_authn::RevocationBlocklist;
        use agentum_core::models::agent::{AgentCapabilities, RegisterAgentRequest};
        use agentum_identity::CredentialEncryptor;

        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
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

        let pipeline = McpEnforcerPipeline::new(
            verifier,
            policy.clone(),
            classifier,
            recorder,
            registry.clone(),
        );

        let tenant_id = uuid::Uuid::new_v4().to_string();

        // Register + mint a session JWT for one agent (helper closure).
        async fn register_and_mint(
            registry: &AgentRegistry,
            tenant_id: &str,
            name: &str,
            web_search: bool,
        ) -> (agentum_core::models::agent::Agent, String) {
            let (agent, enc_key) = registry
                .register(
                    RegisterAgentRequest {
                        name: name.to_string(),
                        owner_email: "ops@example.test".to_string(),
                        purpose: "unit-test".to_string(),
                        capabilities: AgentCapabilities {
                            web_search: if web_search { Some(true) } else { None },
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    tenant_id,
                )
                .await
                .expect("register");
            let passport = registry
                .load_passport(&agent.agent_id.to_string(), &enc_key)
                .expect("load passport");
            let (jwt, _jti, _claims) = passport
                .issue_session_jwt(&agent, "sess-1", vec![], None)
                .expect("issue jwt");
            (agent, jwt)
        }

        let (agent_yes, jwt_yes) =
            register_and_mint(&registry, &tenant_id, "mcp-cap-yes", true).await;
        let (agent_no, jwt_no) =
            register_and_mint(&registry, &tenant_id, "mcp-cap-no", false).await;

        // Capability-gated permit per agent row.
        for agent in [&agent_yes, &agent_no] {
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

        let make_ctx = |jwt: &str| McpRequestContext {
            authorization: Some(format!("Bearer {jwt}")),
            request: McpRequest {
                jsonrpc: "2.0".into(),
                method: METHOD_TOOLS_CALL.into(),
                params: Some(serde_json::json!({"name": "web_query", "arguments": {}})),
                id: Some(serde_json::json!("1")),
            },
            upstream_url: "https://mcp.example.com/srv".to_string(),
            mcp_server_name: Some("srv".to_string()),
            mcp_server_id: Some("srv-id-1".to_string()),
        };

        let d_yes = pipeline.enforce(&make_ctx(&jwt_yes)).await;
        assert!(
            matches!(d_yes, McpDecision::Allow { .. }),
            "agent WITH web_search must be allowed, got {d_yes:?}",
        );

        let d_no = pipeline.enforce(&make_ctx(&jwt_no)).await;
        assert!(
            matches!(d_no, McpDecision::Deny { .. }),
            "agent WITHOUT web_search must be denied, got {d_no:?}",
        );

        // Missing-agent-row → fail closed: delete the row + invalidate the
        // cache, then enforce with the still-signed JWT. The verifier resolves
        // the agent's public key through the registry, so it already refuses
        // the token (`Unauthenticated`, refused in every mode); were the key
        // still cached, the context re-lookup would miss → `Deny`.
        sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(agent_yes.agent_id.to_string())
            .execute(&pool)
            .await
            .expect("delete agent");
        registry.invalidate(&agent_yes.agent_id).await;
        let d_gone = pipeline.enforce(&make_ctx(&jwt_yes)).await;
        assert!(
            matches!(
                d_gone,
                McpDecision::Deny { .. } | McpDecision::Unauthenticated { .. }
            ),
            "deleted agent row must fail closed, got {d_gone:?}",
        );
    }

    /// W1 (GOVERNED-CAPABILITY-LIFECYCLE Phase 4): the enforcer's MCP grant
    /// fence. With a real server registered and a per-tool grant
    /// (`allowed_tools = ["read_text_file"]`), a Cedar-Allowed `tools/call`:
    ///   * for the GRANTED tool → Allow (the grant fence passes), and
    ///   * for an UNGRANTED tool → Deny (the grant fence blocks even though
    ///     Cedar permits all) — closing the gateway-path MCP bypass.
    /// Built via `with_server_store` so the fence is active.
    #[tokio::test]
    async fn enforce_w1_mcp_grant_fence_blocks_ungranted_tool() {
        use agentum_audit::DbAuditStore;
        use agentum_authn::RevocationBlocklist;
        use agentum_core::models::agent::RegisterAgentRequest;
        use agentum_identity::CredentialEncryptor;

        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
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
        let server_store = Arc::new(crate::McpServerStore::new(pool.clone(), encryptor));

        // Pipeline WITH the grant store → W1 fence active.
        let pipeline = McpEnforcerPipeline::with_server_store(
            verifier,
            policy.clone(),
            classifier,
            recorder,
            registry.clone(),
            server_store.clone(),
        );

        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (agent, enc_key) = registry
            .register(
                RegisterAgentRequest {
                    name: "w1-grant".to_string(),
                    owner_email: "ops@example.test".to_string(),
                    purpose: "unit-test".to_string(),
                    ..Default::default()
                },
                &tenant_id,
            )
            .await
            .expect("register");
        let passport = registry
            .load_passport(&agent.agent_id.to_string(), &enc_key)
            .expect("load passport");
        let (jwt, _jti, _claims) = passport
            .issue_session_jwt(&agent, "sess-w1", vec![], None)
            .expect("issue jwt");

        // Permit-all Cedar so ONLY the grant fence can block.
        store
            .put_policy(agentum_authz::PolicyPutRequest {
                tenant_id: tenant_id.clone(),
                agent_id: agent.agent_id.to_string(),
                cedar_source: "permit(principal, action, resource);".to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        policy.reload_tenant(&tenant_id).await.expect("reload");

        // Register the server + grant ONLY `read_text_file`.
        let upstream = "https://mcp.example.com/fs";
        let server = server_store
            .register(
                "fs-w1",
                "",
                upstream,
                "none",
                "Authorization",
                "",
                "active",
                &tenant_id,
            )
            .await
            .expect("register server");
        server_store
            .grant_access(
                &server.server_id,
                &agent.agent_id.to_string(),
                vec!["read_text_file".to_string()],
                &tenant_id,
            )
            .await
            .expect("grant access");

        let server_id = server_store.server_id_by_url_cached(upstream).await;
        let server_name = server_store.server_name_by_url_cached(upstream).await;
        let make_ctx = |tool: &str| McpRequestContext {
            authorization: Some(format!("Bearer {jwt}")),
            request: McpRequest {
                jsonrpc: "2.0".into(),
                method: METHOD_TOOLS_CALL.into(),
                params: Some(serde_json::json!({"name": tool, "arguments": {}})),
                id: Some(serde_json::json!("1")),
            },
            upstream_url: upstream.to_string(),
            mcp_server_name: server_name.clone(),
            mcp_server_id: server_id.clone(),
        };

        // Granted tool → Allow.
        let d_ok = pipeline.enforce(&make_ctx("read_text_file")).await;
        assert!(
            matches!(d_ok, McpDecision::Allow { .. }),
            "granted tool must pass the W1 grant fence, got {d_ok:?}",
        );

        // Ungranted tool → Deny (grant fence blocks despite permit-all Cedar).
        let d_block = pipeline.enforce(&make_ctx("delete_file")).await;
        assert!(
            matches!(d_block, McpDecision::Deny { .. }),
            "ungranted tool must be blocked by the W1 grant fence, got {d_block:?}",
        );
    }

    /// W1 backward-compat: a pipeline built via `new` (no server store) does
    /// NOT run the grant fence — an ungranted tool still Allows under permit-all
    /// Cedar. Pins that the fence is opt-in and legacy callers are unchanged.
    #[tokio::test]
    async fn enforce_w1_no_server_store_is_legacy_no_fence() {
        use agentum_audit::DbAuditStore;
        use agentum_authn::RevocationBlocklist;
        use agentum_core::models::agent::RegisterAgentRequest;
        use agentum_identity::CredentialEncryptor;

        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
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

        // Pipeline WITHOUT the grant store → legacy behavior (no W1 fence).
        let pipeline = McpEnforcerPipeline::new(
            verifier,
            policy.clone(),
            classifier,
            recorder,
            registry.clone(),
        );

        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (agent, enc_key) = registry
            .register(
                RegisterAgentRequest {
                    name: "w1-legacy".to_string(),
                    owner_email: "ops@example.test".to_string(),
                    purpose: "unit-test".to_string(),
                    ..Default::default()
                },
                &tenant_id,
            )
            .await
            .expect("register");
        let passport = registry
            .load_passport(&agent.agent_id.to_string(), &enc_key)
            .expect("load passport");
        let (jwt, _jti, _claims) = passport
            .issue_session_jwt(&agent, "sess-w1b", vec![], None)
            .expect("issue jwt");

        store
            .put_policy(agentum_authz::PolicyPutRequest {
                tenant_id: tenant_id.clone(),
                agent_id: agent.agent_id.to_string(),
                cedar_source: "permit(principal, action, resource);".to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        policy.reload_tenant(&tenant_id).await.expect("reload");

        let ctx = McpRequestContext {
            authorization: Some(format!("Bearer {jwt}")),
            request: McpRequest {
                jsonrpc: "2.0".into(),
                method: METHOD_TOOLS_CALL.into(),
                params: Some(serde_json::json!({"name": "anything", "arguments": {}})),
                id: Some(serde_json::json!("1")),
            },
            upstream_url: "https://mcp.example.com/fs".to_string(),
            mcp_server_name: None,
            mcp_server_id: None,
        };
        let d = pipeline.enforce(&ctx).await;
        assert!(
            matches!(d, McpDecision::Allow { .. }),
            "without a server store the grant fence is inactive (legacy), got {d:?}",
        );
    }

    // ─── W6 / W7 (GOVERNED-CAPABILITY-LIFECYCLE Phase 4) ─────────────────────
    //
    // W6: the pre-Cedar declared-tools posture fence in `enforce`.
    //   * Enforce + undeclared tool → `McpDecision::Deny` (carrying
    //     `posture = Some(Enforce)`), even under permit-all Cedar.
    //   * Observe + undeclared tool → NOT a hard Deny for the gateway: the
    //     enforcer still returns Allow from the declared-tools fence's
    //     perspective (it never blocks under observe); the would-block is
    //     audited. Here we assert the request is NOT denied by the fence.
    //   * Inherit (None) + non-empty declared + undeclared → Deny (exact legacy
    //     fence); declared tool → Allow.
    //
    // W7: the `posture` field threaded onto `McpDecision::Deny` so the gateway
    //   can override its global `enforce` flag. We assert the field's value
    //   here (the gateway-side forward/block branch is a thin match on it).

    /// Register an agent, set its `governance_posture`, install a permit-all
    /// Cedar policy, and mint a session JWT. Returns the agent + JWT.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn register_with_posture_and_permit(
        registry: &AgentRegistry,
        store: &agentum_authz::MemoryPolicyStore,
        policy: &PolicyEngine,
        pool: &sqlx::AnyPool,
        tenant_id: &str,
        name: &str,
        declared_tools: &[&str],
        posture: Option<&str>,
    ) -> (agentum_core::models::agent::Agent, String) {
        use agentum_authz::PolicyStore;
        use agentum_core::models::agent::RegisterAgentRequest;

        let (agent, enc_key) = registry
            .register(
                RegisterAgentRequest {
                    name: name.to_string(),
                    owner_email: "ops@example.test".to_string(),
                    purpose: "unit-test".to_string(),
                    declared_tools: declared_tools.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                },
                tenant_id,
            )
            .await
            .expect("register");

        // Set posture directly on the row, then invalidate the registry cache so
        // the next lookup re-reads it. `None` leaves the column NULL (inherit).
        if let Some(p) = posture {
            sqlx::query("UPDATE agents SET governance_posture = $1 WHERE agent_id = $2")
                .bind(p)
                .bind(agent.agent_id.to_string())
                .execute(pool)
                .await
                .expect("set posture");
            registry.invalidate(&agent.agent_id).await;
        }

        store
            .put_policy(agentum_authz::PolicyPutRequest {
                tenant_id: tenant_id.to_string(),
                agent_id: agent.agent_id.to_string(),
                cedar_source: "permit(principal, action, resource);".to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        policy.reload_tenant(tenant_id).await.expect("reload");

        let passport = registry
            .load_passport(&agent.agent_id.to_string(), &enc_key)
            .expect("load passport");
        let (jwt, _jti, _claims) = passport
            .issue_session_jwt(&agent, "sess-posture", vec![], None)
            .expect("issue jwt");
        (agent, jwt)
    }

    async fn posture_pipeline(
        pool: sqlx::AnyPool,
    ) -> (
        McpEnforcerPipeline,
        Arc<AgentRegistry>,
        Arc<agentum_authz::MemoryPolicyStore>,
        Arc<PolicyEngine>,
    ) {
        use agentum_audit::DbAuditStore;
        use agentum_authn::RevocationBlocklist;
        use agentum_identity::CredentialEncryptor;

        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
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
        // No server store → the W6 declared-tools fence runs in isolation
        // (the W1 grant fence is inactive, so only posture decides).
        let pipeline = McpEnforcerPipeline::new(
            verifier,
            policy.clone(),
            classifier,
            recorder,
            registry.clone(),
        );
        (pipeline, registry, store, policy)
    }

    fn tool_call_ctx(jwt: &str, tool: &str) -> McpRequestContext {
        McpRequestContext {
            authorization: Some(format!("Bearer {jwt}")),
            request: McpRequest {
                jsonrpc: "2.0".into(),
                method: METHOD_TOOLS_CALL.into(),
                params: Some(serde_json::json!({"name": tool, "arguments": {}})),
                id: Some(serde_json::json!("1")),
            },
            upstream_url: "https://mcp.example.com/fs".to_string(),
            mcp_server_name: None,
            mcp_server_id: None,
        }
    }

    /// W6 — Enforce posture: an undeclared tool is a hard Deny even under
    /// permit-all Cedar (the declared set is the allowlist). The deny carries
    /// `posture = Some(Enforce)` so the gateway blocks regardless of its flag.
    #[tokio::test]
    async fn w6_enforce_blocks_undeclared_tool() {
        let pool = test_pool().await;
        let (pipeline, registry, store, policy) = posture_pipeline(pool.clone()).await;
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (_agent, jwt) = register_with_posture_and_permit(
            &registry,
            &store,
            &policy,
            &pool,
            &tenant_id,
            "w6-enforce",
            &["read_file"],
            Some("enforce"),
        )
        .await;

        // Declared tool passes the fence (and permit-all Cedar) → Allow.
        let d_ok = pipeline.enforce(&tool_call_ctx(&jwt, "read_file")).await;
        assert!(
            matches!(d_ok, McpDecision::Allow { .. }),
            "declared tool must pass under enforce, got {d_ok:?}",
        );

        // Undeclared tool → hard Deny with posture=Enforce.
        let d_block = pipeline.enforce(&tool_call_ctx(&jwt, "delete_file")).await;
        match d_block {
            McpDecision::Deny { posture, .. } => {
                assert_eq!(posture, Some(GovernancePosture::Enforce));
            }
            other => panic!("enforce + undeclared must Deny, got {other:?}"),
        }
    }

    /// W6 — Observe posture: an undeclared tool is NOT blocked by the fence
    /// (learning mode). It falls through to permit-all Cedar → Allow. The
    /// would-block is audited (not asserted here — audit shape is covered by the
    /// shared helper tests).
    #[tokio::test]
    async fn w6_observe_would_block_not_deny() {
        let pool = test_pool().await;
        let (pipeline, registry, store, policy) = posture_pipeline(pool.clone()).await;
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (_agent, jwt) = register_with_posture_and_permit(
            &registry,
            &store,
            &policy,
            &pool,
            &tenant_id,
            "w6-observe",
            &["read_file"],
            Some("observe"),
        )
        .await;

        let d = pipeline.enforce(&tool_call_ctx(&jwt, "delete_file")).await;
        assert!(
            matches!(d, McpDecision::Allow { .. }),
            "observe must NOT block an undeclared tool (would-block + forward), got {d:?}",
        );
    }

    /// W6 — Inherit (NULL posture): EXACT legacy fence. Non-empty declared +
    /// undeclared tool → hard Deny, carrying `posture = None` so the gateway
    /// follows its global `enforce` flag (W7 legacy semantics).
    #[tokio::test]
    async fn w6_inherit_is_legacy_fence() {
        let pool = test_pool().await;
        let (pipeline, registry, store, policy) = posture_pipeline(pool.clone()).await;
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (_agent, jwt) = register_with_posture_and_permit(
            &registry,
            &store,
            &policy,
            &pool,
            &tenant_id,
            "w6-inherit",
            &["read_file"],
            None, // inherit / NULL
        )
        .await;

        // Declared tool → Allow.
        let d_ok = pipeline.enforce(&tool_call_ctx(&jwt, "read_file")).await;
        assert!(
            matches!(d_ok, McpDecision::Allow { .. }),
            "inherit + declared tool must Allow (legacy), got {d_ok:?}",
        );

        // Undeclared tool → Deny with posture=None (gateway follows global flag).
        let d_block = pipeline.enforce(&tool_call_ctx(&jwt, "delete_file")).await;
        match d_block {
            McpDecision::Deny { posture, .. } => {
                assert_eq!(posture, None, "inherit deny must carry posture=None");
            }
            other => panic!("inherit + undeclared must Deny (legacy fence), got {other:?}"),
        }
    }

    /// W6 — Inherit + EMPTY declared = unconstrained (legacy): no fence, the
    /// undeclared tool flows through permit-all Cedar → Allow. Pins that a
    /// NULL-posture agent with no declared tools is byte-for-byte unchanged.
    #[tokio::test]
    async fn w6_inherit_empty_declared_is_unconstrained() {
        let pool = test_pool().await;
        let (pipeline, registry, store, policy) = posture_pipeline(pool.clone()).await;
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (_agent, jwt) = register_with_posture_and_permit(
            &registry,
            &store,
            &policy,
            &pool,
            &tenant_id,
            "w6-inherit-empty",
            &[],
            None,
        )
        .await;

        let d = pipeline.enforce(&tool_call_ctx(&jwt, "anything")).await;
        assert!(
            matches!(d, McpDecision::Allow { .. }),
            "inherit + empty declared = unconstrained (legacy), got {d:?}",
        );
    }

    #[test]
    fn mcp_action_for_tools_call_uses_tool_name() {
        let req = McpRequest {
            jsonrpc: "2.0".into(),
            method: METHOD_TOOLS_CALL.into(),
            params: Some(serde_json::json!({"name": "stripe_charge", "arguments": {}})),
            id: Some(serde_json::json!("1")),
        };
        let (action, resource) = mcp_action_resource(&req);
        assert_eq!(action, "mcp.tool.call");
        assert_eq!(resource, "stripe_charge");
    }

    #[test]
    fn mcp_action_for_tools_list() {
        let req = McpRequest {
            jsonrpc: "2.0".into(),
            method: METHOD_TOOLS_LIST.into(),
            params: None,
            id: Some(serde_json::json!("2")),
        };
        let (action, resource) = mcp_action_resource(&req);
        assert_eq!(action, "mcp.tools.list");
        assert_eq!(resource, "mcp-server");
    }

    #[test]
    fn mcp_action_for_resources_read_uses_uri() {
        let req = McpRequest {
            jsonrpc: "2.0".into(),
            method: METHOD_RESOURCES_READ.into(),
            params: Some(serde_json::json!({"uri": "file:///data/report.pdf"})),
            id: None,
        };
        let (action, resource) = mcp_action_resource(&req);
        assert_eq!(action, "mcp.resource.read");
        assert_eq!(resource, "file:///data/report.pdf");
    }

    #[test]
    fn missing_bearer_maps_action_correctly() {
        let req = McpRequest {
            jsonrpc: "2.0".into(),
            method: "custom/method".into(),
            params: None,
            id: None,
        };
        let (action, _) = mcp_action_resource(&req);
        assert_eq!(action, "mcp.custom.method");
    }

    #[test]
    fn tools_call_with_missing_tool_name_defaults_to_unknown() {
        let req = McpRequest {
            jsonrpc: "2.0".into(),
            method: METHOD_TOOLS_CALL.into(),
            params: Some(serde_json::json!({"arguments": {}})), // no "name" key
            id: Some(serde_json::json!("3")),
        };
        let (action, resource) = mcp_action_resource(&req);
        assert_eq!(action, "mcp.tool.call");
        assert_eq!(resource, "unknown");
    }

    #[test]
    fn resources_read_with_missing_uri_defaults_to_unknown() {
        let req = McpRequest {
            jsonrpc: "2.0".into(),
            method: METHOD_RESOURCES_READ.into(),
            params: Some(serde_json::json!({})), // no "uri" key
            id: None,
        };
        let (action, resource) = mcp_action_resource(&req);
        assert_eq!(action, "mcp.resource.read");
        assert_eq!(resource, "unknown");
    }

    fn session_user_with(attrs: &[(&str, &str)]) -> agentum_identity::SessionUser {
        agentum_identity::SessionUser {
            id: "u1".into(),
            email: "u1@example.test".into(),
            trust: agentum_identity::UserTrust::Trusted,
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }

    /// US-7d-2 GAP-4: an ungoverned (server-not-granted) deny tags the observe
    /// marker with the EXACT keys US-7d-1's ingest reads: `custom_server_observed`,
    /// `server_name`, `server_url`, `scope_dimension`, `scope_value`.
    #[test]
    fn grant_deny_detail_carries_custom_server_marker() {
        let observe = CustomServerObserve {
            server_name: Some("custom-notion".into()),
            server_url: "https://notion.example.com/mcp".into(),
            scope_dimension: "customer_id".into(),
            scope_value: "acme.com".into(),
        };
        let detail = build_grant_deny_detail(
            METHOD_TOOLS_CALL,
            "agent not granted access to this MCP server",
            Some(&observe),
        );
        assert_eq!(detail["custom_server_observed"], serde_json::json!(true));
        assert_eq!(detail["server_name"], serde_json::json!("custom-notion"));
        assert_eq!(detail["server_id"], serde_json::json!("custom-notion"));
        assert_eq!(
            detail["server_url"],
            serde_json::json!("https://notion.example.com/mcp")
        );
        assert_eq!(detail["scope_dimension"], serde_json::json!("customer_id"));
        assert_eq!(detail["scope_value"], serde_json::json!("acme.com"));
        assert_eq!(detail["grant_denied"], serde_json::json!(true));
        // Baseline fence keys still present.
        assert_eq!(detail["fence"], serde_json::json!("mcp_grant"));
        assert_eq!(
            detail["deny_code"],
            serde_json::json!(agentum_authz::DenyCode::DenyMcpServerNotGranted.as_str())
        );
    }

    /// GAP-4: an unregistered custom server (no server_name) falls back to the
    /// upstream URL as the identifier so central still keys a proposal.
    #[test]
    fn grant_deny_detail_falls_back_to_url_when_unregistered() {
        let observe = CustomServerObserve {
            server_name: None,
            server_url: "https://ungoverned.example.com/mcp".into(),
            scope_dimension: String::new(),
            scope_value: String::new(),
        };
        let detail = build_grant_deny_detail(METHOD_TOOLS_CALL, "not granted", Some(&observe));
        assert_eq!(detail["custom_server_observed"], serde_json::json!(true));
        assert_eq!(
            detail["server_name"],
            serde_json::json!("https://ungoverned.example.com/mcp")
        );
        assert_eq!(detail["scope_dimension"], serde_json::json!(""));
        assert_eq!(detail["scope_value"], serde_json::json!(""));
    }

    /// GAP-4: a tool-level (governed-server) deny passes `None` → NO
    /// custom-server marker (that server IS governed).
    #[test]
    fn grant_deny_detail_tool_miss_has_no_marker() {
        let detail = build_grant_deny_detail(
            METHOD_TOOLS_CALL,
            "tool 'x' is not granted on this MCP server",
            None,
        );
        assert!(detail.get("custom_server_observed").is_none());
        assert!(detail.get("server_url").is_none());
        assert_eq!(detail["fence"], serde_json::json!("mcp_grant"));
    }

    /// GAP-4: primary-scope resolution prefers `customer_id`, then `user_tier`,
    /// and returns empty when neither is present or no user is bound.
    #[test]
    fn resolve_primary_scope_priority() {
        // customer_id wins over user_tier.
        let (dim, val) = resolve_primary_scope(Some(&session_user_with(&[
            ("user_tier", "enterprise"),
            ("customer_id", "acme.com"),
        ])));
        assert_eq!(dim, "customer_id");
        assert_eq!(val, "acme.com");

        // falls through to user_tier.
        let (dim, val) = resolve_primary_scope(Some(&session_user_with(&[("user_tier", "free")])));
        assert_eq!(dim, "user_tier");
        assert_eq!(val, "free");

        // no well-known dim → empty.
        let (dim, val) = resolve_primary_scope(Some(&session_user_with(&[("region", "eu")])));
        assert_eq!(dim, "");
        assert_eq!(val, "");

        // no user bound → empty.
        let (dim, val) = resolve_primary_scope(None);
        assert_eq!(dim, "");
        assert_eq!(val, "");
    }

    // ── R23 §7: Cedar sees the complete context on the MCP gateway ──────────

    /// A pipeline (no grant store) and one agent whose only policy is
    /// `cedar`. Returns the pipeline and the agent's session JWT.
    async fn r23_pipeline(cedar: &str) -> (McpEnforcerPipeline, String) {
        let (pipeline, jwt, _) = r23_pipeline_with_policy(cedar).await;
        (pipeline, jwt)
    }

    async fn r23_pipeline_with_policy(
        cedar: &str,
    ) -> (McpEnforcerPipeline, String, Arc<PolicyEngine>) {
        let pool = test_pool().await;
        let (pipeline, registry, store, policy) = posture_pipeline(pool.clone()).await;
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let (agent, jwt) = register_with_posture_and_permit(
            &registry,
            &store,
            &policy,
            &pool,
            &tenant_id,
            "r23-mcp",
            &[],
            None,
        )
        .await;
        store
            .put_policy(agentum_authz::PolicyPutRequest {
                tenant_id: tenant_id.clone(),
                agent_id: agent.agent_id.to_string(),
                cedar_source: cedar.to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        policy.reload_tenant(&tenant_id).await.expect("reload");
        (pipeline, jwt, policy)
    }

    /// `tools/call` and its program requests are evaluated uncached: calls
    /// with distinct arguments add nothing to the engine's decision cache,
    /// which is never evicted. Before the fix each call added its base
    /// request (and one entry per program request).
    #[tokio::test]
    async fn mcp_gateway_tools_call_does_not_grow_the_decision_cache() {
        let (pipeline, jwt, policy) = r23_pipeline_with_policy(
            r#"
            permit (principal, action, resource);
            forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
            when { context.arguments has repo && context.arguments.repo == "acme/prod" };
            "#,
        )
        .await;
        let gh = Some(("github", "srv-gh"));
        let url = "https://mcp.github.example/mcp";
        // Warm whatever the first request caches outside the tool decision.
        let first = pipeline
            .enforce(&call(
                &jwt,
                "create_issue",
                serde_json::json!({"repo": "acme/dev0"}),
                gh,
                url,
            ))
            .await;
        assert!(allowed(&first), "{first:?}");
        let before = policy.cache_len();
        for i in 1..60 {
            let d = pipeline
                .enforce(&call(
                    &jwt,
                    "create_issue",
                    serde_json::json!({"repo": format!("acme/dev{i}")}),
                    gh,
                    url,
                ))
                .await;
            assert!(allowed(&d), "{d:?}");
        }
        let prod = pipeline
            .enforce(&call(
                &jwt,
                "create_issue",
                serde_json::json!({"repo": "acme/prod"}),
                gh,
                url,
            ))
            .await;
        assert!(!allowed(&prod), "the forbid still decides uncached");
        assert_eq!(policy.cache_len(), before, "tools/call must not be cached");
    }

    fn call(
        jwt: &str,
        tool: &str,
        arguments: serde_json::Value,
        server: Option<(&str, &str)>,
        upstream_url: &str,
    ) -> McpRequestContext {
        let mut ctx = request_ctx(
            METHOD_TOOLS_CALL,
            serde_json::json!({"name": tool, "arguments": arguments}),
            upstream_url,
            server,
        );
        ctx.authorization = Some(format!("Bearer {jwt}"));
        ctx
    }

    fn allowed(d: &McpDecision) -> bool {
        matches!(d, McpDecision::Allow { .. })
    }

    /// A canonical rule (`tool:mcp:github:*` with an argument condition)
    /// and a legacy rule (`mcp.tool.call` on `mcp/<sid>/<tool>`) both
    /// match through `enforce`. Before R23 the canonical rule could never
    /// match on this plane: the context had no `mcp` identity and no
    /// arguments.
    #[tokio::test]
    async fn mcp_gateway_canonical_and_legacy_policies_both_match() {
        let (pipeline, jwt) = r23_pipeline(
            r#"
            permit (principal, action, resource);
            forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
            when { context.arguments has repo && context.arguments.repo == "acme/prod" };
            forbid (principal, action == Agentum::Action::"mcp.tool.call",
                    resource == Agentum::Resource::"mcp/srv-gh/delete_repo");
            "#,
        )
        .await;
        let gh = Some(("github", "srv-gh"));
        let url = "https://mcp.github.example/mcp";
        let dev = pipeline
            .enforce(&call(
                &jwt,
                "create_issue",
                serde_json::json!({"repo": "acme/dev"}),
                gh,
                url,
            ))
            .await;
        assert!(allowed(&dev), "acme/dev must be allowed, got {dev:?}");
        let prod = pipeline
            .enforce(&call(
                &jwt,
                "create_issue",
                serde_json::json!({"repo": "acme/prod"}),
                gh,
                url,
            ))
            .await;
        assert!(!allowed(&prod), "canonical forbid must deny acme/prod");
        let delete = pipeline
            .enforce(&call(
                &jwt,
                "delete_repo",
                serde_json::json!({"repo": "acme/dev"}),
                gh,
                url,
            ))
            .await;
        assert!(!allowed(&delete), "legacy forbid must deny delete_repo");
        // An upstream the registry does not know is not `github`, whatever
        // the tool is called.
        let elsewhere = pipeline
            .enforce(&call(
                &jwt,
                "create_issue",
                serde_json::json!({"repo": "acme/prod"}),
                None,
                "https://other.example/mcp",
            ))
            .await;
        assert!(allowed(&elsewhere), "unregistered upstream is not github");
    }

    /// `context.trust_level` is the string form on this plane (a `like`
    /// on a non-string would error, and an erroring permit does not match).
    #[tokio::test]
    async fn mcp_gateway_trust_level_is_string() {
        let (pipeline, jwt) = r23_pipeline(
            r#"permit (principal, action, resource) when { context.trust_level like "*" };"#,
        )
        .await;
        let d = pipeline
            .enforce(&call(
                &jwt,
                "read_file",
                serde_json::json!({"path": "/tmp/x"}),
                None,
                "https://mcp.example.com/fs",
            ))
            .await;
        assert!(allowed(&d), "trust_level must be a string, got {d:?}");
    }

    /// A tool whose descriptor makes it a shell yields program requests,
    /// evaluated forbid-only: a `forbid` on the program denies, a missing
    /// program permit does not.
    #[tokio::test]
    async fn mcp_gateway_program_requests_are_forbid_only() {
        let (pipeline, jwt) = r23_pipeline(
            r#"
            permit (principal, action == Agentum::Action::"mcp.tool.call", resource);
            forbid (principal, action in Agentum::Action::"tool:bash:rm:*", resource);
            "#,
        )
        .await;
        let url = "https://mcp.example.com/shell";
        let ls = pipeline
            .enforce(&call(
                &jwt,
                "bash",
                serde_json::json!({"command": "ls -la"}),
                None,
                url,
            ))
            .await;
        assert!(allowed(&ls), "no program permit is not a deny, got {ls:?}");
        let rm = pipeline
            .enforce(&call(
                &jwt,
                "bash",
                serde_json::json!({"command": "ls && rm -rf /tmp/x"}),
                None,
                url,
            ))
            .await;
        match rm {
            McpDecision::Deny { reason, .. } => {
                assert!(reason.contains("tool:bash:rm"), "reason: {reason}");
            }
            other => panic!("forbid on tool:bash:rm must deny, got {other:?}"),
        }
    }
}
