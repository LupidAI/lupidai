use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agentum_policy_bundle::McpServerManifest;

/// One-shot flag for the `tool:*` deprecation warning so the runtime log is
/// not spammed on every simulate call. Reset per process start — matches the
/// "once per session" contract.
static TOOL_PREFIX_DEPRECATION_WARNED: AtomicBool = AtomicBool::new(false);

use agentum_authz::{
    check_declared_tools, hash_authz_context, AgentCedarContext, AuthzRequest, Outcome,
    OwnedMcpServerView, PolicyDiagnostic, PolicyReloadPayload,
};
use agentum_core::AgentumError;
use agentum_identity_schema::AgentSchema;
use agentum_policy_dsl::{
    compile as compile_dsl, import_openapi, DeclarativePolicySpec, DeclarativeRule, OpenApiEffect,
    OpenApiImportInput, OpenApiOverride,
};
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_agent_scope_match, require_role,
        OperatorIdentity, OperatorRole,
    },
    orchestrator_glue::{cascade_role_from_operator, resolve_actor_pseudonym},
    routes::tenant_settings::{effective_policy_source, effective_require_policy_proposal},
    state::AppState,
};

/// Emit `NOTIFY agentum_policy_reload '<json>'` after a
/// successful in-process reload. Payload is a JSON-encoded
/// [`PolicyReloadPayload`] so consumers can route by `reason` and surface
/// `policy_hash`.
///
/// Best-effort: NOTIFY failure is logged at `warn!` and never propagated, since
/// the in-process reload has already succeeded and the gateway's 30s poll loop
/// is the correctness backstop. JSON serialization failure is treated the same
/// way — we never panic on a missing pubsub notification.
async fn emit_policy_reload_notify(pool: &sqlx::AnyPool, payload: &PolicyReloadPayload) {
    let json = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                error = %e,
                tenant_id = %payload.tenant_id,
                "policy_reload payload serialize failed; skipping pg_notify"
            );
            return;
        }
    };
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(agentum_authz::POLICY_RELOAD_CHANNEL)
        .bind(&json)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            payload = %json,
            "policy_reload pg_notify failed; gateway peers will converge via 30s poll"
        );
    }
}

/// Emit `NOTIFY agentum_policy_reload '*'` for a global
/// reload (system-tenant scope or operator-triggered `POST /policies/reload`).
///
/// The wildcard form is preserved as a bare string for two reasons:
///  1. Global reloads pre-date the JSON envelope and consumers continue
///     to treat the `"*"` literal as "reload every tenant" without parsing.
///  2. There is no per-tenant `tenant_id` to put inside a JSON envelope here.
async fn emit_global_policy_reload_notify(pool: &sqlx::AnyPool) {
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(agentum_authz::POLICY_RELOAD_CHANNEL)
        .bind("*")
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            payload = "*",
            "policy_reload pg_notify failed; gateway peers will converge via 30s poll"
        );
    }
}

/// Helper for the suspend / quarantine / kill / update_status paths.
///
/// Constructs the canonical `PolicyReloadPayload` with
/// `reason = "agent_status_change"` and emits via [`emit_policy_reload_notify`].
/// Co-located with `emit_policy_reload_notify` so the emit sites can call this
/// without `emit_policy_reload_notify` needing a `pub` promotion.
///
/// Tenant-scoped reload is sufficient because the PDP is single-agent;
/// agent-scoped routing is deferred.
///
/// Wired into `suspend_agent`, `quarantine_agent`, `kill_agent`, and
/// `update_agent_status` in `routes/agents.rs`.
pub(crate) async fn emit_agent_status_reload(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) {
    let payload = PolicyReloadPayload {
        tenant_id: tenant_id.to_string(),
        agent_id: Some(agent_id.to_string()),
        reason: "agent_status_change".to_string(),
        policy_hash: None,
    };
    emit_policy_reload_notify(pool, &payload).await;
}

/// Best-effort `pg_notify` for cross-replica `RouteCache` invalidation
/// (OPEN-13). Fired alongside the local `RouteCache::bump_tenant` on every
/// agent/project write path so peer API replicas drop their stale L2 (Redis)
/// route entries for `tenant_id` within the notify-fanout window rather than
/// after up to `L2_TTL_SECS` (60s). Payload is the bare `tenant_id` string.
///
/// `pool` is a `sqlx::AnyPool`; on SQLite (unit tests) `pg_notify` is not a
/// function and the query errors — swallowed via the `warn` branch, identical
/// to `emit_agent_status_reload`. Best-effort: a failure leaves peers on the
/// existing 60s TTL backstop, never fails the request.
pub(crate) async fn emit_route_cache_bust(pool: &sqlx::AnyPool, tenant_id: &str) {
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(agentum_authz::ROUTE_CACHE_BUST_CHANNEL)
        .bind(tenant_id)
        .execute(pool)
        .await
    {
        tracing::warn!(
            tenant_id = tenant_id,
            error = %e,
            "emit_route_cache_bust: pg_notify failed (best-effort; peers may be stale for up to 60s)"
        );
    }
}

// tenant_policy_dir / tenant_policy_path /
// tenant_policy_meta_path / write_policy_metadata / read_policy_metadata
// used to live here. They are gone — Postgres is the only backend, so
// "path on disk" is no longer a meaningful concept. Audit events
// surface `cedar_policies://{tenant}/{agent}` as a synthetic identifier.

/// "Test as user" object that mirrors the runtime `context.user` shape.
#[derive(Debug, Deserialize)]
pub struct SimulateUser {
    pub id: String,
    pub email: String,
    /// `"trusted"` or `"verified"` — defaults to `"trusted"` when omitted,
    /// matching the dashboard's most common test scenario.
    #[serde(default = "default_simulate_trust")]
    pub trust: String,
    #[serde(default)]
    pub attributes: Option<std::collections::BTreeMap<String, String>>,
}

fn default_simulate_trust() -> String {
    "trusted".to_string()
}

#[derive(Debug, Deserialize)]
pub struct SimulateRequest {
    pub agent_id: String,
    pub action: String,
    pub resource: String,
    pub context: Option<serde_json::Value>,
    /// Optional end-user binding for "test as user alice@corp" scenarios in
    /// the dashboard. When present, merged into `context.user` at evaluation
    /// time with the same shape the gateway produces at runtime.
    #[serde(default)]
    pub user: Option<SimulateUser>,
    /// Optional inline Cedar source. When present, the
    /// request is evaluated against this policy source instead of the
    /// deployed one — enabling CI pre-merge testing of proposed policies
    /// without any disk write or hot reload. Requires `Admin` role.
    /// Accepts both raw Cedar and the output of the declarative DSL
    /// compiler (i.e. `compiled_cedar` from
    /// `POST /policies/declarative/:id`).
    #[serde(default)]
    pub policy_source: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SimulateResponse {
    pub outcome: String,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    /// Values of every `@advice("…")` annotation on the
    /// policies that contributed to this decision. SDK middleware looks for
    /// the `require_hitl[:params]` directive here to auto-escalate a `Deny`
    /// to `session.requestApproval(...)` rather than returning 403.
    ///
    /// Empty vector when no contributing policy carries an `advice`
    /// annotation — serialises as an empty JSON array for a stable SDK
    /// contract (no `advice` ↔ no HITL).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<String>,
    /// `true` when the decision was produced by
    /// evaluating an inline `policy_source` provided in the request.
    /// Omitted when the deployed policy was used (the default path), so
    /// older callers see no wire change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled: Option<bool>,
    /// sha256 hex of the tenant's policy bundle at decision time
    /// (`agentum_authz::policy_hash_hex`). `None` on pre-Cedar-eval denies
    /// (e.g., declared_tools mismatch) — those are structural, not
    /// policy-bundle-attributable. Older SDKs ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    /// Wire-vocabulary `DecisionSource::as_str()` output. Per ADR-0014 the
    /// in-process central evaluator emits the canonical plane id `"inproc"`
    /// (legacy `central_*` / `local_pdp_*` retired in PASS2-CLEAN-01; cache
    /// hits are flagged via `cache_hit`). From the simulate endpoint this is
    /// always `"inproc"`. `None` on pre-Cedar-eval denies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_source: Option<String>,
}

#[utoipa::path(
    post,
    path = "/policies/simulate",
    tag = "policies",
    responses((status = 200, description = "Policy decision")),
)]
pub async fn simulate_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<SimulateRequest>,
) -> Result<axum::response::Response, ApiError> {
    // Authorization is layered: the project-scoped mount carries a
    // route_layer `require_action(ProjectPoliciesRead)` gate, while the
    // flat operator mount (`flat_operator_router`) has no route_layer
    // and relies entirely on the handler-level `require_role` +
    // `require_agent_scope_match` checks below. The path parameters
    // (workspace_id/project_id) on the project-scoped mount are
    // intentionally not extracted here — `simulate_policy` is a policy
    // dry-run keyed on `body.agent_id`, and dropping the Path extractor
    // lets the same handler serve both surfaces without a wrapper.
    //
    // Inline simulate (with `policy_source`) probes arbitrary policy
    // text and stays Admin-only; regular dry-run is Operator-or-higher.
    if body.policy_source.is_some() {
        require_role(&op, OperatorRole::Admin)?;
    } else {
        require_role(&op, OperatorRole::Operator)?;
    }
    require_agent_scope_match(&op, &body.agent_id)?;

    // Enforce declared_tools boundary: if the agent exists and the requested
    // action is an MCP tool call, deny it when the referenced tool is not in
    // the agent's declared_tools list. This ensures that removing a tool from
    // an agent via the dashboard/API actually revokes access, regardless of
    // what the Cedar policy permits.
    //
    // Canonical form: `action = "mcp.tool.call"`, `resource = <tool_name>`.
    // This matches what the MCP enforcer emits at runtime
    // (`crates/agentum-mcp/src/enforcer.rs` `mcp_action_resource`), so
    // simulate outcomes are faithful to live PDP decisions.
    //
    // Deprecated alias: `action = "tool:<name>"` — still honored for one
    // release so existing dashboards keep working, but logs a warning once
    // per process. New callers must use `mcp.tool.call`.
    //
    // Skipped when `policy_source` is provided: inline simulate is a
    // policy-level dry-run, and the caller may be testing a policy that
    // gates tools not yet in the agent's `declared_tools` list.
    if body.policy_source.is_none() {
        if let Ok(agent_id) = uuid::Uuid::parse_str(&body.agent_id) {
            if let Ok(agent) = state.registry.lookup(&agent_id).await {
                let tool_name: Option<String> = if body.action == "mcp.tool.call" {
                    Some(body.resource.clone())
                } else if let Some(stripped) = body.action.strip_prefix("tool:") {
                    // The deprecated alias is single-segment:
                    // `tool:<mcp_tool_name>`. A further `:` means this is a
                    // shell per-command sub-action
                    // (`tool:<shell>:<bin>[:<verb>]`, Task 2b) — those are
                    // gated by Cedar sub-action permits
                    // (`agentum_llm_filter::shell_parse`), never by
                    // `declared_tools`. Routing them through this MCP-tool
                    // fence as e.g. `bash:kubectl:get` was a bug: it checked
                    // a string that can never appear in `declared_tools`,
                    // producing a spurious "not in agent's declared_tools"
                    // deny for every shell sub-action simulate call.
                    if stripped.contains(':') {
                        None
                    } else {
                        if !TOOL_PREFIX_DEPRECATION_WARNED.swap(true, Ordering::Relaxed) {
                            tracing::warn!(
                                action = %body.action,
                                "policy simulate: action prefix \"tool:\" is deprecated; \
                                 use action=\"mcp.tool.call\" with resource=<tool_name> \
                                 (see SDK_E2E_DESIGN_DECISIONS.md §D3)"
                            );
                        }
                        Some(stripped.to_string())
                    }
                } else {
                    None
                };

                if let Some(tool) = tool_name {
                    // Delegate the fence to `agentum-authz::check_declared_tools`
                    // so the simulate path stays in lockstep with the SDK
                    // evaluate and PDP `authorize_with_context` planes. Some
                    // agents historically persisted the deprecated
                    // `"tool:<name>"` form in `declared_tools`; preserve that
                    // alias by re-trying with the prefix after the bare-name
                    // check fails.
                    let bare_err = check_declared_tools(&agent.declared_tools, &tool).err();
                    let mismatch = if bare_err.is_none() {
                        None
                    } else {
                        let prefixed = format!("tool:{tool}");
                        check_declared_tools(&agent.declared_tools, &prefixed).err()
                    };
                    if mismatch.is_some() {
                        let resp = SimulateResponse {
                            outcome: "Deny".to_string(),
                            rule_id: None,
                            reason: Some(format!("tool '{tool}' is not in agent's declared_tools")),
                            advice: Vec::new(),
                            compiled: None,
                            // Structural deny; never consulted the
                            // Cedar bundle. Emitting a `policy_hash` here
                            // would falsely attribute the deny to a policy.
                            policy_hash: None,
                            decision_source: None,
                        };
                        // declared_tools mismatch is a stable deny that does
                        // not consult Cedar or HITL — safe to cache client-side.
                        return Ok(build_simulate_response(&state, resp, 0));
                    }
                }
            }
        }
    }

    let mut context = body.context.unwrap_or(serde_json::json!({}));
    // Inject the `user` sub-object if the caller asked to "test as user X".
    // Runtime gateway produces the same shape from session claims.
    if let Some(u) = body.user {
        let attrs = u.attributes.unwrap_or_default();
        let user_val = serde_json::json!({
            "id": u.id,
            "email": u.email,
            "trust": u.trust,
            "attributes": attrs,
        });
        if let serde_json::Value::Object(map) = &mut context {
            map.insert("user".to_string(), user_val);
        } else {
            // Non-object context supplied — upgrade to an object so we can
            // attach the user. This is more forgiving than rejecting.
            context = serde_json::json!({ "user": user_val });
        }
    }

    // Compute context_hash from JSON string for the simulate endpoint (not
    // hot path).  `serde_json::Map` uses a `BTreeMap` by default (no
    // `preserve_order` feature on this workspace), so `to_string()` is key-
    // sorted and the hash is stable across input insertion orders.
    let context_hash = hash_authz_context(&[("context", &context.to_string())]);

    // Load the per-agent Cedar entity attributes once, threaded
    // into both the inline and persisted-policy evaluate paths below so
    // simulate decisions match what the PDP would compute for the same
    // agent + tool. Fail-CLOSED on DB error: a 500 here is correct, and
    // strictly better than the prior `Entities::empty()` silent
    // divergence between simulate and PDP. Missing agent rows degrade to
    // the default context (see `load_agent_cedar_context` docs).
    // Simulate carries no resolver dimensions today (the `AuthzRequest`s
    // below use an empty map), so `principal.customer_id` resolves to `None`
    // on this path — per-customer Cedar rules are exercised end-to-end on
    // the PDP bundle path. Threaded as an explicit arg so a future
    // dimension-bearing simulate request wires through without a signature
    // change.
    let simulate_dimensions: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let agent_ctx = load_agent_cedar_context(
        &state,
        &op.tenant_id,
        &body.agent_id,
        op.can_read_all_tenants(),
        &simulate_dimensions,
    )
    .await?;

    // Inline simulate: evaluate against an ad-hoc
    // PolicySet parsed from the request body, never persisted and never
    // cached. Parse errors surface as 400 so CI pipelines can distinguish
    // a malformed proposal from a policy rejection.
    if let Some(src) = body.policy_source.as_ref() {
        let req = AuthzRequest {
            tenant_id: &op.tenant_id,
            agent_id: &body.agent_id,
            action: &body.action,
            resource: &body.resource,
            context,
            context_hash,
            // Simulate has no tenant-resolver context; empty for v1.
            dimensions: std::collections::BTreeMap::new(),
        };
        let decision = state
            .policy
            .evaluate_inline_with_context(&req, src, Some(&agent_ctx))?;
        let outcome_str = format!("{:?}", decision.outcome).to_lowercase();
        metrics::counter!(
            "agentum_policy_decisions_total",
            "action"  => body.action.clone(),
            "outcome" => outcome_str.clone(),
            "inline"  => "true",
        )
        .increment(1);
        let resp = SimulateResponse {
            outcome: format!("{:?}", decision.outcome),
            rule_id: decision.rule_id,
            reason: decision.reason,
            advice: decision.advice,
            compiled: Some(true),
            // `evaluate_inline` stamps `policy_hash` as the SHA-256
            // of the supplied source on every return branch, so callers
            // can round-trip their dry-run hash.
            policy_hash: Some(agentum_authz::policy_hash_hex(&decision.policy_hash)),
            decision_source: Some(decision.decision_source.as_str().to_string()),
        };
        // Inline simulate never persists and is always a dry
        // run; instruct SDKs not to cache so CI can iterate without stale
        // hits masking a real change.
        return Ok(build_simulate_response(&state, resp, 0));
    }

    // Cache key includes the full context hash so two simulate
    // calls that differ only in `user.id`/`user.email`/`user.attributes` (or
    // in any other context field like `request_data`) do
    // not cross-contaminate.  Previously the key was
    // `{agent}:{action}:{resource}` and the code tried to mitigate by
    // bypassing the read path when the caller supplied `user`, but the
    // write path still cached per-user decisions under the user-less key —
    // any subsequent no-user call then served the stale per-user result.
    //
    // Policy decision cache intentionally re-evaluates cached Deny so HITL
    // advice is recovered: the cache stores only `allowed: bool`, so cached
    // Deny decisions would lose their `advice` and the SDK would 403 instead
    // of escalating to `session.requestApproval(...)`.  The cache is a
    // performance optimization; falling back to a fresh Cedar eval (~1–50 µs)
    // on HITL-candidate requests keeps the contract correct.
    let cache_key = format!(
        "{}:{}:{}:{:016x}",
        &body.agent_id, &body.action, &body.resource, context_hash
    );
    if let Some(cached) = state.policy_cache.get(&cache_key).await {
        if cached.allowed {
            // Cached Allow is always safe to reuse — no advice is consumed
            // on the allow path (HITL escalates deny → approval, never
            // allow → approval). Preserve the original rule_id so cache-
            // served responses are byte-identical to fresh ones — that's
            // what keeps the simulate ETag stable across
            // identical requests.
            let resp = SimulateResponse {
                outcome: "Allow".to_string(),
                rule_id: cached.rule_id,
                reason: Some("cached".to_string()),
                advice: Vec::new(),
                compiled: None,
                // Pass through the underlying decision's hash and
                // source; the cache is an envelope over the evaluation,
                // so we preserve the original provenance rather than
                // re-stamping the response as cache-served. This also
                // keeps the cache-vs-fresh body byte-identical, which is
                // the ETag-stability invariant.
                policy_hash: cached.policy_hash,
                decision_source: cached.decision_source,
            };
            return Ok(build_simulate_response(
                &state,
                resp,
                state.simulate_cache_max_age_seconds,
            ));
        }
        // Cached Deny — re-evaluate to recover advice. This is the
        // uncommon path (safety-critical actions are the cache miss
        // side anyway) so the extra Cedar call is acceptable.
    }

    let req = AuthzRequest {
        tenant_id: &op.tenant_id,
        agent_id: &body.agent_id,
        action: &body.action,
        resource: &body.resource,
        context,
        context_hash,
        // Simulate has no tenant-resolver context; empty for v1.
        dimensions: std::collections::BTreeMap::new(),
    };
    // Context-aware evaluate so simulate decisions reflect the
    // same entity attributes the PDP / autopatch plane sees. The
    // context-aware path deliberately bypasses the in-process decision
    // cache (key does not cover `AgentCedarContext`); we keep the
    // process-local `state.policy_cache` above as the outer cache.
    let decision = state.policy.evaluate_with_context(&req, Some(&agent_ctx));
    // Populate policy cache for subsequent identical requests. Stores
    // the outcome + rule_id so cache-served responses match fresh ones
    // byte-for-byte (ETag stability). Skip caching when
    // advice is present so the HITL path always re-evaluates.
    let allowed = decision.outcome == Outcome::Allow;
    if decision.advice.is_empty() {
        state
            .policy_cache
            .insert(
                cache_key,
                crate::state::CachedDecision {
                    allowed,
                    rule_id: decision.rule_id.clone(),
                    // Capture the decision's hash + source alongside
                    // `rule_id` so the cached-Allow response at `:298` is
                    // byte-identical to the fresh response below (ETag
                    // stability invariant).
                    policy_hash: Some(agentum_authz::policy_hash_hex(&decision.policy_hash)),
                    decision_source: Some(decision.decision_source.as_str().to_string()),
                },
            )
            .await;
    }

    let outcome_str = format!("{:?}", decision.outcome).to_lowercase();
    // Prometheus: track policy decisions by action + outcome so security teams
    // can alert on unexpected deny spikes or audit policy coverage.
    metrics::counter!(
        "agentum_policy_decisions_total",
        "action"  => body.action.clone(),
        "outcome" => outcome_str.clone(),
    )
    .increment(1);

    // Emit outcome with Cedar's canonical capitalization ("Allow" / "Deny").
    // Lower-casing historically broke the SDK Cedar-probe warning
    // because TS/Python/Go all compare `outcome == "Deny"` / `== "Allow"`
    // case-sensitively. The contract is pinned by
    // `simulate_unmatched_action_returns_capitalized_deny_with_null_rule_id`.
    //
    // `max-age = 0` whenever advice is attached so a Cedar
    // `@advice("require_hitl[...]")` annotation always results in a fresh
    // evaluation at the SDK middleware layer — otherwise a cached Deny
    // would bypass the HITL escalation path.
    let max_age = if decision.advice.is_empty() {
        state.simulate_cache_max_age_seconds
    } else {
        0
    };
    let resp = SimulateResponse {
        outcome: format!("{:?}", decision.outcome),
        rule_id: decision.rule_id,
        reason: decision.reason,
        advice: decision.advice,
        compiled: None,
        // Populate provenance from the engine decision; mirrors
        // the cache-insert capture above so cached-Allow and fresh-eval
        // produce byte-identical bodies for the same input.
        policy_hash: Some(agentum_authz::policy_hash_hex(&decision.policy_hash)),
        decision_source: Some(decision.decision_source.as_str().to_string()),
    };
    Ok(build_simulate_response(&state, resp, max_age))
}

/// Attach cache-control metadata (max-age + ETag + monotonic
/// `X-Agentum-Policy-Generation`) to a simulate decision so SDK-side caches
/// can respect TTL and evict on policy changes.
///
/// `max_age_seconds == 0` emits `Cache-Control: no-store` so proxies and
/// SDKs alike treat the response as non-cacheable (inline simulate, HITL
/// advice paths, declared_tools mismatch).
fn build_simulate_response(
    state: &AppState,
    body: SimulateResponse,
    max_age_seconds: u64,
) -> axum::response::Response {
    let mut headers = HeaderMap::new();

    // ETag: strong validator derived from the decision contents + the
    // current policy generation.  Clients get a stable key per decision
    // that flips whenever policies reload — useful for their own
    // content-addressable caches and future If-None-Match support.
    //
    // Uses the FxHasher-style deterministic mixer (NOT
    // `std::collections::hash_map::DefaultHasher`, which is randomly
    // seeded on newer toolchains and would produce a different ETag on
    // every request).  A stable ETag is an HTTP contract, so we use an
    // explicit 64-bit FNV-1a folded over SHA-256-like avalanching.
    let generation = state
        .policy_generation
        .load(std::sync::atomic::Ordering::Relaxed);
    let etag_value = format!(
        "\"{:016x}\"",
        etag_hash(
            &body.outcome,
            body.rule_id.as_deref(),
            &body.advice,
            generation
        ),
    );
    if let Ok(v) = HeaderValue::from_str(&etag_value) {
        headers.insert(axum::http::header::ETAG, v);
    }

    // Cache-Control: public + max-age when cacheable, no-store otherwise.
    // SDKs only need max-age; proxies/CDNs benefit from explicit "public".
    let cache_control = if max_age_seconds == 0 {
        "no-store".to_string()
    } else {
        format!("public, max-age={max_age_seconds}")
    };
    if let Ok(v) = HeaderValue::from_str(&cache_control) {
        headers.insert(axum::http::header::CACHE_CONTROL, v);
    }
    // Plan spec named `cache_max_age` explicitly — emit the literal value
    // in seconds on a custom header as well so SDKs have a cheap parse.
    if let Ok(v) = HeaderValue::from_str(&max_age_seconds.to_string()) {
        headers.insert("x-agentum-cache-max-age", v);
    }

    // Generation header — SDKs drop their entire decision cache when this
    // value changes, giving reload/update a dead-simple fanout primitive
    // without webhooks.
    if let Ok(v) = HeaderValue::from_str(&generation.to_string()) {
        headers.insert("x-agentum-policy-generation", v);
    }

    (headers, Json(body)).into_response()
}

/// Deterministic 64-bit hash for the simulate ETag.
///
/// FNV-1a over the canonical bytes of (outcome, rule_id, advice*, generation).
/// Chosen over `std::hash::DefaultHasher` because that one is randomly
/// seeded on newer toolchains — we need an HTTP contract where the same
/// decision always yields the same ETag.
fn etag_hash(outcome: &str, rule_id: Option<&str>, advice: &[String], generation: u64) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h: u64 = OFFSET;
    let mut feed = |bytes: &[u8]| {
        // SAFETY: pure arithmetic; wraps by design.
        // `h ^= b; h *= PRIME;` is the FNV-1a step.
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(PRIME);
        }
        // NUL separator so (a,b) cannot collide with (ab,).
        h ^= 0;
        h = h.wrapping_mul(PRIME);
    };
    feed(outcome.as_bytes());
    match rule_id {
        Some(r) => feed(r.as_bytes()),
        None => feed(b"\x01\x01"), // sentinel distinct from any UTF-8 string
    }
    for a in advice {
        feed(a.as_bytes());
    }
    feed(&generation.to_be_bytes());
    h
}

#[derive(Debug, Deserialize)]
pub struct LoadPolicyBody {
    pub policy: String,
}

#[utoipa::path(
    post,
    path = "/policies/load",
    tag = "policies",
    responses(
        (status = 200, description = "Policy loaded"),
        (status = 400, description = "Invalid policy"),
    ),
)]
pub async fn load_policy_inline(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<LoadPolicyBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Layered authorization: the `/tenant/policies/load` mount carries a
    // `require_action(TenantPolicyManage)` route_layer in
    // `tenant_router()`; the flat `/policies/load` mount in
    // `flat_operator_router()` has no route_layer and relies on the
    // handler-level `require_role(Admin)` below (inline load writes a
    // tenant-wide policy and was always Admin-only).
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;

    // Pre-validate Cedar syntax up front so we never half-write a bad
    // policy to disk. `validate_policy_syntax` does an isolated parse
    // without mutating engine state.
    state.policy.validate_policy_syntax(&body.policy)?;

    // R23 §6.3: the inline slot has no agent of its own; it is validated
    // with the tenant-level overlay (tenant descriptors, no dimensions).
    let inline_slot_for_validation = uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("agentum-inline:{}", op.tenant_id).as_bytes(),
    )
    .to_string();
    let policy_diagnostics = crate::policy_validation::validate_policy_for_agent(
        &state,
        &op.tenant_id,
        &inline_slot_for_validation,
        &body.policy,
    )
    .await?;

    // Persist the inline policy to disk so it survives a subsequent
    // `/policies/reload` (which re-reads from disk and would otherwise
    // clobber an in-memory-only load — operators saw "loaded:true" but
    // the policy disappeared as soon as anything triggered a reload).
    //
    // File location: `<policies_dir>/<tenant_id>/<deterministic_uuid>.cedar`.
    // The UUID is derived from the tenant id so successive `/policies/load`
    // calls *replace* the same file rather than accumulating clutter,
    // matching operator expectations of a "live" inline override slot.
    let inline_uuid = uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("agentum-inline:{}", op.tenant_id).as_bytes(),
    );
    let inline_agent_id = inline_uuid.to_string();

    // Route the tenant-wide inline install through the Revisions
    // orchestrator. `cedar_policies.source` defaults to `operator_authored`
    // (migration 160) so the existing write helper carries the source tag
    // without signature change. The `agent_revisions` table is per-agent,
    // so we use the tenant's earliest project-scoped agent as the
    // revision carrier; the `diff_payload` records that this is a
    // tenant-wide inline override targeting the deterministic
    // `inline_agent_id` slot rather than a real agent's policy row.
    let persisted_to = format!("cedar_policies://{}/{}", op.tenant_id, inline_uuid);
    let tenant_uuid = parse_tenant_uuid_for_revisions(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent_for_policies(&state.workspaces_pg_pool, tenant_uuid)
            .await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;

    let apply_step = LoadInlinePolicyApply {
        state: state.clone(),
        op: op.clone(),
        inline_agent_id: inline_agent_id.clone(),
        policy_text: body.policy.clone(),
    };

    // Task D fix round 1: live-policy fingerprint at submit (apply-time
    // compare-and-swap; `null` ⇒ the apply refuses).
    let base_policy_sha256: Option<String> =
        crate::self_approval::live_policy_fingerprint(&state, &op.tenant_id, &inline_agent_id)
            .await
            .ok();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::CedarPolicy,
        diff_payload: serde_json::json!({
            "op": "load_inline",
            "base_policy_sha256": base_policy_sha256,
            "source": "operator_authored",
            "author_mode": "manual",
            "inline_agent_id": inline_agent_id,
            "policy": body.policy,
        }),
        title: "Install tenant-wide inline Cedar policy".to_string(),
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
        ProposalOutcome::AppliedLive { .. } => serde_json::json!({
            "loaded": true,
            "persisted_to": persisted_to,
        }),
        ProposalOutcome::QueuedAwaitingApproval { .. } => serde_json::json!({
            "loaded": false,
            "queued": true,
            "persisted_to": persisted_to,
        }),
    };

    Ok((
        StatusCode::OK,
        Json(crate::policy_validation::attach_diagnostics(
            outcome_response(&outcome, detail),
            &policy_diagnostics,
        )),
    ))
}

#[utoipa::path(
    post,
    path = "/policies/reload",
    tag = "policies",
    responses((status = 200, description = "Policies reloaded from disk")),
)]
pub async fn reload_policies(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Layered authorization: the `/tenant/policies/reload` mount carries a
    // `require_action(TenantPolicyManage)` route_layer in
    // `tenant_router()`; the flat `/policies/reload` mount in
    // `flat_operator_router()` has no route_layer and relies on the
    // handler-level `require_role(Admin)` below (mirrors the
    // `load_policy_inline` precedent —
    // global reload is a tenant-wide write and was always Admin-only).
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;
    // The `PoliciesReloaded` audit event is emitted by the engine's
    // reload callback (installed in `AppState::new`) for every actual
    // hash transition; we don't double-emit here. Manual emits previously
    // also missed FS-watcher / PG-LISTEN peer / default-policy reloads —
    // routing all audit emits through the engine callback closes that gap.
    state.policy.reload().await?;
    // Fan out to gateway replicas / peer API processes via PG NOTIFY.
    // Payload is "*" since this is a global reload (every tenant subdir).
    emit_global_policy_reload_notify(&state.pool).await;
    // Invalidate policy decision cache — policy reload changes decisions.
    state.policy_cache.invalidate_all();
    // Bump generation so SDK-side caches evict on next request.
    state
        .policy_generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Re-warm the Cedar decision cache for all active agents after reload.
    // reload() increments the generation counter, invalidating all cached
    // decisions — pre-warming rebuilds the cache before requests arrive.
    spawn_cedar_rewarm(state);
    Ok(Json(serde_json::json!({"reloaded": true})))
}

#[utoipa::path(
    get,
    path = "/policies",
    tag = "policies",
    responses((status = 200, description = "List of policy files")),
)]
pub async fn list_policies(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(uuid::Uuid, uuid::Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesRead)` route layer
    // (project_router); the cross-tenant + project-belongs-to-workspace
    // checks happen there too via `resolve_resource_ref`.
    reject_scoped_key(&op)?;

    // Restrict the listing to agents belonging to this project. Pulls
    // the agent ids in one SELECT and intersects with the canonical
    // tenant policy list — the prior call returned the entire tenant,
    // which is wrong under the project-scoped path.
    let agent_ids: Vec<String> = sqlx::query_scalar(
        "SELECT agent_id FROM agents WHERE project_id = $1::uuid AND tenant_id = $2",
    )
    .bind(project_id)
    .bind(&op.tenant_id)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    let tenant_rows = state
        .policy
        .store()
        .list_tenant_policies(&op.tenant_id)
        .await
        .map_err(|e| {
            ApiError(agentum_core::AgentumError::Gateway(format!(
                "cedar policy store list: {e}"
            )))
        })?;

    let allowed: std::collections::HashSet<String> = agent_ids.into_iter().collect();
    let files: Vec<_> = tenant_rows
        .into_iter()
        .filter(|p| allowed.contains(&p.agent_id))
        .map(|p| {
            let size = p.cedar_source.len() as u64;
            serde_json::json!({
                "name": format!("{}.cedar", p.agent_id),
                "size_bytes": size,
                "author_mode": p.author_mode,
            })
        })
        .collect();

    let total = files.len();
    Ok(Json(serde_json::json!({"policies": files, "total": total})))
}

/// Opt-in query parameter for the enforcement-bundle response shape.
///
/// `?bundle=true` extends the response with `policy_hash`, `capabilities`,
/// `declared_tools`, `mcp_servers`, and `tool_to_server` so the local PDP
/// can populate `EnforcementBundle` directly from the gateway. Default
/// (false / absent) preserves the byte-identical legacy shape consumed
/// by the TS admin client and existing lib-harness / integration tests.
#[derive(Debug, Default, Deserialize)]
pub struct GetPolicyQuery {
    #[serde(default)]
    pub bundle: bool,
}

/// Compute SHA-256 hex of the raw UTF-8 policy bytes (lowercase, no
/// `sha256:` prefix). Matches `agentum-pdp/src/engine.rs::sha256_hex` and
/// `agentum-pdp/src/sync.rs::sha256_hex` byte-for-byte so API and PDP
/// `policy_hash` values can be compared directly. Empty input → the
/// well-known `e3b0c4...` digest of the empty byte string.
fn compute_policy_hash(policy_text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(policy_text.as_bytes());
    hex::encode(hasher.finalize())
}

/// Load the per-agent MCP-server inventory for bundle responses.
///
/// Mirrors the `agent_mcp_servers` shape used by `routes/agents.rs::get_agent`
/// (`:430-455`). Unlike that path, which degrades gracefully on DB error,
/// the bundle path is **fail-CLOSED**: any SQL failure returns an
/// `AgentumError::Database` that surfaces as HTTP 500. Incomplete enrichment
/// data shipped to the PDP would silently leak through capability-gated
/// Cedar rules, which is worse than no response.
///
/// Returns rows in `server_name ASC` order so the caller's
/// last-write-wins `tool_to_server` inversion is deterministic.
async fn load_agent_mcp_servers(
    pool: &sqlx::AnyPool,
    agent_id: &str,
) -> Result<Vec<AgentMcpRow>, agentum_core::AgentumError> {
    let rows = sqlx::query_as::<_, AgentMcpRow>(
        "SELECT server_name, transport, upstream, tools, \
         COALESCE(mcp_server_id, '') AS mcp_server_id \
         FROM agent_mcp_servers WHERE agent_id = $1 \
         ORDER BY server_name ASC",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Assemble the per-agent Cedar evaluation context shared between
/// `simulate_policy` and any future caller that needs the same attribute
/// snapshot the PDP's `EnforcementBundle` carries.
///
/// **Fail-CLOSED on DB error.** Any sqlx failure surfaces as an
/// `AgentumError` so the simulate path returns 500 rather than silently
/// falling back to `Entities::empty()` and producing the wrong decision.
///
/// **Missing agent → default context.** When the agent UUID is malformed
/// or the agent row simply doesn't exist, the helper returns
/// `AgentCedarContext::empty()` (empty maps, `status = "active"` —
/// matching PDP's `default_active()`). The intent: simulate must remain
/// usable for ad-hoc inputs that don't correspond to a real registered
/// agent (every `simulate_policy_*` regression test in
/// `agentum-api/src/lib.rs` POSTs a random uuid), and Cedar policies that
/// don't reference any entity attributes still evaluate correctly under
/// the default. The fail-CLOSED guarantee applies to *infrastructure*
/// failure, not to the policy-author-visible "no such agent" case.
///
/// SQL shape mirrors the `?bundle=true` branch in `get_agent_policy`
/// (`policies.rs::892-975`) — same agent registry lookup, same
/// `agent_mcp_servers` table, same last-write-wins for `tool_to_server`.
/// Extract any further drift between bundle and simulate into a shared
/// helper if a third caller ever needs the same shape.
pub(crate) async fn load_agent_cedar_context(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    // RBAC-03b: any platform operator (SuperAdmin/Support/Auditor) may load a
    // cross-tenant agent's attributes for a simulate READ.
    allow_cross_tenant_read: bool,
    dimensions: &std::collections::BTreeMap<String, String>,
) -> Result<AgentCedarContext, agentum_core::AgentumError> {
    // Parse agent_id as UUID. A non-UUID input cannot match a registered
    // agent — fall through to the default context so the simulate path
    // still works for ad-hoc principals.
    let agent_uuid = match uuid::Uuid::parse_str(agent_id) {
        Ok(u) => u,
        Err(_) => return Ok(AgentCedarContext::empty()),
    };

    // Registry lookup. `AgentRegistry::lookup` returns
    // `AgentumError::AgentNotFound(...)` when the row doesn't exist
    // (`agentum-identity/src/registry.rs:305`); every other error variant
    // (Moka init failure rewrapped as `Gateway`, DB connectivity issues,
    // decrypt failures, etc.) is a real infrastructure problem that
    // fails-CLOSED.
    let agent = match state.registry.lookup(&agent_uuid).await {
        Ok(a) => a,
        Err(agentum_core::AgentumError::AgentNotFound(_)) => {
            return Ok(AgentCedarContext::empty());
        }
        Err(e) => return Err(e),
    };

    // Tenant scope guard mirrors the bundle branch at policies.rs:907 —
    // an operator should not be able to peek at another tenant's agent
    // attributes via simulate. Treat cross-tenant lookups as "not found".
    if !allow_cross_tenant_read && agent.tenant_id != tenant_id {
        return Ok(AgentCedarContext::empty());
    }

    // Capabilities → `HashMap<String, serde_json::Value>`, same shape
    // `EnforcementBundle.capabilities` carries.
    let capabilities: HashMap<String, serde_json::Value> =
        match serde_json::to_value(&agent.capabilities)
            .ok()
            .and_then(|v| v.as_object().cloned())
        {
            Some(map) => map.into_iter().collect(),
            None => HashMap::new(),
        };
    let declared_tools: HashSet<String> = agent.declared_tools.iter().cloned().collect();
    // `agent.status` is `AgentStatus`; its `Display` impl produces
    // the canonical snake_case wire form (`"active"`, `"suspended"`,
    // `"quarantined"`, etc.). Matches the PDP's `bundle.agent_status`.
    let status = agent.status.to_string();

    // MCP inventory — same query the bundle branch uses; fail-CLOSED on
    // DB error.
    let mut mcp_rows = load_agent_mcp_servers(&state.pool, agent_id).await?;
    mcp_rows.sort_by(|a, b| a.server_name.cmp(&b.server_name));

    let mut mcp_servers: HashMap<String, OwnedMcpServerView> = HashMap::new();
    let mut tool_to_server: HashMap<String, String> = HashMap::new();
    for row in &mcp_rows {
        // `agent_mcp_servers` carries only name + upstream URL today —
        // the optional fields (description / auth_type / etc.) come from
        // the policy bundle puller when in GitOps mode and are `None`
        // here. Mirrors the bundle-branch construction at
        // `policies.rs:949-957`.
        mcp_servers.insert(
            row.server_name.clone(),
            OwnedMcpServerView {
                name: row.server_name.clone(),
                url: row.upstream.clone(),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
            },
        );
        // Surface corrupt `agent_mcp_servers.tools` rows so an
        // operator notices instead of getting silent "policy didn't match".
        let tools: Vec<String> = serde_json::from_str(&row.tools).unwrap_or_else(|e| {
            tracing::warn!(
                tools_json = %row.tools,
                error = %e,
                "L02c: failed to parse declared_tools JSON for agent — defaulting to empty"
            );
            Vec::new()
        });
        for tool in &tools {
            if let Some(prev) = tool_to_server.insert(tool.clone(), row.server_name.clone()) {
                tracing::warn!(
                    agent_id = %agent_id,
                    tool = %tool,
                    server = %row.server_name,
                    previous_server = %prev,
                    "MCP tool collision: overwriting tool_to_server mapping (simulate)"
                );
            }
        }
    }

    // R39 part B: resolve `principal.customer_id` from the agent's identity
    // model when its `cedar` thread is on and a `primary_key` is configured.
    // The value is the request's dimension named by `primary_key`; absent →
    // `None` (the attribute is omitted from the principal entity). The
    // simulate caller passes empty dimensions today, so this typically
    // resolves to `None` there; the production-load-bearing path is the PDP
    // bundle (`build_entities_from_bundle`).
    let customer_id = match uuid::Uuid::parse_str(&agent.tenant_id) {
        Ok(tenant_uuid) => {
            match crate::routes::identity_models::load_identity_model_for_agent(
                state,
                tenant_uuid,
                agent_uuid,
            )
            .await
            {
                Ok(Some(model)) => match (model.thread_on("cedar"), model.primary_key.as_deref()) {
                    (true, Some(pk)) => dimensions.get(pk).cloned(),
                    _ => None,
                },
                // A missing/failed identity-model read must not break
                // evaluation: degrade to no customer_id (the Cedar rule
                // simply won't match).
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        error = %e,
                        "R39: identity-model lookup failed in simulate context — \
                         omitting principal.customer_id"
                    );
                    None
                }
            }
        }
        // Legacy non-UUID tenant (HMAC/system) cannot have an
        // `identity_models` row keyed by a UUID tenant — skip the lookup.
        Err(_) => None,
    };

    Ok(AgentCedarContext {
        capabilities,
        declared_tools,
        status,
        mcp_servers,
        tool_to_server,
        customer_id,
        // W5: surface the agent's posture as `principal.governance_posture` on
        // the simulate plane too, so dashboard simulate matches the PDP. `None`
        // (NULL / inherit) omits the attribute — exact legacy.
        governance_posture: agent.governance_posture,
    })
}

#[derive(sqlx::FromRow)]
struct AgentMcpRow {
    server_name: String,
    /// Reserved for future enrichment — `agent_mcp_servers` carries the
    /// transport classifier (`stdio` / `streamable-http` / `sse` /
    /// `unknown`) but `McpServerManifest` has no equivalent field today.
    /// Once the manifest grows a `transport` column this row will surface
    /// it without a query change.
    #[allow(dead_code)]
    transport: String,
    upstream: String,
    /// JSON-encoded `Vec<String>` (e.g. `["tool_a", "tool_b"]`).
    tools: String,
    /// Canonical registered `server_id` resolved at /sdk/register time
    /// (MCP-REDESIGN Phase 1). `COALESCE(...,'')` in the query → empty string
    /// when not yet resolved (observed-ungoverned); mapped to `None` below.
    mcp_server_id: String,
}

/// US-7d-3 (GAP-5): group raw `mcp_scope_access` rows into one bundle entry per
/// `(scope_dimension, scope_value, SOURCE)` — NOT just `(scope_dimension,
/// scope_value)`. A single scope value can carry BOTH an `operator`-curated grant
/// AND an operator-APPROVED `custom_proposal`/`observed` grant; they MUST stay
/// separate entries so the PDP's `apply_scope_narrowing` can partition them by
/// source (operator = narrowing / intersect the base grant; approved custom =
/// additive / union for that scope). Merging on `(dimension, value)` alone
/// collapsed both into one entry whose single `source` was whichever server_id
/// sorted first — so an approved custom server rode under `source="operator"`,
/// was intersected against a base grant it (by definition) is not in, and dropped
/// → approve became a reachability no-op (defeated US-7d-2). COUPLED with
/// US-7d-2: a pre-additive PDP would treat both split entries as narrowing and
/// intersect to empty — safe only on a PDP shipping the additive-by-source logic.
///
/// Pure (no I/O) so the grouping is unit-testable without a DB. Input tuples are
/// `(scope_dimension, scope_value, server_id, allowed_tools, source)`, already
/// ordered by the caller's `ORDER BY` for deterministic first-seen output.
fn group_mcp_scope_access(
    rows: Vec<(String, String, String, Vec<String>, String)>,
) -> Vec<serde_json::Value> {
    #[derive(Default)]
    struct ScopeAcc {
        server_ids: Vec<String>,
        tools_by_server: std::collections::HashMap<String, Vec<String>>,
    }
    let mut order: Vec<(String, String, String)> = Vec::new();
    let mut grouped: std::collections::HashMap<(String, String, String), ScopeAcc> =
        std::collections::HashMap::new();
    for (scope_dimension, scope_value, server_id, tools, source) in rows {
        if scope_dimension.is_empty() || scope_value.is_empty() || server_id.is_empty() {
            continue;
        }
        let key = (scope_dimension, scope_value, source);
        let acc = grouped.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            ScopeAcc::default()
        });
        if !acc.server_ids.contains(&server_id) {
            acc.server_ids.push(server_id.clone());
        }
        acc.tools_by_server.insert(server_id, tools);
    }
    order
        .into_iter()
        .filter_map(|key| {
            grouped.remove(&key).map(|acc| {
                serde_json::json!({
                    "scope_dimension": key.0,
                    "scope_value": key.1,
                    "server_ids": acc.server_ids,
                    "tools_by_server": acc.tools_by_server,
                    "source": key.2,
                })
            })
        })
        .collect()
}

/// The Cedar text a device's `GET /policies/{agent_id}?bundle=true` carries
/// for an agent: EXACTLY that agent's own `cedar_policies` row — never the
/// tenant-merged PolicySet the central engine evaluates. Single source of
/// truth for the bundle handler below AND for central dry runs / simulators
/// (`endpoint_simulate_shell`, `endpoint_allow_commands`,
/// `endpoint_observed_commands`), so their verdicts cannot drift from what
/// the endpoint engine actually enforces.
///
/// R01 §3.4 on-serve migration: a row that is still the UNCHANGED v1
/// rendering of the endpoint default template for `agent_id` is served as the
/// current rendering (with the floor `forbid`) — see
/// [`served_endpoint_policy_text`]. The stored row is never rewritten.
pub(crate) fn bundle_policy_text(
    row: Option<&agentum_authz::storage::TenantPolicy>,
    agent_id: &str,
) -> Option<String> {
    row.map(|r| served_endpoint_policy_text(&r.cedar_source, agent_id))
}

/// R01 §3.4: the policy text a device bundle carries for a stored row —
/// `agentum_policy_bundle::upgrade_legacy_endpoint_default` when the row is
/// byte-for-byte (modulo CRLF / trailing whitespace) the v1 endpoint default
/// for this agent, else the stored text unchanged. Any operator edit, another
/// agent's default or a custom policy is served verbatim.
pub(crate) fn served_endpoint_policy_text(stored: &str, agent_id: &str) -> String {
    match agentum_policy_bundle::upgrade_legacy_endpoint_default(stored, agent_id) {
        Some(upgraded) => {
            tracing::debug!(
                agent_id,
                "serving the upgraded endpoint default policy for an unchanged v1 baseline"
            );
            upgraded
        }
        None => stored.to_string(),
    }
}

/// Load [`bundle_policy_text`] for `agent_id` from the policy store.
pub(crate) async fn load_bundle_policy_text(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Option<String>, AgentumError> {
    let row = state
        .policy
        .store()
        .get_policy(tenant_id, agent_id)
        .await
        .map_err(|e| AgentumError::PolicyParse(format!("cedar policy store read: {e}")))?;
    Ok(bundle_policy_text(row.as_ref(), agent_id))
}

#[utoipa::path(
    get,
    path = "/policies/{agent_id}",
    tag = "policies",
    params(
        ("agent_id" = String, Path, description = "Agent UUID"),
        ("bundle" = Option<bool>, Query, description = "Return extended enforcement bundle (L03)"),
    ),
    responses(
        (status = 200, description = "Agent policy content"),
    ),
)]
pub async fn get_agent_policy(
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<String>,
    Query(q): Query<GetPolicyQuery>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    require_agent_scope_match(&op, &agent_id)?;
    // Validate agent_id is a UUID to prevent path traversal
    let _ = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Load argument_blocklist for this agent from device_tool_policies.
    // Used by the Shield endpoint policy_sync_loop to hot-swap Gate-3 rules.
    let argument_blocklist = load_argument_blocklist_for_agent(&state.pool, &agent_id).await;

    // Read the policy from Postgres via
    // the engine's store. `policy_text_opt` then feeds either the
    // simple-shape branch (default) or the enforcement bundle
    // (`?bundle=true`), preserving both behaviours.
    let row_opt = state
        .policy
        .store()
        .get_policy(&op.tenant_id, &agent_id)
        .await
        .map_err(|e| {
            ApiError(agentum_core::AgentumError::Gateway(format!(
                "cedar policy store read: {e}"
            )))
        })?;
    // The STORED text: the console (non-bundle) shape shows exactly what the
    // row holds; the bundle branch below serves `bundle_policy_text` (with the
    // R01 §3.4 v1-baseline upgrade).
    let policy_text_opt: Option<String> = row_opt.as_ref().map(|r| r.cedar_source.clone());
    let author_mode_str: String = row_opt
        .as_ref()
        .map(|r| r.author_mode.clone())
        .unwrap_or_else(|| "manual".to_string());
    // PgPolicyStore writes `None` as `""` and reads back as `Some("")`. Treat
    // empty as absent so the legacy response shape stays byte-identical
    // (no spurious `source_version` key when none was supplied).
    let source_version_opt: Option<String> = row_opt
        .as_ref()
        .and_then(|r| r.source_version.clone())
        .filter(|s| !s.is_empty());

    if !q.bundle {
        // Default branch — byte-identical to the legacy shape. Locked by
        // a snapshot test in `lib.rs`.
        return Ok(Json(match &policy_text_opt {
            Some(content) => {
                let mut body = serde_json::json!({
                    "agent_id": agent_id,
                    "policy": content,
                    "author_mode": author_mode_str,
                    "argument_blocklist": argument_blocklist,
                });
                if let Some(v) = &source_version_opt {
                    body["source_version"] = serde_json::json!(v);
                }
                body
            }
            None => serde_json::json!({
                "agent_id": agent_id,
                "policy": null,
                // Keep the legacy wording: this string is matched by the
                // frontend (`/policies/page.tsx:1214`) and the TS SDK admin
                // tests (`sdk/typescript/tests/admin.test.ts:191,201`).
                "note": "No policy file found for this agent",
                "argument_blocklist": argument_blocklist,
            }),
        }));
    }

    // ── Bundle branch ──────────────────────────────────────────────
    // The text the device enforces: the agent's own row, with an unchanged
    // v1 endpoint-default baseline upgraded on serve (R01 §3.4). The hash is
    // computed over exactly that text (or "" if absent) so `policy` and
    // `policy_hash` stay consistent. API ↔ PDP must agree byte-for-byte.
    let policy_text_opt: Option<String> = bundle_policy_text(row_opt.as_ref(), &agent_id);
    let policy_for_hash = policy_text_opt.as_deref().unwrap_or("");
    let policy_hash = compute_policy_hash(policy_for_hash);

    // Capabilities + declared_tools come off the agent row. A 404 here
    // (agent never registered) is more informative than an empty bundle —
    // the PDP only ever asks for bundles on registered agents.
    let agent_uuid = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;
    let agent = state.registry.lookup(&agent_uuid).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    // Capabilities encoded as a JSON object. We re-serialise the typed
    // `AgentCapabilities` to match the `HashMap<String, serde_json::Value>`
    // shape `EnforcementBundle.capabilities` deserialises into.
    let capabilities: HashMap<String, serde_json::Value> =
        match serde_json::to_value(&agent.capabilities)
            .ok()
            .and_then(|v| v.as_object().cloned())
        {
            Some(map) => map.into_iter().collect(),
            None => HashMap::new(),
        };

    let declared_tools: HashSet<String> = agent.declared_tools.iter().cloned().collect();

    // Fail-CLOSED on agent_mcp_servers query failure (per spec). The
    // `?` propagates the AgentumError::Database into a 500.
    let mcp_rows_raw = load_agent_mcp_servers(&state.pool, &agent_id).await?;

    // Sort by server_name ascending so `tool_to_server` last-write-wins is
    // deterministic. The migration already enforces UNIQUE(agent_id,
    // server_name) so two rows can't share a server_name, but the SELECT
    // is `ORDER BY server_name ASC` already — the explicit sort is a
    // belt-and-braces guard against future query-shape changes.
    let mut mcp_rows = mcp_rows_raw;
    mcp_rows.sort_by(|a, b| a.server_name.cmp(&b.server_name));

    let mut mcp_servers: HashMap<String, McpServerManifest> = HashMap::new();
    let mut tool_to_server: HashMap<String, String> = HashMap::new();

    for row in &mcp_rows {
        // Reuse `McpServerManifest`; `agent_mcp_servers` has no
        // description/auth_type/auth_header_name/status/credential
        // columns so every optional field is `None`. Adding a new
        // descriptor type would force changes to the 5 existing
        // construction sites in `agentum-pdp/src/engine.rs:1334-1342,
        // 1585-1598` for zero benefit.
        let manifest = McpServerManifest {
            name: row.server_name.clone(),
            url: row.upstream.clone(),
            // Additive in Phase 1: carry the canonical id; the map key stays
            // server_name (Phase 2 rekeys to server_id with the fence).
            server_id: (!row.mcp_server_id.is_empty()).then(|| row.mcp_server_id.clone()),
            description: None,
            auth_type: None,
            auth_header_name: None,
            status: None,
            credential: None,
        };
        mcp_servers.insert(row.server_name.clone(), manifest);

        // `tools` is JSON-encoded `["t1","t2"]`. Malformed rows degrade
        // to an empty list rather than failing the bundle — same posture
        // as `routes/agents.rs::get_agent`.
        // Surface corrupt `agent_mcp_servers.tools` rows so an
        // operator notices instead of getting silent "policy didn't match".
        let tools: Vec<String> = serde_json::from_str(&row.tools).unwrap_or_else(|e| {
            tracing::warn!(
                tools_json = %row.tools,
                error = %e,
                "L02c: failed to parse declared_tools JSON for agent — defaulting to empty"
            );
            Vec::new()
        });
        for tool in &tools {
            if let Some(prev) = tool_to_server.insert(tool.clone(), row.server_name.clone()) {
                tracing::warn!(
                    agent_id = %agent_id,
                    tool = %tool,
                    server = %row.server_name,
                    previous_server = %prev,
                    "MCP tool collision: overwriting tool_to_server mapping"
                );
            }
        }
    }

    // Resolve `workspace_id` + `project_id` via the cached
    // `AgentResolver` so the PDP no longer has to do a round-trip lookup
    // on cold start to attach audit scope. `AgentResolver::resolve` is
    // backed by a 50k LRU + 300s TTL, so the cost amortises to ~zero on
    // the steady-state hot path. A resolver error or `Ok(None)` (agent
    // unattached or unknown) degrades to `None` for both fields — the
    // bundle still ships; the PDP's audit emitter records `NULL` columns
    // exactly as it does for tenant-wide events. These
    // values do NOT enter Cedar context downstream.
    let scope = state.agent_resolver.resolve(&agent_id).await.ok().flatten();
    let bundle_workspace_id: Option<String> = scope.as_ref().map(|s| s.workspace_id.to_string());
    let bundle_project_id: Option<String> = scope.as_ref().map(|s| s.project_id.to_string());

    // ── S3-15b: per-scope effective-set delivery ──────────────────────────
    //
    // Load the agent's declared `scoping_dimension` from the live
    // `agent_schemas` row (mirrors `routes/capabilities.rs::validate_scope_dimension`
    // EXACTLY) so the PDP can pick the right per-scope set at Cedar
    // evaluation time. Then, when a dim is declared, load the materialized
    // `customer_effective_capabilities` rows for this `(tenant, agent_name)`
    // and serialise them into a `HashMap<scope_value, Vec<capability_id>>`
    // the PDP's `build_entities_from_bundle` consumes directly.
    //
    // Fail soft: a query error here would otherwise refuse to serve a
    // bundle that previously worked. Log and proceed with `None` /
    // empty-map — the PDP's static-capabilities fallback (HYG-05) keeps the
    // agent on its defaults until the next bundle refresh.
    let scoping_dimension: Option<String> = match uuid::Uuid::parse_str(&agent.tenant_id) {
        Ok(tenant_uuid) => {
            let row: Result<Option<(Option<String>,)>, _> = sqlx::query_as(
                "SELECT scoping_dimension FROM agent_schemas \
                 WHERE tenant_id = $1 AND agent_id = $2 \
                       AND retired_at IS NULL AND applied_at IS NOT NULL \
                 LIMIT 1",
            )
            .bind(tenant_uuid)
            .bind(agent_uuid)
            .fetch_optional(&state.workspaces_pg_pool)
            .await;
            match row {
                Ok(Some((dim,))) => dim,
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        error = %e,
                        "S3-15b: failed to read agent_schemas.scoping_dimension — \
                         degrading to no-scope (PDP uses static capabilities)"
                    );
                    None
                }
            }
        }
        // Legacy non-UUID tenant (e.g. `SYSTEM_TENANT_ID_STR` on HMAC-auth
        // paths). `agent_schemas` rows can never match a non-UUID tenant,
        // so skipping the lookup is the correct degradation.
        Err(_) => None,
    };

    // ── R39: identity-model primary key (Cedar thread) ────────────────────
    //
    // When the agent's identity model has its `cedar` thread on AND a
    // non-null `primary_key`, ship that dimension name so the PDP can expose
    // the request's value as `principal.customer_id`. Fail soft: any error /
    // absent model / thread-off → `None` (no per-customer Cedar attribute).
    let identity_model_primary_key: Option<String> = match uuid::Uuid::parse_str(&agent.tenant_id) {
        Ok(tenant_uuid) => match crate::routes::identity_models::load_identity_model_for_agent(
            &state,
            tenant_uuid,
            agent_uuid,
        )
        .await
        {
            Ok(Some(model)) => {
                if model.thread_on("cedar") {
                    model.primary_key.clone()
                } else {
                    None
                }
            }
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    error = %e,
                    "R39: identity-model lookup failed in bundle build — \
                     shipping bundle without identity_model_primary_key"
                );
                None
            }
        },
        Err(_) => None,
    };

    // M4/G13: one customer-dimension. When agent_schemas declares no
    // scoping_dimension but the identity-model has cedar thread on + a
    // primary_key, use that primary_key as the effective scoping dimension so a
    // SINGLE declaration drives BOTH principal.customer_id AND per-scope
    // capabilities. Explicit scoping_dimension always wins (the or_else only
    // fires when it's None). `identity_model_primary_key` is already gated on
    // thread_on("cedar") above, so the fallback inherits that gate. The raw
    // `scoping_dimension` + `identity_model_primary_key` bundle fields are still
    // shipped separately below (no wire change; the PDP is unchanged).
    let effective_scoping_dimension: Option<String> = resolve_effective_scoping_dimension(
        scoping_dimension.clone(),
        identity_model_primary_key.clone(),
    );

    // Per-scope effective sets: only load when an effective scoping_dimension
    // is actually declared. An empty map is the wire-correct shape for "no
    // active scopes" (vs absent which `serde(default)` also resolves to
    // empty); the PDP treats both identically.
    let effective_capabilities_by_scope: HashMap<String, Vec<String>> = match (
        &effective_scoping_dimension,
        uuid::Uuid::parse_str(&agent.tenant_id),
    ) {
        (Some(dim), Ok(tenant_uuid)) => {
            let rows: Result<Vec<(String, Vec<String>)>, _> = sqlx::query_as(
                "SELECT scope_value, effective_set FROM customer_effective_capabilities \
                 WHERE tenant_id = $1 AND agent_name = $2 AND scope_dimension = $3",
            )
            .bind(tenant_uuid)
            .bind(&agent.name)
            .bind(dim)
            .fetch_all(&state.workspaces_pg_pool)
            .await;
            match rows {
                Ok(rs) => rs.into_iter().collect(),
                Err(e) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        scope_dimension = %dim,
                        error = %e,
                        "S3-15b: failed to read customer_effective_capabilities — \
                         degrading to empty map (PDP uses static capabilities)"
                    );
                    HashMap::new()
                }
            }
        }
        _ => HashMap::new(),
    };

    // ── B3 Slice 2: per-customer governance posture ───────────────────────
    //
    // Load the operator-set per-customer posture overrides for this agent and
    // ship them in the bundle keyed by `scope_value` (the
    // `identity_model_primary_key` dimension value). The PDP picks the per-scope
    // posture in-process (`resolve_effective_posture`), falling back to the
    // per-agent `governance_posture` for any scope not present. Fail soft:
    // unparseable `posture` TEXT rows are skipped, and any DB error degrades to
    // an empty map → every scope falls back to the global posture (exact
    // pre-slice-2 behavior; never refuse a bundle over this additive field).
    let effective_posture_by_scope: HashMap<
        String,
        agentum_core::models::agent::GovernancePosture,
    > = {
        let rows: Result<Vec<(String, String)>, _> = sqlx::query_as(
            "SELECT scope_value, posture FROM customer_segment_posture \
             WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(&agent.tenant_id)
        .bind(&agent_id)
        .fetch_all(&state.workspaces_pg_pool)
        .await;
        match rows {
            Ok(rs) => rs
                .into_iter()
                .filter_map(|(scope_value, posture)| {
                    match posture.parse::<agentum_core::models::agent::GovernancePosture>() {
                        Ok(p) => Some((scope_value, p)),
                        Err(e) => {
                            tracing::warn!(
                                agent_id = %agent_id,
                                scope_value = %scope_value,
                                error = %e,
                                "B3 Slice 2: skipping unparseable customer_segment_posture row"
                            );
                            None
                        }
                    }
                })
                .collect(),
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    error = %e,
                    "B3 Slice 2: failed to read customer_segment_posture — \
                     degrading to empty map (PDP uses the global governance_posture)"
                );
                HashMap::new()
            }
        }
    };

    // ── B4: operator-declared customer→tier map ───────────────────────────
    //
    // Load the operator-declared per-customer tier overrides for this agent and
    // ship them in the bundle keyed by `scope_value` (the
    // `identity_model_primary_key` dimension value). The R22 resolver fills
    // `user_tier` from this map in-process when the turn did not already resolve
    // one (zero-code tiering; L01: no webhook, no network hop). Fail soft: any
    // DB error degrades to an empty map → the R22 fill never fires (exact pre-B4
    // behavior; never refuse a bundle over this additive field).
    let tier_by_scope: HashMap<String, String> = {
        let rows: Result<Vec<(String, String)>, _> = sqlx::query_as(
            "SELECT scope_value, tier FROM customer_tier_map \
             WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(&agent.tenant_id)
        .bind(&agent_id)
        .fetch_all(&state.workspaces_pg_pool)
        .await;
        match rows {
            Ok(rs) => rs.into_iter().collect(),
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    error = %e,
                    "B4: failed to read customer_tier_map — degrading to empty \
                     map (the R22 tier fill never fires)"
                );
                HashMap::new()
            }
        }
    };

    // ── VG-09b-P2-S1a: agent-level DLP config ─────────────────────────────
    //
    // Load the operator-declared DLP config for this agent from `dlp_config` and
    // project it into the bundle: the `scope_value = '*'` sentinel row →
    // `dlp: Option<DlpBundleConfig>` (agent-level baseline, S1a); every other row
    // (keyed by a real `scope_value`, e.g. a `customer_id`) →
    // `dlp_by_scope: BTreeMap<String, DlpBundleConfig>` (per-customer, S1b). The
    // R22 scan (S3a/S3b) composes them TIGHTEN-ONLY with the credential floor.
    //
    // Fail soft (mirrors the posture projection): a malformed stored JSONB row is
    // skipped with a warn, and any DB error degrades to empty → the R22 scan
    // reads the P1 process-env action table exactly as before (never refuse a
    // bundle over these additive fields). One query fetches all rows.
    let (dlp, dlp_by_scope): (
        Option<crate::routes::dlp_config::DlpBundleConfig>,
        std::collections::BTreeMap<String, crate::routes::dlp_config::DlpBundleConfig>,
    ) = {
        let rows: Result<Vec<(String, String)>, _> = sqlx::query_as(
            "SELECT scope_value, config::text FROM dlp_config \
             WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(&agent.tenant_id)
        .bind(&agent_id)
        .fetch_all(&state.workspaces_pg_pool)
        .await;
        match rows {
            Ok(rows) => {
                let mut agent_level = None;
                let mut by_scope = std::collections::BTreeMap::new();
                for (scope_value, json) in rows {
                    match serde_json::from_str::<crate::routes::dlp_config::DlpBundleConfig>(&json)
                    {
                        Ok(cfg) => {
                            if scope_value == "*" {
                                agent_level = Some(cfg);
                            } else {
                                by_scope.insert(scope_value, cfg);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                agent_id = %agent_id,
                                scope_value = %scope_value,
                                error = %e,
                                "VG-09b-P2-S1: skipping malformed dlp_config row — \
                                 degrading that scope to no-override"
                            );
                        }
                    }
                }
                (agent_level, by_scope)
            }
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    error = %e,
                    "VG-09b-P2-S1: failed to read dlp_config — degrading to empty \
                     (R22 uses the env action table)"
                );
                (None, std::collections::BTreeMap::new())
            }
        }
    };

    // ── SCHEMA-DIM-PII-R22: per-dimension PII modes ───────────────────────
    //
    // Project the agent's live identity-schema `dimensions[*].pii` into a
    // `name → wire-mode` map so the R22 zero-code plane can apply Stage-A
    // masking (hash/tokenize/drop) to the resolved `X-Agentum-Dimensions`
    // values BEFORE shipping audit — the SDK's Stage-A masking does not run on
    // the `withAgentumContext` raw-dimensions path, and central ingest
    // deliberately never re-masks. Only non-`none` modes are shipped (an empty
    // map = no masking, byte-for-byte unaffected for no-schema agents).
    //
    // Fail soft: any error / absent schema → empty map (R22 then ships
    // dimensions unmasked exactly as before this change — never refuse a
    // bundle that previously shipped).
    //
    // ── AGN-2b: derived-template / default / enum-vocab projection ─────────
    //
    // From the SAME parsed `AgentSchema` we also project the three AGN-2c
    // bundle fields the R22 identity resolver (AGN-2d) consumes:
    //   * `derived_templates`   — raw template text for `Source::Derived` dims
    //     ONLY (Enrichment dims are resolved centrally/async, NEVER on the PDP
    //     per L01, so they are intentionally excluded here).
    //   * `dimension_defaults`  — the first `default "…"` op value extracted from
    //     each derived template (the enum-reject fallback, so the resolver need
    //     not re-parse intent).
    //   * `dimension_enum_vocab` — the union of a Derived dim's declared
    //     `enum_values` and any `CedarBinding.enum_values`, de-duped.
    //
    // Fail soft, exactly like `dimension_pii`: any error / absent schema → all
    // three empty (the resolver then behaves byte-for-byte as before this
    // change). We share the single existing `AgentSchema::parse_value`; there is
    // no second parse.
    //   * `header_dimension_sources` (VG-02) — **lowercased** request-header name
    //     → dimension name for every `Source::RequestHeader` dim, so the R22
    //     resolver can ingest declared per-header identity (e.g.
    //     `x-agentum-customer-id` → `customer_id`) into `identity.dimensions`
    //     before derived resolution runs. `Enrichment`/`Context` are NOT
    //     projected (symmetry with the "no enrichment in derived_templates" rule).
    //
    // (dimension_pii, derived_templates, dimension_defaults, dimension_enum_vocab,
    //  header_dimension_sources, identity_key_dimension, display_dimension)
    type SchemaProjections = (
        std::collections::HashMap<String, String>,
        std::collections::HashMap<String, String>,
        std::collections::HashMap<String, String>,
        std::collections::HashMap<String, Vec<String>>,
        std::collections::HashMap<String, String>,
        Option<String>,
        Option<String>,
    );
    let (
        dimension_pii,
        derived_templates,
        dimension_defaults,
        dimension_enum_vocab,
        header_dimension_sources,
        identity_key_dimension,
        display_dimension,
    ): SchemaProjections = match uuid::Uuid::parse_str(&agent.tenant_id) {
        Ok(tenant_uuid) => {
            match state
                .tenant_schema_store
                .get_live(tenant_uuid, agent_uuid)
                .await
            {
                Ok(Some(stored)) => match AgentSchema::parse_value(stored.definition) {
                    Ok(schema) => {
                        let dimension_pii = schema
                            .dimensions
                            .iter()
                            .filter_map(|d| {
                                // Skip `none` so the map only carries dimensions
                                // that actually need masking; the wire mode is the
                                // snake_case PiiMode serialization.
                                if matches!(d.pii, agentum_identity_schema::PiiMode::None) {
                                    return None;
                                }
                                serde_json::to_value(d.pii).ok().and_then(|v| {
                                    v.as_str().map(|s| (d.name.clone(), s.to_string()))
                                })
                            })
                            .collect();

                        let mut derived_templates: std::collections::HashMap<String, String> =
                            Default::default();
                        let mut dimension_defaults: std::collections::HashMap<String, String> =
                            Default::default();
                        let mut dimension_enum_vocab: std::collections::HashMap<
                            String,
                            Vec<String>,
                        > = Default::default();
                        // VG-02: lowercased header name → dim name for
                        // `Source::RequestHeader` dims.
                        let mut header_dimension_sources: std::collections::HashMap<
                            String,
                            String,
                        > = Default::default();

                        for dim in &schema.dimensions {
                            // Enum vocab: union of a Cedar binding's enum_values and a
                            // Derived dim's declared enum_values (de-duped below).
                            let mut vocab: Vec<String> = Vec::new();
                            if let Some(cedar) = dim.cedar.as_ref() {
                                if let Some(ev) = cedar.enum_values.as_ref() {
                                    vocab.extend(ev.iter().cloned());
                                }
                            }
                            if let agentum_identity_schema::Source::Derived {
                                template,
                                enum_values,
                            } = &dim.source
                            {
                                // Ship the raw template; the R22 resolver evaluates it
                                // (incl. any `default` op). Enrichment dims are NOT
                                // shipped here.
                                derived_templates.insert(dim.name.clone(), template.clone());
                                if let Some(ev) = enum_values.as_ref() {
                                    vocab.extend(ev.iter().cloned());
                                }
                                // Extract the Default-op value (if any) so the resolver
                                // can use it as the enum-reject fallback.
                                if let Ok(t) =
                                    agentum_identity_schema::DerivedTemplate::parse(template)
                                {
                                    if let Some(def) = first_default_op_value(&t) {
                                        dimension_defaults.insert(dim.name.clone(), def);
                                    }
                                }
                            }
                            if !vocab.is_empty() {
                                // de-dup while preserving first-seen order (the two
                                // sources may overlap non-consecutively, so a plain
                                // `Vec::dedup` is insufficient).
                                let mut seen = std::collections::HashSet::new();
                                vocab.retain(|v| seen.insert(v.clone()));
                                dimension_enum_vocab.insert(dim.name.clone(), vocab);
                            }
                            // VG-02: a `request_header`-sourced dim ships its
                            // lowercased header name → dim name so the R22
                            // resolver can ingest it. `Enrichment`/`Context`
                            // are intentionally NOT projected here (they never
                            // resolve on the sync PDP — L01).
                            if let agentum_identity_schema::Source::RequestHeader {
                                header, ..
                            } = &dim.source
                            {
                                header_dimension_sources
                                    .insert(header.to_lowercase(), dim.name.clone());
                            }
                        }

                        // US-2 (R4a/R1a): the dimension role names. Rule 11
                        // guarantees at most one of each, so `find` picks the
                        // canonical declaration. Behavior-neutral: projected
                        // into the bundle but NOT yet consumed by ingest/resolver.
                        let identity_key_dimension: Option<String> = schema
                            .dimensions
                            .iter()
                            .find(|d| d.identity_key)
                            .map(|d| d.name.clone());
                        let display_dimension: Option<String> = schema
                            .dimensions
                            .iter()
                            .find(|d| d.display)
                            .map(|d| d.name.clone());

                        (
                            dimension_pii,
                            derived_templates,
                            dimension_defaults,
                            dimension_enum_vocab,
                            header_dimension_sources,
                            identity_key_dimension,
                            display_dimension,
                        )
                    }
                    Err(e) => {
                        tracing::warn!(
                            agent_id = %agent_id,
                            error = %e,
                            "SCHEMA-DIM-PII-R22: failed to parse stored schema — \
                             shipping bundle without dimension_pii (R22 ships dims unmasked)"
                        );
                        Default::default()
                    }
                },
                Ok(None) => Default::default(),
                Err(e) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        error = %e,
                        "SCHEMA-DIM-PII-R22: failed to load live schema — \
                         shipping bundle without dimension_pii (R22 ships dims unmasked)"
                    );
                    Default::default()
                }
            }
        }
        // Legacy non-UUID tenant: no `agent_schemas` row can match.
        Err(_) => Default::default(),
    };

    // ── R38: enabled add-on IDs ───────────────────────────────────────────
    //
    // Resolve the project's effective add-on set so the PDP/SDK can gate
    // enforcement features whose backend lives off the central PDP path —
    // notably `addon.policy.hitl` (HITL escalation) and
    // `addon.policy.pii-advanced` (the S5 PII pipeline, gated SDK-side by
    // R40). Only the *enabled* IDs are shipped; consumers fail-OPEN on an
    // empty list (older central, or agent not attached to a project).
    //
    // Fail soft: any error degrades to an empty vec — never refuse a bundle
    // that previously shipped. The resolver needs `archetype` + `kind`, which
    // we fetch from `projects` via the typed `workspaces_pg_pool` (the
    // resolver itself also requires a `PgPool`).
    let enabled_addons: Vec<String> = match scope.as_ref() {
        Some(s) => {
            use sqlx::Row;
            let ctx: Result<Option<(String, String)>, _> = sqlx::query(
                "SELECT archetype::text AS archetype, kind::text AS kind \
                 FROM projects WHERE project_id = $1 AND deleted_at IS NULL",
            )
            .bind(s.project_id)
            .fetch_optional(&state.workspaces_pg_pool)
            .await
            .map(|opt| {
                opt.map(|row| {
                    let a: String = row.try_get("archetype").unwrap_or_default();
                    let k: String = row
                        .try_get::<Option<String>, _>("kind")
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    (a, k)
                })
            });
            match ctx {
                Ok(Some((archetype_str, kind_str))) => {
                    let archetype: agentum_core::models::Archetype =
                        serde_json::from_value(serde_json::Value::String(archetype_str))
                            .unwrap_or(agentum_core::models::Archetype::Custom);
                    let kind: agentum_core::models::ProjectKind =
                        serde_json::from_value(serde_json::Value::String(kind_str))
                            .unwrap_or_default();
                    match agentum_core::addons::resolver::effective_all_for_project(
                        &state.addon_pg_pool,
                        s.project_id,
                        s.workspace_id,
                        &s.tenant_id,
                        archetype,
                        kind,
                    )
                    .await
                    {
                        Ok(states) => states
                            .into_iter()
                            .filter(|st| st.enabled)
                            .map(|st| st.addon_id)
                            .collect(),
                        Err(e) => {
                            tracing::warn!(
                                agent_id = %agent_id,
                                error = %e,
                                "R38: effective_all_for_project failed — \
                                 shipping bundle with empty enabled_addons (fail-OPEN)"
                            );
                            Vec::new()
                        }
                    }
                }
                Ok(None) => Vec::new(),
                Err(e) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        error = %e,
                        "R38: project context lookup failed — \
                         shipping bundle with empty enabled_addons (fail-OPEN)"
                    );
                    Vec::new()
                }
            }
        }
        // Agent not attached to a project → no per-project add-on resolution.
        None => Vec::new(),
    };

    // ── PASS2-MCP-01: MCP server-access allowlist ─────────────────────────
    //
    // Pre-resolve the set of MCP server *names* this agent is granted access
    // to, from the SAME source the cloud MCP gateway gates on
    // (`mcp_server_access`, joined to `mcp_servers` for the name —
    // `agentum-mcp/src/gateway.rs:291` / `server_store.rs::check_access`). The
    // PDP enforces this as a pre-Cedar fence so MCP access control holds on the
    // PDP-direct plane too. We ship server NAMES (not ids) because the PDP
    // matches against `tool_to_server`, which is keyed by server name.
    //
    // Mirror the gateway's grant semantics: a row in `mcp_server_access` for
    // this agent IS the grant. A server-level grant exists whenever the access
    // row is present (the gateway's per-tool `allowed_tools` filtering is
    // already covered on the PDP plane by the `declared_tools` fence + the
    // tools shipped in `tool_to_server`).
    //
    // **Fail-CLOSED on DB error** (per the bundle's existing posture for
    // `agent_mcp_servers`): an access-control allowlist that silently degrades
    // to empty would *disable* the fence (empty = unconstrained), letting an
    // ungranted server through — worse than a 500. The `?` surfaces the
    // AgentumError::Database.
    let mcp_server_access: Vec<String> = sqlx::query_scalar(
        "SELECT s.name \
         FROM mcp_server_access a \
         INNER JOIN mcp_servers s ON s.server_id = a.server_id \
         WHERE a.agent_id = $1 AND s.status = 'active' \
         ORDER BY s.name ASC",
    )
    .bind(&agent_id)
    .fetch_all(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    // MCP-REDESIGN Phase 2b: ship the grant directly — canonical server_id +
    // the per-server allowed tools — so the fence enforces BOTH server-level
    // (is the server granted?) AND tool-level (is this tool allowed?) straight
    // from the grant, with no name→server_id dance and no hand-written Cedar.
    // This is "authorize≡enforce by construction": granting tools in the MCP
    // module IS the tool-level policy. Correct even when the agent never
    // declared the server as inventory. `allowed_tools` is JSON (`["*"]` = all).
    // Same fail-CLOSED posture as the names query (a DB error fails the bundle).
    let mut mcp_granted_server_ids: Vec<String> = Vec::new();
    let mut mcp_granted_tools: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    // MCP-R22-RESOLVE-GAP defect (A): the granted server's NAME→server_id
    // mapping, projected into `mcp_aliases` below so the zero-code R22 fence
    // (`McpFenceInputs::resolve_sid`) can resolve `name→sid` WITHOUT the agent
    // ever declaring the server as inventory. Central knows both name and id;
    // the unpaired `mcp_server_access` (names) + `mcp_granted_server_ids` (ids)
    // lists left the resolution map empty on the repoint plane, so every MCP
    // tool call (granted or not) failed `resolve_sid` → fail-closed deny.
    let mut mcp_granted_name_to_sid: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    {
        use sqlx::Row as _;
        // MCP-LIFECYCLE fix (2026-06-18): filter `s.status = 'active'` so a
        // DISABLED server falls out of the bundle's grant — the R22/PDP fence
        // reads `mcp_granted_server_ids` and has no separate status check, so
        // without this filter a disabled server stayed authorized on the
        // LLM/LobeChat plane (disable only worked on the cloud-gateway path).
        // Mirrors the gateway's `status != 'active' -> ServerDisabled` deny.
        let granted_rows = sqlx::query(
            "SELECT s.server_id, s.name, COALESCE(a.allowed_tools, '[\"*\"]') AS allowed_tools \
             FROM mcp_server_access a \
             INNER JOIN mcp_servers s ON s.server_id = a.server_id \
             WHERE a.agent_id = $1 AND s.status = 'active' \
             ORDER BY s.server_id ASC",
        )
        .bind(&agent_id)
        .fetch_all(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
        for r in &granted_rows {
            let sid: String = r.try_get("server_id").unwrap_or_default();
            if sid.is_empty() {
                continue;
            }
            let name: String = r.try_get("name").unwrap_or_default();
            if !name.is_empty() {
                mcp_granted_name_to_sid.insert(name, sid.clone());
            }
            let tools_json: String = r.try_get("allowed_tools").unwrap_or_default();
            // Malformed / empty → default to all-tools (`["*"]`) so a bad row
            // degrades to the server-level grant rather than denying everything.
            let tools: Vec<String> =
                serde_json::from_str(&tools_json).unwrap_or_else(|_| vec!["*".to_string()]);
            mcp_granted_server_ids.push(sid.clone());
            mcp_granted_tools.insert(sid, tools);
        }
    }

    // GR-07 / HITL-3: active HITL grants for restart/reconnect catch-up.
    // Merge the durable `hitl_grants` rows (survive a central restart) with the
    // process-local L1 ledger, deduping on `(tool, args_hash)` (newest
    // `expires_at` wins). The DB query is the durable source; the L1 ledger
    // covers grants approved on this replica that haven't been re-read from
    // Postgres. Tenant scope for the agent is already enforced above. The PDP
    // reconciles the list additively and ignores it for `content_hash`.
    let mut hitl_grant_map: std::collections::HashMap<(String, String), serde_json::Value> =
        std::collections::HashMap::new();
    for g in crate::routes::hitl::db_active_grants_for_agent(&state.pool, &agent_id).await {
        hitl_grant_map.insert(
            (g.tool.clone(), g.args_hash.clone()),
            serde_json::json!({
                "tool": g.tool,
                "args_hash": g.args_hash,
                "granted_by": g.granted_by,
                "request_id": g.request_id,
                "expires_at": g.expires_at.to_rfc3339(),
            }),
        );
    }
    for g in crate::routes::hitl::active_grants_for_agent(&agent_id) {
        hitl_grant_map
            .entry((g.tool.clone(), g.args_hash.clone()))
            .or_insert_with(|| {
                serde_json::json!({
                    "tool": g.tool,
                    "args_hash": g.args_hash,
                    "granted_by": g.granted_by,
                    "request_id": g.request_id,
                    "expires_at": g.expires_at.to_rfc3339(),
                })
            });
    }
    let hitl_grants: Vec<serde_json::Value> = hitl_grant_map.into_values().collect();

    // ── MCP-REDESIGN Phase 2a: the fence toggle + alias map ────────────────
    // Ship the per-tenant fence toggle and the alias→server_id map so the PDP /
    // R22 Gate-2 closure can resolve an observed MCP tool call to the canonical
    // server_id and fail-closed (when the fence is ON) without a DB round-trip
    // — the bundle is the contract (the PDP has no Postgres pool). The toggle
    // read is fail-CLOSED via `?`: a DB error fails the bundle (the PDP keeps
    // its last-good bundle) rather than silently disabling the fence.
    let mcp_fence_enabled =
        crate::routes::tenant_settings::effective_mcp_fence_enabled(&state, &agent.tenant_id)
            .await?;
    // ── eP0c (ENGINE-TELEMETRY-REWORK): operator capture-control toggles ───
    // Resolve the per-tenant prompt-capture mode (tier-gated + floor-clamped to
    // >= redacted) and the behavior-analytics opt-in, then ship both on the
    // bundle so R22 reads the mode (replacing its hardcoded Redacted) with no
    // DB round-trip. Fail-CLOSED via `?`: a DB error fails the bundle (the PDP
    // keeps its last-good bundle) rather than silently changing capture.
    let prompt_capture_mode =
        crate::routes::tenant_settings::effective_prompt_capture_mode(&state, &agent.tenant_id)
            .await?
            .as_str()
            .to_string();
    // Seam #3: the rich `llm_turn_observed` telemetry (response body +
    // tokens + cost) is gated on `behavior_analytics`. There are two
    // operator-facing switches for the same capability: the tenant-level
    // `tenant_settings.behavior_analytics` opt-in AND the project-scoped
    // "Behavioral Metrics" Integrations add-on
    // (`addon.observability.behavioral`). Wire them together so the add-on
    // toggle actually flips capture: capture is active when EITHER the
    // tenant opt-in is set OR the add-on is enabled for this agent's
    // project. `enabled_addons` is already the effective add-on set
    // resolved at the agent's project scope (above), so disabling the
    // add-on removes it from that set and turns capture back off (assuming
    // the tenant opt-in is not independently set).
    let behavior_analytics =
        crate::routes::tenant_settings::effective_behavior_analytics(&state, &agent.tenant_id)
            .await?
            || enabled_addons
                .iter()
                .any(|id| id == "addon.observability.behavioral");
    // ── eP0e (ENGINE-TELEMETRY-REWORK): per-tenant prompt-capture sampling ──
    // Resolve the sampling fraction (clamped to [0.0, 1.0]; default 1.0 on
    // NULL/parse-fail) and ship it on the bundle so R22 can shed prompt-capture
    // cost (one rng draw, prompt-CAPTURE only — decisions are unaffected).
    let prompt_capture_sample_rate =
        crate::routes::tenant_settings::effective_prompt_capture_sample_rate(
            &state,
            &agent.tenant_id,
        )
        .await?;
    let mut mcp_aliases: std::collections::HashMap<String, String> = {
        use sqlx::Row as _;
        sqlx::query("SELECT alias, server_id FROM mcp_server_aliases WHERE tenant_id = $1")
            .bind(&agent.tenant_id)
            .fetch_all(&state.pool)
            .await
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|r| {
                        match (
                            r.try_get::<String, _>("alias").ok(),
                            r.try_get::<String, _>("server_id").ok(),
                        ) {
                            (Some(a), Some(s)) if !a.is_empty() && !s.is_empty() => Some((a, s)),
                            _ => None,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    // MCP-R22-RESOLVE-GAP defect (A): fold the granted servers' name→server_id
    // into the alias map so `McpFenceInputs::resolve_sid("github-mcp", …)`
    // resolves on the zero-code R22 plane (the agent declares no `mcp_servers`
    // inventory, and explicit `mcp_server_aliases` rows are only written by the
    // alias op — empty for plain register+grant). Explicit alias rows take
    // precedence (`entry().or_insert`): an operator-authored alias is never
    // shadowed by the auto-projected server name.
    for (name, sid) in mcp_granted_name_to_sid {
        mcp_aliases.entry(name).or_insert(sid);
    }

    // ── US-7b (R5): scope-generic MCP sub-control projection ───────────────
    //
    // Read the `mcp_scope_access` rows for this agent and group them into one
    // `McpScopeAccessEntry` per `(scope_dimension, scope_value)`. Each entry
    // carries the granted canonical `server_id`s + the per-server allowed tools
    // (parsed from the row's `allowed_tools` JSON). The PDP resolves the live
    // scope value from the resolved dimensions and applies the fence (additive-
    // narrowing under `off`, curated-allowlist under `strict`) — the maps are
    // INERT unless rows exist, so an agent with no per-scope rows keeps the
    // EXACT legacy agent-grant fence behavior.
    //
    // Fail-CLOSED on DB error (`?` surfaces `AgentumError::Database`) — a fence
    // input that silently degrades to empty could WIDEN access under `off`
    // (drop a narrowing) or lock out under `strict`; failing the bundle (the PDP
    // keeps its last-good) is safer than a half-projected fence.
    let mcp_scope_access: Vec<serde_json::Value> = {
        use sqlx::Row as _;
        let rows = sqlx::query(
            "SELECT scope_dimension, scope_value, server_id, \
                    COALESCE(allowed_tools, '[\"*\"]') AS allowed_tools, source \
             FROM mcp_scope_access \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY scope_dimension ASC, scope_value ASC, source ASC, server_id ASC",
        )
        .bind(&agent.tenant_id)
        .bind(&agent_id)
        .fetch_all(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?;

        // Extract raw (scope_dimension, scope_value, server_id, tools, source)
        // tuples then group in a pure helper (`group_mcp_scope_access`) so the
        // per-source grouping (US-7d-3/GAP-5) is unit-testable without a DB.
        let raw: Vec<(String, String, String, Vec<String>, String)> = rows
            .iter()
            .map(|r| {
                let tools_json: String = r.try_get("allowed_tools").unwrap_or_default();
                // Malformed / empty → all-tools (`["*"]`) so a bad row degrades to
                // the server-level grant rather than dropping the server silently.
                let tools: Vec<String> =
                    serde_json::from_str(&tools_json).unwrap_or_else(|_| vec!["*".to_string()]);
                (
                    r.try_get("scope_dimension").unwrap_or_default(),
                    r.try_get("scope_value").unwrap_or_default(),
                    r.try_get("server_id").unwrap_or_default(),
                    tools,
                    r.try_get("source").unwrap_or_default(),
                )
            })
            .collect();
        group_mcp_scope_access(raw)
    };

    // US-7d-3 (GAP-7): make operator-APPROVED custom servers FORWARDABLE. An
    // approved `custom_proposal`/`observed` server reaches the fence (GAP-5/6)
    // but the R22 MCP proxy resolves its upstream URL from the bundle's
    // `mcp_servers` map — which above only carries the agent's DECLARED
    // inventory (`agent_mcp_servers`). An approved custom server lives in the
    // global `mcp_servers` registry (written by `approve_mcp_proposal`), NOT the
    // agent inventory, so without this it 502s "unknown MCP server" even though
    // the fence allows it. Project the approved custom servers (resolved via the
    // agent's `custom_proposal`/`observed` `mcp_scope_access` rows) into the
    // bundle `mcp_servers` map so `resolve_mcp_upstream` can forward. Tenant+
    // agent scoped through the `mcp_scope_access` join (never leaks another
    // tenant's server). `or_insert` — never clobbers a declared-inventory entry.
    // Additive to the URL/name-resolution maps ONLY; the GRANT is unchanged
    // (this does NOT touch `mcp_server_access`/`mcp_granted_server_ids`, so it
    // never widens the fence — reachability is still governed by GAP-5/6).
    {
        use sqlx::Row as _;
        let approved = sqlx::query(
            "SELECT DISTINCT s.server_id, s.name, COALESCE(s.url, '') AS url \
             FROM mcp_scope_access a \
             JOIN mcp_servers s ON s.server_id = a.server_id \
             WHERE a.tenant_id = $1 AND a.agent_id = $2 \
               AND a.source IN ('custom_proposal', 'observed') \
             ORDER BY s.name ASC",
        )
        .bind(&agent.tenant_id)
        .bind(&agent_id)
        .fetch_all(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
        for r in &approved {
            let sid: String = r.try_get("server_id").unwrap_or_default();
            let name: String = r.try_get("name").unwrap_or_default();
            let url: String = r.try_get("url").unwrap_or_default();
            if sid.is_empty() || name.is_empty() || url.trim().is_empty() {
                continue;
            }
            mcp_servers
                .entry(name.clone())
                .or_insert(McpServerManifest {
                    name,
                    url,
                    server_id: Some(sid),
                    description: None,
                    auth_type: None,
                    auth_header_name: None,
                    status: None,
                    credential: None,
                });
        }
    }

    // US-7b: per-agent MCP fence mode (migration 224 `agents.mcp_fence_mode`).
    // NULL / '' → `"off"` (additive-narrowing default; exact backward-compat).
    // Fail-CLOSED via `?` so a DB error fails the bundle rather than silently
    // dropping the operator's `strict` posture. Read inline (the registry
    // `Agent` model — agentum-identity — is out of this slice's scope).
    let mcp_fence_mode: String = {
        use sqlx::Row as _;
        let mode: Option<String> = sqlx::query(
            "SELECT COALESCE(mcp_fence_mode, '') AS mcp_fence_mode FROM agents WHERE agent_id = $1",
        )
        .bind(&agent_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(agentum_core::AgentumError::Database)?
        .and_then(|r| r.try_get::<String, _>("mcp_fence_mode").ok());
        match mode.as_deref().map(str::trim) {
            Some("strict") => "strict".to_string(),
            // Any other value (including 'off', '', NULL) → the safe off default.
            _ => "off".to_string(),
        }
    };

    // R23 §4.4: the policy model the engine validates and describes with.
    // `tool_descriptors` are the agent's stored (non-built-in) descriptors in
    // precedence order (tenant, project, agent — the engine's
    // `DescriptorSet::with_overrides` keeps the last match);
    // `schema_overlay` its identity dimensions; `policy_validation` the
    // tenant's mode. Fail-CLOSED on a read error (`?`), like the MCP rows:
    // a bundle without the agent's descriptors would describe its tools
    // differently than central validated them.
    let bundle_overlay =
        crate::policy_validation::agent_overlay(&state.pool, &agent.tenant_id, &agent_id).await?;
    let bundle_validation_mode =
        crate::policy_validation::tenant_mode(&state.pool, &agent.tenant_id).await?;

    // Build the response body. Field set mirrors `EnforcementBundle`
    // exactly so the PDP's `serde_json::from_value::<EnforcementBundle>`
    // round-trips cleanly. `scoping_dimension` + `effective_capabilities_by_scope`
    // are the S3-15b additive fields; older PDPs ignore them.
    let mut body = serde_json::json!({
        "agent_id": agent_id,
        "workspace_id": bundle_workspace_id,
        "project_id": bundle_project_id,
        "policy": policy_text_opt,
        "policy_hash": policy_hash,
        "capabilities": capabilities,
        "declared_tools": declared_tools,
        // Gate-3 rows keep flowing to pre-R23 engines until the tenant's
        // conversion is finalized (`migrated_to_cedar_at`, R23 §8.3); R23
        // engines ignore the field.
        "argument_blocklist": argument_blocklist,
        "mcp_servers": mcp_servers,
        "tool_to_server": tool_to_server,
        "scoping_dimension": scoping_dimension,
        "effective_capabilities_by_scope": effective_capabilities_by_scope,
        // B3 Slice 2: per-customer governance posture overrides keyed by
        // `scope_value`. `None` for a scope → the PDP falls back to
        // `governance_posture`. Older PDPs ignore the field (serde default
        // empty → every scope uses the global posture).
        "effective_posture_by_scope": effective_posture_by_scope,
        // B4: operator-declared customer→tier map keyed by `scope_value`. The
        // R22 resolver fills `user_tier` from this when the turn did not resolve
        // one. Older PDPs ignore the field (serde default empty → no fill).
        "tier_by_scope": tier_by_scope,
        // VG-09b-P2-S1a: agent-level DLP config (the `scope_value = '*'` row of
        // `dlp_config`). `None` → the R22 scan reads the P1 env action table
        // (exact pre-slice behavior). Older PDPs ignore the field (serde default
        // → `None`).
        "dlp": dlp,
        // VG-09b-P2-S1b: per-customer DLP configs (non-`'*'` rows), keyed by
        // scope_value. R22 composes the matching entry TIGHTEN-ONLY with `dlp` +
        // the credential floor (S3b). Older PDPs ignore it (serde default empty).
        "dlp_by_scope": dlp_by_scope,
        "enabled_addons": enabled_addons,
        // B2B2B-TIER-OVERRIDE-WIRING: ship the EFFECTIVE customer scope dimension
        // (`scoping_dimension.or(identity_model_primary_key)`) — NOT the raw
        // identity-model primary key. The R22 tier override (`proxy.rs` tier_by_scope)
        // and DLP-by-scope both key off `bundle.identity_model_primary_key`; when an
        // operator declared only the schema `scoping_dimension` (no `identity_models`
        // row / cedar-thread off), the raw value is `None` and those overrides stayed
        // dormant even with a populated `tier_by_scope`. Backward-compatible: those
        // maps are empty unless an operator declared tiers/DLP, so a newly-populated
        // pk is a no-op until the operator acts. `principal.customer_id` projection
        // (cedar-thread-gated, computed separately above) is unchanged.
        "identity_model_primary_key": effective_scoping_dimension.clone(),
        // US-2 (R4a/R1a): the identity-schema dimension ROLES, projected from
        // the parsed `AgentSchema`. Behavior-neutral: the PDP carries them but
        // does NOT yet consume them at ingest/resolve (US-3). `None` when the
        // schema declares no role. Older PDPs ignore the fields (serde default
        // → `None`). Included in `content_hash()` so a role change re-syncs.
        "identity_key_dimension": identity_key_dimension,
        "display_dimension": display_dimension,
        // SCHEMA-DIM-PII-R22: per-dimension PII modes (name → wire-mode). The
        // R22 emit path masks declared dimensions before shipping audit so they
        // are never stored RAW on the zero-code plane. Older PDPs ignore it
        // (serde default empty → no masking).
        "dimension_pii": dimension_pii,
        // AGN-2b: derived-identity resolution inputs for the R22 resolver
        // (AGN-2d). `derived_templates` ships raw template text for `Derived`
        // dims only; `dimension_defaults` carries each template's first `default`
        // op value (enum-reject fallback); `dimension_enum_vocab` is the deduped
        // union of Cedar + Derived enum vocabularies. All empty for no-schema
        // agents; older PDPs ignore them (serde default empty).
        "derived_templates": derived_templates,
        "dimension_defaults": dimension_defaults,
        "dimension_enum_vocab": dimension_enum_vocab,
        // VG-02: request_header → dimension map (lowercased header name → dim
        // name) for `Source::RequestHeader` dims. The R22 resolver ingests each
        // declared header into `identity.dimensions` before derived resolution,
        // so a documented per-header identity source resolves on the zero-code
        // plane. Empty for no-schema agents / schemas without a header dim;
        // older PDPs ignore it (serde default empty → no ingestion).
        "header_dimension_sources": header_dimension_sources,
        // PASS2-MCP-01: MCP server-access allowlist (server names). The PDP
        // enforces it as a pre-Cedar fence; older PDPs ignore the field.
        "mcp_server_access": mcp_server_access,
        // Phase 2b: canonical granted server_ids + per-server allowed tools
        // (the fence's preferred input; tool-level grant enforcement).
        "mcp_granted_server_ids": mcp_granted_server_ids,
        "mcp_granted_tools": mcp_granted_tools,
        // MCP-REDESIGN Phase 2a: per-tenant MCP fence toggle + alias→server_id
        // map. Older PDPs ignore both (serde default false / empty).
        "mcp_fence_enabled": mcp_fence_enabled,
        "mcp_aliases": mcp_aliases,
        // US-7b (R5): scope-generic MCP sub-control grants + per-agent fence
        // mode. One entry per `(scope_dimension, scope_value)` with its granted
        // server_ids + per-server tools. The PDP resolves the live scope value
        // and applies additive-narrowing (`off`) / curated-allowlist (`strict`).
        // Empty vec + `"off"` → exact legacy agent-grant fence (backward-compat).
        // Folded into `content_hash()` (US-7a) so a per-scope change re-syncs.
        "mcp_scope_access": mcp_scope_access,
        "mcp_fence_mode": mcp_fence_mode,
        // eP0c: operator capture-control toggles. `prompt_capture_mode` is the
        // tier-gated + floor-clamped (>= redacted) request-capture level R22
        // consumes; `behavior_analytics` is the eP1 opt-in. Older PDPs ignore
        // both (serde default redacted / false).
        "prompt_capture_mode": prompt_capture_mode,
        "behavior_analytics": behavior_analytics,
        // eP0e: per-tenant prompt-capture sampling fraction [0.0, 1.0]. R22
        // samples the prompt-CAPTURE attach on this rate. Older PDPs ignore it
        // (serde default 1.0 → capture all).
        "prompt_capture_sample_rate": prompt_capture_sample_rate,
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A: per-agent governance posture
        // (from `agents.governance_posture`). `None` serialises to `null`,
        // which the PDP's `#[serde(default)]` reads back as None (inherit) —
        // EXACT legacy fence behavior. `Some(Observe|Enforce)` ships the wire
        // string ("observe" | "enforce"). Older PDPs ignore the field entirely.
        "governance_posture": agent.governance_posture,
        // Task M #5 (Task G R9 central half): ordering stamp for the posture —
        // the agent row's `updated_at` in Unix ms (bumped by every agent
        // update, including posture changes). The endpoint rejects an
        // Observe from an older stamp than the newest it applied, and a
        // stamp-less Observe once any stamp was seen. Older PDPs ignore it.
        "posture_epoch_ms": agent.updated_at.timestamp_millis(),
        // GR-07 / HITL-3: active HITL grants (durable `hitl_grants` ∪ L1
        // ledger) for restart/reconnect catch-up. Built above.
        "hitl_grants": hitl_grants,
    });
    // R23 §4.4 fields (set here: the literal above is at the `json!`
    // recursion limit).
    body["policy_model_version"] = serde_json::json!(agentum_policy_model::SCHEMA_VERSION);
    body["tool_descriptors"] = serde_json::to_value(&bundle_overlay.descriptors)
        .map_err(agentum_core::AgentumError::Serialization)?;
    body["schema_overlay"] = serde_json::json!({
        "dimensions": serde_json::to_value(&bundle_overlay.dimensions)
            .map_err(agentum_core::AgentumError::Serialization)?,
    });
    body["policy_validation"] = serde_json::json!(bundle_validation_mode.as_str());
    // author_mode now comes from the Postgres row
    // (loaded above); `updated_at` is no longer surfaced — Postgres tracks
    // it but the TenantPolicy view doesn't expose it. Re-add via a
    // dedicated metadata query if a consumer asks for it.
    body["author_mode"] = serde_json::json!(author_mode_str);
    if let Some(v) = &source_version_opt {
        body["source_version"] = serde_json::json!(v);
    }
    // Surface `agents.status` to the PDP so its `EnforcementBundle`
    // carries the lifecycle state and the engine can short-circuit
    // `authorize_with_context` to `deny_agent_inactive` for any non-`"active"`
    // value. `agent.status` is `AgentStatus` (Display impl produces the
    // canonical snake_case wire form: `"active"`, `"suspended"`, etc.).
    body["agent_status"] = serde_json::json!(agent.status.to_string());
    Ok(Json(body))
}

/// PDPC-B2 — service-principal `?bundle=true` pull.
///
/// `GET /service/policies/{agent_id}/bundle`, mounted behind
/// `service_auth_middleware` in `build_router()`. This is the service-scoped
/// counterpart to `get_agent_policy`'s `?bundle=true` branch: it keeps the
/// operator console path (`get_agent_policy`) untouched and operator-only while
/// giving PDP / R22 / endpoint pullers a dedicated, service-authed route for the
/// enforcement bundle.
///
/// The handler projects the verified [`ServiceIdentity`] into a tenant-bound
/// (non-platform) `OperatorIdentity` and delegates to `get_agent_policy` with
/// `bundle = true`, so the bundle-assembly logic lives in exactly one place. The
/// synthetic identity is deliberately NOT SuperAdmin, so `get_agent_policy`'s
/// cross-tenant guard still rejects an `agent_id` outside the service
/// principal's tenant.
pub async fn get_service_agent_bundle(
    Extension(svc): Extension<crate::middleware::ServiceIdentity>,
    Path(agent_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // R06 — a per-device credential may only pull its OWN device agent's
    // bundle (403 otherwise; the tenant check below still applies to all).
    if let Some(denied) = svc.device_scope_violation(None, Some(&agent_id)) {
        return Err(ApiError(denied));
    }
    serve_service_agent_bundle(svc, agent_id, state).await
}

/// Shared body of the service bundle routes, after the route-specific device
/// scope check.
async fn serve_service_agent_bundle(
    svc: crate::middleware::ServiceIdentity,
    agent_id: String,
    state: Arc<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let synthetic = OperatorIdentity {
        email: agentum_core::operator_hmac::SERVICE_PRINCIPAL.to_string(),
        role: OperatorRole::Operator,
        platform_role: crate::middleware::PlatformRole::None,
        tenant_id: svc.tenant_id,
        agent_scope: None,
        expires_at: None,
        ip_allow_cidrs: None,
        scope_features: None,
    };
    let tenant_id = synthetic.tenant_id.clone();
    let body = get_agent_policy(
        Extension(synthetic),
        Path(agent_id.clone()),
        Query(GetPolicyQuery { bundle: true }),
        State(state.clone()),
    )
    .await?;
    // Task I: remember what was served (the endpoint does not report back
    // which policy it enforces) — drives the revision "live on device" view.
    if let Some(hash) = body
        .0
        .get("policy_hash")
        .and_then(serde_json::Value::as_str)
    {
        // The posture rides along so a posture-only revision can be
        // confirmed too (it does not change the policy hash).
        // `null` (inherit) is recorded as "" — "no override served".
        let posture = crate::cedar_review::bundle_served_posture(&body.0);
        // Off the response path: a slow / failing write never delays the
        // bundle (errors are logged inside).
        let (state, hash) = (state.clone(), hash.to_string());
        tokio::spawn(async move {
            crate::cedar_review::record_bundle_served(
                &state,
                &tenant_id,
                &agent_id,
                &hash,
                Some(&posture),
            )
            .await;
        });
    }
    Ok(body)
}

/// VG-17-S2 — device-keyed service bundle pull.
///
/// `GET /service/devices/{device_id}/bundle`, mounted behind
/// `service_auth_middleware` in `service_router()`. The endpoint shield-proxy is
/// supervised with only `AGENTUM__DEVICE_ID` (not `AGENTUM_AGENT_ID`), so it has
/// no way to fetch its enforcement bundle by `agent_id`. This route resolves
/// `device_id → agent_id → the identical bundle` [`get_service_agent_bundle`]
/// returns, so the proxy can pull its bundle keyed only by the device it runs on
/// (VG-17-S1/S4).
///
/// **Device → agent resolution.** A device may host several agents (the launcher
/// `agentum-shield` agent, machine-id-matched agents), but `enroll_device`
/// (`routes/device.rs`) always stamps a synthetic **device agent**
/// (`name = "device:<hostname>"`, `framework = "device"`) as the device's primary
/// principal — that is the `agent_id` returned in the enrol response and the one
/// VG-17-S3's auto-baseline policy + VG-17-S4's deny-audit key on. This handler
/// therefore prefers the `framework = 'device'` agent, falling back to the most
/// recently updated agent bound to the device so a legacy device with no
/// synthetic device-agent row still resolves deterministically.
///
/// The `device_id → agent_id` lookup is scoped to the verified service tenant so
/// a service credential cannot resolve a device in another tenant. The resolved
/// `agent_id` is then handed to [`get_service_agent_bundle`], which reuses the
/// SAME shared bundle builder ([`get_agent_policy`] with `bundle = true`) — the
/// ~850-line bundle-assembly logic lives in exactly one place.
///
/// Responses: `404` when no agent is bound to the device in the service tenant;
/// `401` without a service credential (enforced by the middleware); `200` with
/// the identical `EnforcementBundle` JSON the agent route returns.
pub async fn get_service_device_bundle(
    Extension(svc): Extension<crate::middleware::ServiceIdentity>,
    Path(device_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // R06 — a per-device credential may only pull its OWN device's bundle.
    if let Some(denied) = svc.device_scope_violation(Some(&device_id), None) {
        return Err(ApiError(denied));
    }
    // Resolve device_id → the device's primary agent, tenant-scoped so a service
    // credential cannot reach into another tenant's device. Prefer the synthetic
    // `framework = 'device'` agent that `enroll_device` stamps; fall back to the
    // most-recently-updated agent bound to the device for legacy rows.
    let agent_id: Option<String> = sqlx::query_scalar(
        "SELECT agent_id::text FROM agents \
         WHERE device_id = $1 AND tenant_id = $2 \
         ORDER BY (framework = 'device') DESC, updated_at DESC \
         LIMIT 1",
    )
    .bind(&device_id)
    .bind(&svc.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

    let agent_id = agent_id.ok_or_else(|| {
        ApiError(agentum_core::AgentumError::NotFound(format!(
            "no agent bound to device {device_id}"
        )))
    })?;

    // Delegate to the SAME service bundle handler the agent route uses — this
    // reuses the shared bundle builder (no fork of the bundle-assembly logic).
    // The device-scope check above already pinned the device; the resolved
    // agent is that device's own principal, so skip the agent-id pin.
    serve_service_agent_bundle(svc, agent_id, state).await
}

/// Extract every capability id referenced by a Cedar policy's capability
/// gates, per the ADR-0015 contract.
///
/// Capability gates in Agentum Cedar text take exactly two shapes (and the
/// S2-LAYER-C printer is the authoritative emitter):
///
/// - `principal.capabilities.contains("<id>")`
/// - `principal.capabilities.containsAny(["<id>", "<id>", ...])`
///
/// Because the contract is stable, extraction targets those two method calls
/// rather than parsing arbitrary Cedar — it pulls the string literals out of
/// the argument list of each `principal.capabilities.contains(...)` /
/// `.containsAny(...)` call. Other string literals in the policy (hosts, tool
/// names, attribute values) are left untouched.
///
/// This is a best-effort lexical scan: it does not validate Cedar grammar
/// (the caller already ran `validate_policy_syntax`), and it intentionally
/// errs toward extracting *fewer* ids on an unexpected shape so it never
/// rejects a valid policy that merely formats the call unusually. Returns ids
/// in source order, with duplicates preserved (the caller dedups on lookup).
fn extract_capability_ids(cedar_text: &str) -> Vec<String> {
    const ANCHOR: &str = "principal.capabilities.";
    let mut ids = Vec::new();
    let bytes = cedar_text.as_bytes();
    let mut search_from = 0usize;

    while let Some(rel) = cedar_text[search_from..].find(ANCHOR) {
        let anchor_start = search_from + rel;
        let after_anchor = anchor_start + ANCHOR.len();
        search_from = after_anchor;

        // The method name follows the anchor: `contains` or `containsAny`.
        let rest = &cedar_text[after_anchor..];
        let is_contains_any = rest.starts_with("containsAny");
        let is_contains = rest.starts_with("contains") && !is_contains_any;
        if !is_contains && !is_contains_any {
            continue;
        }
        let method_len = if is_contains_any {
            "containsAny".len()
        } else {
            "contains".len()
        };

        // Find the opening paren after the method name (allow whitespace).
        let mut idx = after_anchor + method_len;
        while idx < bytes.len() && (bytes[idx] as char).is_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'(' {
            continue;
        }
        // Find the matching close paren for the argument list. Cedar string
        // literals can contain `(`/`)`, so track whether we're inside a quote
        // (Cedar escapes `"` as `\"`).
        let mut depth = 0i32;
        let mut end = None;
        let mut in_str = false;
        let mut escaped = false;
        let mut j = idx;
        while j < bytes.len() {
            let c = bytes[j] as char;
            if in_str {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_str = false;
                }
            } else {
                match c {
                    '"' => in_str = true,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        let Some(arg_end) = end else { continue };
        let args = &cedar_text[idx + 1..arg_end];
        extract_string_literals(args, &mut ids);
        search_from = arg_end + 1;
    }

    ids
}

/// Pull every double-quoted Cedar string literal out of `segment`, honouring
/// Cedar's `\"` escape, and append the unescaped contents to `out`.
fn extract_string_literals(segment: &str, out: &mut Vec<String>) {
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut lit = String::new();
            let mut k = i + 1;
            let mut escaped = false;
            let mut closed = false;
            while k < bytes.len() {
                let c = bytes[k] as char;
                if escaped {
                    lit.push(c);
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    lit.push(c);
                }
                k += 1;
            }
            if closed {
                out.push(lit);
                i = k + 1;
                continue;
            }
            // Unterminated literal — stop scanning this segment.
            break;
        }
        i += 1;
    }
}

/// Validate that every capability id referenced by `cedar_text`'s capability
/// gates exists in the agent's live capability registry (POLR-7
/// defense-in-depth).
///
/// The console policy builder uses a registry-backed `Select` so an author
/// cannot typo a capability id; this guard closes the API-direct path (raw
/// Cedar PUT / declarative install / OpenAPI import) where a typo would
/// otherwise persist a `principal.capabilities.contains("cap.typo")` rule that
/// silently never fires.
///
/// Additive-only: it never changes valid-policy behaviour. Specifically it
/// returns `Ok(())` (no rejection) when:
/// - the policy references no capability ids, OR
/// - the live registry has no capabilities for this `(tenant, project)` —
///   a valid runtime state (brand-new project mid-onboarding, or no registry
///   declared). With no authoritative id list there is nothing to typo
///   against, so we must not reject. `registry::list_live` returns an empty
///   `Vec` (never an error) in that case.
///
/// Rejects with `AgentumError::UnknownCapabilityId` (HTTP 422) on the first id
/// that is referenced but absent from a non-empty registry.
async fn validate_capability_ids_in_cedar(
    state: &AppState,
    tenant_id: Uuid,
    project_id: Uuid,
    cedar_text: &str,
) -> Result<(), ApiError> {
    let referenced = extract_capability_ids(cedar_text);
    if referenced.is_empty() {
        return Ok(());
    }

    // Defense-in-depth typo check ONLY — it must never hard-block a valid policy
    // edit on a registry-lookup failure. A transient DB error, or a project that
    // predates the `capabilities` table (migration 164) mid-upgrade, must degrade
    // to pre-POLR-7 behavior (a typo'd capability id simply yields a rule that
    // never fires) rather than 422-ing the author. This mirrors the empty-registry
    // fail-open below — a lookup error is strictly less informative than an empty
    // result, so it takes the same fail-open path.
    let registry_rows = match agentum_capabilities::registry::list_live(
        &state.workspaces_pg_pool,
        tenant_id,
        project_id,
    )
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                project_id = %project_id,
                error = %e,
                "capability-id validation skipped: registry lookup failed (fail-open)"
            );
            return Ok(());
        }
    };

    // No authoritative id list — nothing to validate against. Fail-open so we
    // never reject a valid policy on a project that hasn't declared a registry.
    if registry_rows.is_empty() {
        return Ok(());
    }

    let known: std::collections::HashSet<&str> = registry_rows
        .iter()
        .map(|c| c.capability_id.as_str())
        .collect();

    for cap_id in &referenced {
        if !known.contains(cap_id.as_str()) {
            return Err(ApiError(AgentumError::UnknownCapabilityId(cap_id.clone())));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Revision-routing helpers
//
// The Policies page direct-edit surfaces (PUT/DELETE/POST declarative/POST
// openapi/POST load) all route through `propose_and_maybe_apply` so every
// operator-authored Cedar edit becomes an `agent_revisions` row
// (`diff_class = CedarPolicy`). Since the D1 fast-path flip
// (`fast_path_eligible(CedarPolicy) == false`, orchestrator.rs) a CedarPolicy
// edit is NEVER self-approvable: it always queues for a distinct approver, so
// no operator — Owner included — can self-approve a Cedar edit into live in one
// request. The write only lands live after a separate approver runs the
// ApplyStep. (Proven live: c67a017f.)
//
// `cedar_policies.source` already defaults to `'operator_authored'`
// (migration 160) so the existing `write_cedar_policy` helper is reused
// verbatim — the apply-step body matches the direct-write code
// path one-to-one. Manifest-applied rows are written elsewhere with
// `source='manifest_derived'`; the two universes never collide.
// ---------------------------------------------------------------------------

/// Parse the operator's `tenant_id` (a string on `OperatorIdentity`) into a
/// `Uuid`. Revisions tables are FK-typed `UUID`; no `SYSTEM_TENANT_ID_STR`
/// sentinel allowed.
fn parse_tenant_uuid_for_revisions(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })
}

/// Resolve the `(project_id,)` for a Cedar policy keyed by `agent_id`. The
/// `flat_sdk_router` PUT/DELETE paths do not carry workspace/project on the
/// URL, so we fetch them via the cached `AgentResolver`. Returns an error
/// when the agent isn't attached to a project — the orchestrator needs a
/// `project_id` to look up `approval_threshold_role`.
async fn lookup_project_for_agent(state: &Arc<AppState>, agent_id: &str) -> Result<Uuid, ApiError> {
    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::Config(format!(
                "agent {agent_id} is not attached to a project; \
                 attach it before routing edits through Revisions"
            )))
        })?;
    Ok(scope.project_id)
}

/// Verify a resolved [`ProjectScope`] matches the URL path triple
/// `(workspace_id, project_id)` AND the operator's tenant. Used by the
/// project-scoped raw-Cedar PUT (`update_agent_policy_scoped`) so a
/// tenant-correct operator cannot author a policy for another project's
/// agent by routing through an arbitrary workspace/project pair on the URL.
///
/// Returns `true` only when the agent resolves to a scope whose
/// `tenant_id`, `workspace_id`, and `project_id` all match. The
/// workspace check (absent from `apply_declarative_policy`) closes the
/// gap where a project belonging to a *different* workspace could be
/// asserted on the URL. `None` (unattached agent) is a non-match.
pub(crate) fn scope_matches_path(
    scope: Option<&agentum_core::models::project::ProjectScope>,
    op_tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> bool {
    matches!(
        scope,
        Some(s)
            if s.tenant_id == op_tenant_id
                && s.workspace_id == workspace_id
                && s.project_id == project_id
    )
}

/// `POST /policies/load` writes a tenant-wide inline policy under a
/// deterministic UUID (`load_policy_inline`). The orchestrator's
/// `agent_revisions` table is per-agent, so — mirroring the MCP
/// pattern — we pick the tenant's earliest project-scoped agent as the
/// revision carrier. The `diff_payload` carries the inline-policy
/// envelope so the future approver UI knows this is a tenant-wide
/// inline override, not a per-agent edit.
async fn pick_tenant_representative_agent_for_policies(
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
    row.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "no project-scoped agent exists in this tenant; create an agent + project \
             before installing a tenant-wide inline Cedar policy"
                .into(),
        ))
    })
}

/// Construct an `ActorPseudonymsDao` on the fly (per the AppState contract)
/// and resolve the operator's pseudonym. The
/// operator email doubles as the OIDC subject.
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

/// Merge the `ProposalOutcome` envelope with handler-specific detail into a
/// single JSON object the frontend toast pattern consumes. Mirrors
/// `routes::mcp_servers::outcome_response`.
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

/// Shared post-write hot-reload side effects every operator-authored
/// Cedar mutation runs on the fast path AFTER `write_cedar_policy` /
/// `delete_cedar_policy` returns Ok. Lifted into a helper so the five
/// apply-step impls below all enforce the same invariants (NOTIFY,
/// generation bump, decision-cache flush, Cedar re-warm).
///
/// Mirrors the historical sequence in `update_agent_policy` /
/// `delete_agent_policy` / `apply_declarative_policy` /
/// `import_openapi_handler` byte-for-byte so the SDK / gateway peers see
/// the same fan-out as the direct-write path.
pub(crate) async fn run_post_write_reload(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<(), AgentumError> {
    if tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
        state.policy.reload_tenant(tenant_id).await?;
        emit_policy_reload_notify(
            &state.pool,
            &PolicyReloadPayload {
                tenant_id: tenant_id.to_string(),
                agent_id: None,
                reason: "tenant_policy_update".to_string(),
                policy_hash: None,
            },
        )
        .await;
    } else {
        state.policy.reload().await?;
        emit_global_policy_reload_notify(&state.pool).await;
    }
    state.policy_cache.invalidate_all();
    spawn_cedar_rewarm(state.clone());
    state
        .policy_generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// Fast-path apply for `PUT /policies/:agent_id` (Policies page direct
/// save). Owns the persist + hot-reload + audit-emit chain that used to
/// live inline in `update_agent_policy`.
struct UpdateAgentPolicyApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    agent_id: String,
    policy_text: String,
    policy_path: String,
    result: Arc<TokioMutex<bool>>,
}

#[async_trait::async_trait]
impl ApplyStep for UpdateAgentPolicyApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        crate::cedar_policy_write::write_cedar_policy(
            self.state.policy.store(),
            &self.op.tenant_id,
            &self.agent_id,
            &self.policy_text,
            "manual",
            None,
            Some(self.op.email.as_str()),
        )
        .await?;
        run_post_write_reload(&self.state, &self.op.tenant_id).await?;

        self.state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::PolicyUpdated,
                ts: chrono::Utc::now(),
                tenant_id: self.op.tenant_id.clone(),
                agent_id: self.agent_id.clone(),
                session_id: String::new(),
                actor: self.op.actor(),
                tool: "policy_update".to_string(),
                resource: format!("policy://{}", self.agent_id),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: 0.2,
                detail: serde_json::json!({
                    "path": self.policy_path,
                    "author_mode": "manual",
                }),
                user_id: Some(self.op.email.clone()),
                user_email: Some(self.op.email.clone()),
                resource_id: Some(self.agent_id.clone()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        *self.result.lock().await = true;
        Ok(())
    }
}

/// Fast-path apply for `DELETE /policies/:agent_id`.
struct DeleteAgentPolicyApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    agent_id: String,
    policy_path: String,
    result: Arc<TokioMutex<bool>>,
}

#[async_trait::async_trait]
impl ApplyStep for DeleteAgentPolicyApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        crate::cedar_policy_write::delete_cedar_policy(
            self.state.policy.store(),
            &self.op.tenant_id,
            &self.agent_id,
        )
        .await?;
        run_post_write_reload(&self.state, &self.op.tenant_id).await?;

        self.state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::PolicyDeleted,
                ts: chrono::Utc::now(),
                tenant_id: self.op.tenant_id.clone(),
                agent_id: self.agent_id.clone(),
                session_id: String::new(),
                actor: self.op.actor(),
                tool: "policy_delete".to_string(),
                resource: format!("policy://{}", self.agent_id),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: 0.3,
                detail: serde_json::json!({
                    "path": self.policy_path,
                }),
                user_id: Some(self.op.email.clone()),
                user_email: Some(self.op.email.clone()),
                resource_id: Some(self.agent_id.clone()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        *self.result.lock().await = true;
        Ok(())
    }
}

/// Fast-path apply for `POST /policies/declarative/:agent_id`.
struct ApplyDeclarativePolicyApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    agent_id: String,
    compiled_cedar: String,
    policy_path: String,
    rule_count: usize,
    applied_at: Arc<TokioMutex<Option<chrono::DateTime<chrono::Utc>>>>,
}

#[async_trait::async_trait]
impl ApplyStep for ApplyDeclarativePolicyApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        crate::cedar_policy_write::write_cedar_policy(
            self.state.policy.store(),
            &self.op.tenant_id,
            &self.agent_id,
            &self.compiled_cedar,
            "declarative",
            None,
            Some(self.op.email.as_str()),
        )
        .await?;
        run_post_write_reload(&self.state, &self.op.tenant_id).await?;

        let applied_at = chrono::Utc::now();
        *self.applied_at.lock().await = Some(applied_at);

        self.state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::PolicyUpdated,
                ts: applied_at,
                tenant_id: self.op.tenant_id.clone(),
                agent_id: self.agent_id.clone(),
                session_id: String::new(),
                actor: self.op.actor(),
                tool: "policy_update".to_string(),
                resource: format!("policy://{}", self.agent_id),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: 0.2,
                detail: serde_json::json!({
                    "path": self.policy_path,
                    "author_mode": "declarative",
                    "rule_count": self.rule_count,
                }),
                user_id: Some(self.op.email.clone()),
                user_email: Some(self.op.email.clone()),
                resource_id: Some(self.agent_id.clone()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        Ok(())
    }
}

/// Fast-path apply for `POST /policies/import-openapi` (persist branch only;
/// dry-run path short-circuits before reaching the orchestrator).
struct ImportOpenApiApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    agent_id: String,
    compiled_cedar: String,
    policy_path: String,
    endpoint_count: usize,
    rule_count: usize,
    applied_at: Arc<TokioMutex<Option<chrono::DateTime<chrono::Utc>>>>,
}

#[async_trait::async_trait]
impl ApplyStep for ImportOpenApiApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        crate::cedar_policy_write::write_cedar_policy(
            self.state.policy.store(),
            &self.op.tenant_id,
            &self.agent_id,
            &self.compiled_cedar,
            "declarative",
            None,
            Some(self.op.email.as_str()),
        )
        .await?;
        run_post_write_reload(&self.state, &self.op.tenant_id).await?;

        let applied_at = chrono::Utc::now();
        *self.applied_at.lock().await = Some(applied_at);

        self.state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::PolicyUpdated,
                ts: applied_at,
                tenant_id: self.op.tenant_id.clone(),
                agent_id: self.agent_id.clone(),
                session_id: String::new(),
                actor: self.op.actor(),
                tool: "policy_update".to_string(),
                resource: format!("policy://{}", self.agent_id),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: 0.2,
                detail: serde_json::json!({
                    "path": self.policy_path,
                    "author_mode": "declarative",
                    "import_source": "openapi",
                    "endpoint_count": self.endpoint_count,
                    "rule_count": self.rule_count,
                }),
                user_id: Some(self.op.email.clone()),
                user_email: Some(self.op.email.clone()),
                resource_id: Some(self.agent_id.clone()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        Ok(())
    }
}

/// Fast-path apply for `POST /policies/load` — tenant-wide inline policy
/// install. Note this writes against a deterministic `inline_agent_id`
/// (UUIDv5 of the tenant id) rather than a real agent row; the revision
/// row carrier is a representative agent only.
struct LoadInlinePolicyApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    inline_agent_id: String,
    policy_text: String,
}

#[async_trait::async_trait]
impl ApplyStep for LoadInlinePolicyApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        crate::cedar_policy_write::write_cedar_policy(
            self.state.policy.store(),
            &self.op.tenant_id,
            &self.inline_agent_id,
            &self.policy_text,
            "manual",
            None,
            Some(self.op.email.as_str()),
        )
        .await?;

        // load_policy_inline historically did a global reload + cache flush
        // + generation bump (without NOTIFY/rewarm) — preserve that shape
        // rather than borrowing run_post_write_reload's tenant-aware path.
        self.state.policy.reload().await?;
        self.state.policy_cache.invalidate_all();
        self.state
            .policy_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicyBody {
    pub policy: String,
    /// Task H2 compare-and-swap: hex SHA-256 of the live policy text the
    /// caller edited (`"absent"` when there was no row). When present and no
    /// longer the live fingerprint ⇒ structured 409 (`stale_base`, with the
    /// current fingerprint) and nothing is proposed. Absent ⇒ unchanged
    /// last-writer behaviour.
    #[serde(default)]
    pub expected_base_sha256: Option<String>,
}

#[utoipa::path(
    put,
    path = "/policies/{agent_id}",
    tag = "policies",
    params(
        ("agent_id" = String, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent policy updated"),
        (status = 400, description = "Invalid agent ID or policy"),
    ),
)]
pub async fn update_agent_policy(
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<String>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<UpdatePolicyBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &agent_id)?;
    reject_read_only_for_mutation(&op)?;
    // Validate agent_id is a UUID to prevent path traversal
    let _ = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Tenant-level gate: if the tenant has opted into proposal-only mode,
    // reject direct writes with 423 and steer callers to `/policies/proposals`.
    if effective_require_policy_proposal(&state, &op.tenant_id).await? {
        return Err(ApiError(agentum_core::AgentumError::ProposalRequired(
            "tenant requires policy proposals; POST /policies/proposals instead".into(),
        )));
    }

    // Bundle-mode gate.  When the tenant's source of truth is
    // a GitOps bundle, direct writes are refused with 423 BundleReadOnly.
    if effective_policy_source(&state, &op.tenant_id).await? == "bundle" {
        return Err(ApiError(agentum_core::AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; commit the policy change to the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }

    // Enforce a maximum policy size (512 KB) to prevent disk exhaustion.
    const MAX_POLICY_BYTES: usize = 512 * 1024;
    if body.policy.len() > MAX_POLICY_BYTES {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "policy exceeds maximum size of {} bytes",
            MAX_POLICY_BYTES
        ))));
    }

    // Validate Cedar syntax in memory BEFORE writing to disk — prevents leaving a
    // malformed .cedar file on disk that would break subsequent server restarts.
    state.policy.validate_policy_syntax(&body.policy)?;

    // Schema-aware validation runs AFTER syntax-parse and BEFORE the
    // write. Hard-rejects any policy that references an undeclared
    // attribute / type-mismatched literal against the agent's currently-
    // live identity schema. Warnings are surfaced in the response.
    let policy_warnings = crate::policy_validation::validate_policy_for_agent(
        &state,
        &op.tenant_id,
        &agent_id,
        &body.policy,
    )
    .await?;

    // Route the canonical write through the Revisions orchestrator.
    // The apply step (above) holds the real `write_cedar_policy` +
    // hot-reload + audit-emit sequence; the orchestrator decides
    // fast-path-apply (Owner+ self-approve) vs queue-for-approval (Operator
    // tier). The `cedar_policies.source` column defaults to
    // `operator_authored` (migration 160), so the same write helper
    // delivers the source tag without any signature change.
    let policy_path = format!("cedar_policies://{}/{}", op.tenant_id, agent_id);
    let tenant_uuid = parse_tenant_uuid_for_revisions(&op)?;
    let project_id = lookup_project_for_agent(&state, &agent_id).await?;
    // POLR-7 defense-in-depth: reject any capability id referenced by the
    // policy that isn't in the agent's live registry, before the change is
    // queued — so a typo'd `principal.capabilities.contains("cap.typo")` can't
    // persist a rule that silently never fires.
    validate_capability_ids_in_cedar(&state, tenant_uuid, project_id, &body.policy).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;
    let agent_uuid = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    let applied_flag: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = UpdateAgentPolicyApply {
        state: state.clone(),
        op: op.clone(),
        agent_id: agent_id.clone(),
        policy_text: body.policy.clone(),
        policy_path: policy_path.clone(),
        result: applied_flag.clone(),
    };

    let base_policy_sha256: Option<String> =
        crate::self_approval::live_policy_fingerprint(&state, &op.tenant_id, &agent_id)
            .await
            .ok();
    // Task H2 compare-and-swap (same semantics as the scoped raw PUT).
    if let Some(expected) = body.expected_base_sha256.as_deref() {
        if base_policy_sha256.as_deref() != Some(expected) {
            return Ok((
                StatusCode::CONFLICT,
                Json(stale_base_body(base_policy_sha256.as_deref())),
            ));
        }
    }
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::CedarPolicy,
        diff_payload: cedar_update_diff_payload(&body.policy, base_policy_sha256.as_deref()),
        title: format!("Edit Cedar policy: agent {agent_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // Surface schema-validation warnings (Warning-severity diagnostics)
    // so operators see *why* the policy was accepted with a yellow flag (e.g.
    // enum dead-branch on `context.environment`). Omitted entirely on the
    // clean path so the legacy byte-shape is preserved for existing callers.
    let applied = *applied_flag.lock().await;
    let detail = if applied {
        let mut d = serde_json::json!({
            "agent_id": agent_id,
            "written": true,
            "reloaded": true,
            "path": policy_path,
        });
        if !policy_warnings.is_empty() {
            d["policy_warnings"] = serde_json::to_value(&policy_warnings)
                .map_err(agentum_core::AgentumError::Serialization)?;
        }
        d
    } else {
        // Policies-202: the queued branch returns 202 ACCEPTED with the
        // same JSON body shape ({outcome, revision_id, agent_id, queued})
        // plus explicit `awaiting_approval` / `message` so callers don't
        // mistake an un-enforced queued policy for an applied one.
        serde_json::json!({
            "agent_id": agent_id,
            "queued": true,
            "awaiting_approval": true,
            "message": "Policy queued — NOT enforced until approved",
        })
    };

    // Policies-202: applied → 200 OK (unchanged); queued → 202 ACCEPTED.
    let status = if applied {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((
        status,
        Json(crate::policy_validation::attach_diagnostics(
            outcome_response(&outcome, detail),
            &policy_warnings,
        )),
    ))
}

/// Project-scoped sibling of [`update_agent_policy`]: write raw Cedar for an
/// agent identified by the URL's `(workspace_id, project_id, agent_id)`
/// triple, routing the change through the Revisions orchestrator.
///
/// Mounted in [`project_router`] under
/// `PUT /workspaces/:workspace_id/projects/:project_id/policies/raw/:agent_id`
/// and gated solely by the route-layer
/// `require_action(Action::ProjectPoliciesWrite)` (matching
/// `apply_declarative_policy`) — there is NO `require_role(Admin)` here.
///
/// Unlike the flat `update_agent_policy`, the `project_id` comes from the
/// URL path; there is no `lookup_project_for_agent` call. Before proposing,
/// the handler verifies the agent actually belongs to the URL's
/// `project_id` AND that project belongs to the URL's `workspace_id` (and
/// the operator's tenant) — a mismatch returns `404` rather than trusting
/// the path params blindly.
#[utoipa::path(
    put,
    path = "/workspaces/{workspace_id}/projects/{project_id}/policies/raw/{agent_id}",
    tag = "policies",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("agent_id" = String, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Agent policy updated or queued for approval"),
        (status = 400, description = "Invalid agent ID or policy"),
        (status = 404, description = "Agent not found in the given workspace/project"),
        (status = 423, description = "Tenant gate: bundle mode or proposal-required"),
    ),
)]
pub async fn update_agent_policy_scoped(
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, agent_id)): Path<(uuid::Uuid, uuid::Uuid, String)>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<UpdatePolicyBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ScopedProposeError> {
    let proposal = propose_scoped_policy_update(
        &state,
        &op,
        workspace_id,
        project_id,
        &agent_id,
        body.policy,
        body.expected_base_sha256.as_deref(),
    )
    .await?;
    Ok((proposal.status, Json(proposal.body)))
}

/// Result of [`propose_scoped_policy_update`].
pub(crate) struct ScopedPolicyProposal {
    /// 200 when applied, 202 when queued (Policies-202).
    pub status: StatusCode,
    /// The handler's JSON body (`ProposalOutcome` envelope + detail).
    pub body: serde_json::Value,
    pub outcome: ProposalOutcome,
}

/// Error of [`propose_scoped_policy_update`]: an ordinary API error, or the
/// Task H2 compare-and-swap refusal (`expected_base_sha256` no longer the
/// live row) rendered as a structured 409 carrying the CURRENT fingerprint.
#[derive(Debug)]
pub enum ScopedProposeError {
    Api(ApiError),
    StaleBase {
        /// Fingerprint of the live row now (`None` on a store read error —
        /// a CAS can never pass without a readable live row).
        current_base_sha256: Option<String>,
    },
}

impl From<ApiError> for ScopedProposeError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl From<AgentumError> for ScopedProposeError {
    fn from(e: AgentumError) -> Self {
        Self::Api(ApiError(e))
    }
}

/// Structured CAS refusal body (409; shared by the scoped and flat raw PUTs
/// and the allow-commands route).
pub(crate) fn stale_base_body(current_base_sha256: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "error": "stale_base",
        "message": "live policy changed since it was read; reload and re-apply your edit",
        "current_base_sha256": current_base_sha256,
    })
}

/// [`stale_base_body`] as a 409 response.
pub(crate) fn stale_base_response(current_base_sha256: Option<&str>) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (
        StatusCode::CONFLICT,
        Json(stale_base_body(current_base_sha256)),
    )
        .into_response()
}

impl axum::response::IntoResponse for ScopedProposeError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Api(e) => e.into_response(),
            Self::StaleBase {
                current_base_sha256,
            } => stale_base_response(current_base_sha256.as_deref()),
        }
    }
}

/// The CedarPolicy `diff_payload` every scoped raw-policy proposal persists.
/// Shared with the allow-commands dry run so the self-approval gate is
/// evaluated against byte-for-byte the payload the real call would propose.
pub(crate) fn cedar_update_diff_payload(
    policy: &str,
    base_policy_sha256: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "op": "update",
        "source": "operator_authored",
        "author_mode": "manual",
        "policy": policy,
        // Task D: fingerprint of the live row at submit time. Used ONLY
        // to make the approve-time low-risk self-approval gate stricter
        // (live changed since submit ⇒ not self-approvable); `null` on a
        // store read error ⇒ never self-approvable.
        "base_policy_sha256": base_policy_sha256,
    })
}

/// Every read-only pre-proposal check of [`propose_scoped_policy_update`]
/// (agent-scope, read-only key, agent ∈ URL project, proposal-required and
/// bundle-mode tenant gates, size, Cedar syntax, schema, capability ids).
/// Shared with the allow-commands dry run so a dry run fails exactly where
/// the real proposal would. Returns `(tenant_uuid, schema warnings)`.
pub(crate) async fn validate_scoped_policy_update(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
    agent_id: &str,
    policy: &str,
) -> Result<(Uuid, Vec<PolicyDiagnostic>), ApiError> {
    // Operator authorization is enforced by the
    // `require_action(Action::ProjectPoliciesWrite)` route layer in
    // `project_router()`. No `require_role(Admin)` — this is the
    // project-governed write path, not the flat SDK ABI.
    require_agent_scope_match(op, agent_id)?;
    reject_read_only_for_mutation(op)?;

    // Validate agent_id is a UUID to prevent path traversal.
    let _ = uuid::Uuid::parse_str(agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Assert the agent_id in the URL belongs to the URL's workspace +
    // project + the operator's tenant. Otherwise a tenant-correct operator
    // could write a policy for another project's agent by routing through
    // an arbitrary workspace/project pair on the URL. Unlike
    // `apply_declarative_policy`, we also check `workspace_id`.
    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    if !scope_matches_path(scope.as_ref(), &op.tenant_id, workspace_id, project_id) {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found in project: {agent_id}"
        ))));
    }

    // Tenant-level gate: proposal-only mode.
    if effective_require_policy_proposal(state, &op.tenant_id).await? {
        return Err(ApiError(agentum_core::AgentumError::ProposalRequired(
            "tenant requires policy proposals; POST /policies/proposals instead".into(),
        )));
    }

    // Bundle-mode gate.
    if effective_policy_source(state, &op.tenant_id).await? == "bundle" {
        return Err(ApiError(agentum_core::AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; commit the policy change to the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }

    // Enforce a maximum policy size (512 KB) to prevent disk exhaustion.
    const MAX_POLICY_BYTES: usize = 512 * 1024;
    if policy.len() > MAX_POLICY_BYTES {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "policy exceeds maximum size of {} bytes",
            MAX_POLICY_BYTES
        ))));
    }

    // Validate Cedar syntax in memory BEFORE writing to disk.
    state.policy.validate_policy_syntax(policy)?;

    // Schema-aware validation runs AFTER syntax-parse and BEFORE the write.
    let policy_warnings =
        crate::policy_validation::validate_policy_for_agent(state, &op.tenant_id, agent_id, policy)
            .await?;

    let tenant_uuid = parse_tenant_uuid_for_revisions(op)?;
    // POLR-7 defense-in-depth: reject any capability id referenced by the
    // policy that isn't in the agent's live registry, before the change is
    // queued. `project_id` is the URL-bound canonical scope (validated above).
    validate_capability_ids_in_cedar(state, tenant_uuid, project_id, policy).await?;
    Ok((tenant_uuid, policy_warnings))
}

/// Core of [`update_agent_policy_scoped`] (shared with the Task E one-click
/// Allow route). Callers must have passed the route-layer
/// `ProjectPoliciesWrite` gate.
///
/// `expected_base_sha256`: when `Some`, the live row's fingerprint at
/// proposal time must equal it (the caller built `policy` on top of that
/// exact live text) — otherwise a structured `409` carrying the current
/// fingerprint ([`ScopedProposeError::StaleBase`]) and nothing is proposed.
/// The fingerprint compared is the one persisted as the revision's
/// `base_policy_sha256`, which the apply-time CAS re-checks under the
/// `cedar_policy_cas` advisory lock — so a passing propose-time check cannot
/// be raced into an overwrite.
pub(crate) async fn propose_scoped_policy_update(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
    agent_id: &str,
    policy: String,
    expected_base_sha256: Option<&str>,
) -> Result<ScopedPolicyProposal, ScopedProposeError> {
    let op = op.clone();
    let state = state.clone();
    let agent_id = agent_id.to_string();
    let body = UpdatePolicyBody {
        policy,
        expected_base_sha256: None,
    };
    let (tenant_uuid, policy_warnings) = validate_scoped_policy_update(
        &state,
        &op,
        workspace_id,
        project_id,
        &agent_id,
        &body.policy,
    )
    .await?;

    // Route the canonical write through the Revisions orchestrator. The
    // URL-bound `project_id` is the canonical scope (validated above);
    // there is no `lookup_project_for_agent` call.
    let policy_path = format!("cedar_policies://{}/{}", op.tenant_id, agent_id);
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;
    let agent_uuid = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    let applied_flag: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = UpdateAgentPolicyApply {
        state: state.clone(),
        op: op.clone(),
        agent_id: agent_id.clone(),
        policy_text: body.policy.clone(),
        policy_path: policy_path.clone(),
        result: applied_flag.clone(),
    };

    let base_policy_sha256: Option<String> =
        crate::self_approval::live_policy_fingerprint(&state, &op.tenant_id, &agent_id)
            .await
            .ok();
    if let Some(expected) = expected_base_sha256 {
        if base_policy_sha256.as_deref() != Some(expected) {
            return Err(ScopedProposeError::StaleBase {
                current_base_sha256: base_policy_sha256,
            });
        }
    }
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::CedarPolicy,
        diff_payload: cedar_update_diff_payload(&body.policy, base_policy_sha256.as_deref()),
        title: format!("Edit Cedar policy: agent {agent_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let applied = *applied_flag.lock().await;
    let detail = if applied {
        let mut d = serde_json::json!({
            "agent_id": agent_id,
            "written": true,
            "reloaded": true,
            "path": policy_path,
        });
        if !policy_warnings.is_empty() {
            d["policy_warnings"] = serde_json::to_value(&policy_warnings)
                .map_err(agentum_core::AgentumError::Serialization)?;
        }
        d
    } else {
        // Policies-202: queued → 202 ACCEPTED with the same JSON body plus
        // explicit `awaiting_approval` / `message` so a queued (un-enforced)
        // policy isn't mistaken for an applied one.
        serde_json::json!({
            "agent_id": agent_id,
            "queued": true,
            "awaiting_approval": true,
            "message": "Policy queued — NOT enforced until approved",
        })
    };

    // Policies-202: applied → 200 OK (unchanged); queued → 202 ACCEPTED.
    let status = if applied {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok(ScopedPolicyProposal {
        status,
        body: crate::policy_validation::attach_diagnostics(
            outcome_response(&outcome, detail),
            &policy_warnings,
        ),
        outcome,
    })
}

/// Remove a per-agent Cedar policy file and its sidecar metadata.
///
/// Useful for operators who need to strip a legacy "default-observe" blanket
/// permit (auto-installed by `register_agent` before the enforce-mode gate
/// landed) without re-registering the agent. Also used by tenants migrating
/// from an auto-applied observe policy to a narrower per-team or per-team
/// Cedar rule: first `DELETE /policies/:agent_id` to clear the shadow, then
/// `PUT /policies/:agent_id` to install the tight rule.
///
/// Returns:
/// * `200 OK` with `{agent_id, deleted: true, reloaded: true}` on success.
/// * `404 Not Found` if the agent has no `.cedar` file on disk.
/// * `423 Locked` if the tenant is in `bundle` policy-source mode or
///   requires proposals — mirrors the gates on `PUT`.
///
/// Emits an `AuditEventType::PolicyDeleted` event. Bumps
/// `policy_generation` so SDK caches evict on next request. Consistent with
/// PUT, uses `reload_tenant()` for non-system tenants and global `reload()`
/// for the system tenant.
#[utoipa::path(
    delete,
    path = "/policies/{agent_id}",
    tag = "policies",
    params(
        ("agent_id" = String, Path, description = "Agent UUID whose policy file to delete"),
    ),
    responses(
        (status = 200, description = "Policy file deleted and engine reloaded"),
        (status = 404, description = "No policy file on disk for this agent"),
        (status = 423, description = "Tenant gate: bundle mode or proposal-required"),
        (status = 403, description = "Forbidden — Admin role required"),
    ),
)]
pub async fn delete_agent_policy(
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    require_agent_scope_match(&op, &agent_id)?;
    reject_read_only_for_mutation(&op)?;
    // Validate agent_id is a UUID to prevent path traversal ("../etc/passwd").
    let _ = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Tenant-level gates — same as PUT. A proposal-required tenant must
    // tear down policies via the proposal workflow, not direct DELETE.
    if effective_require_policy_proposal(&state, &op.tenant_id).await? {
        return Err(ApiError(agentum_core::AgentumError::ProposalRequired(
            "tenant requires policy proposals; POST /policies/proposals instead".into(),
        )));
    }
    if effective_policy_source(&state, &op.tenant_id).await? == "bundle" {
        return Err(ApiError(agentum_core::AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; remove the policy from the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }

    // 404 when there's nothing to delete — idempotent-ish but explicit so
    // operators can tell the first DELETE succeeded and the second was a no-op.
    match state
        .policy
        .store()
        .get_policy(&op.tenant_id, &agent_id)
        .await
    {
        Ok(None) => {
            return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                "no policy row for agent {agent_id}"
            ))));
        }
        Err(e) => {
            return Err(ApiError(agentum_core::AgentumError::Gateway(format!(
                "cedar policy store read: {e}"
            ))));
        }
        Ok(Some(_)) => {}
    }

    // Route the delete through the Revisions orchestrator. Apply
    // step owns the `delete_cedar_policy` call + hot-reload + audit emit.
    let policy_path = format!("cedar_policies://{}/{}", op.tenant_id, agent_id);
    let tenant_uuid = parse_tenant_uuid_for_revisions(&op)?;
    let project_id = lookup_project_for_agent(&state, &agent_id).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;
    let agent_uuid = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    let applied_flag: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = DeleteAgentPolicyApply {
        state: state.clone(),
        op: op.clone(),
        agent_id: agent_id.clone(),
        policy_path: policy_path.clone(),
        result: applied_flag.clone(),
    };

    // Task D fix round 1: live-policy fingerprint at submit (apply-time
    // compare-and-swap; `null` ⇒ the apply refuses).
    let base_policy_sha256: Option<String> =
        crate::self_approval::live_policy_fingerprint(&state, &op.tenant_id, &agent_id)
            .await
            .ok();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::CedarPolicy,
        diff_payload: serde_json::json!({
            "op": "delete",
            "base_policy_sha256": base_policy_sha256,
            "source": "operator_authored",
        }),
        title: format!("Remove Cedar policy: agent {agent_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if *applied_flag.lock().await {
        serde_json::json!({
            "agent_id": agent_id,
            "deleted": true,
            "reloaded": true,
            "path": policy_path,
        })
    } else {
        serde_json::json!({
            "agent_id": agent_id,
            "queued": true,
        })
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

#[derive(Debug, Serialize)]
pub struct ApplyDeclarativePolicyResponse {
    pub compiled_cedar: String,
    pub applied_at: chrono::DateTime<chrono::Utc>,
    pub policy_id: String,
}

#[utoipa::path(
    post,
    path = "/policies/declarative/{agent_id}",
    tag = "policies",
    params(
        ("agent_id" = String, Path, description = "Agent UUID"),
    ),
    responses(
        (status = 200, description = "Declarative policy compiled and persisted"),
        (status = 400, description = "Invalid agent ID, body mismatch, DSL compile error, or Cedar syntax error"),
        (status = 403, description = "Insufficient role or scope mismatch"),
    ),
)]
pub async fn apply_declarative_policy(
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id, agent_id)): Path<(uuid::Uuid, uuid::Uuid, String)>,
    State(state): State<Arc<AppState>>,
    Json(spec): Json<DeclarativePolicySpec>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesWrite)` route layer in
    // `project_router()`. The scope assertion below verifies the path
    // `agent_id` actually belongs to the URL's project + tenant.
    require_agent_scope_match(&op, &agent_id)?;
    reject_read_only_for_mutation(&op)?;

    // Assert the agent_id in the URL belongs to the URL's project +
    // tenant. Otherwise a tenant-correct operator could write a
    // declarative policy for another project's agent by routing through
    // an arbitrary workspace/project pair on the URL.
    let scope = state
        .agent_resolver
        .resolve(&agent_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    match scope {
        Some(s) if s.tenant_id == op.tenant_id && s.project_id == project_id => {}
        _ => {
            return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                "agent not found in project: {agent_id}"
            ))));
        }
    }

    // Validate agent_id is a UUID (prevents path traversal on the filesystem
    // write below, matching the manual `update_agent_policy` handler).
    let _ = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Tenant-level gate — same as `update_agent_policy`.
    if effective_require_policy_proposal(&state, &op.tenant_id).await? {
        return Err(ApiError(agentum_core::AgentumError::ProposalRequired(
            "tenant requires policy proposals; POST /policies/proposals instead".into(),
        )));
    }

    // Bundle-mode gate.
    if effective_policy_source(&state, &op.tenant_id).await? == "bundle" {
        return Err(ApiError(agentum_core::AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; commit the policy change to the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }

    // Path is the canonical agent_id — body.agent_id must agree so callers
    // can't accidentally compile a policy for agent X and persist it under
    // agent Y's .cedar file.
    if spec.agent_id != agent_id {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "body.agent_id '{}' does not match path agent_id '{}'",
            spec.agent_id, agent_id,
        ))));
    }

    // Compile DSL → Cedar source.  DSL-level validation (unsafe characters,
    // empty rule fields) surfaces here; Cedar-level validation happens below.
    let compiled_cedar = compile_dsl(&spec)
        .map_err(|e| ApiError(agentum_core::AgentumError::PolicyParse(e.to_string())))?;

    // Same 512 KB ceiling as the manual handler — cheap guard against a caller
    // generating a policy file large enough to stress disk/reload.
    const MAX_POLICY_BYTES: usize = 512 * 1024;
    if compiled_cedar.len() > MAX_POLICY_BYTES {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "compiled policy exceeds maximum size of {} bytes",
            MAX_POLICY_BYTES
        ))));
    }

    // Defense in depth: even though the DSL compiler produces well-formed
    // strings, have Cedar parse it before writing to disk so a malformed file
    // never lands on disk (matches `update_agent_policy`).
    state.policy.validate_policy_syntax(&compiled_cedar)?;

    // Schema-aware validation mirrors the manual PUT path so
    // declarative installs never bypass the schema gate.
    let policy_diagnostics = crate::policy_validation::validate_policy_for_agent(
        &state,
        &op.tenant_id,
        &agent_id,
        &compiled_cedar,
    )
    .await?;

    // Audit-event identifier for the canonical row.
    let policy_path = format!("cedar_policies://{}/{}", op.tenant_id, agent_id);

    // Route through the Revisions orchestrator. The apply step owns
    // the `write_cedar_policy` + reload + audit-emit chain; the orchestrator
    // decides fast-path-apply vs queue-for-approval.
    let tenant_uuid = parse_tenant_uuid_for_revisions(&op)?;
    // POLR-7 defense-in-depth: validate capability ids in the compiled Cedar
    // against the agent's live registry before the change is queued. The
    // declarative DSL has no structured capability field today, but a future
    // template (or a hand-edited compiled output) can emit a
    // `principal.capabilities.contains(...)` gate — validate the compiled text
    // for parity with the raw-Cedar path.
    validate_capability_ids_in_cedar(&state, tenant_uuid, project_id, &compiled_cedar).await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;
    // The URL-bound `project_id` is the canonical scope here; we validated
    // above that `agent_id` belongs to it. `agent_uuid` parsed above.
    let agent_uuid = uuid::Uuid::parse_str(&agent_id).map_err(|_| {
        ApiError(AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    let applied_at_slot: Arc<TokioMutex<Option<chrono::DateTime<chrono::Utc>>>> =
        Arc::new(TokioMutex::new(None));
    let apply_step = ApplyDeclarativePolicyApply {
        state: state.clone(),
        op: op.clone(),
        agent_id: agent_id.clone(),
        compiled_cedar: compiled_cedar.clone(),
        policy_path: policy_path.clone(),
        rule_count: spec.rules.len(),
        applied_at: applied_at_slot.clone(),
    };

    // Task D fix round 1: live-policy fingerprint at submit (apply-time
    // compare-and-swap; `null` ⇒ the apply refuses).
    let base_policy_sha256: Option<String> =
        crate::self_approval::live_policy_fingerprint(&state, &op.tenant_id, &agent_id)
            .await
            .ok();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::CedarPolicy,
        diff_payload: serde_json::json!({
            "op": "declarative_apply",
            "base_policy_sha256": base_policy_sha256,
            "source": "operator_authored",
            "author_mode": "declarative",
            "policy": compiled_cedar,
            "rule_count": spec.rules.len(),
        }),
        title: format!("Apply declarative Cedar policy: agent {agent_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if let Some(applied_at) = *applied_at_slot.lock().await {
        let typed = ApplyDeclarativePolicyResponse {
            compiled_cedar,
            applied_at,
            policy_id: agent_id.clone(),
        };
        serde_json::to_value(&typed).map_err(agentum_core::AgentumError::Serialization)?
    } else {
        serde_json::json!({
            "policy_id": agent_id,
            "queued": true,
        })
    };

    Ok(Json(crate::policy_validation::attach_diagnostics(
        outcome_response(&outcome, detail),
        &policy_diagnostics,
    )))
}

// ─── OpenAPI / Swagger → Cedar import ─────────────────────────

/// Body of `POST /policies/import-openapi`. Callers must supply either
/// `spec` (inline JSON/YAML) or `spec_url`; the server refuses the request if
/// both or neither are present. `dry_run` defaults to `true` so a misconfigured
/// import never accidentally persists a policy.
#[derive(Debug, Deserialize)]
pub struct ImportOpenApiRequest {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_url: Option<String>,
    #[serde(default = "default_permit_effect")]
    pub default_effect: OpenApiEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_override: Option<String>,
    #[serde(default)]
    pub overrides: Vec<OpenApiOverride>,
    #[serde(default = "default_dry_run")]
    pub dry_run: bool,
}

fn default_permit_effect() -> OpenApiEffect {
    OpenApiEffect::Permit
}

fn default_dry_run() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct ImportOpenApiResponse {
    pub rules: Vec<DeclarativeRule>,
    pub compiled_cedar: String,
    pub endpoint_count: usize,
    /// Set on the `dry_run = false` path. `None` on dry-run responses so
    /// callers can treat "no `applied_at` field" as "nothing persisted".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    pub dry_run: bool,
}

/// Hard caps for the optional `spec_url` fetch. The 2 MiB ceiling handles
/// realistic enterprise specs (a Petstore-scale spec is ~40 KiB; the largest
/// published Stripe spec is ~1 MiB) while bounding peer-side abuse. 10 s is a
/// little generous for a single HTTP round-trip but leaves headroom for slow
/// internal registries (e.g. Confluence-hosted attachments).
const SPEC_FETCH_TIMEOUT_SECS: u64 = 10;
const MAX_SPEC_BYTES: usize = 2 * 1024 * 1024;

#[utoipa::path(
    post,
    path = "/policies/import-openapi",
    tag = "policies",
    responses(
        (status = 200, description = "OpenAPI spec imported; rules + compiled Cedar returned"),
        (status = 400, description = "Invalid agent ID, bad spec, no paths, compile error, or both/neither of spec/spec_url"),
        (status = 403, description = "Insufficient role or scope mismatch"),
        (status = 502, description = "spec_url fetch failed (timeout, refused, private IP blocked)"),
    ),
)]
pub async fn import_openapi_handler(
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(uuid::Uuid, uuid::Uuid)>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportOpenApiRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesWrite)` route layer.
    require_agent_scope_match(&op, &req.agent_id)?;
    reject_read_only_for_mutation(&op)?;

    // Assert the body `agent_id` belongs to the URL's project + tenant
    // so an operator with workspace/project access cannot import a
    // policy for an unrelated project's agent.
    let scope = state
        .agent_resolver
        .resolve(&req.agent_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    match scope {
        Some(s) if s.tenant_id == op.tenant_id && s.project_id == project_id => {}
        _ => {
            return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                "agent not found in project: {}",
                req.agent_id
            ))));
        }
    }

    // Validate agent_id is a UUID — matches the rest of this file's guardrail
    // against path traversal when we later write `{agent_id}.cedar` on disk.
    let _ = uuid::Uuid::parse_str(&req.agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Exactly one spec source must be provided.
    let spec_text = match (req.spec.as_deref(), req.spec_url.as_deref()) {
        (Some(s), None) if !s.trim().is_empty() => s.to_string(),
        (None, Some(url)) => fetch_spec_url(url).await?,
        (Some(_), Some(_)) => {
            return Err(ApiError(agentum_core::AgentumError::PolicyParse(
                "send either `spec` or `spec_url`, not both".into(),
            )));
        }
        _ => {
            return Err(ApiError(agentum_core::AgentumError::PolicyParse(
                "one of `spec` (inline) or `spec_url` is required".into(),
            )));
        }
    };

    // Run the importer (DSL parses + groups + compiles Cedar).
    let output = import_openapi(&OpenApiImportInput {
        agent_id: req.agent_id.clone(),
        spec: spec_text,
        default_effect: req.default_effect,
        host_override: req.host_override.clone(),
        overrides: req.overrides.clone(),
    })
    .map_err(|e| ApiError(agentum_core::AgentumError::PolicyParse(e.to_string())))?;

    // Guard against generating a policy that would blow the 512 KiB on-disk
    // ceiling the manual/declarative handlers share.
    const MAX_POLICY_BYTES: usize = 512 * 1024;
    if output.compiled_cedar.len() > MAX_POLICY_BYTES {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "imported policy exceeds maximum size of {} bytes — try narrowing overrides or splitting the spec",
            MAX_POLICY_BYTES
        ))));
    }

    // Defense in depth: Cedar-parse before we commit to disk. Matches the
    // pattern in `apply_declarative_policy`.
    state
        .policy
        .validate_policy_syntax(&output.compiled_cedar)?;

    if req.dry_run {
        let typed = ImportOpenApiResponse {
            rules: output.rules,
            compiled_cedar: output.compiled_cedar,
            endpoint_count: output.endpoint_count,
            applied_at: None,
            policy_id: None,
            dry_run: true,
        };
        return Ok(Json(
            serde_json::to_value(&typed).map_err(agentum_core::AgentumError::Serialization)?,
        ));
    }

    // Persist path tenants must be in api mode
    // with direct writes allowed.  Dry-run preview above is always allowed.
    if effective_require_policy_proposal(&state, &op.tenant_id).await? {
        return Err(ApiError(agentum_core::AgentumError::ProposalRequired(
            "tenant requires policy proposals; POST /policies/proposals instead".into(),
        )));
    }
    if effective_policy_source(&state, &op.tenant_id).await? == "bundle" {
        return Err(ApiError(agentum_core::AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; commit the imported policy to the bundle source \
             and trigger POST /admin/policy-bundle/sync/:tenant_id instead"
                .into(),
        )));
    }

    // Schema-aware validation runs on the persist path only. Dry-run
    // returns above without writing; an operator iterating overrides in
    // preview mode shouldn't be blocked by a schema mismatch until they
    // actually commit. The check mirrors the manual PUT path.
    let policy_diagnostics = crate::policy_validation::validate_policy_for_agent(
        &state,
        &op.tenant_id,
        &req.agent_id,
        &output.compiled_cedar,
    )
    .await?;

    // Route persist through the Revisions orchestrator. Apply step
    // owns the `write_cedar_policy` + reload + audit-emit chain. Dry-run
    // returns above without ever reaching this branch.
    let policy_path = format!("cedar_policies://{}/{}", op.tenant_id, req.agent_id);
    let tenant_uuid = parse_tenant_uuid_for_revisions(&op)?;
    // POLR-7 defense-in-depth: validate capability ids in the compiled Cedar
    // against the agent's live registry before the import is queued.
    // `project_id` is the URL-bound canonical scope (validated above).
    validate_capability_ids_in_cedar(&state, tenant_uuid, project_id, &output.compiled_cedar)
        .await?;
    let actor_pseudonym_id = resolve_op_pseudonym(&state, tenant_uuid, &op).await?;
    let agent_uuid = uuid::Uuid::parse_str(&req.agent_id).map_err(|_| {
        ApiError(AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    let applied_at_slot: Arc<TokioMutex<Option<chrono::DateTime<chrono::Utc>>>> =
        Arc::new(TokioMutex::new(None));
    let apply_step = ImportOpenApiApply {
        state: state.clone(),
        op: op.clone(),
        agent_id: req.agent_id.clone(),
        compiled_cedar: output.compiled_cedar.clone(),
        policy_path: policy_path.clone(),
        endpoint_count: output.endpoint_count,
        rule_count: output.rules.len(),
        applied_at: applied_at_slot.clone(),
    };

    // Task D fix round 1: live-policy fingerprint at submit (apply-time
    // compare-and-swap; `null` ⇒ the apply refuses).
    let base_policy_sha256: Option<String> =
        crate::self_approval::live_policy_fingerprint(&state, &op.tenant_id, &req.agent_id)
            .await
            .ok();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: agent_uuid,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::CedarPolicy,
        diff_payload: serde_json::json!({
            "op": "import_openapi",
            "base_policy_sha256": base_policy_sha256,
            "source": "operator_authored",
            "author_mode": "declarative",
            "import_source": "openapi",
            "endpoint_count": output.endpoint_count,
            "rule_count": output.rules.len(),
            "policy": output.compiled_cedar,
        }),
        title: format!("Import OpenAPI policy: agent {}", req.agent_id),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let applied_at_opt = *applied_at_slot.lock().await;
    let detail = if let Some(applied_at) = applied_at_opt {
        let typed = ImportOpenApiResponse {
            rules: output.rules,
            compiled_cedar: output.compiled_cedar,
            endpoint_count: output.endpoint_count,
            applied_at: Some(applied_at),
            policy_id: Some(req.agent_id.clone()),
            dry_run: false,
        };
        serde_json::to_value(&typed).map_err(agentum_core::AgentumError::Serialization)?
    } else {
        serde_json::json!({
            "policy_id": req.agent_id,
            "queued": true,
            "dry_run": false,
        })
    };

    Ok(Json(crate::policy_validation::attach_diagnostics(
        outcome_response(&outcome, detail),
        &policy_diagnostics,
    )))
}

/// SSRF-safe fetch of an OpenAPI spec URL. Refuses non-HTTP(S) schemes,
/// resolved private/loopback/link-local IPs, times out at 10 s, and caps the
/// body at `MAX_SPEC_BYTES`. Returns the raw text for the caller to hand to
/// the DSL importer.
async fn fetch_spec_url(url: &str) -> Result<String, ApiError> {
    // Parse URL to inspect scheme + host before handing it to reqwest. We
    // avoid an extra `url` crate dep by doing a minimal split.
    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| bad_request("spec_url missing scheme (expected http:// or https://)"))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(bad_request(&format!(
            "spec_url scheme {scheme:?} not allowed (only http and https)"
        )));
    }
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_only = host_port.split(':').next().unwrap_or(host_port);
    if host_only.is_empty() {
        return Err(bad_request("spec_url is missing a host component"));
    }
    // Block obvious loopback and link-local destinations before even
    // contacting the resolver. Full A/AAAA-level SSRF hardening (resolving the
    // host ourselves and rejecting private subnets) requires a resolver dep
    // and adds latency; this layer catches the common `http://localhost/...`
    // and `http://169.254.169.254/...` typos + honest mistakes. Operators who
    // need strict egress controls should front the Agentum API with a
    // network-level firewall.
    if is_blocked_hostname(host_only) {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "spec_url host {host_only:?} is in the loopback/link-local blocklist"
        ))));
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(SPEC_FETCH_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| {
            ApiError(agentum_core::AgentumError::PolicyParse(format!(
                "failed to build HTTP client for spec_url fetch: {e}"
            )))
        })?;

    let resp = client.get(trimmed).send().await.map_err(|e| {
        ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "spec_url fetch failed: {e}"
        )))
    })?;

    if !resp.status().is_success() {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "spec_url returned HTTP {}",
            resp.status().as_u16()
        ))));
    }

    // Stream the body, enforcing MAX_SPEC_BYTES as we go. `bytes()` buffers
    // the entire body, so we cap Content-Length first when the server
    // declared one.
    if let Some(declared) = resp.content_length() {
        if declared as usize > MAX_SPEC_BYTES {
            return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
                "spec_url body too large ({declared} > {MAX_SPEC_BYTES} bytes)"
            ))));
        }
    }
    let bytes = resp.bytes().await.map_err(|e| {
        ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "spec_url body read failed: {e}"
        )))
    })?;
    if bytes.len() > MAX_SPEC_BYTES {
        return Err(ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "spec_url body exceeded {MAX_SPEC_BYTES} bytes"
        ))));
    }
    String::from_utf8(bytes.to_vec()).map_err(|e| {
        ApiError(agentum_core::AgentumError::PolicyParse(format!(
            "spec_url returned non-UTF-8 bytes: {e}"
        )))
    })
}

fn bad_request(msg: &str) -> ApiError {
    ApiError(agentum_core::AgentumError::PolicyParse(msg.to_string()))
}

/// Case-insensitive hostname blocklist targeting the three most common SSRF
/// footguns: localhost, loopback IPv4 `127/8`, IPv6 `::1`, and the AWS/GCP
/// metadata IP `169.254.169.254`. Hostnames the server would resolve to a
/// private range (`10.0.0.0/8`, `192.168.0.0/16`, etc.) still get through —
/// operators relying on `spec_url` from inside a VPC need a network-level
/// egress filter anyway.
fn is_blocked_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower == "localhost." {
        return true;
    }
    if lower == "::1" || lower == "[::1]" {
        return true;
    }
    if lower.starts_with("127.") {
        return true;
    }
    if lower == "169.254.169.254" {
        return true;
    }
    false
}

/// Spawn a background task that re-warms the Cedar decision cache for every
/// active agent after a policy reload.  All agents are warmed concurrently via
/// `futures::future::join_all` — eliminates the N sequential round-trips of the
/// old loop and completes in O(1 round-trip latency) regardless of agent count.
fn spawn_cedar_rewarm(state: Arc<AppState>) {
    tokio::spawn(async move {
        // Use system tenant for background cedar rewarm — this is a cross-tenant
        // operation that should warm policies for all agents.
        let agents = match state
            .registry
            // `include_archived=true` so cedar policies stay warm
            // for cascaded agents during the 30-day grace window. Frozen
            // agents may still be hit by lingering SDK callers and must
            // hit the warm-path cache, not a cold DB miss.
            .list(agentum_core::SYSTEM_TENANT_ID_STR, Some("active"), true)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("cedar rewarm: failed to list agents: {e}");
                return;
            }
        };
        let futs: Vec<_> = agents
            .iter()
            .map(|agent| {
                let policy = state.policy.clone();
                let tenant_id = agentum_core::SYSTEM_TENANT_ID_STR.to_string();
                let agent_id = agent.agent_id.to_string();
                let tools = agent.declared_tools.clone();
                async move { policy.pre_warm(&tenant_id, &agent_id, &tools).await }
            })
            .collect();
        futures::future::join_all(futs).await;
        tracing::info!(count = agents.len(), "cedar decision cache re-warmed");
    });
}

/// One Gate-3 rule of a `device_tool_policies.argument_blocklist` row, in
/// the shape central has always shipped it to engines older than R23 (the
/// type lived in `agentum_core::models::device_policy` until R23 WP-Z
/// removed Gate 3 from every engine). Kept here, and only for that wire:
/// R23 engines ignore the key, and `lupid policy migrate-gate3` converts the
/// rows into Cedar (§8.2–8.3).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ArgumentBlockRule {
    /// Tool name the rule applies to, or "*" for all tools.
    pub tool_name: String,
    /// Regex pattern matched against the serialised JSON arguments by a
    /// pre-R23 engine.
    pub pattern: String,
    /// What a pre-R23 engine does on a match.
    pub severity: BlockSeverity,
}

/// [`ArgumentBlockRule::severity`].
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BlockSeverity {
    /// Log but allow the tool call.
    Warn,
    /// Block the tool call.
    Block,
    /// Block the tool call and alert.
    BlockAndAlert,
}

/// Resolve the Shield Gate-3 `argument_blocklist` for a given Cedar `agent_id`.
///
/// The endpoint Shield proxy is associated with a device via the `devices`
/// table's `installed_agents` JSON. Arg-rule policy lives at device scope (in
/// `device_tool_policies`), so we resolve through the agent → device → policy
/// chain. Order of resolution:
///
///   1. `device_id = agent_id` direct row (legacy / explicit per-agent rules)
///   2. The device that lists this agent in `installed_agents` (the canonical path)
///   3. `device_id = 'gateway'` (deployment-wide default)
///
/// Each step parses the JSON; on parse error the next fallback is tried.
/// A row whose Gate-3 conversion was finalized (`migrated_to_cedar_at`
/// set, R23 §8.3) is served as `[]`: its rules now live in Cedar.
/// Empty vector if no source resolves.
pub(crate) async fn load_argument_blocklist_for_agent(
    pool: &sqlx::AnyPool,
    agent_id: &str,
) -> Vec<ArgumentBlockRule> {
    use sqlx::Row;

    fn parse_rules(json_str: &str) -> Option<Vec<ArgumentBlockRule>> {
        // Newer rows store a JSON array of objects.
        if let Ok(rules) = serde_json::from_str::<Vec<ArgumentBlockRule>>(json_str) {
            return Some(rules);
        }
        // Legacy rows stored a JSON array of double-JSON-encoded strings.
        // Decode each element back into an object.
        if let Ok(strings) = serde_json::from_str::<Vec<String>>(json_str) {
            let parsed: Vec<_> = strings
                .iter()
                .filter_map(|s| serde_json::from_str(s).ok())
                .collect();
            if !parsed.is_empty() {
                return Some(parsed);
            }
        }
        None
    }

    // Step 1: explicit per-agent row (device_id literally equals agent_id).
    let row = sqlx::query(
        "SELECT CASE WHEN migrated_to_cedar_at IS NULL THEN argument_blocklist ELSE '[]' END \
                AS argument_blocklist \
         FROM device_tool_policies \
         WHERE device_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await;
    if let Ok(Some(r)) = row {
        let json_str: String = r.get("argument_blocklist");
        if let Some(rules) = parse_rules(&json_str) {
            return rules;
        }
    }

    // Step 2: find the device that has this agent in its installed_agents JSON
    // and use that device's policy.  installed_agents is text-stored JSON, so
    // a simple substring LIKE is the cheapest filter; the agent_id is a UUID
    // which is collision-resistant enough that false positives are infeasible.
    let dev_row = sqlx::query(
        "SELECT CASE WHEN dtp.migrated_to_cedar_at IS NULL THEN dtp.argument_blocklist ELSE '[]' END \
                AS argument_blocklist \
         FROM device_tool_policies dtp \
         JOIN devices d ON d.device_id = dtp.device_id \
         WHERE d.installed_agents LIKE $1 \
         ORDER BY dtp.created_at DESC LIMIT 1",
    )
    .bind(format!("%{agent_id}%"))
    .fetch_optional(pool)
    .await;
    if let Ok(Some(r)) = dev_row {
        let json_str: String = r.get("argument_blocklist");
        if let Some(rules) = parse_rules(&json_str) {
            return rules;
        }
    }

    // Step 3: deployment-wide default.
    let gw_row = sqlx::query(
        "SELECT CASE WHEN migrated_to_cedar_at IS NULL THEN argument_blocklist ELSE '[]' END \
                AS argument_blocklist \
         FROM device_tool_policies \
         WHERE device_id = 'gateway' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await;
    if let Ok(Some(r)) = gw_row {
        let json_str: String = r.get("argument_blocklist");
        if let Some(rules) = parse_rules(&json_str) {
            return rules;
        }
    }

    Vec::new()
}

/// `GET /policies/active/:tenant_id`
///
/// Read-only operator endpoint that returns the currently-active
/// `PolicyInfo` (policy_hash, generation, policy_count) for a tenant.
/// Operators use this to answer "what policy version is tenant X
/// running, right now, in this API replica?" without grepping ClickHouse.
///
/// Auth: Viewer or higher. Cross-tenant: an operator may read their own
/// tenant; SuperAdmin can read any tenant by passing it in the path.
#[utoipa::path(
    get,
    path = "/policies/active/{tenant_id}",
    tag = "policies",
    params(("tenant_id" = String, Path, description = "Tenant UUID; must match the operator's tenant unless caller is SuperAdmin")),
    responses(
        (status = 200, description = "Currently-active policy snapshot for the tenant"),
        (status = 403, description = "Cross-tenant access denied"),
    ),
)]
pub async fn get_active_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    axum::extract::Path(tenant_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::TenantPolicyManage)` route layer in
    // `tenant_router()`. The cross-tenant assertion below stays so a
    // tenant-correct operator cannot peek into another tenant's active
    // policy by passing a foreign UUID in the path; SuperAdmin (per the
    // existing role hierarchy) is still allowed to inspect any tenant.
    // Cross-tenant READ guard (RBAC-03b): only a platform operator
    // (SuperAdmin/Support/Auditor) may inspect another tenant's active policy;
    // ordinary tenant operators are pinned to their own tenant.
    if !op.can_read_all_tenants() && tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
            "cross-tenant policy info access requires a platform role".into(),
        )));
    }
    // Validate that tenant_id is a real UUID before handing it to
    // the engine. Bogus values (e.g. "foo") would otherwise silently fall
    // through `get_loaded_policy()` to the system tenant's PolicySet and
    // return system stats — misleading to operators. SuperAdmin querying a
    // tenant we've never seen still returns the system fallback (intentional),
    // but at least the input must be a syntactically-valid tenant id.
    if uuid::Uuid::parse_str(&tenant_id).is_err() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "tenant_id must be a valid UUID".into(),
        )));
    }
    let info = state.policy.policy_info(&tenant_id);
    let body = serde_json::to_value(info).map_err(agentum_core::AgentumError::Serialization)?;
    Ok(Json(body))
}

/// Project-scoped policy routes.
///
/// Mounted at top level of `lib.rs::api_routes()`; full
/// `/workspaces/:workspace_id/projects/:project_id/policies*` paths are
/// baked in and each route carries its own `route_layer` with
/// `require_action(Action::ProjectPoliciesRead | ProjectPoliciesWrite)`
/// so operator authorization is enforced before the handler runs.
/// Handlers extract `(workspace_id, project_id)` (and `agent_id` where
/// the URL carries one) directly from the path; they no longer call
/// `require_role`.
pub fn project_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post, put};

    use crate::middleware::scope_access::{require_action, Action};

    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies",
            get(list_policies).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/simulate",
            post(simulate_policy).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/declarative/:agent_id",
            post(apply_declarative_policy).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/raw/:agent_id",
            put(update_agent_policy_scoped).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/import-openapi",
            post(import_openapi_handler).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectPoliciesWrite),
            )),
        )
}

/// AGN-2b: return the first `DerivedOp::Default(v)` value found while walking a
/// parsed derived template's placeholder pipelines (in template order).
///
/// The R22 identity resolver (AGN-2d) uses this as the enum-reject fallback for
/// a derived dimension without re-parsing the template. Returns `None` when the
/// template declares no `default "…"` op.
fn first_default_op_value(t: &agentum_identity_schema::DerivedTemplate) -> Option<String> {
    for seg in &t.segments {
        if let agentum_identity_schema::Segment::Placeholder(ph) = seg {
            for op in &ph.ops {
                if let agentum_identity_schema::DerivedOp::Default(v) = op {
                    return Some(v.clone());
                }
            }
        }
    }
    None
}

/// ENG-3: the three resolver-input maps a parsed [`AgentSchema`] projects for
/// `agentum_identity_schema::resolve_dimensions`. Field-for-field the same shape
/// the R22 bundle projection ships (see `derived_templates` / `dimension_defaults`
/// / `dimension_enum_vocab` in the bundle handler) — factored out so the
/// onboarding-readiness preflight resolves empty identity through EXACTLY the
/// data the PDP feeds `resolve_dimensions` at runtime and the verdict cannot
/// drift from the live R22 verdict.
struct SchemaResolverProjection {
    derived_templates: std::collections::HashMap<String, String>,
    dimension_defaults: std::collections::HashMap<String, String>,
    dimension_enum_vocab: std::collections::HashMap<String, Vec<String>>,
}

/// Project a parsed [`AgentSchema`] into the resolver-input maps. Mirrors the
/// enum-vocab union + derived-template + default-op extraction in the R22 bundle
/// projection block byte-for-byte so preflight and the PDP path cannot diverge.
/// Enrichment dims are intentionally excluded (never resolved on the sync PDP,
/// L01) — same as the bundle projection.
fn project_schema_resolver_inputs(schema: &AgentSchema) -> SchemaResolverProjection {
    let mut derived_templates: std::collections::HashMap<String, String> = Default::default();
    let mut dimension_defaults: std::collections::HashMap<String, String> = Default::default();
    let mut dimension_enum_vocab: std::collections::HashMap<String, Vec<String>> =
        Default::default();

    for dim in &schema.dimensions {
        let mut vocab: Vec<String> = Vec::new();
        if let Some(cedar) = dim.cedar.as_ref() {
            if let Some(ev) = cedar.enum_values.as_ref() {
                vocab.extend(ev.iter().cloned());
            }
        }
        if let agentum_identity_schema::Source::Derived {
            template,
            enum_values,
        } = &dim.source
        {
            derived_templates.insert(dim.name.clone(), template.clone());
            if let Some(ev) = enum_values.as_ref() {
                vocab.extend(ev.iter().cloned());
            }
            if let Ok(t) = agentum_identity_schema::DerivedTemplate::parse(template) {
                if let Some(def) = first_default_op_value(&t) {
                    dimension_defaults.insert(dim.name.clone(), def);
                }
            }
        }
        if !vocab.is_empty() {
            let mut seen = std::collections::HashSet::new();
            vocab.retain(|v| seen.insert(v.clone()));
            dimension_enum_vocab.insert(dim.name.clone(), vocab);
        }
    }

    SchemaResolverProjection {
        derived_templates,
        dimension_defaults,
        dimension_enum_vocab,
    }
}

/// ENG-3 wire shape: the onboarding-readiness preflight verdict.
#[derive(Debug, Serialize)]
pub struct OnboardingReadinessResponse {
    /// `true` when a canonical empty-identity turn would be allowed (i.e. NOT
    /// denied) under the agent's live schema + tenant policy. `false` when the
    /// preflight predicts a deny for unauthenticated/default traffic.
    pub ready: bool,
    /// `true` when the canonical action would be DENIED with the empty-identity
    /// defaulted dimensions. This is the load-bearing footgun signal — the CLI
    /// exits non-zero on it.
    pub would_deny: bool,
    /// `true` when the agent has NO identity resolver configured (no schema /
    /// no dimensions). Degraded-but-functional: the verdict still reflects the
    /// policy decision under empty dimensions, but no defaults were applied.
    pub degraded: bool,
    /// The dimensions after resolving EMPTY input through
    /// `agentum_identity_schema::resolve_dimensions` — this is where
    /// `user_tier=free` (and any other `default`) comes from, exactly as the
    /// R22/PDP plane fills them at runtime.
    pub resolved_dimensions: std::collections::BTreeMap<String, String>,
    /// The Cedar decision the canonical action produced under the resolved
    /// (defaulted) dimensions.
    pub decision: OnboardingReadinessDecision,
    /// The canonical action/resource the preflight evaluated.
    pub action: String,
    pub resource: String,
    /// Human-readable warnings. The signature footgun warning names the
    /// defaulted tier + the policy id when a defaulted dimension drives the deny.
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct OnboardingReadinessDecision {
    /// `"Allow"` / `"Deny"` (Cedar's canonical capitalization).
    pub outcome: String,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
}

/// GET /agents/:id/onboarding-readiness  (ENG-3).
///
/// Onboarding-readiness preflight: catch the P0-3/PE-2 footgun (an agent whose
/// identity defaults to `user_tier=free` while its Cedar policy forbids `free`,
/// so EVERY unauthenticated governed turn silently denies) BEFORE any traffic.
///
/// The verdict MUST match the live R22/PDP plane. To guarantee that, this
/// handler resolves EMPTY identity through the SAME engine the PDP calls at
/// runtime — `agentum_identity_schema::resolve_dimensions`
/// (`crates/agentum-pdp/src/proxy.rs::resolve_and_mask` → `resolve_dimensions`) —
/// fed with the identical schema projection the bundle ships. The defaulted
/// dimensions are then threaded as Cedar context into `evaluate_with_context`,
/// the same eval path `simulate_policy` uses, so the decision is faithful to
/// what the PDP would compute for the same agent under empty identity.
///
/// Read-only + additive — no migration, no policy write. Same auth guards as
/// `get_engine_health` (ENG-4).
#[utoipa::path(
    get,
    path = "/agents/{id}/onboarding-readiness",
    tag = "policies",
    params(("id" = uuid::Uuid, Path, description = "Agent UUID")),
    responses((status = 200, description = "Onboarding-readiness verdict")),
)]
pub async fn get_onboarding_readiness(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<uuid::Uuid>,
) -> Result<Json<OnboardingReadinessResponse>, ApiError> {
    // Mirror `get_engine_health` (ENG-4) auth guards exactly.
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

    // ── Step (a) + (b): load the live schema and resolve EMPTY identity ──────
    //
    // Resolve through the SAME engine the PDP uses at runtime
    // (`agentum_identity_schema::resolve_dimensions`), fed with the SAME schema
    // projection the bundle ships (`project_schema_resolver_inputs`). This is
    // where `user_tier=free` comes from. An absent / unparseable schema → no
    // resolver inputs → empty resolved dims → degraded verdict (not a 500).
    let agent_uuid = agent_id;
    let mut degraded = true;
    let mut resolved_dimensions: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();

    if let Ok(tenant_uuid) = uuid::Uuid::parse_str(&agent.tenant_id) {
        match state
            .tenant_schema_store
            .get_live(tenant_uuid, agent_uuid)
            .await
        {
            Ok(Some(stored)) => match AgentSchema::parse_value(stored.definition) {
                Ok(schema) => {
                    if !schema.dimensions.is_empty() {
                        degraded = false;
                    }
                    let proj = project_schema_resolver_inputs(&schema);
                    let inputs = agentum_identity_schema::ResolverInputs {
                        derived_templates: &proj.derived_templates,
                        dimension_defaults: &proj.dimension_defaults,
                        enum_vocab: &proj.dimension_enum_vocab,
                    };
                    // Resolve EMPTY input — identical call the PDP makes in
                    // `resolve_and_mask` (proxy.rs). Empty in ⇒ only defaults
                    // (+ derived over defaults) survive; `user_tier` defaults to
                    // `free` here exactly as it does at runtime.
                    agentum_identity_schema::resolve_dimensions(&inputs, &mut resolved_dimensions);
                }
                Err(e) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        error = %e,
                        "ENG-3: failed to parse stored schema — degraded readiness \
                         verdict (no dimension defaults applied)"
                    );
                }
            },
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    error = %e,
                    "ENG-3: failed to load live schema — degraded readiness verdict"
                );
            }
        }
    }

    // ── Step (c): evaluate a canonical action under the resolved dimensions ──
    //
    // Canonical action = the OpenAI-compatible chat completion the R22 plane
    // governs on every turn (`llm.chat.completion`). This is the action that
    // silently denies under the footgun. Threaded as `req.dimensions` so
    // `principal.customer_id` / per-tier Cedar rules see the SAME resolved map
    // the PDP builds. Context carries the resolved dims too, mirroring the
    // runtime shape.
    const CANONICAL_ACTION: &str = "llm.chat.completion";
    const CANONICAL_RESOURCE: &str = "*";

    let context = serde_json::json!({});
    let context_hash = hash_authz_context(&[("context", &context.to_string())]);
    let agent_ctx = load_agent_cedar_context(
        &state,
        &op.tenant_id,
        &agent_id.to_string(),
        op.can_read_all_tenants(),
        &resolved_dimensions,
    )
    .await?;

    let req = AuthzRequest {
        tenant_id: &op.tenant_id,
        agent_id: &agent_id.to_string(),
        action: CANONICAL_ACTION,
        resource: CANONICAL_RESOURCE,
        context,
        context_hash,
        dimensions: resolved_dimensions.clone(),
    };
    let decision = state.policy.evaluate_with_context(&req, Some(&agent_ctx));

    Ok(Json(build_readiness_verdict(
        decision.outcome == Outcome::Deny,
        degraded,
        &resolved_dimensions,
        decision.rule_id,
        decision.reason,
        format!("{:?}", decision.outcome),
        CANONICAL_ACTION,
        CANONICAL_RESOURCE,
    )))
}

/// ENG-3: assemble the readiness verdict + warnings from a Cedar decision under
/// default-resolved dimensions. Pure so the deny/warning contract is unit-
/// testable without a live `AppState`. When the deny happened while `user_tier`
/// was defaulted, the warning names the defaulted tier + deciding policy — the
/// P0-3/PE-2 footgun signal.
#[allow(clippy::too_many_arguments)]
fn build_readiness_verdict(
    would_deny: bool,
    degraded: bool,
    resolved_dimensions: &std::collections::BTreeMap<String, String>,
    rule_id: Option<String>,
    reason: Option<String>,
    outcome: String,
    action: &str,
    resource: &str,
) -> OnboardingReadinessResponse {
    let ready = !would_deny;
    let mut warnings: Vec<String> = Vec::new();
    if degraded {
        warnings.push(
            "no identity resolver configured (no schema dimensions) — readiness reflects the \
             policy decision under empty identity, but no dimension defaults were applied"
                .to_string(),
        );
    }
    if would_deny {
        if let Some(tier) = resolved_dimensions.get("user_tier") {
            let policy_id = rule_id.clone().unwrap_or_else(|| "<none>".to_string());
            warnings.push(format!(
                "user_tier defaulted to '{tier}' and policy '{policy_id}' forbids it — \
                 every unauthenticated turn ({action}) will be denied until the caller \
                 supplies a resolvable identity or the policy permits '{tier}'"
            ));
        } else {
            warnings.push(format!(
                "canonical action '{action}' is DENIED under the default-resolved identity — \
                 every unauthenticated turn will be denied"
            ));
        }
    }

    OnboardingReadinessResponse {
        ready,
        would_deny,
        degraded,
        resolved_dimensions: resolved_dimensions.clone(),
        decision: OnboardingReadinessDecision {
            outcome,
            rule_id,
            reason,
        },
        action: action.to_string(),
        resource: resource.to_string(),
        warnings,
    }
}

/// M4/G13: resolve the effective per-scope capabilities dimension for a bundle.
///
/// A tenant names the customer-identifying context key in two independent
/// places: `agent_schemas.scoping_dimension` (per-scope effective capabilities)
/// and `identity_models.primary_key` (`principal.customer_id`). To let a SINGLE
/// declaration drive both, when no explicit `scoping_dimension` is present we
/// fall back to the identity-model `primary_key`. Explicit `scoping_dimension`
/// always wins; the fallback only fires when it is `None`. Callers pass the
/// already-cedar-gated `primary_key` (see the R39 load), so this stays pure.
fn resolve_effective_scoping_dimension(
    scoping_dimension: Option<String>,
    identity_model_primary_key: Option<String>,
) -> Option<String> {
    scoping_dimension.or(identity_model_primary_key)
}

/// Tenant-scoped policy routes.
///
/// Mounted at top level of `lib.rs::api_routes()`; full
/// `/tenant/policies/*` paths are baked in and each route carries
/// `route_layer(require_action(Action::TenantPolicyManage))`. These
/// three endpoints are tenant-wide ops — they
/// don't carry a project scope. `get_active_policy`'s `:tenant_id` path
/// parameter is still validated by the existing handler logic against
/// `op.tenant_id`.
pub fn tenant_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post};

    use crate::middleware::scope_access::{require_action, Action};

    axum::Router::new()
        .route(
            "/tenant/policies/load",
            post(load_policy_inline).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantPolicyManage),
            )),
        )
        .route(
            "/tenant/policies/reload",
            post(reload_policies).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantPolicyManage),
            )),
        )
        .route(
            "/tenant/policies/active/:tenant_id",
            get(get_active_policy).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantPolicyManage),
            )),
        )
}

/// **SDK ABI carve-out**, permanent flat.
///
/// `GET / PUT / DELETE /api/v1/policies/:agent_id` is the central-fallback
/// path used by the TS SDK
/// (`sdk/typescript/src/evaluation/cedar-client.ts:526`). Moving or
/// nesting it would break every SDK consumer pinned to this URL.
/// Authorization stays at the handler level via the existing
/// `require_role` + `require_agent_scope_match` gates — `require_action`
/// is not appropriate here because the path carries an SDK-flat
/// `agent_id`, not a workspace/project scope.
///
/// Merged at the top level of `api_routes()`. There is no longer a
/// `/policies/proposals*` route at top level (the project router owns
/// proposals), so `/policies/:agent_id` cannot shadow that prefix.
pub fn flat_sdk_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route(
        "/policies/:agent_id",
        get(get_agent_policy)
            .put(update_agent_policy)
            .delete(delete_agent_policy),
    )
}

/// Flat operator dry-run + inline-load + reload router.
///
/// `POST /policies/simulate`, `POST /policies/load`, and
/// `POST /policies/reload` are the developer-facing dry-run +
/// inline-override + global-reload surfaces. A later reorg
/// moved them under `/workspaces/:ws/projects/:p`
/// and `/tenant` respectively, but the integration suite, the inline
/// unit tests in `lib.rs`, and the `#[utoipa::path]` doc-attributes on
/// the handlers all still pin the flat paths — and these three paths are
/// operator-only conveniences whose authorization model predates the
/// workspace/project ACL system. Re-mounting them flat preserves the
/// existing API surface while the project- and tenant-scoped variants
/// continue to serve the reorg's longer-term goals.
///
/// No `route_layer(require_action(...))` here on purpose: the
/// legacy contract gated these with handler-level
/// `require_role(Operator)` (simulate) and `require_role(Admin)`
/// (load + inline simulate + reload). Those gates have been restored
/// at the top of `simulate_policy`, `load_policy_inline`, and
/// `reload_policies` so legacy `X-Agentum-Operator` HMAC callers
/// (without an explicit `role_grants` row for `TenantPolicyManage`)
/// keep working — which is what the integration suite, the inline unit
/// tests, and the `#[utoipa::path]` attributes pin.
pub fn flat_operator_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;

    axum::Router::new()
        .route("/policies/simulate", post(simulate_policy))
        .route("/policies/load", post(load_policy_inline))
        .route("/policies/reload", post(reload_policies))
}

/// PDPC-B2 — service-principal `?bundle=true` pull router.
///
/// `GET /service/policies/:agent_id/bundle`. Mounted in `build_router()` behind
/// `service_auth_middleware` (NOT inside `api_routes()` / `api_key_middleware`),
/// mirroring `policy_distribution::service_pull_router`. Leaves the operator
/// `get_agent_policy` route (`flat_sdk_router`) untouched and operator-only.
pub fn service_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route(
            "/service/policies/:agent_id/bundle",
            get(get_service_agent_bundle),
        )
        // VG-17-S2 — device-keyed variant: resolve device_id → primary agent →
        // the identical enforcement bundle. Same `service_auth_middleware`.
        .route(
            "/service/devices/:device_id/bundle",
            get(get_service_device_bundle),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::project::ProjectScope;

    fn scope(tenant: &str, workspace: Uuid, project: Uuid) -> ProjectScope {
        ProjectScope {
            tenant_id: tenant.to_string(),
            workspace_id: workspace,
            project_id: project,
        }
    }

    // ── US-7d-3 / GAP-5: per-source mcp_scope_access grouping ─────────────

    #[test]
    fn mcp_scope_access_keeps_operator_and_custom_proposal_as_separate_entries() {
        // The exact live-repro: customer_id=acme.com has BOTH an operator grant
        // (server 209…, read_file) AND an operator-approved custom_proposal grant
        // (server 894…, search_pages). They MUST NOT collapse into one entry —
        // else the custom server rides under source="operator" and the PDP
        // intersects it away (GAP-5). Rows arrive ordered by source then sid.
        let rows = vec![
            (
                "customer_id".to_string(),
                "acme.com".to_string(),
                "894-custom".to_string(),
                vec!["search_pages".to_string()],
                "custom_proposal".to_string(),
            ),
            (
                "customer_id".to_string(),
                "acme.com".to_string(),
                "209-operator".to_string(),
                vec!["read_file".to_string()],
                "operator".to_string(),
            ),
        ];
        let out = group_mcp_scope_access(rows);
        assert_eq!(
            out.len(),
            2,
            "operator + custom_proposal must stay separate"
        );

        let by_source: std::collections::HashMap<String, &serde_json::Value> = out
            .iter()
            .map(|e| (e["source"].as_str().unwrap_or_default().to_string(), e))
            .collect();

        let op = by_source.get("operator").expect("operator entry present");
        assert_eq!(op["server_ids"], serde_json::json!(["209-operator"]));
        assert_eq!(
            op["tools_by_server"]["209-operator"],
            serde_json::json!(["read_file"])
        );

        let cp = by_source
            .get("custom_proposal")
            .expect("custom_proposal entry present");
        assert_eq!(cp["server_ids"], serde_json::json!(["894-custom"]));
        assert_eq!(
            cp["tools_by_server"]["894-custom"],
            serde_json::json!(["search_pages"])
        );
    }

    #[test]
    fn mcp_scope_access_groups_same_source_servers_together() {
        // Two operator servers on one scope value → ONE operator entry with both
        // sids (same-source grouping unchanged); a blank/empty sid row is skipped.
        let rows = vec![
            (
                "customer_id".to_string(),
                "globex.com".to_string(),
                "s1".to_string(),
                vec!["a".to_string()],
                "operator".to_string(),
            ),
            (
                "customer_id".to_string(),
                "globex.com".to_string(),
                "s2".to_string(),
                vec!["b".to_string()],
                "operator".to_string(),
            ),
            (
                "customer_id".to_string(),
                "globex.com".to_string(),
                String::new(),
                vec!["x".to_string()],
                "operator".to_string(),
            ),
        ];
        let out = group_mcp_scope_access(rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["source"], "operator");
        assert_eq!(out[0]["server_ids"], serde_json::json!(["s1", "s2"]));
    }

    // ── M4/G13: effective scoping dimension fallback ──────────────────────

    #[test]
    fn effective_scoping_falls_back_to_primary_key_when_scope_absent() {
        // scoping_dimension=None + primary_key="account_id" (cedar gate already
        // applied by the caller) → primary_key drives the per-scope lookup.
        assert_eq!(
            resolve_effective_scoping_dimension(None, Some("account_id".to_string())),
            Some("account_id".to_string())
        );
    }

    #[test]
    fn effective_scoping_explicit_dimension_always_wins() {
        // scoping_dimension="account_id" + primary_key="user_id" → explicit wins
        // (B2C divergence: customer=user but scope=account is preserved).
        assert_eq!(
            resolve_effective_scoping_dimension(
                Some("account_id".to_string()),
                Some("user_id".to_string())
            ),
            Some("account_id".to_string())
        );
    }

    #[test]
    fn effective_scoping_both_none_stays_none() {
        assert_eq!(resolve_effective_scoping_dimension(None, None), None);
    }

    // ── AGN-2b: derived-template / default / enum-vocab projection ─────────

    #[test]
    fn first_default_op_value_returns_the_default_when_present() {
        let t = agentum_identity_schema::DerivedTemplate::parse(
            r#"${end_user_id | regex_extract "^([a-z]+)_" | default "guest"}"#,
        )
        .unwrap();
        assert_eq!(first_default_op_value(&t), Some("guest".to_string()));
    }

    #[test]
    fn first_default_op_value_returns_none_without_a_default_op() {
        let t = agentum_identity_schema::DerivedTemplate::parse(
            r#"${end_user_email | regex_extract "@(.+)$" | lowercase}"#,
        )
        .unwrap();
        assert_eq!(first_default_op_value(&t), None);
    }

    #[test]
    fn first_default_op_value_returns_the_first_across_placeholders() {
        let t = agentum_identity_schema::DerivedTemplate::parse(
            r#"${a | default "first"}-${b | default "second"}"#,
        )
        .unwrap();
        assert_eq!(first_default_op_value(&t), Some("first".to_string()));
    }

    // Mirror of the `get_live` bundle-build projection loop over a hand-built
    // `Vec<Dimension>`, since there is no bundle-build harness that can inject a
    // stored `AgentSchema` (the real path needs a live `tenant_schema_store`).
    // Asserts: Derived dims populate `derived_templates` + `dimension_defaults`;
    // enum vocab is the deduped union of Cedar + Derived; Enrichment dims are
    // excluded from `derived_templates`.
    #[test]
    fn projection_over_dimensions_matches_the_bundle_build_semantics() {
        use agentum_identity_schema::{CedarBinding, Dimension, PiiMode, Source, WhenMissing};

        fn dim(name: &str, source: Source, cedar: Option<CedarBinding>) -> Dimension {
            Dimension {
                name: name.to_string(),
                source,
                scoping: false,
                identity_key: false,
                display: false,
                required: false,
                cedar,
                clickhouse: None,
                pii: PiiMode::None,
                when_missing: WhenMissing::Reject,
            }
        }

        let dimensions = vec![
            // Derived with a default op + declared enum, plus an overlapping Cedar enum.
            dim(
                "user_tier",
                Source::Derived {
                    template: r#"${user_tier | default "free"}"#.to_string(),
                    enum_values: Some(vec!["free".to_string(), "pro".to_string()]),
                },
                Some(CedarBinding {
                    attribute: "user_tier".to_string(),
                    cedar_type: Default::default(),
                    // "free" overlaps the Derived vocab → must be de-duped.
                    enum_values: Some(vec!["free".to_string(), "enterprise".to_string()]),
                }),
            ),
            // Derived without a default op (no dimension_defaults entry).
            dim(
                "customer_id",
                Source::Derived {
                    template: r#"${end_user_email | regex_extract "@(.+)$"}"#.to_string(),
                    enum_values: None,
                },
                None,
            ),
            // Enrichment: must NOT appear in derived_templates.
            dim(
                "user_class",
                Source::Enrichment {
                    enrichment_ref: "classify_user".to_string(),
                },
                Some(CedarBinding {
                    attribute: "user_class".to_string(),
                    cedar_type: Default::default(),
                    enum_values: Some(vec!["paying".to_string(), "trial".to_string()]),
                }),
            ),
            // VG-02: RequestHeader dim — must project (lowercased header → dim).
            dim(
                "customer_id_hdr",
                Source::RequestHeader {
                    header: "X-Agentum-Customer-Id".to_string(),
                    when_missing: WhenMissing::Null,
                },
                None,
            ),
            // VG-02: Context dim — must NOT appear in header_dimension_sources.
            dim(
                "region",
                Source::Context {
                    path: "meta.region".to_string(),
                },
                None,
            ),
        ];

        let mut derived_templates: std::collections::HashMap<String, String> = Default::default();
        let mut dimension_defaults: std::collections::HashMap<String, String> = Default::default();
        let mut dimension_enum_vocab: std::collections::HashMap<String, Vec<String>> =
            Default::default();
        let mut header_dimension_sources: std::collections::HashMap<String, String> =
            Default::default();

        for d in &dimensions {
            let mut vocab: Vec<String> = Vec::new();
            if let Some(cedar) = d.cedar.as_ref() {
                if let Some(ev) = cedar.enum_values.as_ref() {
                    vocab.extend(ev.iter().cloned());
                }
            }
            if let Source::Derived {
                template,
                enum_values,
            } = &d.source
            {
                derived_templates.insert(d.name.clone(), template.clone());
                if let Some(ev) = enum_values.as_ref() {
                    vocab.extend(ev.iter().cloned());
                }
                if let Ok(t) = agentum_identity_schema::DerivedTemplate::parse(template) {
                    if let Some(def) = first_default_op_value(&t) {
                        dimension_defaults.insert(d.name.clone(), def);
                    }
                }
            }
            if !vocab.is_empty() {
                let mut seen = std::collections::HashSet::new();
                vocab.retain(|v| seen.insert(v.clone()));
                dimension_enum_vocab.insert(d.name.clone(), vocab);
            }
            if let Source::RequestHeader { header, .. } = &d.source {
                header_dimension_sources.insert(header.to_lowercase(), d.name.clone());
            }
        }

        // VG-02: only the RequestHeader dim projects, keyed by lowercased header.
        assert_eq!(header_dimension_sources.len(), 1);
        assert_eq!(
            header_dimension_sources.get("x-agentum-customer-id"),
            Some(&"customer_id_hdr".to_string())
        );
        // Context / Enrichment / Derived dims never populate the header map.
        assert!(!header_dimension_sources
            .values()
            .any(|v| v == "region" || v == "user_class" || v == "customer_id"));

        // Derived dims ship their raw template; Enrichment does not.
        assert_eq!(derived_templates.len(), 2);
        assert!(derived_templates.contains_key("user_tier"));
        assert!(derived_templates.contains_key("customer_id"));
        assert!(!derived_templates.contains_key("user_class"));

        // Only the derived dim with a `default` op yields a default value.
        assert_eq!(
            dimension_defaults.get("user_tier"),
            Some(&"free".to_string())
        );
        assert!(!dimension_defaults.contains_key("customer_id"));

        // Union of Cedar + Derived enum vocab, de-duped, first-seen order
        // (Cedar values come first).
        assert_eq!(
            dimension_enum_vocab.get("user_tier"),
            Some(&vec![
                "free".to_string(),
                "enterprise".to_string(),
                "pro".to_string(),
            ])
        );
        // Enrichment dim still contributes its Cedar vocab (it has no template).
        assert_eq!(
            dimension_enum_vocab.get("user_class"),
            Some(&vec!["paying".to_string(), "trial".to_string()])
        );
        // Derived dim with no enum anywhere → absent from the vocab map.
        assert!(!dimension_enum_vocab.contains_key("customer_id"));
    }

    // ── ENG-3: onboarding-readiness preflight ─────────────────────────────
    //
    // These tests exercise the LOAD-BEARING parity chain the handler runs:
    //   schema → project_schema_resolver_inputs → resolve_dimensions(EMPTY)
    // — the SAME projection + resolver the R22/PDP plane calls in
    // `crates/agentum-pdp/src/proxy.rs::resolve_and_mask`. The Cedar eval + auth
    // guards need a live `AppState`, so those are covered by the r4 live
    // cross-check; here we prove the dimension defaulting + verdict/warning
    // contract that decides `would_deny`.

    fn schema_with(dimensions: Vec<agentum_identity_schema::Dimension>) -> AgentSchema {
        AgentSchema {
            version: 1,
            scoping_dimension: None,
            dimensions,
            enrichments: Default::default(),
            entity_types: Vec::new(),
            acl_sources: Vec::new(),
        }
    }

    fn tier_schema(default_tier: &str) -> AgentSchema {
        use agentum_identity_schema::{Dimension, PiiMode, Source, WhenMissing};
        schema_with(vec![Dimension {
            name: "user_tier".to_string(),
            source: Source::Derived {
                template: format!(r#"${{user_tier | default "{default_tier}"}}"#),
                enum_values: Some(vec![
                    "free".to_string(),
                    "pro".to_string(),
                    "enterprise".to_string(),
                ]),
            },
            scoping: false,
            identity_key: false,
            display: false,
            required: false,
            cedar: None,
            clickhouse: None,
            pii: PiiMode::None,
            when_missing: WhenMissing::Null,
        }])
    }

    /// Resolve EMPTY identity through the exact handler chain and return the
    /// defaulted dims. Proves parity: this is byte-for-byte what
    /// `get_onboarding_readiness` feeds Cedar.
    fn resolve_empty(schema: &AgentSchema) -> std::collections::BTreeMap<String, String> {
        let proj = project_schema_resolver_inputs(schema);
        let inputs = agentum_identity_schema::ResolverInputs {
            derived_templates: &proj.derived_templates,
            dimension_defaults: &proj.dimension_defaults,
            enum_vocab: &proj.dimension_enum_vocab,
        };
        let mut dims = std::collections::BTreeMap::new();
        agentum_identity_schema::resolve_dimensions(&inputs, &mut dims);
        dims
    }

    #[test]
    fn readiness_empty_identity_defaults_user_tier_to_free() {
        // Parity check: an empty-identity resolve fills `user_tier=free` exactly
        // as the PDP does at runtime (proven at resolve.rs test `default_substitution`).
        let dims = resolve_empty(&tier_schema("free"));
        assert_eq!(dims.get("user_tier").map(String::as_str), Some("free"));
    }

    #[test]
    fn readiness_footgun_deny_names_defaulted_tier_and_policy() {
        // Case (a): schema defaults user_tier=free + policy forbids free → the
        // canonical turn is denied → NOT ready, footgun warning names the tier
        // + policy.
        let dims = resolve_empty(&tier_schema("free"));
        let verdict = build_readiness_verdict(
            true,  // would_deny (policy forbids free)
            false, // schema present
            &dims,
            Some("policy_tier_gate".to_string()),
            Some("tier 'free' not permitted".to_string()),
            "Deny".to_string(),
            "llm.chat.completion",
            "*",
        );
        assert!(!verdict.ready);
        assert!(verdict.would_deny);
        assert!(!verdict.degraded);
        assert_eq!(
            verdict
                .resolved_dimensions
                .get("user_tier")
                .map(String::as_str),
            Some("free")
        );
        // The footgun warning must name BOTH the defaulted tier and the policy.
        let footgun = verdict
            .warnings
            .iter()
            .find(|w| w.contains("user_tier defaulted"))
            .expect("footgun warning present");
        assert!(footgun.contains("'free'"));
        assert!(footgun.contains("policy_tier_gate"));
    }

    #[test]
    fn readiness_policy_permits_free_is_ready() {
        // Case (b): inverse — same defaulted dims, but the policy permits the
        // turn (Allow) → ready=true, no footgun warning.
        let dims = resolve_empty(&tier_schema("free"));
        let verdict = build_readiness_verdict(
            false, // would_deny=false (policy permits)
            false,
            &dims,
            Some("permit_all".to_string()),
            None,
            "Allow".to_string(),
            "llm.chat.completion",
            "*",
        );
        assert!(verdict.ready);
        assert!(!verdict.would_deny);
        assert!(verdict.warnings.is_empty());
    }

    #[test]
    fn readiness_no_schema_is_degraded_not_error() {
        // Case (c): no identity resolver → empty resolved dims, degraded verdict
        // (never a 500). An empty schema projects nothing; resolving empty input
        // yields no dims.
        let empty_schema = schema_with(Vec::new());
        let dims = resolve_empty(&empty_schema);
        assert!(dims.is_empty());

        // A degraded-but-allowed verdict is ready, but carries the degraded
        // warning so the operator knows no defaults were applied.
        let verdict = build_readiness_verdict(
            false,
            true, // degraded
            &dims,
            None,
            None,
            "Allow".to_string(),
            "llm.chat.completion",
            "*",
        );
        assert!(verdict.degraded);
        assert!(verdict.ready);
        assert!(verdict
            .warnings
            .iter()
            .any(|w| w.contains("no identity resolver configured")));
    }

    // WD4 Part 1: an Operator-role caller writing raw Cedar for an agent
    // that resolves to the URL's tenant + workspace + project passes the
    // ownership gate (the handler then proceeds to `propose_and_maybe_apply`,
    // which queues the change → 202/queued per Policies-202). The gate authorizes Operator
    // role via the route-layer `ProjectPoliciesWrite` action, NOT a
    // handler-side `require_role(Admin)`, so role is not re-checked here.
    #[test]
    fn scope_matches_path_in_project_agent_passes() {
        let ws = Uuid::new_v4();
        let proj = Uuid::new_v4();
        let s = scope("tenant-a", ws, proj);
        assert!(scope_matches_path(Some(&s), "tenant-a", ws, proj));
    }

    // WD4 Part 1: an agent that resolves to a DIFFERENT project (within the
    // same tenant + workspace) must NOT match — the handler returns 404
    // rather than trusting the URL's `project_id`.
    #[test]
    fn scope_matches_path_wrong_project_fails() {
        let ws = Uuid::new_v4();
        let agent_project = Uuid::new_v4();
        let url_project = Uuid::new_v4();
        let s = scope("tenant-a", ws, agent_project);
        assert!(!scope_matches_path(Some(&s), "tenant-a", ws, url_project));
    }

    // WD4 Part 1: an agent that resolves to a different WORKSPACE (same
    // tenant + project_id collision) must NOT match. This closes the gap
    // left by `apply_declarative_policy`, which ignores `workspace_id`.
    #[test]
    fn scope_matches_path_wrong_workspace_fails() {
        let agent_ws = Uuid::new_v4();
        let url_ws = Uuid::new_v4();
        let proj = Uuid::new_v4();
        let s = scope("tenant-a", agent_ws, proj);
        assert!(!scope_matches_path(Some(&s), "tenant-a", url_ws, proj));
    }

    // WD4 Part 1: a cross-tenant agent (resolves under a tenant other than
    // the operator's) is denied — the ownership gate returns false → 404,
    // never leaking another tenant's agent into this operator's edit path.
    #[test]
    fn scope_matches_path_cross_tenant_fails() {
        let ws = Uuid::new_v4();
        let proj = Uuid::new_v4();
        let s = scope("tenant-b", ws, proj);
        assert!(!scope_matches_path(Some(&s), "tenant-a", ws, proj));
    }

    // WD4 Part 1: an unattached agent (resolver returns None) is treated as
    // not-in-project → 404.
    #[test]
    fn scope_matches_path_unattached_agent_fails() {
        let ws = Uuid::new_v4();
        let proj = Uuid::new_v4();
        assert!(!scope_matches_path(None, "tenant-a", ws, proj));
    }

    // ── POLR-7: capability-id extraction from Cedar text ─────────────────

    #[test]
    fn extract_caps_single_contains() {
        let cedar = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("cap.send_email") };"#;
        assert_eq!(extract_capability_ids(cedar), vec!["cap.send_email"]);
    }

    #[test]
    fn extract_caps_contains_any_multi() {
        let cedar = r#"permit(principal, action, resource)
            when { principal.capabilities.containsAny(["cap.a", "cap.b", "cap.c"]) };"#;
        assert_eq!(
            extract_capability_ids(cedar),
            vec!["cap.a", "cap.b", "cap.c"]
        );
    }

    #[test]
    fn extract_caps_multiple_gates_in_order() {
        let cedar = r#"
            permit(principal, action, resource)
              when { principal.capabilities.contains("cap.one") };
            forbid(principal, action, resource)
              when { principal.capabilities.containsAny(["cap.two", "cap.three"]) };
        "#;
        assert_eq!(
            extract_capability_ids(cedar),
            vec!["cap.one", "cap.two", "cap.three"]
        );
    }

    #[test]
    fn extract_caps_whitespace_before_paren() {
        let cedar = r#"when { principal.capabilities.contains ("cap.spaced") }"#;
        assert_eq!(extract_capability_ids(cedar), vec!["cap.spaced"]);
    }

    #[test]
    fn extract_caps_none_when_no_gate() {
        // Host / tool string literals must NOT be picked up — only literals
        // inside a `principal.capabilities.{contains,containsAny}(...)` call.
        let cedar = r#"permit(principal, action == Action::"http", resource)
            when { resource.host == "api.example.com" && context.tool == "cap.lookalike" };"#;
        assert!(extract_capability_ids(cedar).is_empty());
    }

    #[test]
    fn extract_caps_ignores_record_form_attribute() {
        // The pre-Spec-3 record form `principal.capabilities.cap_x` is not a
        // method call — there is no `(`, so nothing is extracted.
        let cedar = r#"when { principal.capabilities.cap_send_email == true }"#;
        assert!(extract_capability_ids(cedar).is_empty());
    }

    #[test]
    fn extract_caps_empty_input() {
        assert!(extract_capability_ids("").is_empty());
    }

    // FIX-5 (P5-3): pin the invariant that an operator-console Cedar edit
    // cannot land live without an ApplyStep — i.e. it must route through the
    // revision gate (`propose_and_maybe_apply`) rather than a direct
    // `write_cedar_policy`. The mechanism is that `CedarPolicy` is never
    // fast-path-eligible, so `propose_and_maybe_apply` ALWAYS queues for a
    // distinct approver whose approval runs the ApplyStep (the only path that
    // then calls `write_cedar_policy`). If a future change flips
    // `CedarPolicy` to fast-path-eligible, this test fails loudly — that flip
    // would let a self-approving operator write live Cedar in one request,
    // silently bypassing the gate `write_cedar_policy`'s doc-comment protects.
    #[test]
    fn operator_cedar_edit_routes_through_revision_gate() {
        assert!(
            !agentum_revisions::orchestrator::fast_path_eligible(ProposedDiffClass::CedarPolicy),
            "CedarPolicy must never be fast-path-eligible: an operator console \
             Cedar edit must queue for a distinct approver and land live only \
             via the ApplyStep, never a direct write_cedar_policy",
        );
    }

    // FIX-5 (P5-3): the direct-edit handlers in this file that carry
    // operator-supplied Cedar all tag the proposal `CedarPolicy` and route
    // through `propose_and_maybe_apply` (asserted structurally by the shared
    // `diff_class: ProposedDiffClass::CedarPolicy` at the proposal-build sites
    // above). This test pins the enum value used at those sites so a rename or
    // a mis-tag that would route an operator edit down a fast-path-eligible
    // class is caught at compile/test time.
    #[test]
    fn operator_cedar_edit_uses_cedar_policy_diff_class() {
        let dc = ProposedDiffClass::CedarPolicy;
        assert_eq!(
            serde_json::to_string(&dc).expect("serialize"),
            "\"cedar_policy\"",
        );
    }
}

/// R01 §3.4 — an UNCHANGED v1 endpoint-default row is served (bundle text AND
/// hash) as the current rendering with the floor `forbid`; anything else is
/// served verbatim. The stored row is never touched (pure functions here; the
/// DB-backed handler path is pinned in `lib.rs`
/// `get_agent_policy_bundle_upgrades_unchanged_v1_endpoint_default`).
#[cfg(test)]
mod r01_endpoint_default_upgrade_tests {
    use super::{bundle_policy_text, compute_policy_hash, served_endpoint_policy_text};

    const AGENT: &str = "6f1c2d3e-4b5a-4c6d-8e7f-90a1b2c3d4e5";
    const OTHER: &str = "11111111-2222-4333-8444-555555555555";
    const V1_TEMPLATE: &str =
        include_str!("../../../agentum-policy-bundle/src/templates/endpoint_default_v1.cedar");

    fn v1(agent: &str) -> String {
        V1_TEMPLATE.replace("<AGENT_ID>", agent)
    }

    fn current(agent: &str) -> String {
        agentum_policy_bundle::render_endpoint_default_policy(agent).expect("render")
    }

    fn row(text: &str) -> agentum_authz::storage::TenantPolicy {
        agentum_authz::storage::TenantPolicy {
            agent_id: AGENT.to_string(),
            cedar_source: text.to_string(),
            policy_hash: [0u8; 32],
            author_mode: "default_permit".to_string(),
            source_version: None,
        }
    }

    #[test]
    fn unchanged_v1_baseline_is_served_as_current_rendering() {
        let stored = v1(AGENT);
        assert_ne!(stored, current(AGENT), "v1 and current renderings differ");
        let served = served_endpoint_policy_text(&stored, AGENT);
        assert_eq!(served, current(AGENT));
        assert!(served.contains("forbid"), "floor forbid is served");
        // Text and hash consistent: the hash is over the SERVED text.
        assert_eq!(
            compute_policy_hash(&served),
            compute_policy_hash(&current(AGENT))
        );
        assert_ne!(compute_policy_hash(&served), compute_policy_hash(&stored));
        // CRLF / trailing-whitespace variants of v1 upgrade too.
        let crlf = format!("{}\r\n\r\n", stored.replace('\n', "\r\n"));
        assert_eq!(served_endpoint_policy_text(&crlf, AGENT), current(AGENT));
        // Via the bundle accessor (row → served text).
        let r = row(&stored);
        assert_eq!(
            bundle_policy_text(Some(&r), AGENT).as_deref(),
            Some(current(AGENT).as_str())
        );
        assert_eq!(r.cedar_source, stored, "the stored row is not rewritten");
    }

    #[test]
    fn anything_else_is_served_verbatim() {
        // Operator-edited v1.
        let edited = format!("{}\npermit(principal, action == Agentum::Action::\"tool:bash:kubectl:get\", resource);\n", v1(AGENT));
        assert_eq!(served_endpoint_policy_text(&edited, AGENT), edited);
        // Another agent's v1 default.
        assert_eq!(served_endpoint_policy_text(&v1(OTHER), AGENT), v1(OTHER));
        // Already current: idempotent.
        assert_eq!(
            served_endpoint_policy_text(&current(AGENT), AGENT),
            current(AGENT)
        );
        // Custom policy, empty text, non-UUID agent id.
        let custom = "permit(principal, action, resource);";
        assert_eq!(served_endpoint_policy_text(custom, AGENT), custom);
        assert_eq!(served_endpoint_policy_text("", AGENT), "");
        assert_eq!(
            served_endpoint_policy_text(&v1(AGENT), "not-a-uuid"),
            v1(AGENT)
        );
        // No row → no policy.
        assert!(bundle_policy_text(None, AGENT).is_none());
    }
}
