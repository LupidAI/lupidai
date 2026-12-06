//! Axum HTTP server for the local PDP.
//!
//! Routes:
//! - `POST /v1/authorize`         — single authorization check
//! - `POST /v1/authorize/batch`   — batch authorization checks
//! - `GET  /v1/health`            — liveness / readiness probe
//! - `POST /v1/sync`              — trigger an immediate policy sync

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

/// Maximum request body accepted by the PDP (512 KB).
///
/// Enough for 100-item batches with long IDs/resources, but prevents the
/// sidecar from being used as a local amplification target.
const MAX_BODY_BYTES: usize = 512 * 1024;

use crate::engine::LocalEngine;
use crate::sync::{FetchOutcome, PolicySyncer};

/// ADR-0014 canonical `decision_source` value for the PDP sidecar.
///
/// Per ADR-0014 (`docs/decisions/ADR-0014-decision-source-vocabulary.md`)
/// the audit `decision_source` field carries exactly one of the seven
/// ADR-0010 plane IDs. The PDP sidecar always emits `"inproc"` — even
/// when proxying to central, that proxy is part of the in-process routing
/// topology per the ADR's § Decision 3 framing. Cache-hit and HITL-grant
/// semantics belong in separate columns (W03b), not smeared into this
/// field. Older PDP code (and the legacy `DecisionSource` enum in
/// `agentum-authz/src/policy.rs`) used `"local_pdp"`; that string is
/// retired here in favour of the ADR-0014 vocabulary.
pub const DECISION_SOURCE_PDP: &str = "inproc";

/// ADR-0010 / ADR-0014 canonical `decision_source` value for the R22 LLM
/// reverse-proxy plane.
///
/// Per ADR-0010 the R22 LLM-proxy plane is a network-level interception point
/// distinct from the in-process SDK / decision plane: the proxy makes the
/// upstream TLS connection itself and filters proxied LLM request/response
/// bodies. Its audit rows therefore carry `"proxy"` — NOT `"inproc"` (which is
/// reserved for the in-process `/v1/authorize` decision plane). Keeping the
/// two distinct lets central distinguish code-level (`inproc`) from
/// network-level (`proxy`) telemetry. See `crate::proxy` and
/// `crate::mitm_ctx`.
pub const DECISION_SOURCE_PROXY: &str = "proxy";

/// Header a self-auditing caller (the TS SDK in PDP-mode) sets to suppress the
/// decision-plane audit emit (eP0a).
///
/// The SDK calls `/v1/authorize` and then ships its OWN decision audit to
/// `/audit/ingest`. To avoid double-counting decisions, a self-auditing caller
/// sets `X-Agentum-Self-Audit: 1`; the authorize handlers skip the PDP
/// decision emit when the header is present. Non-SDK callers (no header) get
/// audited by the PDP.
pub const SELF_AUDIT_HEADER: &str = "x-agentum-self-audit";

// ─── Shared state ─────────────────────────────────────────────────────────────

/// State shared across all Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<LocalEngine>,
    pub syncer: Arc<PolicySyncer>,
    pub agent_id: String,
    pub started_at: Instant,
    /// Bearer token required on `/v1/authorize{,/batch}` and `/v1/sync`.
    ///
    /// `None` means dev mode (`--allow-unauthenticated`) on the TCP path,
    /// or the UDS path where peer-creds is the primary gate. On UDS the
    /// service token, if set, is validated as a defense-in-depth second
    /// factor: a *malformed* / *wrong* token still 401s, but an absent one
    /// is fine. Validated at startup in `Config::validate()`.
    pub service_token: Option<Arc<str>>,
    /// Uids permitted by `peer_cred_middleware`. Empty on the TCP
    /// path; populated on the UDS path from `ListenConfig::Unix`.
    pub allowed_uids: Arc<[u32]>,
    /// eP0a — decision-plane audit shipper. Shared (cloned handle) with the
    /// R22 `ProxyState` so a single background drain task ships both planes'
    /// events to central `/audit/ingest/batch`. `None` when no audit shipper
    /// is configured (`AGENTUM_AUDIT_API_KEY` unset) — the decision plane then
    /// stays Prometheus-only, matching the previous behaviour. Best-effort +
    /// fire-and-forget: a ship failure never fails the authorize.
    pub audit_shipper: Option<crate::audit_shipper::AuditShipper>,
    /// VG-01: max bundle staleness (seconds) before the decision plane fails
    /// CLOSED. `None` / `Some(0)` = gate disabled (default-OFF, back-compat).
    /// Sourced from `Config::max_staleness_secs`
    /// (`AGENTUM_PDP_MAX_STALENESS_SECS`). When enabled, `/v1/authorize{,/batch}`
    /// deny with `deny_stale_bundle` if the loaded bundle is older than this (or
    /// no bundle ever loaded). See [`crate::staleness`].
    pub max_staleness_secs: Option<u64>,
    /// VG-01b: shared last-successful-CONTACT clock (unix seconds; `0` = never
    /// contacted this session). Written by the syncer's `run()` loop on every
    /// `Ok(_)` fetch; read here at the request boundary so the staleness gate
    /// keys on last CONTACT (central reachability) rather than the loaded
    /// bundle's frozen `synced_at`. See [`crate::staleness::stale_bundle_denial`].
    pub sync_clock: crate::sync::SyncClock,
    /// ENG-6 B1a: cold-boot grace deadline (unix seconds; `0` = no grace).
    /// Computed ONCE at startup as `now + 2 * sync_interval`. While central has
    /// NOT been contacted this session and `now < boot_grace_until_secs`, the
    /// staleness gate serves off the disk-cached bundle instead of denying ALL
    /// traffic from t=0 (a transient central blip at boot must not lock out the
    /// engine). Once the grace elapses the gate fails CLOSED. See
    /// [`crate::staleness::stale_bundle_denial`].
    pub boot_grace_until_secs: i64,
}

// ─── /v1/authorize ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct AuthorizeRequest {
    pub principal: Option<String>,
    pub action: String,
    pub resource: String,
    /// Optional Cedar context (JSON record). When present, `context.*`
    /// references in policies evaluate against these fields.
    #[serde(default)]
    pub context: Option<serde_json::Value>,
    /// Tenant identity-schema dimensions. Keys are Cedar-attribute
    /// names declared in the manifest (e.g. `"account"`, not `"account_id"`).
    /// Merged into the `context` JSON object before evaluation; legacy
    /// `context` keys win on collision (operator's bug; reserved-name
    /// collisions are rejected at install time). `#[serde(default)]` keeps older SDK
    /// payloads (without the field) deserialising.
    #[serde(default)]
    pub dimensions: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct AuthorizeResponse {
    pub decision: String,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    pub policy_hash: String,
    pub evaluated_locally: bool,
    pub latency_us: u64,
    /// Raw `@advice("…")` annotation values from every contributing policy.
    /// Empty when no annotated policy matched. Consumed by the SDK switch
    /// to drive `session.requestApproval(...)` after the SDK re-parses the
    /// strings. Matches the central `AuthzDecision::advice` wire shape
    /// (`Vec<String>`) so SDK consumers
    /// never branch on PDP-vs-central. See
    /// `crates/agentum-authz/src/policy.rs::collect_advice`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<String>,
    /// Categorical deny code (`agentum_authz_core::DenyCode::as_str`).
    /// `None` on `allow`; populated at PDP deny sites (today: the
    /// `deny_agent_inactive` early-deny). Omitted from the wire when
    /// absent so older SDKs see no shape change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_code: Option<String>,
    /// ADR-0014 canonical plane ID. The PDP sidecar always emits
    /// [`DECISION_SOURCE_PDP`] (`"inproc"`); see the constant's doc-comment
    /// for the routing-topology rationale. `Option<String>` for
    /// backward-compat — older clients deserialising an old payload that
    /// omits the field see `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_source: Option<String>,
    /// Free-form audit-event note. W02 sets `"hitl_grant_consumed"` when
    /// the decision was short-circuited by a HITL post-approval grant.
    /// Omitted from the wire when absent so older SDKs see no shape change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// HITL-1: `true` iff the decision is a `deny` whose `advice` carries a
    /// `require_hitl` directive — an explicit, non-droppable HITL signal.
    /// Omitted from the wire when `false` so old clients (which ignore the
    /// field) see no shape change. See [`AuthzResult::hitl_pending`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hitl_pending: bool,
    /// R45a: effective-ON add-on IDs (R38) for this agent's project. Echoes
    /// the loaded bundle's `enabled_addons` so the SDK can gate HITL / PII
    /// enforcement on add-on state.
    ///
    /// INTEG-B1: ALWAYS serialized, even when empty (`[]`). Combined with
    /// [`AuthorizeResponse::bundle_loaded`], the SDK can distinguish "all
    /// add-ons disabled" (`bundle_loaded: true, enabled_addons: []`) from
    /// "no bundle synced yet" (`bundle_loaded: false`). The old
    /// `skip_serializing_if = "Vec::is_empty"` made empty and absent
    /// indistinguishable on the wire — that ambiguity is the bug this fix
    /// closes. See `EnforcementBundle::enabled_addons`.
    #[serde(default)]
    pub enabled_addons: Vec<String>,
    /// INTEG-B1: `true` once the engine has a loaded policy/bundle (post-sync),
    /// `false` pre-sync. Sourced from `LocalEngine::status()` being `Some`.
    /// Lets the SDK tell "feature disabled" (`bundle_loaded: true` +
    /// `enabled_addons` omitting the id) apart from "no data yet"
    /// (`bundle_loaded: false`) so a disabled feature is trustworthy rather
    /// than fail-OPEN. RESPONSE-only field; not part of the bundle / content
    /// hash.
    pub bundle_loaded: bool,
}

async fn authorize(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<AuthorizeRequest>,
) -> (StatusCode, Json<AuthorizeResponse>) {
    let t0 = Instant::now();

    // eP0a — a self-auditing caller (TS SDK in PDP-mode) sets this header and
    // ships its OWN decision audit to `/audit/ingest`. Suppress the PDP emit
    // to avoid double-counting.
    let self_audit = self_audit_header_present(&headers);

    let principal = body.principal.unwrap_or_else(|| state.agent_id.clone());
    let action = body.action.clone();
    let resource = body.resource.clone();
    let dimensions = body.dimensions.clone();

    // Merge `body.dimensions` on top of `body.context`. Legacy keys
    // in `context` win on collision so the policy author's explicit value is
    // preserved (reserved-name collisions are rejected at install time).
    // The merge happens here, not inside `authorize_with_context`, because
    // the engine's decision cache hashes the canonical context JSON: writing
    // `dimensions` directly into the JSON lets that cache key absorb them
    // without changing the engine API.
    let merged = merge_dimensions_into_context(body.context, &body.dimensions);
    report_reserved_dimensions(&body.dimensions);
    // VG-01: fail CLOSED at the request boundary when the loaded bundle is
    // older than the operator-configured `max_staleness_secs` (or no bundle was
    // ever loaded). Reading the wall clock here — NOT inside the sync,
    // clock-free `authorize_with_context` — keeps the decision cache pure (L01).
    // Default-OFF: `stale_bundle_denial` returns `None` when the gate is unset,
    // so the engine evaluates exactly as before.
    let last_contact = state.sync_clock.load(std::sync::atomic::Ordering::Relaxed);
    //
    // R23 §7: the caller's context is a claim. It is rebuilt as the complete
    // context v3: arguments (projected; hashed raw for HITL grants), session
    // and user ids, MCP server claims, `user` and identity dimensions are
    // kept, every other key is rebuilt — the MCP identity comes from the
    // bundle's registered servers, never from the caller. A tool call is
    // described as central `/sdk/evaluate` describes it (descriptor facts;
    // program requests forbid-only).
    let (result, ctx) = match crate::staleness::stale_bundle_denial(
        last_contact,
        state.max_staleness_secs,
        state.boot_grace_until_secs,
    ) {
        Some(info) => (
            stale_deny_result(&state.engine, &info),
            state
                .engine
                .untrusted_context(SDK_PLANE, &body.action, merged),
        ),
        None => authorize_untrusted(
            &state.engine,
            &principal,
            &body.action,
            &body.resource,
            merged,
        ),
    };

    // R45a: echo the loaded bundle's effective-ON add-on IDs (R38) so the
    // SDK can gate HITL / PII enforcement on add-on state. Empty when no
    // policy is loaded.
    let enabled_addons = state.engine.loaded_enabled_addons();
    // INTEG-B1: surface whether the engine has a loaded policy/bundle so the
    // SDK can tell "all add-ons disabled" (loaded, empty list) apart from
    // "no bundle synced yet" (not loaded). `status()` is `Some` iff a policy
    // is loaded.
    let bundle_loaded = state.engine.status().is_some();

    let latency_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);

    // Emit the canonical authorize counter + latency histogram.
    // Per ADR-0014 (`docs/decisions/ADR-0014-decision-source-vocabulary.md`),
    // the PDP is the only emitter on the `inproc` plane and always
    // returns `DECISION_SOURCE_PDP` (`"inproc"`): every code path through
    // this handler sets `evaluated_locally = true`, including the
    // agent_status and declared_tools early-denies. Cache-hit and
    // HITL-grant semantics live in their own columns (W03b), not smeared
    // into `decision_source`.
    metric_emit_authorize(&result.decision, latency_us);

    // eP0a — ship ONE decision audit event to central (best-effort,
    // fire-and-forget). Suppressed when the caller self-audits (the SDK ships
    // its own decision row) to avoid double-counting. A `None` shipper (no
    // `AGENTUM_AUDIT_API_KEY`) is a no-op.
    if !self_audit {
        if let Some(shipper) = &state.audit_shipper {
            shipper.send(build_decision_audit_event(
                &state.agent_id,
                &principal,
                &action,
                &resource,
                &dimensions,
                &ctx,
                &result,
                state.engine.bundle_content_hash(),
            ));
        }
    }

    // Always HTTP 200 — the `decision` field carries the authorization outcome.
    let status = StatusCode::OK;

    tracing::debug!(
        principal = %principal,
        action = %body.action,
        resource = %body.resource,
        decision = %result.decision,
        latency_us,
        "authorize"
    );

    (
        status,
        Json(AuthorizeResponse {
            decision: result.decision,
            rule_id: result.rule_id,
            reason: result.reason,
            policy_hash: result.policy_hash,
            evaluated_locally: result.evaluated_locally,
            latency_us,
            advice: result.advice,
            deny_code: result.deny_code,
            // ADR-0014: PDP sidecar is the `inproc` plane.
            decision_source: Some(DECISION_SOURCE_PDP.to_string()),
            note: result.note,
            hitl_pending: result.hitl_pending,
            enabled_addons,
            bundle_loaded,
        }),
    )
}

// ─── /v1/authorize/batch ──────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct BatchRequest {
    pub requests: Vec<BatchItem>,
}

#[derive(Debug, Deserialize)]
pub struct BatchItem {
    pub id: String,
    pub principal: Option<String>,
    pub action: String,
    pub resource: String,
    #[serde(default)]
    pub context: Option<serde_json::Value>,
    /// See [`AuthorizeRequest::dimensions`]. Per-item dimensions
    /// allow batches to interleave requests bound to different tenant
    /// dimension values.
    #[serde(default)]
    pub dimensions: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct BatchResponse {
    pub results: Vec<BatchResult>,
}

#[derive(Debug, Serialize)]
pub struct BatchResult {
    pub id: String,
    pub decision: String,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    pub policy_hash: String,
    pub evaluated_locally: bool,
    pub latency_us: u64,
    /// Raw `@advice("…")` annotation values. See
    /// [`AuthorizeResponse::advice`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<String>,
    /// Categorical deny code. See [`AuthorizeResponse::deny_code`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_code: Option<String>,
    /// Free-form audit-event note. See [`AuthorizeResponse::note`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// HITL-1: deny + `require_hitl` advice flag. See
    /// [`AuthorizeResponse::hitl_pending`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hitl_pending: bool,
    /// R45a: effective-ON add-on IDs (R38). See
    /// [`AuthorizeResponse::enabled_addons`]. The same loaded-bundle snapshot
    /// is echoed on every batch item.
    ///
    /// INTEG-B1: ALWAYS serialized, even when empty (`[]`).
    #[serde(default)]
    pub enabled_addons: Vec<String>,
    /// INTEG-B1: `true` once the engine has a loaded policy/bundle. See
    /// [`AuthorizeResponse::bundle_loaded`]. The same loaded-state flag is
    /// echoed on every batch item.
    pub bundle_loaded: bool,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

async fn authorize_batch(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<BatchRequest>,
) -> Result<Json<BatchResponse>, (StatusCode, Json<ErrorResponse>)> {
    // eP0a — suppress the PDP decision emit for self-auditing callers (the SDK
    // ships its own decision rows). See `self_audit_header_present`.
    let self_audit = self_audit_header_present(&headers);
    if body.requests.len() > 100 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(ErrorResponse {
                error: "batch size exceeds limit of 100".into(),
            }),
        ));
    }

    // VG-01: fail CLOSED for the whole batch when the loaded bundle is stale
    // (or none was ever loaded) and the gate is enabled. Runs BEFORE the
    // no-policy short-circuit and the Cedar evaluation so a frozen bundle never
    // authorizes a batch item. Default-OFF: `stale_bundle_denial` returns
    // `None` when the gate is unset, so this whole block is skipped.
    let last_contact = state.sync_clock.load(std::sync::atomic::Ordering::Relaxed);
    if let Some(info) = crate::staleness::stale_bundle_denial(
        last_contact,
        state.max_staleness_secs,
        state.boot_grace_until_secs,
    ) {
        let enabled_addons = state.engine.loaded_enabled_addons();
        let bundle_loaded = state.engine.status().is_some();
        let bundle_hash = state.engine.bundle_content_hash();
        let results: Vec<BatchResult> = body
            .requests
            .into_iter()
            .map(|item| {
                let principal = item
                    .principal
                    .clone()
                    .unwrap_or_else(|| state.agent_id.clone());
                let ctx = merge_dimensions_into_context(item.context.clone(), &item.dimensions);
                // R23 §7: rebuilt as the complete context v3 (see `authorize`).
                let ctx = state.engine.untrusted_context(SDK_PLANE, &item.action, ctx);
                let res = stale_deny_result(&state.engine, &info);
                metric_emit_authorize(&res.decision, 0);
                if !self_audit {
                    if let Some(shipper) = &state.audit_shipper {
                        shipper.send(build_decision_audit_event(
                            &state.agent_id,
                            &principal,
                            &item.action,
                            &item.resource,
                            &item.dimensions,
                            &ctx,
                            &res,
                            bundle_hash.clone(),
                        ));
                    }
                }
                BatchResult {
                    id: item.id,
                    decision: res.decision,
                    rule_id: res.rule_id,
                    reason: res.reason,
                    policy_hash: res.policy_hash,
                    evaluated_locally: res.evaluated_locally,
                    latency_us: 0,
                    advice: res.advice,
                    deny_code: res.deny_code,
                    note: res.note,
                    hitl_pending: res.hitl_pending,
                    enabled_addons: enabled_addons.clone(),
                    bundle_loaded,
                }
            })
            .collect();
        return Ok(Json(BatchResponse { results }));
    }

    // Short-circuit: if no policy loaded, return all-deny without Cedar calls.
    if state.engine.status().is_none() {
        let results: Vec<BatchResult> = body
            .requests
            .into_iter()
            .map(|item| BatchResult {
                id: item.id,
                decision: "deny".to_string(),
                rule_id: None,
                reason: Some("no policy loaded".to_string()),
                policy_hash: String::new(),
                evaluated_locally: true,
                latency_us: 0,
                advice: Vec::new(),
                deny_code: None,
                note: None,
                // No advice ⇒ never HITL-pending on the no-policy short-circuit.
                hitl_pending: false,
                // No policy loaded → no bundle → empty list.
                enabled_addons: Vec::new(),
                // INTEG-B1: this branch is the `status().is_none()`
                // short-circuit, so the engine has no loaded bundle.
                bundle_loaded: false,
            })
            .collect();
        return Ok(Json(BatchResponse { results }));
    }

    // Parallel evaluation using rayon.  `block_in_place` tells Tokio that this
    // thread will block for CPU-bound work so the runtime can move other async
    // tasks off it while rayon occupies it.
    let engine = Arc::clone(&state.engine);
    let agent_id = state.agent_id.clone();
    // R45a: snapshot the loaded bundle's effective-ON add-on IDs (R38) once.
    // The bundle is the same for every item in the batch, so we clone the
    // snapshot per result rather than re-reading the `ArcSwap` per item.
    let enabled_addons = state.engine.loaded_enabled_addons();
    // PE-6 — the loaded bundle is identical for every item in the batch, so
    // compute its full-bundle `content_hash()` ONCE and clone it per decision
    // row rather than re-hashing per item inside the rayon closure.
    let batch_bundle_hash = state.engine.bundle_content_hash();
    // eP0a — clone the shipper handle into the rayon closure (cheap; `mpsc`
    // sender + `Arc`). `None` when no audit shipper is configured.
    let audit_shipper = state.audit_shipper.clone();
    let results: Vec<BatchResult> = tokio::task::block_in_place(|| {
        body.requests
            .into_par_iter()
            .map(|item| {
                let t0 = Instant::now();
                let principal = item
                    .principal
                    .as_deref()
                    .unwrap_or(agent_id.as_str())
                    .to_string();
                // Merge per-item dimensions into context. See
                // `merge_dimensions_into_context` for the precedence rule.
                let ctx = merge_dimensions_into_context(item.context.clone(), &item.dimensions);
                report_reserved_dimensions(&item.dimensions);
                // R23 §7: rebuilt as the complete context v3, a tool call
                // described with its program requests (see `authorize`).
                let (res, ctx) =
                    authorize_untrusted(&engine, &principal, &item.action, &item.resource, ctx);
                let latency_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);

                tracing::trace!(
                    id = %item.id,
                    principal = %principal,
                    action = %item.action,
                    resource = %item.resource,
                    decision = %res.decision,
                    latency_us,
                    "authorize_batch item"
                );

                // Every batch item is a real PDP decision; emit the
                // same counter + histogram pair as the single-call handler so
                // dashboards see batch traffic too.
                metric_emit_authorize(&res.decision, latency_us);

                // eP0a — ship ONE decision audit event per item (best-effort,
                // fire-and-forget). Suppressed for self-auditing callers.
                if !self_audit {
                    if let Some(shipper) = &audit_shipper {
                        shipper.send(build_decision_audit_event(
                            &agent_id,
                            &principal,
                            &item.action,
                            &item.resource,
                            &item.dimensions,
                            &ctx,
                            &res,
                            batch_bundle_hash.clone(),
                        ));
                    }
                }

                BatchResult {
                    id: item.id,
                    decision: res.decision,
                    rule_id: res.rule_id,
                    reason: res.reason,
                    policy_hash: res.policy_hash,
                    evaluated_locally: res.evaluated_locally,
                    latency_us,
                    advice: res.advice,
                    deny_code: res.deny_code,
                    note: res.note,
                    hitl_pending: res.hitl_pending,
                    enabled_addons: enabled_addons.clone(),
                    // INTEG-B1: we are past the `status().is_none()`
                    // short-circuit above, so a bundle is loaded.
                    bundle_loaded: true,
                }
            })
            .collect()
    }); // end block_in_place

    Ok(Json(BatchResponse { results }))
}

// ─── /v1/health ───────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub agent_id: String,
    pub policy_hash: Option<String>,
    /// PE-6: hex `content_hash()` of the loaded [`EnforcementBundle`], covering
    /// ALL policy-relevant fields (grants, capabilities, posture,
    /// declared_tools, …). Unlike the Cedar-text-only `policy_hash`, this moves
    /// on every non-Cedar push (grant / capability / posture), so an operator
    /// watching for "are we in sync?" no longer under-reports those syncs.
    /// `None` until the first bundle lands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_content_hash: Option<String>,
    pub synced_at: Option<String>,
    pub uptime_secs: u64,
    /// VG-01: `true` when the max-staleness gate is ENABLED and the loaded
    /// bundle is older than the window (or no bundle was ever loaded). Lets
    /// `engine doctor` (P1d-ii) and the console Engine-Health tab (VG-31)
    /// surface a fail-closed engine. Always `false` when the gate is disabled
    /// (default-OFF), so existing probes see no change. When `true`, `status`
    /// is reported as `"degraded"`.
    #[serde(default)]
    pub stale: bool,
    /// VG-01: age of the loaded bundle in seconds (additive, best-effort).
    /// `None` until the first bundle lands. Independent of the (possibly
    /// disabled) staleness gate so operators can watch the age directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_age_secs: Option<u64>,
}

async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let uptime_secs = state.started_at.elapsed().as_secs();
    let (policy_hash, synced_at, http_status) = match state.engine.status() {
        Some((hash, ts)) => (Some(hash), Some(ts.to_rfc3339()), StatusCode::OK),
        None => (None, None, StatusCode::SERVICE_UNAVAILABLE),
    };
    let bundle_content_hash = state.engine.bundle_content_hash();

    // VG-01: report the fail-closed staleness posture. `stale` is true only when
    // the gate is enabled AND the bundle is over the window (or none loaded).
    // Default-OFF: with no configured window this is always `false` and `status`
    // stays `"ok"`/`"degraded"` exactly as before.
    // VG-01b: `stale` + `bundle_age_secs` derive from the SAME last-contact clock
    // the gate reads, so the reported age is consistent with the deny decision.
    // ENG-7 S2: derive `(stale, bundle_age_secs)` from the SHARED helper so this
    // body and the R22 proxy `/v1/health` body (proxy.rs::proxy_health) can't
    // drift. `stale` is further AND-ed with readiness (only a loaded-but-stale
    // bundle is surfaced as degraded here).
    let last_contact = state.sync_clock.load(std::sync::atomic::Ordering::Relaxed);
    let (gate_stale, bundle_age_secs) = crate::staleness::health_staleness(
        last_contact,
        state.max_staleness_secs,
        state.boot_grace_until_secs,
    );
    let stale = gate_stale && http_status == StatusCode::OK;

    let status = if http_status != StatusCode::OK {
        "degraded".to_string()
    } else if stale {
        // A loaded-but-stale bundle: the engine is fail-closed on both decision
        // surfaces, so surface it as degraded rather than "ok".
        "degraded".to_string()
    } else {
        "ok".to_string()
    };

    (
        http_status,
        Json(HealthResponse {
            status,
            agent_id: state.agent_id.clone(),
            policy_hash,
            bundle_content_hash,
            synced_at,
            uptime_secs,
            stale,
            bundle_age_secs,
        }),
    )
}

// ─── /v1/sync ─────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct SyncResponse {
    pub synced: bool,
    pub policy_hash: String,
}

async fn trigger_sync(
    State(state): State<AppState>,
) -> Result<Json<SyncResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.syncer.fetch_policy().await {
        Ok(FetchOutcome::Changed {
            policy_text,
            bundle,
        }) => match state.engine.load(&policy_text, bundle) {
            Ok(_) => {
                let hash = state.engine.status().map(|(h, _)| h).unwrap_or_default();
                tracing::info!(hash = %hash, "manual sync triggered");
                Ok(Json(SyncResponse {
                    synced: true,
                    policy_hash: hash,
                }))
            }
            Err(e) => {
                tracing::error!(error = %e, "manual sync: policy load failed");
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: format!("policy load failed: {e}"),
                    }),
                ))
            }
        },
        Ok(FetchOutcome::Unchanged) => {
            // Policy on the gateway is identical to the last fetch — engine
            // already has the current policy loaded.
            let hash = state.engine.status().map(|(h, _)| h).unwrap_or_default();
            tracing::debug!(hash = %hash, "manual sync: policy unchanged");
            Ok(Json(SyncResponse {
                synced: false,
                policy_hash: hash,
            }))
        }
        Ok(FetchOutcome::Absent) => {
            tracing::info!(
                agent_id = %state.agent_id,
                "manual sync: no policy file on gateway — engine stays deny-all"
            );
            Ok(Json(SyncResponse {
                synced: false,
                policy_hash: String::new(),
            }))
        }
        Err(e) => {
            tracing::warn!(error = %e, "manual sync: fetch failed");
            Err((
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: format!("gateway fetch failed: {e}"),
                }),
            ))
        }
    }
}

// ─── HITL grants: central-only ──────────────────────────────────────────────
//
// W02 / C-3 — there is deliberately NO route on this router that records or
// revokes a HITL grant. This router's callers are the agent process itself
// (UDS peer-cred uid, or the TCP bearer token the agent holds to call
// `/v1/authorize`), so a grant route here would let the agent approve its own
// `require_hitl` hold. Grants reach the engine only from central, after a
// human approves: the SSE `hitl_grant` event (`sse_subscriber.rs`) and the
// bundle's `hitl_grants` catch-up (`LocalEngine::load`), both over the PDP's
// own authenticated connection to central. Revocation is TTL expiry.

// ─── Dimension merge ───────────────────────────────────────────────────

/// Merge `dimensions` onto a caller-supplied Cedar context (`body.context`).
///
/// Legacy keys win — if `context` already binds an attribute, the dimension
/// is dropped. This matches the central `run_cedar` merge contract
/// (`crates/agentum-authz/src/policy.rs`); the documented invariant is
/// "operator's explicit context value wins; reserved-name collisions are
/// rejected at install time."
///
/// `context` may be `None`, `Some(Value::Null)`, or `Some(Value::Object)`.
/// Anything else (e.g. `Some(Value::Number(_))`) with non-empty dimensions
/// is a programmer error; we pass it through unchanged so the engine's
/// Cedar parser surfaces the malformed context as a deny — matching the
/// central plane's `InvalidContext` deny code.
///
/// # Cache-key implications
///
/// The PDP `LocalEngine` computes its decision cache key over the MERGED
/// context returned by this function: `cache_key_ctx(agent, action,
/// resource, ahash(merged_context.to_string()))`
/// (see `agentum-pdp/src/engine.rs::authorize_with_context` —
/// `context.to_string()` is `serde_json::to_string`, and the workspace
/// `serde_json` does NOT enable the `preserve_order` feature so `Map`
/// iteration is alphabetic-by-key and deterministic). Two requests
/// differing only in `dimensions` therefore serialise to different
/// strings → different `ctx_digest` → different cache slots.
///
/// This is structurally different from the central `PolicyEngine`, which
/// folds dimensions into a separate `ahash::AHasher` via
/// `hash_authz_context_with_dims` (a `"dim:"`-prefixed extra channel on
/// top of the `(attr, value)` pair hash). Both produce the desired
/// property — cache miss on differing dimensions — via different hash
/// channels. The divergence is by design: the PDP receives the
/// already-merged JSON context off the wire, while the central engine
/// builds `context_hash` at construction time from raw fields before any
/// JSON allocation. Don't try to unify them by routing one through the
/// other's helper; the latency profiles aren't comparable.
/// R23: the plane `/v1/authorize` contexts are built for (`context.plane`).
const SDK_PLANE: agentum_policy_model::context::Plane = agentum_policy_model::context::Plane::Sdk;

/// R23 §7: decide one `/v1/authorize` (or batch) request whose context the
/// caller handed in. Returns the decision and the base context (for the
/// audit event).
///
/// The base request is evaluated with its context v3
/// ([`LocalEngine::untrusted_requests`]: caller keys rebuilt, descriptor
/// role facts of a tool call). When it allows — and not on a consumed HITL
/// grant, which a human approved for exactly this call — the program and
/// `@unanalyzable` requests of a shell-kind tool call are checked
/// FORBID-ONLY, as on the R22 plane and central `/sdk/evaluate`: a matching
/// `forbid` on `tool:Bash:kubectl:*` denies the `tool:Bash` call, a missing
/// permit for it does not. `AGENTUM_PROGRAM_FACTS=off` checks the base
/// request only.
fn authorize_untrusted(
    engine: &crate::engine::LocalEngine,
    principal: &str,
    action: &str,
    resource: &str,
    merged_context: serde_json::Value,
) -> (crate::engine::AuthzResult, serde_json::Value) {
    let requests = engine.untrusted_requests(SDK_PLANE, action, resource, merged_context);
    let result = engine.authorize_with_context(principal, action, resource, &requests.base);
    let granted = result.note.as_deref() == Some("hitl_grant_consumed");
    if result.decision != "allow" || granted || !crate::proxy::program_facts_enabled() {
        return (result, requests.base);
    }
    let programs = requests.programs.iter().map(|(a, c)| (a.as_str(), c));
    match crate::proxy::first_forbid_only_deny(engine, principal, resource, programs) {
        Some((program_action, mut deny)) => {
            let why = deny
                .reason
                .take()
                .unwrap_or_else(|| "denied by Cedar policy".to_string());
            deny.reason = Some(format!("{program_action}: {why}"));
            (deny, requests.base)
        }
        None => (result, requests.base),
    }
}

/// R23 §2.3: an identity dimension named like a context key the builders
/// own (`env`, `path`, `kind`, …) is not in the context v3 — the facet's
/// own value is. A policy testing `context.<that name>` for the dimension's
/// value no longer sees it, so every such drop is counted and logged (once
/// per name and process) instead of passing silently. Central should refuse
/// such names in the identity schema; the PDP also reports them at load
/// (`reserved_dimension`).
fn report_reserved_dimensions(dimensions: &BTreeMap<String, String>) {
    static LOGGED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    for name in dimensions
        .keys()
        .filter(|k| agentum_policy_model::context::is_reserved_key(k))
    {
        metrics::counter!("agentum_pdp_reserved_dimension_dropped_total").increment(1);
        let first = LOGGED
            .get_or_init(Default::default)
            .lock()
            .map(|mut seen| seen.insert(name.clone()))
            .unwrap_or(true);
        if first {
            tracing::warn!(
                dimension = %name,
                "identity dimension has the name of a context v3 key and is not in the \
                 Cedar context; a policy testing context.{name} sees the builders' value"
            );
        }
    }
}

pub(crate) fn merge_dimensions_into_context(
    context: Option<serde_json::Value>,
    dimensions: &BTreeMap<String, String>,
) -> serde_json::Value {
    if dimensions.is_empty() {
        return context.unwrap_or(serde_json::Value::Null);
    }
    let mut merged = match context {
        None | Some(serde_json::Value::Null) => serde_json::Value::Object(serde_json::Map::new()),
        Some(v) => v,
    };
    if let Some(obj) = merged.as_object_mut() {
        for (attr, value) in dimensions {
            obj.entry(attr.clone())
                .or_insert_with(|| serde_json::Value::String(value.clone()));
        }
    }
    // Non-object context with non-empty dimensions falls through unchanged;
    // the engine's Cedar parser will surface the malformed shape as deny.
    merged
}

// ─── Metric helpers ───────────────────────────────────────────────────────────

/// Emit the canonical authorize metrics for one decision.
///
/// Pulled into a private helper so the single-call and batch paths share a
/// definition — if we ever expand `decision_source`
/// we only update one site. The histogram is named with the canonical
/// Prometheus `_seconds` base-unit suffix so the exporter's default
/// histogram buckets (`[0.005, 0.01, 0.025, …, 10]`) actually bracket the
/// observed range; recording microseconds would land every sample in the
/// overflow bucket. The wire `latency_us` field on `AuthorizeResponse`
/// keeps its microsecond unit — only the metric is in seconds.
fn metric_emit_authorize(decision: &str, latency_us: u64) {
    // Constant-or-owned `&'static str`-likes keep cardinality predictable:
    // `decision` is one of `"allow" | "deny"` from `AuthzResult`. We pass it
    // through verbatim; if the engine ever returns a third literal the
    // dashboard will surface it.
    metrics::counter!(
        "agentum_pdp_authorize_total",
        "decision" => decision.to_owned(),
        // ADR-0014 canonical vocabulary; mirrors the wire response.
        "decision_source" => DECISION_SOURCE_PDP,
    )
    .increment(1);
    metrics::histogram!("agentum_pdp_authorize_latency_seconds")
        .record(latency_us as f64 / 1_000_000.0);
}

// ─── VG-01 stale-bundle deny ─────────────────────────────────────────────────

/// Build the fail-CLOSED `deny_stale_bundle` [`AuthzResult`] for a stale bundle
/// so the decision surfaces reuse the normal audit + response code path.
///
/// Mirrors the no-policy deny envelope: `policy_hash` is the (now-stale) loaded
/// policy's hash when a bundle is present, else empty (no bundle ever loaded).
fn stale_deny_result(
    engine: &LocalEngine,
    info: &crate::staleness::StaleInfo,
) -> crate::engine::AuthzResult {
    crate::engine::AuthzResult {
        decision: "deny".to_string(),
        rule_id: None,
        reason: Some(info.reason()),
        policy_hash: engine.policy_hash().unwrap_or_default(),
        evaluated_locally: true,
        advice: Vec::new(),
        deny_code: Some(
            agentum_authz_core::DenyCode::StaleBundle
                .as_str()
                .to_string(),
        ),
        note: None,
        hitl_pending: false,
        eval_errors: false,
    }
}

// ─── eP0a decision-plane audit ──────────────────────────────────────────────

/// `true` iff the request carries `X-Agentum-Self-Audit: 1` — a self-auditing
/// caller (the TS SDK in PDP-mode) that ships its OWN decision audit row. The
/// authorize handlers suppress the PDP decision emit when this is set so a
/// decision isn't double-counted. Any non-empty value other than the literal
/// `"0"` / `"false"` is treated as "set" to be lenient about the wire form;
/// the SDK sends `1`.
fn self_audit_header_present(headers: &axum::http::HeaderMap) -> bool {
    let Some(v) = headers
        .get(SELF_AUDIT_HEADER)
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    !v.is_empty() && !v.eq_ignore_ascii_case("0") && !v.eq_ignore_ascii_case("false")
}

/// Pull a string-valued field from the merged Cedar context JSON (object).
/// Used to recover `user_id` / `user_tier` for decision-audit attribution
/// without changing the request wire shape.
fn ctx_string(ctx: &serde_json::Value, key: &str) -> Option<String> {
    ctx.as_object()
        .and_then(|o| o.get(key))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// eP0a — build the single decision audit event for one `/v1/authorize{,/batch}`
/// outcome. The decision plane is in-process, so `decision_source` stays
/// [`DECISION_SOURCE_PDP`] (`"inproc"`) — distinct from the R22 `proxy` plane.
///
/// The event_type maps the Cedar verdict onto the canonical
/// `policy_allow` / `policy_deny` `AuditEventType` variants (ADR-0014 / the
/// `agentum-core` audit enum), which central reserves for real-time Cedar
/// evaluations — exactly what the PDP decision plane produces. A free-form
/// `"authorize_decision"` string would parse to `AuditEventType::Unknown` and
/// be written back as the lossy `"unknown"` token, dropping the decision-plane
/// telemetry label; the canonical variants keep these rows first-class
/// (risk-scored, SIEM-routed on deny). The `detail.kind = "authorize_decision"`
/// tag preserves the plane provenance for queries.
///
/// `user_id` and `user_tier` are recovered from the merged context JSON (the
/// SDK passes them as context/dimension fields); both are best-effort and
/// omitted from the wire when absent.
#[allow(clippy::too_many_arguments)]
fn build_decision_audit_event(
    agent_id: &str,
    principal: &str,
    action: &str,
    resource: &str,
    dimensions: &BTreeMap<String, String>,
    ctx: &serde_json::Value,
    result: &crate::engine::AuthzResult,
    // PE-6 — hex `content_hash()` of the loaded bundle that governed this
    // decision (`state.engine.bundle_content_hash()`), so the row records which
    // FULL-bundle generation was in force, not just the Cedar-text `policy_hash`.
    bundle_hash: Option<String>,
) -> crate::audit_shipper::AuditEventPayload {
    let user_id = dimensions
        .get("user_id")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| ctx_string(ctx, "user_id"));
    let user_tier = dimensions
        .get("user_tier")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| ctx_string(ctx, "user_tier"));

    let allow = result.decision == "allow";
    let outcome = if allow { "allow" } else { "deny" };
    // Canonical `AuditEventType` wire tokens (snake_case serde rename).
    let event_type = if allow { "policy_allow" } else { "policy_deny" };

    crate::audit_shipper::AuditEventPayload {
        // The decision plane has no session concept; carry the principal so the
        // row is still attributable. (Central tolerates a non-UUID session_id.)
        session_id: String::new(),
        event_type: event_type.to_string(),
        outcome: Some(outcome.to_string()),
        // Resource carries the action target; the action itself rides in
        // `detail` alongside the categorical deny metadata.
        tool: None,
        resource: Some(resource.to_string()),
        detail: Some(serde_json::json!({
            // Plane provenance: this is a decision-plane (`/v1/authorize`) row,
            // distinct from a gateway/MCP `policy_allow`/`policy_deny`.
            "kind": "authorize_decision",
            "principal": principal,
            "action": action,
            "decision": result.decision,
            "rule_id": result.rule_id,
            "deny_code": result.deny_code,
            "reason": result.reason,
            "hitl_pending": result.hitl_pending,
            "user_tier": user_tier,
        })),
        ts: Some(chrono::Utc::now().to_rfc3339()),
        agent_id: agent_id.to_string(),
        policy_hash: if result.policy_hash.is_empty() {
            None
        } else {
            Some(result.policy_hash.clone())
        },
        // PE-6 — full-bundle generation that governed this decision.
        bundle_hash,
        // Decision plane is in-process — ADR-0010 `inproc`, NOT `proxy`.
        decision_source: DECISION_SOURCE_PDP.to_string(),
        dimensions: dimensions.clone(),
        // SCHEMA-DIM-PII-R22: the in-process `/v1/authorize` decision plane is
        // the SDK-onboarded path — the SDK applies its own Stage-A masking
        // client-side BEFORE sending, so dimensions arriving here are already
        // masked (or schema-free) and must NOT be re-masked. No fingerprint to
        // stamp on this plane.
        pii_key_id: None,
        user_id,
        // US-3b: the in-process decision plane captures no raw `display`
        // dimension — display-name capture is an R22-proxy-plane concern.
        display_name_plain: None,
        messages: None,
        prompt_request_id: None,
        // eP1a — in-process decision-plane events have no R22 turn correlation.
        turn_id: None,
        // eP1b — latency is a property of the R22 proxy `llm_end` turn; the
        // in-process decision plane has no turn latency to report here.
        latency_ms: None,
        // eP1f — token/cost ride the gated `llm_turn_observed` carrier only.
        prompt_tokens: None,
        completion_tokens: None,
        cost_usd: None,
    }
}

// ─── Auth middleware ──────────────────────────────────────────────────────────

/// Constant-time byte slice equality.
///
/// Vendored from `crates/agentum-api/src/middleware/auth.rs::constant_time_eq`
/// to keep `agentum-pdp` free of cross-crate dependencies. Five lines, no
/// `subtle` crate.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Bearer-token gate for `/v1/authorize{,/batch}` and `/v1/sync` on the TCP
/// path.
///
/// Returns `401 Unauthorized` on a missing, malformed, or wrong
/// `Authorization` header. When `state.service_token` is `None` (dev mode,
/// `--allow-unauthenticated`), every request passes through unchanged so the
/// existing 24 integration tests stay green.
async fn auth_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    let Some(expected) = state.service_token.as_deref() else {
        // Dev mode — `Config::validate()` already required `--allow-unauthenticated`.
        return Ok(next.run(req).await);
    };
    let presented = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    if ct_eq(presented.as_bytes(), expected.as_bytes()) {
        Ok(next.run(req).await)
    } else {
        Err(axum::http::StatusCode::UNAUTHORIZED)
    }
}

/// Peer-credential gate for the UDS path.
///
/// Reads the `tokio::net::unix::UCred` that the per-connection wrapper in
/// `main.rs` injected onto the request via `extensions_mut()`. Rejects with
/// `403 Forbidden` if the connecting uid is not in `state.allowed_uids`.
///
/// Defense-in-depth: if the request also carries a bearer token,
/// validate it as a second factor against `state.service_token`. A *malformed*
/// or *wrong* token still 401s; an absent one is fine — peer-creds already
/// authenticated the caller. This prevents a token leak from a non-allowed
/// process bypassing peer-creds, while keeping the bearer-less default flow
/// (which is the whole point of switching to UDS) working.
async fn peer_cred_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    let creds = req
        .extensions()
        .get::<tokio::net::unix::UCred>()
        .copied()
        .ok_or_else(|| {
            tracing::error!(
                "peer_cred_middleware: no UCred on request — accept loop misconfigured"
            );
            axum::http::StatusCode::FORBIDDEN
        })?;

    if !state.allowed_uids.contains(&creds.uid()) {
        tracing::warn!(
            peer_uid = creds.uid(),
            peer_pid = ?creds.pid(),
            allowed_uids = ?state.allowed_uids,
            "rejected non-allowed uid on UDS"
        );
        return Err(axum::http::StatusCode::FORBIDDEN);
    }

    // Defense-in-depth: validate the bearer if one was supplied.
    if let Some(expected) = state.service_token.as_deref() {
        if let Some(auth_hdr) = req.headers().get(axum::http::header::AUTHORIZATION) {
            // A header is present — it must parse and match. Don't silently
            // ignore a bad bearer that *was* sent.
            let presented = auth_hdr
                .to_str()
                .ok()
                .and_then(|s| s.strip_prefix("Bearer "))
                .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
            if !ct_eq(presented.as_bytes(), expected.as_bytes()) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
        }
        // No Authorization header → fall through; peer-creds already
        // authenticated the caller.
    }

    Ok(next.run(req).await)
}

// ─── Router builder ───────────────────────────────────────────────────────────

/// Selects which authentication middleware gates the authed sub-router.
///
/// Determined at boot from `ListenConfig`: TCP uses the service-token
/// bearer; UDS uses peer-credential validation against `state.allowed_uids`.
#[derive(Debug, Clone, Copy)]
pub enum TransportAuth {
    /// Bearer-token gate. `service_token` must be set unless
    /// `--allow-unauthenticated` is in effect.
    ServiceToken,
    /// Peer-credential gate. Each connection injects a
    /// `tokio::net::unix::UCred` extension; the middleware compares
    /// `creds.uid()` against `state.allowed_uids`.
    PeerCred,
}

/// Build and return the Axum router with all PDP routes.
///
/// `/v1/authorize`, `/v1/authorize/batch`, and `/v1/sync` are wrapped in the
/// transport's auth middleware. `/v1/health` stays unauthenticated so
/// load-balancer + SDK probes continue to work without a bearer.
pub fn build_router(state: AppState) -> Router {
    build_router_with_auth(state, TransportAuth::ServiceToken)
}

/// Like [`build_router`], but pins the auth middleware on the authed
/// sub-router. UDS callers pass [`TransportAuth::PeerCred`]; TCP callers pass
/// [`TransportAuth::ServiceToken`].
pub fn build_router_with_auth(state: AppState, auth: TransportAuth) -> Router {
    let authed = Router::new()
        .route("/v1/authorize", post(authorize))
        .route("/v1/authorize/batch", post(authorize_batch))
        // EXEC-1 — tool-EXECUTION authorization for a host agent runtime.
        .route("/v1/authorize/tool", post(authorize_tool))
        // `/v1/sync` joins the authed sub-router. Previously
        // unauthenticated; folded in as part of the hardening pass.
        .route("/v1/sync", post(trigger_sync));
    // No `/v1/hitl/grant` here: grants come from central only (see the
    // "HITL grants: central-only" note above). C-3.
    let authed = match auth {
        TransportAuth::ServiceToken => authed.route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        )),
        TransportAuth::PeerCred => authed.route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            peer_cred_middleware,
        )),
    };
    let unauthed = Router::new().route("/v1/health", get(health));
    authed
        .merge(unauthed)
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// ── EXEC-1: `POST /v1/authorize/tool` ───────────────────────────────────
///
/// The HTTP form of [`crate::proxy::authorize_tool_execution`] — the contract a
/// host agent runtime calls IMMEDIATELY BEFORE it dispatches a tool, so the
/// decision lands at the boundary where the side effect happens rather than at
/// the boundary where the model proposed it.
///
/// Request:  `{ "tool": "delete_bot_table", "dimensions": { "customer_id": "acme" } }`
/// Response: `{ "allowed": false, "would_block": false, "reason": "...", ... }`
///
/// `dimensions` are the caller's already-resolved identity dimensions (the same
/// map R22 builds from headers/schema), so per-customer policy applies here too.
/// Deliberately transport/provider/framework-agnostic: a runtime in any language
/// can adopt it without Lupid understanding its internals.
///
/// FAIL-CLOSED CONTRACT for callers: treat a non-2xx, a timeout, or an
/// unparseable body as DENY. A gate the host silently fails open on is not a gate.
async fn authorize_tool(
    State(state): State<AppState>,
    Json(req): Json<AuthorizeToolRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    if req.tool.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "tool must be a non-empty string" })),
        );
    }
    let verdict = crate::proxy::authorize_tool_execution(
        &state.engine,
        &state.agent_id,
        &req.tool,
        &req.dimensions,
    );
    let body = serde_json::to_value(&verdict).unwrap_or_else(|_| {
        // Serialising a plain struct of bools/Strings cannot realistically fail;
        // if it ever did, fail CLOSED rather than return an ambiguous 200.
        serde_json::json!({ "allowed": false, "reason": "verdict serialisation failed" })
    });
    (StatusCode::OK, Json(body))
}

/// Body for [`authorize_tool`].
#[derive(Debug, serde::Deserialize)]
struct AuthorizeToolRequest {
    /// Tool name exactly as the runtime would dispatch it (plain in-process name
    /// or an MCP wire name — both are resolved).
    tool: String,
    /// Caller's resolved identity dimensions; empty is valid (agent-level policy).
    #[serde(default)]
    dimensions: std::collections::BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    const PERMIT_ALL: &str = "permit(principal, action, resource);";
    const PERMIT_HTTP_GET: &str = r#"permit(principal == Agentum::Agent::"agent-123", action == Agentum::Action::"http.get", resource);"#;

    pub(super) fn make_state(policy: Option<&str>) -> AppState {
        let engine = Arc::new(crate::engine::LocalEngine::new());
        if let Some(p) = policy {
            engine
                .load(p, crate::state::EnforcementBundle::default())
                .unwrap();
        }
        let syncer = Arc::new(
            crate::sync::PolicySyncer::new(
                "http://localhost:1".into(), // unreachable — tests don't trigger sync
                "550e8400-e29b-41d4-a716-446655440000".into(),
                "test@example.com".into(),
                "viewer".into(),
                "00000000-0000-0000-0000-000000000001".into(),
                vec![0u8; 32],
            )
            .unwrap(),
        );
        AppState {
            engine,
            syncer,
            agent_id: "agent-123".into(),
            started_at: std::time::Instant::now(),
            // Inline unit tests run in dev mode (no token required).
            service_token: None,
            allowed_uids: Arc::from([] as [u32; 0]),
            // No audit shipper by default — tests that exercise the eP0a emit
            // build their own via `make_state_with_capture`.
            audit_shipper: None,
            // VG-01: gate off by default so the existing suite is unaffected.
            max_staleness_secs: None,
            // VG-01b: default `0` clock (never contacted); staleness tests that
            // enable the gate `store()` a value into it to simulate contact.
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            // ENG-6 B1a: grace disabled (`0`) in tests; staleness tests that
            // enable the gate assert the immediate never-contacted deny.
            boot_grace_until_secs: 0,
        }
    }

    /// eP0a — like [`make_state`], but wires a capturing audit shipper so the
    /// test can assert on the exact decision `AuditEventPayload` the authorize
    /// handlers enqueue (and that the self-audit header suppresses it).
    fn make_state_with_capture(
        policy: Option<&str>,
    ) -> (
        AppState,
        tokio::sync::mpsc::Receiver<crate::audit_shipper::AuditEventPayload>,
    ) {
        let mut state = make_state(policy);
        let (shipper, rx) = crate::audit_shipper::AuditShipper::with_capture();
        state.audit_shipper = Some(shipper);
        (state, rx)
    }

    async fn call_json(
        app: Router,
        method: Method,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn authorize_no_policy_returns_deny() {
        let app = build_router(make_state(None));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "anything" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny");
    }

    #[tokio::test]
    async fn authorize_permit_all_returns_allow() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "principal": "anyone", "action": "anything", "resource": "stuff" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
    }

    #[tokio::test]
    async fn authorize_defaults_principal_to_agent_id() {
        // PERMIT_HTTP_GET allows Agentum::Agent::"agent-123" — which is the agent_id in state.
        // Without providing a principal, it should default to "agent-123" and be allowed.
        let app = build_router(make_state(Some(PERMIT_HTTP_GET)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "anything" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
    }

    #[tokio::test]
    async fn authorize_explicit_principal_used_when_provided() {
        let app = build_router(make_state(Some(PERMIT_HTTP_GET)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "principal": "agent-123", "action": "http.get", "resource": "anything" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
    }

    #[tokio::test]
    async fn authorize_specific_action_denied_for_wrong_action() {
        let app = build_router(make_state(Some(PERMIT_HTTP_GET)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "principal": "agent-123", "action": "http.post", "resource": "anything" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny");
    }

    #[tokio::test]
    async fn authorize_response_has_all_fields() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "read", "resource": "doc" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.get("decision").is_some());
        assert!(body.get("policy_hash").is_some());
        assert!(body.get("evaluated_locally").is_some());
        assert!(body.get("latency_us").is_some());
    }

    // ── eP0a: decision-plane audit emit + self-audit suppression ──────

    /// Call `/v1/authorize` against a state with a capturing shipper, optionally
    /// setting the self-audit header, and return the decoded body + an attempt
    /// to receive one decision audit event.
    async fn authorize_capture(
        policy: Option<&str>,
        body: serde_json::Value,
        self_audit: bool,
    ) -> (
        serde_json::Value,
        Option<crate::audit_shipper::AuditEventPayload>,
    ) {
        let (state, mut rx) = make_state_with_capture(policy);
        let app = build_router(state);
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/v1/authorize")
            .header("Content-Type", "application/json");
        if self_audit {
            builder = builder.header(SELF_AUDIT_HEADER, "1");
        }
        let request = builder
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // Yield so the fire-and-forget `send` lands on the channel before we poll.
        tokio::task::yield_now().await;
        (json, rx.try_recv().ok())
    }

    /// Absent the self-audit header, the decision plane emits exactly one
    /// decision audit event with `decision_source = "inproc"` and the outcome.
    #[tokio::test]
    async fn authorize_emits_decision_event_without_self_audit_header() {
        let (body, event) = authorize_capture(
            Some(PERMIT_ALL),
            serde_json::json!({
                "action": "read",
                "resource": "doc",
                "dimensions": { "user_id": "alice@example.com", "user_tier": "pro" }
            }),
            false,
        )
        .await;
        assert_eq!(body["decision"], "allow");
        let event = event.expect("decision audit event must be emitted");
        // Allow → canonical `policy_allow` (not the lossy `unknown` bucket).
        assert_eq!(event.event_type, "policy_allow");
        assert_eq!(
            event.detail.as_ref().unwrap()["kind"],
            serde_json::json!("authorize_decision")
        );
        assert_eq!(event.outcome.as_deref(), Some("allow"));
        // Decision plane is in-process — NOT the proxy plane.
        assert_eq!(event.decision_source, DECISION_SOURCE_PDP);
        assert_eq!(event.resource.as_deref(), Some("doc"));
        // user_id recovered from dimensions.
        assert_eq!(event.user_id.as_deref(), Some("alice@example.com"));
        // user_tier rides in detail.
        assert_eq!(
            event.detail.as_ref().unwrap()["user_tier"],
            serde_json::json!("pro")
        );
        assert_eq!(
            event.detail.as_ref().unwrap()["action"],
            serde_json::json!("read")
        );
    }

    /// With `X-Agentum-Self-Audit: 1`, the PDP suppresses its decision emit so
    /// a self-auditing SDK caller doesn't double-count the decision.
    #[tokio::test]
    async fn authorize_suppresses_decision_event_with_self_audit_header() {
        let (body, event) = authorize_capture(
            Some(PERMIT_ALL),
            serde_json::json!({ "action": "read", "resource": "doc" }),
            true,
        )
        .await;
        assert_eq!(body["decision"], "allow");
        assert!(
            event.is_none(),
            "self-audit header must suppress the PDP decision emit"
        );
    }

    /// A deny verdict maps to the canonical `policy_deny` event type with
    /// `outcome = "deny"`.
    #[tokio::test]
    async fn authorize_deny_emits_policy_deny_event() {
        // PERMIT_HTTP_GET only allows http.get → http.post is denied.
        let (body, event) = authorize_capture(
            Some(PERMIT_HTTP_GET),
            serde_json::json!({ "principal": "agent-123", "action": "http.post", "resource": "x" }),
            false,
        )
        .await;
        assert_eq!(body["decision"], "deny");
        let event = event.expect("decision audit event must be emitted");
        assert_eq!(event.event_type, "policy_deny");
        assert_eq!(event.outcome.as_deref(), Some("deny"));
    }

    /// `self_audit_header_present` is lenient: a present `1` / `true` is set; an
    /// absent header, an empty value, `0`, and `false` are all "not set".
    #[test]
    fn self_audit_header_parsing() {
        let mut h = axum::http::HeaderMap::new();
        assert!(!self_audit_header_present(&h));
        h.insert(SELF_AUDIT_HEADER, "1".parse().unwrap());
        assert!(self_audit_header_present(&h));
        h.insert(SELF_AUDIT_HEADER, "true".parse().unwrap());
        assert!(self_audit_header_present(&h));
        h.insert(SELF_AUDIT_HEADER, "0".parse().unwrap());
        assert!(!self_audit_header_present(&h));
        h.insert(SELF_AUDIT_HEADER, "false".parse().unwrap());
        assert!(!self_audit_header_present(&h));
        h.insert(SELF_AUDIT_HEADER, "".parse().unwrap());
        assert!(!self_audit_header_present(&h));
    }

    // ── INTEG-B1: enabled_addons always present + bundle_loaded ───────

    /// A loaded engine with zero enabled add-ons must ship
    /// `enabled_addons: []` (present, not omitted) and `bundle_loaded: true`
    /// so the SDK can tell "all features disabled" apart from "no data yet".
    #[tokio::test]
    async fn authorize_loaded_engine_empty_addons_emits_array_and_bundle_loaded_true() {
        // `EnforcementBundle::default()` (used by `make_state`) has an empty
        // `enabled_addons`, so a loaded policy gives us the "loaded, empty"
        // case.
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "read", "resource": "doc" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // Present (not omitted) and empty.
        assert_eq!(body["enabled_addons"], serde_json::json!([]));
        assert_eq!(body["bundle_loaded"], serde_json::json!(true));
    }

    /// A fresh / unsynced engine (no policy loaded) must report
    /// `bundle_loaded: false` and an empty (but present) `enabled_addons`.
    #[tokio::test]
    async fn authorize_unsynced_engine_reports_bundle_loaded_false() {
        let app = build_router(make_state(None));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "read", "resource": "doc" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["bundle_loaded"], serde_json::json!(false));
        assert_eq!(body["enabled_addons"], serde_json::json!([]));
    }

    /// Batch path mirrors the single-call contract: a loaded engine with zero
    /// add-ons emits `enabled_addons: []` + `bundle_loaded: true` per item; a
    /// fresh engine emits `bundle_loaded: false` per item.
    #[tokio::test(flavor = "multi_thread")]
    async fn batch_emits_enabled_addons_and_bundle_loaded() {
        // Loaded engine, empty add-ons.
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({
                "requests": [
                    { "id": "r1", "action": "read", "resource": "doc" }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let r1 = &body["results"][0];
        assert_eq!(r1["enabled_addons"], serde_json::json!([]));
        assert_eq!(r1["bundle_loaded"], serde_json::json!(true));

        // Fresh engine, no policy loaded → short-circuit deny, bundle_loaded false.
        let app = build_router(make_state(None));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({
                "requests": [
                    { "id": "r1", "action": "read", "resource": "doc" }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let r1 = &body["results"][0];
        assert_eq!(r1["bundle_loaded"], serde_json::json!(false));
        assert_eq!(r1["enabled_addons"], serde_json::json!([]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn batch_empty_request_ok() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({ "requests": [] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["results"].as_array().unwrap().len(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn batch_mixed_decisions() {
        // PERMIT_HTTP_GET only allows agent-123 + http.get
        let app = build_router(make_state(Some(PERMIT_HTTP_GET)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({
                "requests": [
                    { "id": "r1", "principal": "agent-123", "action": "http.get", "resource": "x" },
                    { "id": "r2", "principal": "agent-123", "action": "http.post", "resource": "x" },
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        let r1 = results.iter().find(|r| r["id"] == "r1").unwrap();
        let r2 = results.iter().find(|r| r["id"] == "r2").unwrap();
        assert_eq!(r1["decision"], "allow");
        assert_eq!(r2["decision"], "deny");
    }

    #[tokio::test]
    async fn batch_exceeds_limit_returns_422() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let requests: Vec<serde_json::Value> = (0..101)
            .map(|i| {
                serde_json::json!({
                    "id": format!("r{i}"),
                    "action": "read",
                    "resource": "doc"
                })
            })
            .collect();
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({ "requests": requests }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("batch size exceeds limit"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn batch_uses_default_principal() {
        // PERMIT_HTTP_GET allows agent-123; batch item has no principal → defaults to agent-123
        let app = build_router(make_state(Some(PERMIT_HTTP_GET)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({
                "requests": [
                    { "id": "r1", "action": "http.get", "resource": "x" }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(results[0]["decision"], "allow");
    }

    #[tokio::test]
    async fn health_without_policy_is_503() {
        let app = build_router(make_state(None));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn health_with_policy_is_200() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// PE-6 — `/v1/health` surfaces `bundle_content_hash`, and a non-Cedar push
    /// (here: a governance-posture-only bundle change with BYTE-IDENTICAL Cedar
    /// text) MOVES the bundle hash while the Cedar-text `policy_hash` stays put.
    /// This is the whole point: an operator watching `policy_hash` alone would
    /// under-report the posture flip; `bundle_content_hash` catches it.
    #[tokio::test]
    async fn health_bundle_content_hash_moves_on_non_cedar_push() {
        use crate::state::EnforcementBundle;
        use agentum_core::models::agent::GovernancePosture;

        async fn health_body(state: AppState) -> serde_json::Value {
            let response = build_router(state)
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/v1/health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap()
        }

        let state = make_state(None);
        let engine = Arc::clone(&state.engine);

        // Bundle A: PERMIT_ALL Cedar text + default (empty) bundle.
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .unwrap();
        let a = health_body(state.clone()).await;
        let policy_hash_a = a["policy_hash"].as_str().unwrap().to_string();
        let bundle_hash_a = a["bundle_content_hash"].as_str().unwrap().to_string();
        assert!(!bundle_hash_a.is_empty(), "bundle_content_hash present");

        // Bundle B: SAME Cedar text, only a non-Cedar policy-relevant field
        // changed (governance_posture) → Cedar-text hash identical, full-bundle
        // hash moves.
        let b = EnforcementBundle {
            governance_posture: Some(GovernancePosture::Enforce),
            ..Default::default()
        };
        engine.load(PERMIT_ALL, b).unwrap();
        let bod = health_body(state.clone()).await;
        let policy_hash_b = bod["policy_hash"].as_str().unwrap().to_string();
        let bundle_hash_b = bod["bundle_content_hash"].as_str().unwrap().to_string();

        assert_eq!(
            policy_hash_a, policy_hash_b,
            "Cedar text unchanged → policy_hash must stay stable"
        );
        assert_ne!(
            bundle_hash_a, bundle_hash_b,
            "non-Cedar (posture) push must move bundle_content_hash"
        );
    }

    // ─── /v1/sync auth + peer-cred middleware ──────────────────────────

    #[tokio::test]
    async fn sync_on_tcp_path_requires_service_token() {
        // TCP path with a service token: an unauthenticated request to
        // /v1/sync must now be 401 (regression — previously /v1/sync
        // was in the unauthed sub-router).
        let mut state = make_state(Some(PERMIT_ALL));
        state.service_token = Some(Arc::from("secret-token"));
        let app = build_router_with_auth(state, TransportAuth::ServiceToken);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// `running_uid + 1` (or `0` if the running uid is u32::MAX) — guaranteed
    /// not to equal the running process's uid, so a forged `UCred` whose uid
    /// is the running uid is always *not* in this allow list.
    fn unallowed_uid() -> u32 {
        // SAFETY: see resolve_listen_from_env in config.rs.
        let real = unsafe { libc::getuid() };
        real.checked_add(1).unwrap_or(0)
    }

    #[tokio::test]
    async fn sync_on_uds_path_rejects_unallowed_uid() {
        // UDS path: the forged UCred has the running process's uid; allow
        // only a *different* uid → middleware must 403.
        let mut state = make_state(Some(PERMIT_ALL));
        state.allowed_uids = Arc::from([unallowed_uid()]);
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/sync")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(forge_ucred_for_test(0));
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn authorize_on_uds_path_rejects_unallowed_uid() {
        let mut state = make_state(Some(PERMIT_ALL));
        state.allowed_uids = Arc::from([unallowed_uid()]);
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/authorize")
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "action": "http.get",
                    "resource": "x"
                }))
                .unwrap(),
            ))
            .unwrap();
        request.extensions_mut().insert(forge_ucred_for_test(0));
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn authorize_on_uds_path_without_ucred_extension_is_forbidden() {
        // No UCred extension on the request → reject. This is the
        // "accept-loop misconfigured" fail-closed branch.
        let mut state = make_state(Some(PERMIT_ALL));
        state.allowed_uids = Arc::from([4242u32]);
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/authorize")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&serde_json::json!({
                            "action": "http.get",
                            "resource": "x"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn authorize_on_uds_path_with_bad_bearer_is_unauthorized() {
        // Defense-in-depth: peer-cred OK but a malformed bearer was supplied
        // → 401. Don't silently fall through.
        // SAFETY: see resolve_listen_from_env in config.rs.
        let real_uid = unsafe { libc::getuid() };
        let mut state = make_state(Some(PERMIT_ALL));
        state.allowed_uids = Arc::from([real_uid]);
        state.service_token = Some(Arc::from("the-real-token"));
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/authorize")
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer nope-not-the-token")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "action": "http.get",
                    "resource": "x"
                }))
                .unwrap(),
            ))
            .unwrap();
        request.extensions_mut().insert(forge_ucred_for_test(0));
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authorize_on_uds_path_no_bearer_passes() {
        // Defense-in-depth: peer-cred OK and no bearer header at all → pass.
        // (Switching to UDS exists *because* customers shouldn't have to
        // manage a bearer; an absent header must not 401.)
        // SAFETY: see resolve_listen_from_env in config.rs.
        let real_uid = unsafe { libc::getuid() };
        let mut state = make_state(Some(PERMIT_ALL));
        state.allowed_uids = Arc::from([real_uid]);
        state.service_token = Some(Arc::from("the-real-token"));
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/authorize")
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "action": "http.get",
                    "resource": "x"
                }))
                .unwrap(),
            ))
            .unwrap();
        request.extensions_mut().insert(forge_ucred_for_test(0));
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_on_uds_does_not_require_peer_cred() {
        // /v1/health is the load-balancer probe and stays unauthed on both
        // transports. Even with no UCred extension, health must respond.
        let app = build_router_with_auth(make_state(Some(PERMIT_ALL)), TransportAuth::PeerCred);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Forge a `tokio::net::unix::UCred` for tests by round-tripping through
    /// a real `UnixListener`/`UnixStream` pair. `UCred` has no public ctor
    /// (it wraps platform-specific `xucred`/`ucred` structs), so we make the
    /// kernel hand us one with the test process's uid.
    fn forge_ucred_for_test(_uid: u32) -> tokio::net::unix::UCred {
        // Produce a real UCred by binding a temp socket and reading
        // peer_cred() on a self-connected pair. We can't override the uid the
        // kernel returns (it's always the test process's own uid on a local
        // pair), but the middleware only inspects `creds.uid()`, so the test
        // controls the *expected* uid via `state.allowed_uids` and asks the
        // helper to produce a cred whose uid matches reality.
        //
        // For the deny tests we set `allowed_uids = [9999]`; the real test
        // uid (whatever that is) won't equal 9999 unless the test happens to
        // run as uid 9999. For the allow tests we look up the real uid first
        // and put *that* in `allowed_uids`.
        //
        // This means the `_uid` param is only a label for readability; the
        // returned UCred's uid is the running process's uid.
        // macOS limits sun_path to ~104 bytes, so build a short-but-unique
        // socket name in `/tmp` (avoiding the long `$TMPDIR` macOS sets).
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::path::PathBuf::from(format!("/tmp/agpdp-{}-{}.sock", std::process::id(), n,));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind tmp uds");
        let client = std::os::unix::net::UnixStream::connect(&path).expect("connect tmp uds");
        let (server, _) = listener.accept().expect("accept tmp uds");
        let _ = std::fs::remove_file(&path);
        // Convert the std stream into a tokio one to call peer_cred().
        client.set_nonblocking(true).unwrap();
        let tokio_stream = tokio::net::UnixStream::from_std(client).expect("tokio uds");
        let creds = tokio_stream.peer_cred().expect("peer_cred");
        drop(server);
        drop(tokio_stream);
        creds
    }

    #[tokio::test]
    async fn forge_ucred_for_test_returns_running_uid() {
        // Document the test helper's behavior so future contributors know
        // the deny-uid tests assume the running uid != 9999.
        let creds = forge_ucred_for_test(0);
        // SAFETY: see resolve_listen_from_env in config.rs.
        assert_eq!(creds.uid(), unsafe { libc::getuid() });
    }

    #[tokio::test]
    async fn authorize_on_uds_path_allows_running_uid() {
        // Concrete deny/allow with the real running uid.
        // SAFETY: see resolve_listen_from_env in config.rs.
        let real_uid = unsafe { libc::getuid() };
        let mut state = make_state(Some(PERMIT_ALL));
        state.allowed_uids = Arc::from([real_uid]);
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/authorize")
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "action": "http.get",
                    "resource": "x"
                }))
                .unwrap(),
            ))
            .unwrap();
        request.extensions_mut().insert(forge_ucred_for_test(0));
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_contains_agent_id() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["agent_id"], "agent-123");
    }

    // ── AuthorizeRequest.dimensions wire shape ───────────────────

    /// A body without `dimensions` must still deserialise (backward compat).
    #[test]
    fn authorize_request_deserializes_without_dimensions() {
        let body = serde_json::json!({ "action": "http.get", "resource": "x" });
        let req: AuthorizeRequest = serde_json::from_value(body).expect("decode legacy body");
        assert!(req.dimensions.is_empty());
    }

    /// A body with `dimensions` populates the map.
    #[test]
    fn authorize_request_deserializes_with_dimensions() {
        let body = serde_json::json!({
            "action": "http.get",
            "resource": "x",
            "dimensions": { "account": "acme", "env": "prod" },
        });
        let req: AuthorizeRequest = serde_json::from_value(body).expect("decode dim body");
        assert_eq!(
            req.dimensions.get("account").map(String::as_str),
            Some("acme")
        );
        assert_eq!(req.dimensions.get("env").map(String::as_str), Some("prod"));
    }

    /// `merge_dimensions_into_context` precedence: `context` keys win over
    /// dimensions on collision. Mirrors the central `run_cedar` merge
    /// contract — operator's explicit context value is preserved.
    #[test]
    fn merge_dimensions_legacy_context_wins() {
        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let ctx = Some(serde_json::json!({ "account": "globex" }));
        let merged = merge_dimensions_into_context(ctx, &dims);
        assert_eq!(merged["account"], serde_json::json!("globex"));
    }

    /// Empty dimensions + `None` context → JSON `null` (unchanged from
    /// earlier behaviour where `body.context` was passed through verbatim).
    #[test]
    fn merge_dimensions_empty_passes_through() {
        let merged = merge_dimensions_into_context(None, &BTreeMap::new());
        assert_eq!(merged, serde_json::Value::Null);
    }

    /// Non-empty dimensions + `None` context → object containing the
    /// dimensions.
    #[test]
    fn merge_dimensions_builds_object_when_context_absent() {
        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let merged = merge_dimensions_into_context(None, &dims);
        assert_eq!(merged["account"], serde_json::json!("acme"));
    }

    // ── ADR-0014 / W03: decision_source vocabulary ───────────────────

    /// The PDP's canonical `decision_source` value is `"inproc"` per
    /// ADR-0014 § Decision 3. Regression guard: if anybody ever
    /// re-introduces `"local_pdp"`, this fails loudly.
    #[test]
    fn decision_source_constant_is_inproc() {
        assert_eq!(DECISION_SOURCE_PDP, "inproc");
    }

    /// Fresh-eval path: a permit-all policy → allow response carries
    /// `decision_source: "inproc"` on the wire.
    #[tokio::test]
    async fn authorize_response_carries_decision_source_inproc_on_allow() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "x" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
        assert_eq!(
            body["decision_source"], "inproc",
            "fresh-eval allow path must emit decision_source=\"inproc\" per ADR-0014: {body}"
        );
    }

    /// No-policy-loaded deny path: response carries
    /// `decision_source: "inproc"` (PDP is still the emitter — the deny
    /// happens locally without contacting central).
    #[tokio::test]
    async fn authorize_response_carries_decision_source_inproc_on_no_policy_deny() {
        let app = build_router(make_state(None));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "x" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny");
        assert_eq!(
            body["decision_source"], "inproc",
            "no-policy deny path must emit decision_source=\"inproc\" per ADR-0014: {body}"
        );
    }

    /// Cache-hit path: a second identical authorize call hits the
    /// decision cache (see `engine.rs` cache discipline) and must still
    /// emit `decision_source: "inproc"` on the wire. The PDP carries no
    /// per-path discrimination — cache-hit semantics belong in W03b's
    /// separate `cache_hit` column.
    #[tokio::test]
    async fn authorize_response_carries_decision_source_inproc_on_cache_hit() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        // Prime the cache.
        let _ = call_json(
            app.clone(),
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "doc-1" }),
        )
        .await;
        // Same tuple → cache hit on the second call.
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "doc-1" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
        assert_eq!(
            body["decision_source"], "inproc",
            "cache-hit allow path must emit decision_source=\"inproc\" per ADR-0014: {body}"
        );
    }

    /// JSON contract regression: serializing an `AuthorizeResponse` with
    /// `decision_source: Some("inproc")` produces the exact wire string
    /// `"decision_source":"inproc"` — not `null`, not missing, not the
    /// retired `"local_pdp"`.
    #[test]
    fn authorize_response_json_contains_inproc_string() {
        let resp = AuthorizeResponse {
            decision: "allow".to_string(),
            rule_id: None,
            reason: None,
            policy_hash: "abc".to_string(),
            evaluated_locally: true,
            latency_us: 0,
            advice: Vec::new(),
            deny_code: None,
            decision_source: Some(DECISION_SOURCE_PDP.to_string()),
            note: None,
            hitl_pending: false,
            enabled_addons: Vec::new(),
            bundle_loaded: true,
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        assert!(
            json.contains("\"decision_source\":\"inproc\""),
            "wire payload missing decision_source=\"inproc\": {json}"
        );
        assert!(
            !json.contains("\"local_pdp\""),
            "wire payload leaked legacy `local_pdp` vocabulary: {json}"
        );
    }

    // ── R45a: enabled_addons on /v1/authorize ───────────────────────────

    /// Build an `AppState` whose engine has loaded `PERMIT_ALL` with a bundle
    /// carrying the supplied `enabled_addons`. Mirrors `make_state` but lets
    /// the test populate the R38 add-on list.
    fn make_state_with_addons(addons: Vec<String>) -> AppState {
        let engine = Arc::new(crate::engine::LocalEngine::new());
        let bundle = crate::state::EnforcementBundle {
            enabled_addons: addons,
            ..crate::state::EnforcementBundle::default()
        };
        engine.load(PERMIT_ALL, bundle).unwrap();
        let syncer = Arc::new(
            crate::sync::PolicySyncer::new(
                "http://localhost:1".into(),
                "550e8400-e29b-41d4-a716-446655440000".into(),
                "test@example.com".into(),
                "viewer".into(),
                "00000000-0000-0000-0000-000000000001".into(),
                vec![0u8; 32],
            )
            .unwrap(),
        );
        AppState {
            engine,
            syncer,
            agent_id: "agent-123".into(),
            started_at: std::time::Instant::now(),
            service_token: None,
            allowed_uids: Arc::from([] as [u32; 0]),
            audit_shipper: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            // ENG-6 B1a: grace disabled (`0`) in tests; staleness tests that
            // enable the gate assert the immediate never-contacted deny.
            boot_grace_until_secs: 0,
        }
    }

    /// INTEG-B1: empty `enabled_addons` on a LOADED bundle must now be
    /// PRESENT on the wire as `[]` (not omitted), paired with
    /// `bundle_loaded: true`. This reverses the earlier
    /// `skip_serializing_if = "Vec::is_empty"` behaviour so the SDK can tell
    /// "all add-ons disabled" apart from "no bundle synced yet".
    #[tokio::test]
    async fn authorize_response_emits_empty_enabled_addons_when_loaded() {
        let app = build_router(make_state(Some(PERMIT_ALL)));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "x" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
        assert_eq!(
            body["enabled_addons"],
            serde_json::json!([]),
            "loaded bundle with no add-ons must emit enabled_addons:[]: {body}"
        );
        assert_eq!(body["bundle_loaded"], serde_json::json!(true));
    }

    /// Non-empty bundle `enabled_addons` → present on the wire, echoing the
    /// loaded add-on IDs verbatim.
    #[tokio::test]
    async fn authorize_response_carries_enabled_addons_when_present() {
        let app = build_router(make_state_with_addons(vec![
            "addon.policy.hitl".to_string(),
            "addon.policy.pii-advanced".to_string(),
        ]));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "x" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
        assert_eq!(
            body["enabled_addons"],
            serde_json::json!(["addon.policy.hitl", "addon.policy.pii-advanced"]),
            "enabled_addons must echo the loaded bundle's R38 add-on list: {body}"
        );
    }

    /// Batch path: each result echoes the loaded bundle's `enabled_addons`.
    #[tokio::test(flavor = "multi_thread")]
    async fn batch_results_carry_enabled_addons() {
        let app = build_router(make_state_with_addons(
            vec!["addon.policy.hitl".to_string()],
        ));
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({
                "requests": [
                    { "id": "r1", "action": "http.get", "resource": "x" }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(
            results[0]["enabled_addons"],
            serde_json::json!(["addon.policy.hitl"]),
            "batch result must echo the loaded bundle's enabled_addons: {body}"
        );
    }

    /// `loaded_enabled_addons` accessor: empty when no policy loaded
    /// (fail-OPEN per the R38 contract).
    #[test]
    fn loaded_enabled_addons_empty_without_policy() {
        let engine = crate::engine::LocalEngine::new();
        assert!(engine.loaded_enabled_addons().is_empty());
    }

    // ── W02 / C-3: HITL grants come from central only ──────────────────
    //
    // A `require_hitl` hold is released by a grant central issues after a
    // human approves (SSE `hitl_grant`, or the bundle's `hitl_grants` on
    // catch-up). The agent is a legitimate caller of this router, so the
    // router must offer it no way to record a grant of its own.

    /// A permit-all base with a `require_hitl` forbid on `tool:deploy`.
    const HITL_DEPLOY: &str = r#"permit (principal, action, resource);
@advice("require_hitl")
forbid (principal, action == Agentum::Action::"tool:deploy", resource);"#;

    fn deploy_args() -> serde_json::Value {
        serde_json::json!({ "env": "prod" })
    }

    fn deploy_authorize_body() -> serde_json::Value {
        serde_json::json!({
            "action": "tool:deploy",
            "resource": "deploy",
            "context": { "arguments": deploy_args() },
        })
    }

    /// The grant body an agent would POST to approve its own hold.
    fn self_grant_body() -> serde_json::Value {
        serde_json::json!({
            "agent_id": "agent-123",
            "tool": "deploy",
            "args_hash": crate::hitl::hash_args(&deploy_args()),
            "ttl_seconds": 300,
            "granted_by": "agent-123",
        })
    }

    /// Record a grant for `agent-123` the way central delivers one:
    /// `LocalEngine::record_hitl_grant`, the call both the SSE `hitl_grant`
    /// arm and the bundle's `hitl_grants` catch-up make.
    pub(super) fn central_grant(engine: &crate::engine::LocalEngine, tool: &str, args_hash: &str) {
        let now = chrono::Utc::now();
        engine.record_hitl_grant(
            crate::hitl::HitlGrantKey {
                agent_id: "agent-123".to_string(),
                tool: tool.to_string(),
                args_hash: args_hash.to_string(),
            },
            crate::hitl::HitlGrantValue {
                granted_by: "operator@example.com".to_string(),
                granted_at: now,
                expires_at: now + chrono::Duration::seconds(300),
            },
        );
    }

    /// Send `method uri` with `body` and optional bearer / peer credentials;
    /// return the status and the JSON body (`Null` when the body is empty or
    /// not JSON).
    async fn send(
        app: Router,
        method: Method,
        uri: &str,
        body: serde_json::Value,
        bearer: Option<&str>,
        ucred: Option<tokio::net::unix::UCred>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("Content-Type", "application/json");
        if let Some(token) = bearer {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let mut request = builder
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();
        if let Some(creds) = ucred {
            request.extensions_mut().insert(creds);
        }
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// The agent, holding the PDP's own credential, tries to approve its own
    /// `require_hitl` hold over every grant route; each attempt is refused
    /// and the hold stands. `ucred` is `Some` on the UDS transport.
    async fn assert_agent_cannot_self_grant(
        app: Router,
        bearer: Option<&str>,
        ucred: Option<tokio::net::unix::UCred>,
    ) {
        // The hold: a `require_hitl` deny, flagged pending.
        let (status, body) = send(
            app.clone(),
            Method::POST,
            "/v1/authorize",
            deploy_authorize_body(),
            bearer,
            ucred,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["hitl_pending"], true, "{body}");

        // Self-approval with the agent's own credential.
        let (status, body) = send(
            app.clone(),
            Method::POST,
            "/v1/hitl/grant",
            self_grant_body(),
            bearer,
            ucred,
        )
        .await;
        assert!(
            !status.is_success(),
            "an agent-presented grant must be refused, got {status}: {body}"
        );
        let key = "0".repeat(64);
        let (status, body) = send(
            app.clone(),
            Method::DELETE,
            &format!("/v1/hitl/grant/{key}"),
            serde_json::json!({ "agent_id": "agent-123", "tool": "deploy", "args_hash": "h" }),
            bearer,
            ucred,
        )
        .await;
        assert!(
            !status.is_success(),
            "the agent must not manage grants, got {status}: {body}"
        );

        // The hold still stands.
        let (status, body) = send(
            app,
            Method::POST,
            "/v1/authorize",
            deploy_authorize_body(),
            bearer,
            ucred,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["hitl_pending"], true, "{body}");
        assert_ne!(body["note"], "hitl_grant_consumed", "{body}");
    }

    /// C-3, TCP transport: the agent holds the service bearer token (it is
    /// how it calls `/v1/authorize`); with it, it still cannot grant itself.
    /// A grant central delivers afterwards does release the hold.
    #[tokio::test]
    async fn agent_bearer_cannot_self_grant_hitl() {
        let mut state = make_state(Some(HITL_DEPLOY));
        state.service_token = Some(Arc::from("agent-token"));
        let engine = Arc::clone(&state.engine);
        let app = build_router_with_auth(state, TransportAuth::ServiceToken);

        assert_agent_cannot_self_grant(app.clone(), Some("agent-token"), None).await;

        // Positive control: central's approval releases the same hold.
        central_grant(&engine, "deploy", &crate::hitl::hash_args(&deploy_args()));
        let (status, body) = send(
            app,
            Method::POST,
            "/v1/authorize",
            deploy_authorize_body(),
            Some("agent-token"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], "allow", "{body}");
        assert_eq!(body["note"], "hitl_grant_consumed", "{body}");
    }

    /// C-3, UDS transport: the agent runs as an allowed uid (peer
    /// credentials, no bearer); it still cannot grant itself.
    #[tokio::test]
    async fn agent_peer_cred_cannot_self_grant_hitl() {
        // SAFETY: see resolve_listen_from_env in config.rs.
        let real_uid = unsafe { libc::getuid() };
        let mut state = make_state(Some(HITL_DEPLOY));
        state.allowed_uids = Arc::from([real_uid]);
        let app = build_router_with_auth(state, TransportAuth::PeerCred);
        assert_agent_cannot_self_grant(app, None, Some(forge_ucred_for_test(real_uid))).await;
    }

    /// A central grant short-circuits the matching tool call to `allow`
    /// with `note: "hitl_grant_consumed"`, and only that call: other
    /// arguments still meet the hold.
    #[tokio::test]
    async fn central_grant_then_authorize_short_circuits() {
        let state = make_state(Some(HITL_DEPLOY));
        let engine = Arc::clone(&state.engine);
        let app = build_router(state);
        central_grant(&engine, "deploy", &crate::hitl::hash_args(&deploy_args()));

        let (status, body) = call_json(
            app.clone(),
            Method::POST,
            "/v1/authorize",
            serde_json::json!({
                "principal": "agent-123",
                "action": "tool:deploy",
                "resource": "deploy",
                // The grant key hashes `context["arguments"]` only (GR-07);
                // session_id et al. are ignored by the grant lookup.
                "context": { "arguments": deploy_args(), "session_id": "s1" },
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
        assert_eq!(body["note"], "hitl_grant_consumed");
        // ADR-0014: decision_source remains "inproc" even on grant hits.
        assert_eq!(body["decision_source"], "inproc");

        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({
                "action": "tool:deploy",
                "resource": "deploy",
                "context": { "arguments": { "env": "staging" } },
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["hitl_pending"], true, "{body}");
    }

    // ── VG-01: stale-bundle fail-CLOSED gate ───────────────────────────

    /// (d) With the gate enabled and central NEVER contacted this session
    /// (clock `0`), `/v1/authorize` denies with `deny_stale_bundle` (fail closed)
    /// instead of the ordinary `deny_no_policy` — deterministic, no sleep needed.
    #[tokio::test]
    async fn authorize_stale_gate_no_bundle_denies_stale() {
        let mut state = make_state(None);
        state.max_staleness_secs = Some(120);
        // Default clock is 0 (never contacted) → fail closed.
        let app = build_router(state);
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "http.get", "resource": "x" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny");
        assert_eq!(body["deny_code"], "deny_stale_bundle");
    }

    /// (d) With the gate enabled and the last successful contact older than the
    /// window, `/v1/authorize` denies with `deny_stale_bundle` even though the
    /// loaded policy is `permit(...)` — central has gone dark, fail closed.
    #[tokio::test]
    async fn authorize_stale_gate_stale_contact_denies_stale() {
        let mut state = make_state(Some(PERMIT_ALL));
        state.max_staleness_secs = Some(120);
        // Last successful contact was 200s ago — past the 120s window.
        state.sync_clock.store(
            chrono::Utc::now().timestamp() - 200,
            std::sync::atomic::Ordering::Relaxed,
        );
        let app = build_router(state);
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "anything", "resource": "stuff" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["decision"], "deny",
            "a permit-all bundle behind stale contact must still deny: {body}"
        );
        assert_eq!(body["deny_code"], "deny_stale_bundle");
    }

    /// VG-01b REGRESSION (end-to-end): with the gate enabled at the strictest 1s
    /// window and the last successful contact FRESH (clock == now), `/v1/authorize`
    /// ALLOWS even though the loaded bundle's own `synced_at` is arbitrarily old.
    /// Pre-fix (VG-01 keyed on `synced_at`) a STABLE policy denied all traffic
    /// after the window with central perfectly healthy — this test locks the fix.
    #[tokio::test]
    async fn authorize_stale_gate_fresh_contact_allows_old_bundle() {
        let mut state = make_state(Some(PERMIT_ALL));
        state.max_staleness_secs = Some(1);
        // Age the loaded bundle content past the 1s window...
        std::thread::sleep(std::time::Duration::from_millis(1_200));
        // ...but central was just contacted (fresh last-contact clock).
        state.sync_clock.store(
            chrono::Utc::now().timestamp(),
            std::sync::atomic::Ordering::Relaxed,
        );
        let app = build_router(state);
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "anything", "resource": "stuff" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["decision"], "allow",
            "fresh contact must NOT be stale even with an old bundle (VG-01b): {body}"
        );
    }

    /// Default-OFF: with the gate DISABLED, an old (or absent) bundle behaves
    /// exactly as legacy — a permit-all bundle still allows regardless of age.
    #[tokio::test]
    async fn authorize_stale_gate_disabled_is_noop() {
        // Gate off (default). A permit-all bundle allows even after a delay.
        let state = make_state(Some(PERMIT_ALL));
        assert!(state.max_staleness_secs.is_none());
        let app = build_router(state);
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize",
            serde_json::json!({ "action": "anything", "resource": "stuff" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "allow");
    }

    /// Batch path fails closed for every item when the bundle is stale.
    #[tokio::test]
    async fn batch_stale_gate_denies_all_items() {
        let mut state = make_state(None);
        state.max_staleness_secs = Some(120);
        let app = build_router(state);
        let (status, body) = call_json(
            app,
            Method::POST,
            "/v1/authorize/batch",
            serde_json::json!({
                "requests": [
                    { "id": "r1", "action": "http.get", "resource": "x" },
                    { "id": "r2", "action": "http.post", "resource": "y" }
                ]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        for r in results {
            assert_eq!(r["decision"], "deny");
            assert_eq!(r["deny_code"], "deny_stale_bundle");
        }
    }

    /// `/v1/health` reports `stale: true` + `status: "degraded"` when the gate
    /// is enabled and the loaded bundle is aged past the window; the disabled
    /// gate leaves health `"ok"` and `stale: false`.
    #[tokio::test]
    async fn health_reports_stale_when_gate_fires() {
        // Disabled gate: a loaded bundle is healthy ("ok", not stale).
        let ok_state = make_state(Some(PERMIT_ALL));
        let (status, body) = {
            let app = build_router(ok_state);
            let resp = app
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/v1/health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let s = resp.status();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (
                s,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            )
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["stale"], false);

        // Enabled gate + stale last-contact: degraded + stale, with the age
        // sourced from the last-contact clock (VG-01b), not the bundle content.
        let mut stale_state = make_state(Some(PERMIT_ALL));
        stale_state.max_staleness_secs = Some(1);
        stale_state.sync_clock.store(
            chrono::Utc::now().timestamp() - 5,
            std::sync::atomic::Ordering::Relaxed,
        );
        let app = build_router(stale_state);
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // Still HTTP 200 (a policy is loaded), but flagged stale/degraded.
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["stale"], true);
        assert!(body["bundle_age_secs"].as_u64().unwrap() >= 2);
    }
}

// ─── R23 §7: `/v1/authorize` rebuilds the caller's context ──────────────────
#[cfg(test)]
mod r23_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn state_with(engine: Arc<crate::engine::LocalEngine>) -> AppState {
        let mut state = super::tests::make_state(None);
        state.engine = engine;
        state
    }

    async fn post(app: Router, uri: &str, body: serde_json::Value) -> serde_json::Value {
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("json")
    }

    fn github_bundle(registered: bool) -> crate::state::EnforcementBundle {
        let mut bundle = crate::state::EnforcementBundle {
            mcp_fence_enabled: false,
            ..crate::state::EnforcementBundle::default()
        };
        if registered {
            bundle.mcp_servers.insert(
                "github".to_string(),
                agentum_policy_bundle::McpServerManifest {
                    name: "github".to_string(),
                    url: String::new(),
                    server_id: Some("sid-github".to_string()),
                    description: None,
                    auth_type: None,
                    auth_header_name: None,
                    status: None,
                    credential: None,
                },
            );
        }
        bundle
    }

    const PERMIT_GITHUB: &str =
        r#"permit (principal, action in Agentum::Action::"tool:mcp:github:*", resource);"#;

    /// A caller that claims `context.mcp.server = "github"` for a server the
    /// bundle does not register gets no canonical membership: the claim is
    /// rebuilt from the registry (`~github`).
    #[tokio::test]
    async fn authorize_untrusted_context_cannot_claim_mcp_identity() {
        let request = serde_json::json!({
            "action": "tool:mcp__github__create_issue",
            "resource": "*",
            "context": {
                "mcp": { "server": "github", "tool": "create_issue", "registered": true },
                "arguments": { "repo": "acme/x" }
            }
        });

        // The claim, taken as it is, would satisfy the permit.
        let engine = Arc::new(crate::engine::LocalEngine::new());
        engine
            .load(PERMIT_GITHUB, github_bundle(false))
            .expect("loads");
        let claimed = engine.authorize_with_context(
            "agent-123",
            "tool:mcp__github__create_issue",
            "*",
            &request["context"],
        );
        assert_eq!(claimed.decision, "allow", "the raw claim would be honoured");

        // Through `/v1/authorize` it is not.
        let body = post(
            build_router(state_with(Arc::clone(&engine))),
            "/v1/authorize",
            request.clone(),
        )
        .await;
        assert_eq!(body["decision"], "deny", "{body}");

        // When central registered `github`, the same call is a member.
        let engine = Arc::new(crate::engine::LocalEngine::new());
        engine
            .load(PERMIT_GITHUB, github_bundle(true))
            .expect("loads");
        let body = post(build_router(state_with(engine)), "/v1/authorize", request).await;
        assert_eq!(body["decision"], "allow", "{body}");
    }

    /// A grant central issued over the RAW arguments still allows after
    /// the context is projected: a string over 512 bytes, a nested object,
    /// and `null` arguments.
    #[tokio::test]
    async fn hitl_grant_matches_with_projected_arguments() {
        let raw_cases = [
            serde_json::json!({ "content": "y".repeat(900), "file_path": "/tmp/a" }),
            serde_json::json!({ "cfg": { "a": { "b": { "c": { "d": { "e": 1 } } } } }, "n": null }),
            serde_json::Value::Null,
        ];
        for raw in raw_cases {
            let engine = Arc::new(crate::engine::LocalEngine::new());
            engine
                .load(
                    "forbid (principal, action, resource);",
                    crate::state::EnforcementBundle::default(),
                )
                .expect("loads");
            super::tests::central_grant(&engine, "Write", &crate::hitl::hash_args(&raw));
            let app = build_router(state_with(engine));
            let body = post(
                app.clone(),
                "/v1/authorize",
                serde_json::json!({
                    "action": "tool:Write",
                    "resource": "*",
                    "context": { "arguments": raw.clone() }
                }),
            )
            .await;
            assert_eq!(body["decision"], "allow", "{raw}: {body}");
            assert_eq!(body["note"], "hitl_grant_consumed", "{raw}");
            // Other arguments do not match the grant.
            let body = post(
                app,
                "/v1/authorize",
                serde_json::json!({
                    "action": "tool:Write",
                    "resource": "*",
                    "context": { "arguments": { "other": true } }
                }),
            )
            .await;
            assert_eq!(body["decision"], "deny", "{body}");
        }
    }

    fn engine_with(
        policy: &str,
        bundle: crate::state::EnforcementBundle,
    ) -> Arc<crate::engine::LocalEngine> {
        let engine = Arc::new(crate::engine::LocalEngine::new());
        engine.load(policy, bundle).expect("loads");
        engine
    }

    async fn decide(
        app: Router,
        action: &str,
        resource: &str,
        context: serde_json::Value,
    ) -> serde_json::Value {
        post(
            app,
            "/v1/authorize",
            serde_json::json!({ "action": action, "resource": resource, "context": context }),
        )
        .await
    }

    /// `/v1/authorize` describes a tool call as R22 and central
    /// `/sdk/evaluate` do: the descriptor's role facts (`files`) are in the
    /// base context, and a forbid on a program the shell call runs denies
    /// it — on the single route and on the batch route.
    #[tokio::test(flavor = "multi_thread")]
    async fn authorize_tool_call_has_descriptor_facts_and_program_forbids() {
        let policy = r#"permit (principal, action, resource);
forbid (principal, action, resource)
when { context has files && context.files.joined like "*/etc/*" };
forbid (principal, action in Agentum::Action::"tool:Bash:kubectl:*", resource)
when { context.verb == "delete" };"#;
        let app = build_router(state_with(engine_with(
            policy,
            crate::state::EnforcementBundle::default(),
        )));
        let write =
            |path: &str| serde_json::json!({ "arguments": { "file_path": path, "content": "x" } });
        let body = decide(app.clone(), "tool:Write", "*", write("/etc/passwd")).await;
        assert_eq!(body["decision"], "deny", "{body}");
        let body = decide(app.clone(), "tool:Write", "*", write("/tmp/notes")).await;
        assert_eq!(body["decision"], "allow", "{body}");

        let bash = |cmd: &str| serde_json::json!({ "arguments": { "command": cmd } });
        let body = decide(app.clone(), "tool:Bash", "*", bash("kubectl delete pod x")).await;
        assert_eq!(body["decision"], "deny", "{body}");
        assert!(
            body["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with("tool:Bash:kubectl:delete: ")),
            "{body}"
        );
        assert!(body["rule_id"].is_string(), "{body}");
        let body = decide(app.clone(), "tool:Bash", "*", bash("kubectl get pods")).await;
        assert_eq!(body["decision"], "allow", "{body}");

        let batch = post(
            app,
            "/v1/authorize/batch",
            serde_json::json!({ "requests": [
                { "id": "a", "action": "tool:Bash", "resource": "*", "context": bash("kubectl delete pod x") },
                { "id": "b", "action": "tool:Bash", "resource": "*", "context": bash("kubectl get pods") },
                { "id": "c", "action": "tool:Write", "resource": "*", "context": write("/etc/hosts") }
            ] }),
        )
        .await;
        let decisions: Vec<&str> = batch["results"]
            .as_array()
            .map(|r| r.iter().filter_map(|x| x["decision"].as_str()).collect())
            .unwrap_or_default();
        assert_eq!(decisions, ["deny", "allow", "deny"], "{batch}");
    }

    /// Program requests are FORBID-ONLY on the SDK plane: no permit for
    /// `tool:Bash:ls`, or an unrelated permit that errors on the program
    /// request, never denies a call the base request allows.
    #[tokio::test]
    async fn authorize_program_requests_are_forbid_only() {
        let policy = r#"permit (principal, action == Agentum::Action::"tool:Bash", resource);
permit (principal, action, resource) when { context.arguments.repo == "x" };"#;
        let app = build_router(state_with(engine_with(
            policy,
            crate::state::EnforcementBundle::default(),
        )));
        for cmd in ["ls -la", "kubectl get pods | grep web", "eval \"$X\""] {
            let body = decide(
                app.clone(),
                "tool:Bash",
                "*",
                serde_json::json!({ "arguments": { "command": cmd } }),
            )
            .await;
            assert_eq!(body["decision"], "allow", "{cmd}: {body}");
        }
    }

    /// A human approved this exact call: the consumed grant is not undone by
    /// the program check (the `require_hitl` forbid that asked for it).
    #[tokio::test]
    async fn authorize_hitl_grant_covers_program_requests() {
        let policy = r#"permit (principal, action, resource);
@advice("require_hitl")
forbid (principal, action in Agentum::Action::"tool:Bash:kubectl:*", resource)
when { context.verb == "delete" };"#;
        let engine = engine_with(policy, crate::state::EnforcementBundle::default());
        let app = build_router(state_with(Arc::clone(&engine)));
        let args = serde_json::json!({ "command": "kubectl delete pod x" });
        let ctx = serde_json::json!({ "arguments": args.clone() });
        let body = decide(app.clone(), "tool:Bash", "*", ctx.clone()).await;
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["hitl_pending"], true, "{body}");
        super::tests::central_grant(&engine, "Bash", &crate::hitl::hash_args(&args));
        let body = decide(app, "tool:Bash", "*", ctx).await;
        assert_eq!(body["decision"], "allow", "{body}");
        assert_eq!(body["note"], "hitl_grant_consumed", "{body}");
    }

    /// `mcp.tool.call` on the canonical resource `mcp/<sid>/<tool>` is under
    /// `tool:mcp:<server>:<tool>` when `<sid>` is a registered server.
    #[tokio::test]
    async fn authorize_mcp_tool_call_resource_has_canonical_chain() {
        let policy = r#"permit (principal, action, resource);
forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
when { context.mcp.tool == "delete_repo" };"#;
        let app = build_router(state_with(engine_with(policy, github_bundle(true))));
        for ctx in [
            serde_json::json!({}),
            serde_json::json!({ "mcp_server_name": "github" }),
        ] {
            let body = decide(
                app.clone(),
                "mcp.tool.call",
                "mcp/sid-github/delete_repo",
                ctx.clone(),
            )
            .await;
            assert_eq!(body["decision"], "deny", "{ctx}: {body}");
            let body = decide(
                app.clone(),
                "mcp.tool.call",
                "mcp/sid-github/list_issues",
                ctx.clone(),
            )
            .await;
            assert_eq!(body["decision"], "allow", "{ctx}: {body}");
        }
        // A server id the bundle does not register is not `github`.
        let body = decide(
            app,
            "mcp.tool.call",
            "mcp/sid-other/delete_repo",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(body["decision"], "allow", "{body}");
    }

    /// Pins the behaviour for an identity dimension named like a context v3
    /// key (`env`): it is NOT in the Cedar context (the facet's value is),
    /// the drop is counted and logged, and the load reports it as
    /// `reserved_dimension`. A dimension with a free name (`region`) keeps
    /// its value. Whether central should refuse such names is open (R23
    /// review).
    #[tokio::test]
    async fn authorize_reserved_dimension_is_not_in_context() {
        let policy = r#"permit (principal, action, resource)
when { (context has env && context.env == "prod") || (context has region && context.region == "eu") };"#;
        let bundle = crate::state::EnforcementBundle {
            schema_overlay: serde_json::from_value(serde_json::json!({
                "dimensions": [ { "attribute": "env" }, { "attribute": "region" } ]
            }))
            .expect("overlay"),
            ..crate::state::EnforcementBundle::default()
        };
        let engine = engine_with(policy, bundle);
        let report = engine.policy_validation_report().expect("reported");
        assert!(report.warnings >= 1, "{report:?}");
        let app = build_router(state_with(engine));
        let call = |dims: serde_json::Value| {
            post(
                app.clone(),
                "/v1/authorize",
                serde_json::json!({ "action": "http.get", "resource": "*", "dimensions": dims }),
            )
        };
        let body = call(serde_json::json!({ "env": "prod" })).await;
        assert_eq!(
            body["decision"], "deny",
            "`env` is the builders' key: {body}"
        );
        let body = call(serde_json::json!({ "region": "eu" })).await;
        assert_eq!(body["decision"], "allow", "{body}");
    }
}
