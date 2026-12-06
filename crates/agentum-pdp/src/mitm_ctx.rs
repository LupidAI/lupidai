//! R22 — `MitmContext` impl for the LLM reverse-proxy plane.
//!
//! `agentum_mitm_core::body_filter::{filter_non_streaming_body, filter_sse_stream}`
//! are generic over the `MitmContext` trait. This module supplies the PDP's
//! concrete impl: it owns the proxy mode (`enforce`/`observe`) and the audit
//! shipper handle the `emit_*` hooks forward to. There are no Gate-3
//! argument rules (R23 §8): a rule on tool arguments is a Cedar rule.
//!
//! The PDP is **not** a TLS-minting MITM (ADR-0011: plaintext on loopback,
//! the proxy makes the upstream TLS connection itself). So `local_ca()` is a
//! stub that is never reached on the proxy path — the body-filter helpers
//! only touch the accessors the LLM/MCP tool-call path needs
//! (`gateway_mode`, the `emit_*` hooks). This mirrors the
//! `McpMitmAdapter` STUB_LOCAL_CA pattern (`crates/agentum-mcp/src/mcp_mitm.rs`)
//! but uses a graceful `Lazy` fallback rather than panicking on generate
//! failure, since the CA is never used.

use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::GovernancePosture;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved};
use once_cell::sync::Lazy;

use crate::audit_shipper::{AuditEventPayload, AuditShipper};
use crate::server::DECISION_SOURCE_PROXY;

/// Process-wide stub CA. The proxy plane never mints leaf certs (the proxy
/// connects to the real upstream over its own TLS), so this is purely to
/// satisfy the `MitmContext::local_ca` accessor. `LocalCa::generate()` can
/// fail (entropy / keygen); on failure we fall back to a never-valid empty
/// CA so the process keeps running — the value is never used for issuance.
static STUB_LOCAL_CA: Lazy<LocalCa> = Lazy::new(|| {
    // The proxy path never calls `local_ca()`. If generate fails we still
    // must return *something* typed `LocalCa`; a second generate attempt is
    // the only constructor, so we surface a clear panic ONLY in the
    // can't-ever-happen double-failure case. debug_assert documents the
    // invariant for maintainers.
    match LocalCa::generate() {
        Ok(ca) => ca,
        Err(e) => {
            debug_assert!(
                false,
                "stub LocalCa generate failed (never used on proxy path): {e}"
            );
            // Last-resort retry; if this also fails the process is in a
            // degenerate state and a panic in lazy-init is acceptable —
            // this branch is unreachable on any healthy host and the value
            // is never read by the proxy.
            LocalCa::generate().expect("stub LocalCa generate (retry) — never used on proxy path")
        }
    }
});

static STUB_LLM_EXTRAS: Lazy<LlmDomainExtras> = Lazy::new(LlmDomainExtras::from_env_and_file);

/// GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — map the core, bundle-carried
/// `Option<GovernancePosture>` to the `agentum-llm-filter` crate-local enum the
/// body parser's `EvalContext` uses. The two enums are intentionally separate
/// (the filter crate has NO `agentum-core` dep so it can ship to shield-proxy);
/// the R22 caller is the bridge.
///
/// * `None` → [`fence_default_posture`] — `Inherit` by default (preserving the
///   EXACT legacy fence, byte-for-byte), overridable per DEPLOYMENT.
/// * `Some(Observe)` → `Observe`.
/// * `Some(Enforce)` → `Enforce`.
fn map_core_posture(
    posture: Option<agentum_core::models::agent::GovernancePosture>,
) -> GovernancePosture {
    use agentum_core::models::agent::GovernancePosture as Core;
    match posture {
        None => fence_default_posture(),
        Some(Core::Observe) => GovernancePosture::Observe,
        Some(Core::Enforce) => GovernancePosture::Enforce,
    }
}

/// FENCE — deployment-level default posture for agents whose bundle carries
/// NO explicit `governance_posture`. Reads `PDP_FENCE_DEFAULT_POSTURE`:
///
/// * unset / anything unrecognised / `inherit` → `Inherit` (**default**, and the
///   pre-existing behaviour: an EMPTY `declared_tools` set passes every tool).
/// * `observe` → `Observe` (never blocks; flags `would_block` for learning).
/// * `enforce` → `Enforce` (**default-deny**: an empty `declared_tools` set
///   denies ALL tools rather than being read as "unconstrained").
///
/// WHY THIS EXISTS. Gate-1 in `agentum-llm-filter::sse` treats `Inherit` + empty
/// `declared_tools` as "tool set not yet provisioned" and lets every tool
/// through. That back-compat choice is deliberate and correct for upgrades — but
/// it means the response-side tool fence (the load-bearing control) is **INERT**
/// for any agent that never adopted the governance lifecycle, which is the
/// default state of a freshly-onboarded agent. Rather than change legacy
/// semantics (a breaking flip for every existing install), a deployment that
/// wants default-deny opts in here. `Enforce` on this knob is the recommended
/// setting for a governed fleet; pair it with the observe→promote loop so a real
/// `declared_tools` set exists before flipping.
fn fence_default_posture() -> GovernancePosture {
    match std::env::var("PDP_FENCE_DEFAULT_POSTURE")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("enforce") => GovernancePosture::Enforce,
        Some("observe") => GovernancePosture::Observe,
        // `inherit`, empty, unset, or an unrecognised value → legacy behaviour.
        _ => GovernancePosture::Inherit,
    }
}

/// FENCE — emit a ONE-TIME warning when the effective Gate-1 configuration
/// cannot block anything, so an inert fence can never be silently mistaken for
/// an enforcing one. Called from the proxy once per bundle generation.
///
/// The inert combination is `Inherit` + an empty declared-tool set: Gate-1's
/// `Inherit` arm only denies when the set is NON-empty, so with an empty set
/// every tool call passes Gate-1 (Gate-2/Gate-3 may still act, but the
/// declared-tools allowlist — the capability the fleet is sold on — is off).
pub fn warn_if_fence_inert(
    posture: Option<agentum_core::models::agent::GovernancePosture>,
    declared_tools_len: usize,
) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let effective = map_core_posture(posture);
    if effective == GovernancePosture::Inherit
        && declared_tools_len == 0
        && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        tracing::warn!(
            "R22 tool fence is INERT: governance_posture is unset (→ Inherit) and \
             declared_tools is EMPTY, so Gate-1 passes EVERY tool call. Set the agent's \
             posture to Enforce centrally, or set PDP_FENCE_DEFAULT_POSTURE=enforce on \
             this sidecar, once a declared_tools set exists (observe→promote)."
        );
    }
}

/// `MitmContext` for the PDP reverse-proxy plane.
pub struct PdpMitmContext {
    /// DLP-2 — the DLP scope for this request, resolved from the bundle's
    /// `identity_model_primary_key` dimension (the SAME key `dlp_by_scope` uses
    /// for the per-scope DLP *action*, so detection and action never disagree).
    /// `None` = use the process-wide detector, which is every single-tenant
    /// deployment.
    dlp_scope: Option<String>,
    /// `PDP_PROXY_MODE` — `Enforce` rewrites blocked tool calls; `Observe`
    /// runs the full pipeline + audit but never rewrites.
    mode: GatewayMode,
    /// Audit shipper handle the `emit_*` hooks forward to.
    shipper: AuditShipper,
    /// Per-request identity dimensions (R29) — populated from the request's
    /// `IdentityCtx.dimensions` (the `x-agentum-dimensions` header). The three
    /// `emit_*` hooks stamp this onto every tool-decision audit row so the
    /// per-tool rows (`llm_tool_call_blocked`/`_allowed`/`_observed`) carry the
    /// same `customer_id`/`user_id` the surrounding `llm_call`/`llm_end`
    /// lifecycle events do.
    dimensions: std::collections::BTreeMap<String, String>,
    /// eP0d — per-request end-user id (from `X-Agentum-User-Id` / the request
    /// body's `user` field). Threaded so response-side blocked rows (the
    /// tool-call decisions) carry the same end-user
    /// attribution the request-side `llm_call` / `llm_end` rows do. `None` when
    /// the request had no resolvable end-user identity (agent-only traffic).
    user_id: Option<String>,
    /// SCHEMA-DIM-PII-R22 — the `pii_key_id` fingerprint stamped on the
    /// tool-decision audit rows when `dimensions` above carries Stage-A-masked
    /// values (the proxy threads `IdentityCtx.masked_dimensions` +
    /// `IdentityCtx.pii_key_id` into `with_identity`). `None` when no dimension
    /// was masked. Mirrors the request-side `llm_call` / `llm_end` rows.
    pii_key_id: Option<String>,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — the agent's governance posture,
    /// mapped from the live bundle's `governance_posture`. Threaded into the
    /// body parser's Gate-1 declared-tools fence (via `MitmContext::
    /// governance_posture`). Defaults to `Inherit` (the EXACT legacy fence) for
    /// every existing constructor; only `with_posture` sets a real value. A
    /// bundle with no posture (`None`) maps to `Inherit`, so an agent that has
    /// not adopted the lifecycle is byte-for-byte unchanged on the R22 plane.
    posture: GovernancePosture,
}

impl PdpMitmContext {
    /// Build a context. (R23 §8: there are no argument rules any more; a
    /// tool call's arguments are Cedar facts.)
    pub fn new(mode: GatewayMode, shipper: AuditShipper) -> Self {
        Self::with_dimensions(mode, shipper, Default::default())
    }

    /// As [`PdpMitmContext::new`], but threads the request's identity
    /// dimensions (R29) so the `emit_*` hooks stamp them onto every tool
    /// decision/observed audit row.
    pub fn with_dimensions(
        mode: GatewayMode,
        shipper: AuditShipper,
        dimensions: std::collections::BTreeMap<String, String>,
    ) -> Self {
        Self::with_identity(mode, shipper, dimensions, None)
    }

    /// As [`PdpMitmContext::with_identity`], but also threads the
    /// SCHEMA-DIM-PII-R22 `pii_key_id` fingerprint so the tool-decision audit
    /// rows carry it whenever the supplied `dimensions` are Stage-A-masked.
    pub fn with_identity_pii(
        mode: GatewayMode,
        shipper: AuditShipper,
        dimensions: std::collections::BTreeMap<String, String>,
        user_id: Option<String>,
        pii_key_id: Option<String>,
    ) -> Self {
        let mut ctx = Self::with_identity(mode, shipper, dimensions, user_id);
        ctx.pii_key_id = pii_key_id;
        ctx
    }

    /// As [`PdpMitmContext::with_dimensions`], but also threads the request's
    /// end-user id (eP0d) so response-side blocked/redaction rows carry the
    /// same end-user attribution as the request-side `llm_call` / `llm_end`
    /// rows.
    pub fn with_identity(
        mode: GatewayMode,
        shipper: AuditShipper,
        dimensions: std::collections::BTreeMap<String, String>,
        user_id: Option<String>,
    ) -> Self {
        Self {
            dlp_scope: None,
            mode,
            shipper,
            dimensions,
            user_id,
            pii_key_id: None,
            // Inherit = the EXACT legacy fence. `with_posture` overrides this
            // from the bundle when the agent has adopted the lifecycle.
            posture: GovernancePosture::Inherit,
        }
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — as
    /// [`PdpMitmContext::with_identity_pii`], but also threads the agent's
    /// governance posture (mapped from the bundle's `governance_posture`) so
    /// the body parser's Gate-1 declared-tools fence enforces it on the R22
    /// proxied-stream path.
    ///
    /// The mapping preserves the backward-compat invariant exactly:
    /// * bundle `None` → `Inherit` (legacy: empty declared = unconstrained,
    ///   non-empty blocks undeclared) — an agent that has NOT adopted the
    ///   lifecycle is byte-for-byte unchanged.
    /// * `Some(Observe)` → `Observe` (would-deny, never blocks).
    /// * `Some(Enforce)` → `Enforce` (default-deny; empty declared = deny-all).
    pub fn with_posture(
        mode: GatewayMode,
        shipper: AuditShipper,
        dimensions: std::collections::BTreeMap<String, String>,
        user_id: Option<String>,
        pii_key_id: Option<String>,
        posture: Option<agentum_core::models::agent::GovernancePosture>,
    ) -> Self {
        let mut ctx = Self::with_identity_pii(mode, shipper, dimensions, user_id, pii_key_id);
        ctx.posture = map_core_posture(posture);
        ctx
    }

    /// Forward a built event to the shipper. Shared by the three `emit_*`
    /// hooks so the wire shape stays uniform.
    fn ship(&self, event: AuditEventPayload) {
        self.shipper.send(event);
    }
}

impl PdpMitmContext {
    /// DLP-2 — attach the request's DLP scope. Builder-style so every existing
    /// constructor signature (and its call sites across the tests) is untouched.
    pub fn with_dlp_scope(mut self, scope: Option<&str>) -> Self {
        self.dlp_scope = scope.map(str::to_string);
        self
    }
}

impl MitmContext for PdpMitmContext {
    /// DLP-2 — see [`PdpMitmContext::with_dlp_scope`].
    fn dlp_scope(&self) -> Option<&str> {
        self.dlp_scope.as_deref()
    }
    fn local_ca(&self) -> &LocalCa {
        // Never reached on the proxy path; see STUB_LOCAL_CA.
        &STUB_LOCAL_CA
    }

    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &STUB_LLM_EXTRAS
    }

    fn gateway_mode(&self) -> GatewayMode {
        self.mode
    }

    fn governance_posture(&self) -> GovernancePosture {
        self.posture
    }

    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        None
    }

    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        let arg_hash_hex = event
            .arguments_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        self.ship(AuditEventPayload {
            session_id: event.session_id.unwrap_or_default().to_string(),
            event_type: "llm_tool_call_observed".to_string(),
            outcome: None,
            tool: Some(event.tool_name.to_string()),
            resource: None,
            detail: Some(serde_json::json!({
                "tool_call_id": event.tool_call_id,
                "arguments_hash": arg_hash_hex,
                "arguments_size_bytes": event.arguments_size_bytes,
                "provider": event.provider,
                "host": event.host,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: event.agent_id.unwrap_or_default().to_string(),
            policy_hash: None,
            // PE-6 — these MITM-context sub-events are emitted from the body
            // filter, outside `handle_proxy` where the loaded bundle is in
            // scope; no full-bundle hash to stamp here.
            bundle_hash: None,
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            dimensions: self.dimensions.clone(),
            // SCHEMA-DIM-PII-R22: stamp the masking fingerprint when the
            // threaded dimensions are Stage-A-masked.
            pii_key_id: self.pii_key_id.clone(),
            user_id: self.user_id.clone(),
            // US-3b: MITM sub-events carry no schema `display` dimension in
            // scope — the raw display value is captured request-side in R22's
            // `resolve_and_mask`, not on these MITM-derived rows.
            display_name_plain: None,
            // eP0b — masked request-prompt capture is request-side only (R22
            // `handle_proxy`); these response/tool-call events carry no prompt.
            messages: None,
            prompt_request_id: None,
            // eP1a — these MITM-context events are emitted outside the
            // `handle_proxy` turn correlation; no turn_id to thread.
            turn_id: None,
            // eP1b — latency is measured at the `handle_proxy` `llm_end` emit;
            // these MITM-context sub-events carry no turn latency.
            latency_ms: None,
            // eP1f — token/cost ride the gated `llm_turn_observed` carrier only;
            // these MITM-context sub-events carry none.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
    }

    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
        // F-6 / F-26 — observe-mode would-block must NOT be labelled `blocked`.
        // In Observe posture the response-side strip PASSES the tool through
        // (`would_block == true`), so labelling it `llm_tool_call_blocked` /
        // `blocked` over-reports enforcement and fires false CRITICAL "Tool Call
        // Blocked" alerts. Branch the event_type + outcome on `would_block`
        // FIRST: a learning-mode (would-block) call audits as
        // `llm_tool_call_observed` / `would_block`. Only a genuine enforce deny
        // (`!allowed && !would_block`) keeps the `blocked` label.
        let (event_type, outcome) = if decision.would_block {
            ("llm_tool_call_observed", "would_block")
        } else if decision.allowed {
            ("llm_tool_call_allowed", "allowed")
        } else {
            ("llm_tool_call_blocked", "blocked")
        };
        // F-1: stamp the canonical `deny_code` on a genuine enforce block so the
        // response-side tool-fence row is queryable by `deny_code` exactly like
        // the Cedar preflight (`deny_cedar_policy`) and DLP (`deny_dlp`) deny
        // paths already are — previously this row left `deny_code` null and only
        // carried a free-text `reason`. Only a real block
        // (`!allowed && !would_block`) gets a code; allowed / would-block
        // (learning-mode) rows leave it null.
        let deny_code = if !decision.allowed && !decision.would_block {
            deny_code_for_tool_reason(decision.reason)
        } else {
            None
        };
        self.ship(AuditEventPayload {
            session_id: decision.session_id.unwrap_or_default().to_string(),
            event_type: event_type.to_string(),
            outcome: Some(outcome.to_string()),
            tool: Some(decision.tool_name.to_string()),
            // G2 — canonical MCP resource (`mcp/{server_id}/{tool}`) when the
            // decision concerned an MCP tool call; `None` for built-in / non-MCP
            // tools. This is the field that was previously hardcoded `None`,
            // discarding the resource `tool_call_allowed` already computed.
            resource: decision.resource.map(|r| r.to_string()),
            detail: Some(serde_json::json!({
                "tool_call_id": decision.tool_call_id,
                "reason": decision.reason,
                "provider": decision.provider,
                "streaming": decision.streaming,
                "mode": format!("{:?}", decision.mode),
                "host": decision.host,
                // G2 — carry the canonical MCP server_id alongside the resource
                // (the `AuditEventPayload` has no dedicated column, so it rides
                // the detail JSON map). `null` for built-in / non-MCP tools.
                "server_id": decision.server_id,
                // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 2): persist the
                // observe-mode would-deny signal. The `AuditEventPayload` has no
                // dedicated column, so it rides the detail JSON map. `true` only
                // for an Observe-posture undeclared tool (allowed through, but
                // would have been denied) — makes learning mode queryable.
                "would_block": decision.would_block,
                // F-1: canonical deny_code (deny_declared_tools_mismatch /
                // deny_mcp_server_not_granted / deny_cedar_policy) on a genuine
                // block; null for allowed / would-block rows.
                "deny_code": deny_code,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: decision.agent_id.unwrap_or_default().to_string(),
            policy_hash: None,
            // PE-6 — these MITM-context sub-events are emitted from the body
            // filter, outside `handle_proxy` where the loaded bundle is in
            // scope; no full-bundle hash to stamp here.
            bundle_hash: None,
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            dimensions: self.dimensions.clone(),
            // SCHEMA-DIM-PII-R22: stamp the masking fingerprint when the
            // threaded dimensions are Stage-A-masked.
            pii_key_id: self.pii_key_id.clone(),
            user_id: self.user_id.clone(),
            // US-3b: MITM sub-events carry no schema `display` dimension in
            // scope — the raw display value is captured request-side in R22's
            // `resolve_and_mask`, not on these MITM-derived rows.
            display_name_plain: None,
            // eP0b — masked request-prompt capture is request-side only (R22
            // `handle_proxy`); these response/tool-call events carry no prompt.
            messages: None,
            prompt_request_id: None,
            // eP1a — these MITM-context events are emitted outside the
            // `handle_proxy` turn correlation; no turn_id to thread.
            turn_id: None,
            // eP1b — latency is measured at the `handle_proxy` `llm_end` emit;
            // these MITM-context sub-events carry no turn latency.
            latency_ms: None,
            // eP1f — token/cost ride the gated `llm_turn_observed` carrier only;
            // these MITM-context sub-events carry none.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
    }
}

/// F-1: map a tool-call decision's human-readable `reason` to the canonical
/// [`agentum_authz_core::DenyCode`] wire string, so a response-side tool-fence
/// block audits with the same `deny_code` the Cedar/DLP deny paths already
/// stamp. Returns `None` for reasons that don't correspond to a known code (the
/// `reason` detail still explains the block). The matched substrings are the
/// stable reason phrases produced by `agentum-llm-filter`'s evaluator
/// (`"tool '...' not in agent's declared_tools"`, `"tool not authorized by
/// policy: ..."`) and the PDP MCP-access fence (`"agent not granted access to
/// MCP server '...'"`); the `maps_known_tool_reasons_to_deny_codes` test pins
/// the mapping so a reason rename fails loudly instead of silently dropping the
/// code.
fn deny_code_for_tool_reason(reason: &str) -> Option<&'static str> {
    use agentum_authz_core::DenyCode;
    if reason.contains("declared_tools") {
        Some(DenyCode::DeclaredToolsMismatch.as_str())
    } else if reason.contains("not granted access to MCP") {
        Some(DenyCode::DenyMcpServerNotGranted.as_str())
    } else if reason.contains("not authorized by policy") {
        Some(DenyCode::CedarPolicy.as_str())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_tool_reasons_to_deny_codes() {
        // These are the exact reason phrases produced by
        // `agentum-llm-filter`'s evaluator + the PDP MCP-access fence. If a
        // reason string is reworded upstream, this test must be updated in the
        // same change so the deny_code stamping never silently regresses to
        // null (the original F-1 bug).
        assert_eq!(
            deny_code_for_tool_reason("tool 'get_weather' not in agent's declared_tools"),
            Some("deny_declared_tools_mismatch"),
        );
        assert_eq!(
            deny_code_for_tool_reason("agent not granted access to MCP server 'github'"),
            Some("deny_mcp_server_not_granted"),
        );
        assert_eq!(
            deny_code_for_tool_reason("tool not authorized by policy: delete_everything"),
            Some("deny_cedar_policy"),
        );
        // Unknown / empty reasons carry no code (the `reason` detail still
        // explains the block); never guess a wire code.
        assert_eq!(deny_code_for_tool_reason(""), None);
        assert_eq!(deny_code_for_tool_reason("some future reason"), None);
    }

    // ── GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — posture wiring ──────────────

    /// The bundle `None` (agent has not adopted the lifecycle) maps to the
    /// crate-local `Inherit` — the EXACT legacy fence. This is the backward-compat
    /// invariant: an unset posture changes nothing on the R22 plane.
    #[test]
    fn map_core_posture_none_is_inherit() {
        assert_eq!(map_core_posture(None), GovernancePosture::Inherit);
    }

    #[test]
    fn map_core_posture_observe_and_enforce() {
        use agentum_core::models::agent::GovernancePosture as Core;
        assert_eq!(
            map_core_posture(Some(Core::Observe)),
            GovernancePosture::Observe
        );
        assert_eq!(
            map_core_posture(Some(Core::Enforce)),
            GovernancePosture::Enforce
        );
    }

    /// The default constructors (the legacy path) report `Inherit` through the
    /// `MitmContext` accessor so the body parser's fence is byte-for-byte today.
    #[test]
    fn default_constructors_report_inherit() {
        let shipper = AuditShipper::new("http://x/api/v1/audit/ingest/batch".into(), None, None);
        let ctx = PdpMitmContext::new(GatewayMode::Enforce, shipper);
        assert_eq!(ctx.governance_posture(), GovernancePosture::Inherit);
    }

    /// `with_posture` threads the bundle posture through to the `MitmContext`
    /// accessor the body parser reads when building the `EvalContext`.
    #[test]
    fn with_posture_reports_mapped_posture() {
        use agentum_core::models::agent::GovernancePosture as Core;

        let shipper = AuditShipper::new("http://x/api/v1/audit/ingest/batch".into(), None, None);
        let ctx_none = PdpMitmContext::with_posture(
            GatewayMode::Observe,
            shipper.clone(),
            Default::default(),
            None,
            None,
            None,
        );
        assert_eq!(
            ctx_none.governance_posture(),
            GovernancePosture::Inherit,
            "bundle None → Inherit (legacy)"
        );

        let ctx_obs = PdpMitmContext::with_posture(
            GatewayMode::Observe,
            shipper.clone(),
            Default::default(),
            None,
            None,
            Some(Core::Observe),
        );
        assert_eq!(ctx_obs.governance_posture(), GovernancePosture::Observe);

        let ctx_enf = PdpMitmContext::with_posture(
            GatewayMode::Enforce,
            shipper,
            Default::default(),
            None,
            None,
            Some(Core::Enforce),
        );
        assert_eq!(ctx_enf.governance_posture(), GovernancePosture::Enforce);
    }

    /// R29: tool-decision + tool-observed events must carry the request's
    /// identity dimensions and use a recognized (non-`Unknown`) event_type.
    #[tokio::test]
    async fn emit_hooks_stamp_dimensions_and_recognized_event_types() {
        use agentum_core::models::audit::AuditEventType;
        use std::str::FromStr;

        let mut dims = std::collections::BTreeMap::new();
        dims.insert("customer_id".to_string(), "acme".to_string());
        dims.insert("user_id".to_string(), "u-42".to_string());

        let (shipper, mut rx) = AuditShipper::with_capture();
        let ctx = PdpMitmContext::with_dimensions(GatewayMode::Observe, shipper, dims.clone());

        // Tool-call decision (deny).
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: "tc-1",
            tool_name: "get_weather",
            allowed: false,
            would_block: false,
            reason: "cedar_deny",
            provider: "openai",
            streaming: false,
            mode: GatewayMode::Observe,
            tenant_id: None,
            device_id: None,
            agent_id: Some("agent-1"),
            session_id: Some("sess-1"),
            host: "api.openai.com",
            resource: None,
            server_id: None,
            shell: None,
        });

        // Tool-call observed.
        ctx.emit_tool_call_observed(&ToolCallObserved {
            tool_call_id: "tc-1",
            tool_name: "get_weather",
            arguments_hash: [0u8; 32],
            arguments_size_bytes: 12,
            provider: "openai",
            tenant_id: None,
            device_id: None,
            agent_id: Some("agent-1"),
            session_id: Some("sess-1"),
            host: "api.openai.com",
        });

        let decision = rx.try_recv().expect("decision event enqueued");
        assert_eq!(decision.event_type, "llm_tool_call_blocked");
        assert_eq!(decision.dimensions, dims);
        assert_ne!(
            AuditEventType::from_str(&decision.event_type).unwrap_or(AuditEventType::Unknown),
            AuditEventType::Unknown,
        );

        let observed = rx.try_recv().expect("observed event enqueued");
        assert_eq!(observed.event_type, "llm_tool_call_observed");
        assert_eq!(observed.dimensions, dims);
        assert_ne!(
            AuditEventType::from_str(&observed.event_type).unwrap_or(AuditEventType::Unknown),
            AuditEventType::Unknown,
        );
        assert_eq!(observed.session_id, "sess-1");
    }

    /// F-6 / F-26 — an Observe-posture would-block tool call (the response-side
    /// strip PASSES it through, `would_block == true`) must audit as
    /// `llm_tool_call_observed` / `would_block`, NOT `llm_tool_call_blocked` /
    /// `blocked`. This holds even when the upstream verdict carried
    /// `allowed == false` (e.g. an ungranted MCP grant in learning mode): the
    /// would-block flag wins so the alerting plane does not fire a false
    /// CRITICAL "Tool Call Blocked".
    #[tokio::test]
    async fn observe_would_block_emits_observed_not_blocked() {
        let (shipper, mut rx) = AuditShipper::with_capture();
        let ctx =
            PdpMitmContext::with_dimensions(GatewayMode::Observe, shipper, Default::default());

        // `allowed == false` but `would_block == true` — learning mode: the call
        // was passed through, so it must NOT be labelled `blocked`.
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: "tc-1",
            tool_name: "get_weather",
            allowed: false,
            would_block: true,
            reason: "would_block_mcp_tool_access",
            provider: "openai",
            streaming: true,
            mode: GatewayMode::Observe,
            tenant_id: None,
            device_id: None,
            agent_id: Some("agent-1"),
            session_id: Some("sess-1"),
            host: "api.openai.com",
            resource: None,
            server_id: None,
            shell: None,
        });

        let ev = rx.try_recv().expect("decision event enqueued");
        assert_eq!(
            ev.event_type, "llm_tool_call_observed",
            "observe-mode would-block must audit as observed, not blocked"
        );
        assert_eq!(ev.outcome.as_deref(), Some("would_block"));
        assert_eq!(
            ev.detail
                .as_ref()
                .and_then(|d| d.get("would_block"))
                .and_then(|v| v.as_bool()),
            Some(true),
        );
    }

    /// F-6 / F-26 — a GENUINE enforce deny (`!allowed && !would_block`) keeps the
    /// `llm_tool_call_blocked` / `blocked` label. Pins that the would-block
    /// branch does not swallow real denials.
    #[tokio::test]
    async fn enforce_deny_still_emits_blocked() {
        let (shipper, mut rx) = AuditShipper::with_capture();
        let ctx =
            PdpMitmContext::with_dimensions(GatewayMode::Enforce, shipper, Default::default());

        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: "tc-1",
            tool_name: "get_weather",
            allowed: false,
            would_block: false,
            reason: "cedar_deny",
            provider: "openai",
            streaming: true,
            mode: GatewayMode::Enforce,
            tenant_id: None,
            device_id: None,
            agent_id: Some("agent-1"),
            session_id: Some("sess-1"),
            host: "api.openai.com",
            resource: None,
            server_id: None,
            shell: None,
        });

        let ev = rx.try_recv().expect("decision event enqueued");
        assert_eq!(ev.event_type, "llm_tool_call_blocked");
        assert_eq!(ev.outcome.as_deref(), Some("blocked"));
    }

    /// eP0d — every R22 plane event stamps `decision_source = "proxy"`
    /// (ADR-0010), distinct from the in-process decision plane's `"inproc"`.
    #[tokio::test]
    async fn r22_events_stamp_decision_source_proxy() {
        use crate::server::DECISION_SOURCE_PROXY;

        let (shipper, mut rx) = AuditShipper::with_capture();
        let ctx = PdpMitmContext::with_identity(
            GatewayMode::Observe,
            shipper,
            Default::default(),
            Some("u-1".to_string()),
        );

        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: "tc-1",
            tool_name: "get_weather",
            allowed: true,
            // GAP 2 — observe-mode undeclared tool: allowed through, but the
            // declared-tools fence WOULD have denied it. The audit row must
            // carry this so learning mode is queryable.
            would_block: true,
            reason: "would_block_declared_tools",
            provider: "openai",
            streaming: false,
            mode: GatewayMode::Observe,
            tenant_id: None,
            device_id: None,
            agent_id: Some("agent-1"),
            session_id: Some("sess-1"),
            host: "api.openai.com",
            resource: None,
            server_id: None,
            shell: None,
        });
        ctx.emit_tool_call_observed(&ToolCallObserved {
            tool_call_id: "tc-1",
            tool_name: "get_weather",
            arguments_hash: [0u8; 32],
            arguments_size_bytes: 12,
            provider: "openai",
            tenant_id: None,
            device_id: None,
            agent_id: Some("agent-1"),
            session_id: Some("sess-1"),
            host: "api.openai.com",
        });

        // First event is the tool-call decision — assert decision_source AND
        // that GAP 2's `would_block` rode the detail JSON map (spec test (d)).
        let decision_ev = rx.try_recv().expect("R22 decision event enqueued");
        assert_eq!(decision_ev.decision_source, DECISION_SOURCE_PROXY);
        assert_eq!(
            decision_ev
                .detail
                .as_ref()
                .and_then(|d| d.get("would_block"))
                .and_then(|v| v.as_bool()),
            Some(true),
            "observe-mode would-deny must be persisted on the audit detail"
        );

        let ev = rx.try_recv().expect("R22 observed event enqueued");
        assert_eq!(ev.decision_source, DECISION_SOURCE_PROXY);
    }

    // ── FENCE: deployment default posture ─────────────────────────────
    /// All posture-default cases in ONE test: `std::env` is process-global and
    /// Rust runs tests in-process concurrently, so splitting these across tests
    /// makes them race each other (observed: a sibling's `remove_var` clearing
    /// this test's `set_var`). Sequential asserts inside one test are
    /// deterministic and need no shared env lock.
    #[test]
    fn fence_default_posture_semantics() {
        use agentum_core::models::agent::GovernancePosture as Core;

        // 1. Unset → Inherit: the legacy fence is preserved byte-for-byte, so an
        //    existing install upgrades with NO behaviour change.
        std::env::remove_var("PDP_FENCE_DEFAULT_POSTURE");
        assert_eq!(super::fence_default_posture(), GovernancePosture::Inherit);
        assert_eq!(super::map_core_posture(None), GovernancePosture::Inherit);

        // 2. A deployment opts into DEFAULT-DENY for posture-less agents. Under
        //    Enforce, Gate-1 treats an EMPTY declared set as deny-ALL.
        std::env::set_var("PDP_FENCE_DEFAULT_POSTURE", "enforce");
        assert_eq!(super::map_core_posture(None), GovernancePosture::Enforce);

        // 3. Case/whitespace tolerant.
        std::env::set_var("PDP_FENCE_DEFAULT_POSTURE", "  OBSERVE  ");
        assert_eq!(super::map_core_posture(None), GovernancePosture::Observe);

        // 4. Unrecognised values fail SAFE-FOR-COMPAT (legacy default), never panic.
        std::env::set_var("PDP_FENCE_DEFAULT_POSTURE", "banana");
        assert_eq!(super::map_core_posture(None), GovernancePosture::Inherit);

        // 5. An EXPLICIT bundle posture always wins; the knob only fills `None`.
        std::env::set_var("PDP_FENCE_DEFAULT_POSTURE", "enforce");
        assert_eq!(
            super::map_core_posture(Some(Core::Observe)),
            GovernancePosture::Observe
        );
        assert_eq!(
            super::map_core_posture(Some(Core::Enforce)),
            GovernancePosture::Enforce
        );

        std::env::remove_var("PDP_FENCE_DEFAULT_POSTURE");
    }
}
