//! P.2a.1 — `UprobeMitmContext` skeleton.
//!
//! Second of the two concrete `MitmContext` impls on the endpoint
//! side. `EndpointMitmContext` (in this same crate) feeds the
//! CA-MITM body parser from the shield-proxy listener path.
//! `UprobeMitmContext` will feed the **uprobe** plaintext stream
//! into the same parser once P.2a.2 / P.2a.3 / P.2a.4 land.
//!
//! # Why ship the type now (P.2a.1) when nothing reads from it yet
//!
//! Future-proofing the public surface. Every sprint in the P.2a chain
//! — .2 attach, .3 reassembler, .4 DLP wire-up — touches a different
//! seam (kernel, reassembly, body parser). Without a stable
//! `UprobeMitmContext` in place to consume their outputs, each sprint
//! re-shapes the downstream code and ripples through every call site
//! it touches. Landing the type in .1 with empty bodies means .2/.3/.4
//! fill in the struct fields without forcing every consumer to
//! re-spell the type name.
//!
//! # What's in (P.2a.1)
//!
//! - The struct declaration, with the same three fields
//!   `EndpointMitmContext` carries (local CA, arg rules, LLM domain
//!   extras). Those are the pieces the body parser reads through the
//!   `MitmContext` trait today.
//! - A full 8-method `MitmContext` impl. Every method mirrors
//!   `EndpointMitmContext`'s behavior byte-for-byte so attaching a
//!   future uprobe-sourced plaintext stream to the existing parser is
//!   a drop-in replacement.
//! - A compile-time proof test that the impl satisfies the trait.
//!
//! # What's deferred (P.2a.2 / .3 / .4)
//!
//! - Per-(pid, fd) stream reassembler handles live here in P.2a.3.
//! - BPF ringbuf consumer spawn + cgroup attach state live here in
//!   P.2a.2.
//! - `scan_request_*` wire-up — the body parser fires from this
//!   context in P.2a.4.
//!
//! # Trait size contract
//!
//! `MitmContext` is capped at 8 methods (P.1c step 1; memory pin in
//! `agentum-mitm-core/src/lib.rs` docstring). This impl does not
//! introduce a 9th. Any future `UprobeMitmContext`-specific state
//! (attached pid set, symbol offset cache) rides on the concrete
//! struct, not the trait.

use std::sync::{Arc, OnceLock};

use agentum_audit_endpoint::endpoint::{AuditEvent, EventKind};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved};
use agentum_pdp::engine::LocalEngine;

/// Gate-2 truth for the uprobe audit path. Fail-CLOSED: a missing engine,
/// unset agent_id, or no loaded policy yields `false` (deny). Action format
/// `tool:<name>` and resource = host mirror the H1 closure conventions in
/// `mitm.rs` (GR-06b).
pub(crate) fn uprobe_gate2_ok(
    engine: Option<&LocalEngine>,
    agent_id: Option<&str>,
    tool_name: &str,
    host: &str,
) -> bool {
    match (engine, agent_id) {
        (Some(e), Some(a)) if !a.is_empty() => {
            // R21 / R23: the complete context v3 of the tool call's base
            // request, described like on the MITM path (the loaded bundle's
            // descriptors and registered MCP servers), so a policy that reads
            // `context.*` evaluates here as it does there. The arguments are
            // not available at this seam, so the argument facets are the
            // defaults.
            let context = crate::tool_describe::EndpointDescribe::of(e).tool_context(tool_name, "");
            e.authorize_with_context(a, &format!("tool:{tool_name}"), host, &context)
                .decision
                == "allow"
        }
        _ => false,
    }
}

/// Endpoint-side uprobe MITM context.
///
/// Owns the state the body parser needs when the plaintext arrives
/// via a BPF uprobe (as opposed to the CA-MITM TLS termination path
/// that `EndpointMitmContext` serves). Today the two impls are
/// behaviorally identical at the trait level — the interesting
/// differences live outside the trait surface (where the plaintext
/// comes from, what happens after the verdict). That's by design:
/// the body parser shouldn't care which transport fed it the bytes.
///
/// Field bag is deliberately minimal for P.2a.1. P.2a.2 adds an
/// attached-pid set + ringbuf handle; P.2a.3 adds the reassembler
/// arena. None of those widen the trait.
pub struct UprobeMitmContext {
    /// Local CA — kept here even though the uprobe path doesn't
    /// terminate TLS. `local_ca()` is a `MitmContext` method and
    /// every caller expects a non-`Option` ref; the field is shared
    /// with `EndpointMitmContext` so the daemon hands both contexts
    /// the same `Arc<LocalCa>` at startup.
    pub local_ca: Arc<LocalCa>,
    /// Operator-extended LLM domain list. The uprobe selector uses
    /// this to decide whether a given `SSL_write` / `SSL_read` pair
    /// is on an LLM-bound connection — same predicate the
    /// CA-MITM path uses. P.2a.2 owns that selector implementation.
    pub llm_domain_extras: LlmDomainExtras,
    /// Embedded Cedar engine for the real Gate-2 evaluation (GR-06b).
    /// `None` ⇒ Gate-2 fails CLOSED (deny). Shares the same `Arc` the
    /// policy-sync loop drives, so synced policy + bundle are visible here.
    pub pdp_engine: Option<Arc<LocalEngine>>,
    /// Enrolled agent id. `OnceLock` because the uprobe pipeline may boot
    /// before enrollment yields the id; on the proxy side it is set
    /// immediately from `AGENTUM__AGENT_ID` when present.
    pub agent_id: Arc<OnceLock<String>>,
}

impl MitmContext for UprobeMitmContext {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }

    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.llm_domain_extras
    }

    /// Uprobe inspection is always `Enforce` on the endpoint — same
    /// reasoning as `EndpointMitmContext::gateway_mode`: "Observe" is
    /// a cloud-only concept. If the proxy-plus-uprobe inspects a
    /// flow at all, it enforces. (The per-tenant warn/block knob from
    /// V.1 gates the `UninterceptedFlow` emission, not this path.)
    fn gateway_mode(&self) -> GatewayMode {
        GatewayMode::Enforce
    }

    /// Endpoint does not carry a `DeviceToolPolicy` in-process.
    /// Future sprints (D-series) may feed one in through the
    /// policy-puller bundle; for now the uprobe path matches the
    /// `EndpointMitmContext` shape and returns `None`.
    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        None
    }

    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        emit_endpoint_event(
            event.tenant_id,
            event.device_id,
            event.session_id,
            None,
            EventKind::ToolCallObserved {
                tool_call_id: event.tool_call_id.to_string(),
                tool_name: event.tool_name.to_string(),
                arguments_hash: event.arguments_hash,
                arguments_size_bytes: event.arguments_size_bytes,
                provider: event.provider.to_string(),
            },
        );
    }

    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
        let audit_decision = if decision.allowed {
            agentum_audit_endpoint::endpoint::Decision::Allow
        } else {
            agentum_audit_endpoint::endpoint::Decision::Deny
        };
        // GR-06b: evaluate Gate-2 against the embedded Cedar engine instead
        // of the old hardcoded `true`. Fail-CLOSED via `uprobe_gate2_ok`.
        let gate2_ok = uprobe_gate2_ok(
            self.pdp_engine.as_deref(),
            self.agent_id.get().map(String::as_str),
            decision.tool_name,
            decision.host,
        );
        emit_endpoint_event(
            decision.tenant_id,
            decision.device_id,
            decision.session_id,
            None,
            EventKind::DecisionEmitted {
                decision: audit_decision,
                matched_policy_ids: vec![decision.reason.to_string()],
                gate1_ok: decision.allowed,
                gate2_ok,
                gate3_ok: decision.allowed,
                eval_duration_ns: 0,
                detail: None,
            },
        );
    }
}

/// Route an endpoint audit event through the shared pipeline.
/// Mirrors the helper in `endpoint_ctx.rs` byte-for-byte — kept
/// local rather than sharing because the two contexts may diverge
/// in P.2a.4 (the uprobe context may annotate events with a pid /
/// cgroup_id the MITM context doesn't have). Keep the helpers
/// independent so that divergence doesn't ripple.
fn emit_endpoint_event(
    tenant_id: Option<&str>,
    device_id: Option<&str>,
    session_id: Option<&str>,
    agent_id: Option<&str>,
    kind: EventKind,
) {
    let ctx = agentum_audit_endpoint::endpoint::device_context();
    let tid = tenant_id
        .map(str::to_string)
        .or_else(|| ctx.map(|c| c.tenant_id.clone()))
        .unwrap_or_default();
    let did = device_id
        .map(str::to_string)
        .or_else(|| ctx.map(|c| c.device_id.clone()))
        .unwrap_or_default();

    let mut ev = AuditEvent::new(tid, did, kind);
    if let Some(sid) = session_id {
        ev = ev.with_session(sid);
    }
    if let Some(aid) = agent_id {
        ev = ev.with_agent(aid);
    }
    let _ = agentum_audit_endpoint::endpoint::try_emit(ev);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn takes_ctx<C: MitmContext>(_: &C) {}

    #[test]
    fn uprobe_ctx_satisfies_mitm_context() {
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        let ctx = UprobeMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: Arc::new(OnceLock::new()),
        };
        takes_ctx(&ctx);
        assert_eq!(ctx.gateway_mode(), GatewayMode::Enforce);
        assert!(ctx.device_tool_policy().is_none());
    }

    #[test]
    fn uprobe_ctx_implements_all_eight_trait_methods() {
        // Regression guard: MitmContext is capped at 8 methods
        // (see agentum-mitm-core doc). If this compiles, the impl
        // above covers the whole trait surface. If the trait grows,
        // this test stays passing but the impl block will fail to
        // compile — which is the signal to revisit the cap.
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        let ctx = UprobeMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: Arc::new(OnceLock::new()),
        };

        // Exercise every accessor once to prove the method signatures
        // line up end-to-end at compile + runtime.
        let _ca: &LocalCa = ctx.local_ca();
        let _extras: &LlmDomainExtras = ctx.llm_domain_extras();
        let _mode: GatewayMode = ctx.gateway_mode();
        let _policy = ctx.device_tool_policy();

        let observed = ToolCallObserved {
            tool_call_id: "tc_1",
            tool_name: "bash",
            arguments_hash: [0u8; 32],
            arguments_size_bytes: 0,
            provider: "openai",
            tenant_id: None,
            device_id: None,
            agent_id: None,
            session_id: None,
            host: "api.openai.com",
        };
        ctx.emit_tool_call_observed(&observed);

        let decision = ToolCallDecisionEvent {
            tool_call_id: "tc_1",
            tool_name: "bash",
            allowed: true,
            would_block: false,
            reason: "allow",
            provider: "openai",
            streaming: false,
            mode: GatewayMode::Enforce,
            tenant_id: None,
            device_id: None,
            agent_id: None,
            session_id: None,
            host: "api.openai.com",
            resource: None,
            server_id: None,
            shell: None,
        };
        ctx.emit_tool_call_decision(&decision);
    }

    #[test]
    fn uprobe_ctx_and_endpoint_ctx_have_identical_mode() {
        // Drift-guard between the two endpoint-side impls. If a
        // future sprint flips `UprobeMitmContext` to Observe while
        // `EndpointMitmContext` stays Enforce (or vice versa), the
        // body parser would start behaving differently depending on
        // which transport fed it bytes — a footgun. This test pins
        // the current contract: both impls report Enforce.
        use crate::endpoint_ctx::EndpointMitmContext;
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        let uprobe = UprobeMitmContext {
            local_ca: ca.clone(),
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: Arc::new(OnceLock::new()),
        };
        let endpoint = EndpointMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: None,
            local_pid: None,
            gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
            posture: crate::posture::EndpointPosture::enforce(),
        };
        assert_eq!(uprobe.gateway_mode(), endpoint.gateway_mode());
    }

    // ── GR-06b: uprobe Gate-2 evaluation (fail-CLOSED) ──────────────────
    const PERMIT_ALL: &str = r#"permit(principal, action, resource);"#;
    const FORBID_BASH: &str = r#"permit(principal, action, resource);
forbid(principal, action == Agentum::Action::"tool:Bash", resource);"#;

    #[test]
    fn gate2_no_engine_is_deny() {
        assert!(!uprobe_gate2_ok(
            None,
            Some("agent"),
            "Bash",
            "api.openai.com"
        ));
    }

    #[test]
    fn gate2_engine_without_policy_is_deny() {
        let engine = LocalEngine::new();
        assert!(!uprobe_gate2_ok(
            Some(&engine),
            Some("agent"),
            "Bash",
            "api.openai.com"
        ));
    }

    #[test]
    fn gate2_unset_agent_id_is_deny() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, agentum_pdp::state::EnforcementBundle::default())
            .unwrap();
        assert!(!uprobe_gate2_ok(
            Some(&engine),
            None,
            "Bash",
            "api.openai.com"
        ));
        assert!(!uprobe_gate2_ok(
            Some(&engine),
            Some(""),
            "Bash",
            "api.openai.com"
        ));
    }

    #[test]
    fn gate2_permit_all_allows() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, agentum_pdp::state::EnforcementBundle::default())
            .unwrap();
        assert!(uprobe_gate2_ok(
            Some(&engine),
            Some("agent"),
            "Bash",
            "api.openai.com"
        ));
    }

    /// R21: the check sends the complete tool-call context, so policies
    /// that read `context.*` (here the `mcp` record of an
    /// `mcp__<server>__<tool>` name) evaluate instead of erroring. R23: no
    /// bundle registers `github` here, so the server is `~github`.
    #[test]
    fn gate2_evaluates_policies_that_read_the_context() {
        let engine = LocalEngine::new();
        engine
            .load(
                r#"permit(principal, action, resource) when { context.kind == "base" && context.files.write == [] };
forbid(principal, action, resource) when { context.mcp.server == "~github" };"#,
                agentum_pdp::state::EnforcementBundle::default(),
            )
            .unwrap();
        let ok = |tool: &str| uprobe_gate2_ok(Some(&engine), Some("agent"), tool, "api.openai.com");
        assert!(
            !ok("mcp__github__delete_repo"),
            "forbid on context.mcp.server"
        );
        assert!(
            ok("mcp__gitlab__delete_repo"),
            "context-reading permit applies"
        );
        assert!(ok("Read"));
    }

    #[test]
    fn gate2_forbid_bash_denies_bash_allows_others() {
        let engine = LocalEngine::new();
        engine
            .load(
                FORBID_BASH,
                agentum_pdp::state::EnforcementBundle::default(),
            )
            .unwrap();
        assert!(!uprobe_gate2_ok(
            Some(&engine),
            Some("agent"),
            "Bash",
            "api.openai.com"
        ));
        assert!(uprobe_gate2_ok(
            Some(&engine),
            Some("agent"),
            "Read",
            "api.openai.com"
        ));
    }
}
