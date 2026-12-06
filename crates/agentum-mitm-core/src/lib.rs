//! Shared MITM body-parsing scaffolding.
//!
//! This crate is the narrow seam between the generic LLM body parser
//! (extracted from `agentum-gateway/src/proxy.rs` across sprint P.1c) and
//! the deployment-specific state that backs it —
//! `agentum-gateway::GatewayState` on the cloud side, and the
//! `agentum-shield-proxy` state on the endpoint side.
//!
//! Only the trait and its supporting event types live here. The trait
//! is deliberately small (≤ 8 abstract methods + R42c `local_pid`
//! default method) so that the endpoint build can satisfy it without
//! pulling in cloud-gateway dependencies (Cedar, PostgreSQL, agent
//! registry, JWT verifier). See sprint P.1c step 1. R42c added
//! `local_pid()` as a default-`None` method — impls that can't supply
//! a PID at this layer (cloud gateway, uprobe ctx) keep working without
//! per-callsite churn.
//!
//! # Two concrete impls (planned, not in this step)
//!
//! - `impl MitmContext for agentum_gateway::GatewayState` — emits audit
//!   events through the in-process `FlightRecorder` and evaluates
//!   multi-tenant Cedar policy through the shared `PolicyEngine`.
//! - `impl MitmContext for agentum_shield_proxy::ShieldProxyState` —
//!   emits audit events through `agentum_audit_endpoint::endpoint::try_emit`
//!   against the local Shield audit pipeline and runs Gate-2 against
//!   the locally-cached PDP bundle.
//!
//! Both impls live in their own crates; `agentum-mitm-core` itself has
//! no awareness of either.

#![deny(unsafe_code)]

pub mod body_filter;
pub mod dim_pii;
pub mod endpoint_describe;
pub mod secret;
// R97: the shell / prompt credential masker moved to the neutral
// `agentum-dlp` crate so central ingest can re-mask endpoint captures
// (defense in depth). Re-imported here so `crate::shell_redact::*` paths keep
// working unchanged on the endpoint plane.
pub(crate) use agentum_dlp::shell_redact;
pub mod ws;

use agentum_audit_endpoint::endpoint::EventKind as EndpointEventKind;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::GovernancePosture;
use agentum_local_ca::LocalCa;

pub use agentum_audit_endpoint::endpoint::AuditEvent as EndpointAuditEvent;

/// Gateway operating mode.
///
/// Mirrors `agentum_gateway::proxy::GatewayMode` bit-for-bit so the
/// body-parser logic can be lifted out verbatim in step 3+. The type
/// lives here (rather than being re-exported from the gateway) so the
/// endpoint build can reference it without depending on the gateway
/// crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayMode {
    /// Log everything, block nothing.
    Observe,
    /// Log + block on policy deny / auth failure.
    Enforce,
}

/// R01 §4: the endpoint governance posture a [`MitmContext`] reports for the
/// decision being made. Only the endpoint shield-proxy context implements it
/// (see [`MitmContext::enforcement_posture`]); the cloud gateway, the MCP
/// adapter and the PDP proxy report `None` and are unaffected.
///
/// `Observe` is audit-only: the body filter downgrades request-side DLP
/// `Block` outcomes to would-block audit records instead of blocking. It is deliberately NOT
/// [`GatewayMode`] (which also drives the MCP / WebSocket fail-closed paths)
/// and NOT [`GovernancePosture`] (which drives the Gate-1 declared-tools
/// fence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementPosture {
    /// Denies block (the default posture).
    Enforce,
    /// Nothing blocks; every would-be deny is audited as `would_block`.
    Observe,
}

impl EnforcementPosture {
    /// Wire / audit label: `"enforce"` or `"observe"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Observe => "observe",
        }
    }
}

/// Prefix of the audit `reason` of an observe-softened (allowed,
/// `would_block`) tool call. The text after it is the FIRST deny reason the
/// call would have received under Enforce; the audit projection strips the
/// prefix to populate `would_deny_reason`.
pub const OBSERVE_WOULD_DENY_PREFIX: &str = "posture=observe: would deny: ";

/// Light event carried into `emit_tool_call_observed` for every tool
/// call the LLM returns (both Observe and Enforce modes). Observational
/// hook for D.2a — dashboards use it to plot tool-call frequency and
/// argument-size distributions without ever seeing the raw arguments.
#[derive(Debug, Clone)]
pub struct ToolCallObserved<'a> {
    pub tool_call_id: &'a str,
    pub tool_name: &'a str,
    pub arguments_hash: [u8; 32],
    pub arguments_size_bytes: u32,
    /// Provider label (`"openai"`, `"anthropic"`, …).
    pub provider: &'a str,
    pub tenant_id: Option<&'a str>,
    pub device_id: Option<&'a str>,
    pub agent_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub host: &'a str,
}

/// The narrow seam between the generic MITM body parser and the
/// deployment-specific state it needs at runtime.
///
/// Keep this trait small. Every method added here becomes a method
/// both cloud and endpoint impls must satisfy, and every type in a
/// method signature pulls transitive deps into both sides. The rule:
/// if only one side needs a piece of state, pass it through a more
/// specific extension trait on that side, not through `MitmContext`.
pub trait MitmContext: Send + Sync {
    /// The local MITM CA used to issue per-host leaf certs on CONNECT.
    fn local_ca(&self) -> &LocalCa;

    /// Operator-extended LLM domain list for "should I MITM this
    /// CONNECT?" decisions.
    fn llm_domain_extras(&self) -> &LlmDomainExtras;

    /// Enforce vs Observe. The body parser logs in both modes but only
    /// rewrites when this returns `Enforce`.
    fn gateway_mode(&self) -> GatewayMode;

    /// Device-level tool policy used for request-side schema filtering.
    /// Cloud: usually `Some(..)` when an admin configured one.
    /// Endpoint: may be `None` — the endpoint PDP evaluates the same
    /// rules through a different path.
    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy>;

    /// DLP-2 — the DLP scope this request belongs to, if the host multiplexes
    /// tenants through ONE process (a shared LLM gateway).
    ///
    /// DEFAULTED to `None` on purpose: the cloud-gateway and endpoint
    /// shield-proxy impls need no change and keep consulting the process-wide
    /// detector, so their behaviour is byte-identical. Only the R22/PDP host
    /// overrides it.
    ///
    /// Must be keyed the SAME way the per-scope DLP *action* is resolved
    /// (`identity_model_primary_key`, see `dlp_by_scope`) — if detection and
    /// action keyed differently, a finding could be detected under one tenant's
    /// patterns and actioned under another's config.
    fn dlp_scope(&self) -> Option<&str> {
        None
    }

    /// Emit a tool-call-observed audit event (D.2a hook). Fires for
    /// every tool call regardless of block/allow.
    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>);

    /// Emit a per-decision tool-call audit record — one per decision
    /// produced by the Gate-1/2 pipeline. Outcome is the trailing
    /// allow/deny state after all gates fired. Implementations
    /// translate into their deployment-specific audit shape.
    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>);

    /// R42c — the originating local PID for the request being scanned,
    /// when the impl can supply one.
    ///
    /// Endpoint MITM impls (shield-proxy) resolve the local PID from
    /// the accepted TCP 4-tuple via `/proc/net/tcp{,6}` + `/proc/<pid>/fd/*`
    /// (the userspace fallback) or — when shipped — the eBPF
    /// `socket_cookie → pid_tgid` fast path. Cloud-side impls
    /// (`agentum-gateway::GatewayState`) have no local PID at this layer
    /// and inherit the default `None`.
    ///
    /// Default is `None` so existing impls (cloud gateway, MCP adapter,
    /// uprobe ctx, integration-test capturing ctxs) keep compiling
    /// without per-callsite churn. Only impls that *can* supply a PID
    /// need override.
    ///
    /// The prompt-scan paths (`scan_request_prompts*`) no longer take this
    /// PID directly: the endpoint caller resolves the FULL identity tuple
    /// (incl. the blake3 `exec_hash`) from it and threads an
    /// `EndpointProcIdentity` in (EP-ATTRIBUTION fault 4).
    /// `scan_request_tool_call_arguments` still takes the PID directly. When
    /// `None`, the identity-tuple population block is skipped and the event
    /// is emitted with empty identity — never dropped.
    fn local_pid(&self) -> Option<u32> {
        None
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — the agent's governance
    /// posture, used by the body parser's Gate-1 declared-tools fence when it
    /// builds the `EvalContext`.
    ///
    /// Default is `Inherit` so every existing impl (cloud gateway, shield-proxy
    /// endpoint, MCP adapter, uprobe ctx, integration-test ctxs) keeps the
    /// EXACT legacy fence behavior with no per-callsite churn — empty
    /// `declared_tools` is unconstrained, non-empty blocks undeclared. Only an
    /// impl that has a real, deployment-resolved posture (e.g. the R22
    /// `PdpMitmContext`, sourced from the bundle's `governance_posture`)
    /// overrides this; for those, `Observe` emits would-deny without blocking
    /// and `Enforce` treats an empty declared set as deny-all-tools.
    fn governance_posture(&self) -> GovernancePosture {
        GovernancePosture::Inherit
    }

    /// R01 §4 — the live endpoint enforcement posture for the decision being
    /// made, or `None` when this host has no posture concept.
    ///
    /// DEFAULTED to `None` so the cloud gateway, MCP adapter, PDP proxy,
    /// uprobe ctx and every test ctx are byte-for-byte unchanged. Only the
    /// endpoint shield-proxy context overrides it:
    ///
    /// - `Some(Observe)` ⇒ request-side DLP `Block` outcomes (prompt,
    ///   tool_result, tool_call_args) are downgraded to warn-and-audit
    ///   (`would_block = true`, no 403, no redaction).
    /// - `Some(_)` ⇒ tool-call decision audits carry the `posture` label and
    ///   non-shell tool calls get a credential-masked `args_redacted`.
    ///
    /// Read per decision (never cached) so a bundle-delivered flip — and the
    /// 24 h staleness reversion — apply to in-flight connections.
    fn enforcement_posture(&self) -> Option<EnforcementPosture> {
        None
    }
}

/// Per-decision audit event emitted once per tool call after all
/// Gate-1/2/3 evaluation completes. The body parser fires one of
/// these for every decision in both Observe and Enforce modes.
#[derive(Debug, Clone)]
pub struct ToolCallDecisionEvent<'a> {
    pub tool_call_id: &'a str,
    pub tool_name: &'a str,
    pub allowed: bool,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 2): `true` when the agent's
    /// `Observe` posture meant the Gate-1 declared-tools fence WOULD have denied
    /// this tool but learning mode allowed it through (`allowed = true`). The
    /// audit layer persists this so an observe-mode undeclared tool is queryable
    /// (`would_block = true`). Always `false` under `Inherit` / `Enforce`
    /// (those either allow cleanly or hard-deny). Defaults to `false`.
    pub would_block: bool,
    /// Human-readable reason (`"declared_tools"`, `"cedar_deny"`,
    /// `"arg_blocklist:/pattern/"`, …).
    pub reason: &'a str,
    pub provider: &'a str,
    pub streaming: bool,
    pub mode: GatewayMode,
    pub tenant_id: Option<&'a str>,
    pub device_id: Option<&'a str>,
    pub agent_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub host: &'a str,
    /// G2 — canonical MCP resource (`mcp/{server_id}/{tool}`) when this decision
    /// concerned an MCP tool call and the server resolved. `None` for built-in /
    /// non-MCP tools and for the non-R22 / non-MCP emit sites. Audit-attribution
    /// only — neutral-crate callers that don't resolve MCP servers pass `None`.
    pub resource: Option<&'a str>,
    /// G2 — canonical MCP `server_id` paired with `resource`. `None` for non-MCP
    /// tools. Audit-attribution only.
    pub server_id: Option<&'a str>,
    /// Task B (2026-10-07): shell tool calls only — every evaluated Cedar
    /// sub-action plus the DLP-REDACTED command, built by the body filter
    /// from the Gate-2 verdict's `ShellEvaluation`. `None` for non-shell
    /// tools, observational DLP hooks and every plane whose Gate-2 closure
    /// does not evaluate shell commands (cloud gateway / PDP: pass-through).
    pub shell: Option<&'a ShellCallAudit>,
}

/// Task B: the audit view of one tool call's Gate-2 evaluation. Despite the
/// historical name it also carries the non-shell visibility fields (R01 §4/§5:
/// posture, would-deny reason, redacted arguments, facts) so the
/// [`ToolCallDecisionEvent`] literal — constructed by crates outside this one —
/// keeps its shape. For shell calls the command is ALWAYS DLP-redacted (and
/// length-capped) before it lands here — the raw command never enters an
/// event; non-shell arguments likewise. Built only by
/// [`body_filter::shell_call_audit`] and the crate-private `tool_call_audit`
/// helpers.
///
/// Fields are private and the constructors are crate-private, so a raw
/// (unredacted) command or argument blob cannot be smuggled into an event
/// from outside.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellCallAudit {
    sub_actions: Vec<agentum_audit_endpoint::endpoint::ShellSubActionRecord>,
    command_redacted: Option<String>,
    unanalyzable_reason: Option<String>,
    posture: Option<&'static str>,
    would_deny_reason: Option<String>,
    args_redacted: Option<String>,
    facts: Option<serde_json::Value>,
    unanalyzable_reasons: Vec<String>,
}

impl ShellCallAudit {
    /// Crate-private: only [`body_filter::shell_call_audit`] builds one, after
    /// redaction.
    pub(crate) fn new(
        sub_actions: Vec<agentum_audit_endpoint::endpoint::ShellSubActionRecord>,
        command_redacted: Option<String>,
        unanalyzable_reason: Option<String>,
    ) -> Self {
        Self {
            sub_actions,
            command_redacted,
            unanalyzable_reason,
            ..Self::default()
        }
    }

    /// Every evaluated action (base `tool:<shell>` first), allowed calls too.
    pub fn sub_actions(&self) -> &[agentum_audit_endpoint::endpoint::ShellSubActionRecord] {
        &self.sub_actions
    }

    /// The command with credentials and every DLP finding replaced by
    /// `[REDACTED:<kind>]`, length-capped.
    pub fn command_redacted(&self) -> Option<&str> {
        self.command_redacted.as_deref()
    }

    /// Why the command could not be analyzed (redacted too).
    pub fn unanalyzable_reason(&self) -> Option<&str> {
        self.unanalyzable_reason.as_deref()
    }

    /// R01 §4: the endpoint posture (`"observe"` / `"enforce"`) the decision
    /// was made under; `None` on hosts without a posture concept.
    pub fn posture(&self) -> Option<&str> {
        self.posture
    }

    /// R01 §4: the first deny reason an observe-softened call WOULD have
    /// received (policy / rule description, never argument content).
    pub fn would_deny_reason(&self) -> Option<&str> {
        self.would_deny_reason.as_deref()
    }

    /// R01 §5: a non-shell tool call's arguments JSON, credential-masked and
    /// DLP-redacted, capped at 4 KiB.
    pub fn args_redacted(&self) -> Option<&str> {
        self.args_redacted.as_deref()
    }

    /// R01 §5: a non-shell tool call's redacted `files` / `net` context
    /// facets (`{"files": …, "net": …}`), capped at 4 KiB.
    pub fn facts(&self) -> Option<&serde_json::Value> {
        self.facts.as_ref()
    }

    /// R01 §3.2: a shell call's `@unanalyzable` reason codes (fixed
    /// vocabulary), empty when the whole command was analysed.
    pub fn unanalyzable_reasons(&self) -> &[String] {
        &self.unanalyzable_reasons
    }

    /// R01 §4: audit bag for an endpoint REQUEST-side gate decision (MCP
    /// `tools/call`, `ws.connect`, WebSocket prompt frame): only the posture
    /// label and, for an observe-softened deny, the would-deny reason (a
    /// policy / gate description such as `Cedar policy denied tool:x`, never
    /// request content). No shell or argument fields.
    pub fn request_gate(posture: EnforcementPosture, would_deny_reason: Option<String>) -> Self {
        Self::default()
            .with_posture(Some(posture.as_str()))
            .with_would_deny_reason(would_deny_reason)
    }

    /// Crate-private builders for the R01 visibility fields.
    pub(crate) fn with_posture(mut self, posture: Option<&'static str>) -> Self {
        self.posture = posture;
        self
    }

    pub(crate) fn with_would_deny_reason(mut self, reason: Option<String>) -> Self {
        self.would_deny_reason = reason;
        self
    }

    pub(crate) fn with_args_redacted(mut self, args: Option<String>) -> Self {
        self.args_redacted = args;
        self
    }

    pub(crate) fn with_facts(mut self, facts: Option<serde_json::Value>) -> Self {
        self.facts = facts;
        self
    }

    pub(crate) fn with_unanalyzable_reasons(mut self, reasons: Vec<String>) -> Self {
        self.unanalyzable_reasons = reasons;
        self
    }
}

// Re-export so downstream callers don't need a direct agentum-audit
// dep just to build endpoint events by hand.
#[doc(hidden)]
pub use agentum_audit_endpoint::endpoint as audit_endpoint;
pub use agentum_audit_endpoint::endpoint::EventKind as AuditEndpointEventKind;

// Silence "unused import" for the re-export alias when downstream
// crates don't reach for it. It's part of the public surface so the
// re-export stays.
#[doc(hidden)]
pub type _EndpointEventKindAlias = EndpointEventKind;

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_local_ca::LocalCa;
    use std::sync::{Arc, Mutex};

    /// Test-only mock. `Default::default()` gives a context with no
    /// arg rules, no device policy, `Observe` mode, empty LLM extras,
    /// and an in-memory `LocalCa`. Use it to drive body-parser unit
    /// tests without spinning up any I/O.
    pub struct MockMitmContext {
        pub local_ca: Arc<LocalCa>,
        pub llm_domain_extras: LlmDomainExtras,
        pub gateway_mode: GatewayMode,
        pub device_tool_policy: Option<agentum_core::models::device_policy::DeviceToolPolicy>,
        /// GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — posture reported via the
        /// `governance_posture()` accessor. Defaults to `Inherit` (legacy fence).
        pub governance_posture: GovernancePosture,
        /// Captures every event the body parser emits. Tests inspect
        /// this vec to assert the right audit shape was produced.
        pub emitted_tool_call_observed: Mutex<Vec<String>>,
        pub emitted_tool_call_decisions: Mutex<Vec<String>>,
    }

    impl Default for MockMitmContext {
        fn default() -> Self {
            Self {
                local_ca: Arc::new(LocalCa::generate().expect("generate test CA")),
                llm_domain_extras: LlmDomainExtras::default(),
                gateway_mode: GatewayMode::Observe,
                device_tool_policy: None,
                governance_posture: GovernancePosture::Inherit,
                emitted_tool_call_observed: Mutex::new(Vec::new()),
                emitted_tool_call_decisions: Mutex::new(Vec::new()),
            }
        }
    }

    impl MitmContext for MockMitmContext {
        fn local_ca(&self) -> &LocalCa {
            &self.local_ca
        }
        fn llm_domain_extras(&self) -> &LlmDomainExtras {
            &self.llm_domain_extras
        }
        fn gateway_mode(&self) -> GatewayMode {
            self.gateway_mode
        }
        fn governance_posture(&self) -> GovernancePosture {
            self.governance_posture
        }
        fn device_tool_policy(
            &self,
        ) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
            self.device_tool_policy.as_ref()
        }
        fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
            self.emitted_tool_call_observed
                .lock()
                .unwrap()
                .push(event.tool_name.to_string());
        }
        fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
            // Capture both tool_name + reason so tests can assert on
            // `dlp:prompt:…` and `dlp:KIND…` reason-prefixes without
            // needing a process-wide audit sink.
            self.emitted_tool_call_decisions
                .lock()
                .unwrap()
                .push(format!("{}|{}", decision.tool_name, decision.reason));
        }
    }

    fn takes_ctx<C: MitmContext>(_: &C) {}

    /// R42c — by default `MitmContext::local_pid()` returns `None`.
    /// Cloud-side impls and tests that don't supply a PID rely on
    /// this — adding a non-default `local_pid` would force every
    /// existing impl to spell it out. This test pins the default.
    #[test]
    fn local_pid_defaults_to_none() {
        let ctx = MockMitmContext::default();
        assert!(ctx.local_pid().is_none());
    }

    /// R01 §4 — hosts with no posture concept (cloud gateway, MCP adapter,
    /// PDP proxy, uprobe ctx, this mock) report `None`, so none of the
    /// observe-posture branches in the body filter can fire for them.
    #[test]
    fn enforcement_posture_defaults_to_none() {
        let ctx = MockMitmContext::default();
        assert_eq!(ctx.enforcement_posture(), None);
        assert_eq!(EnforcementPosture::Observe.as_str(), "observe");
        assert_eq!(EnforcementPosture::Enforce.as_str(), "enforce");
    }

    /// R42c — overrides flow through. A `MitmContext` impl that
    /// supplies a PID at this layer (endpoint shield-proxy) must
    /// surface it through the default-method seam.
    #[test]
    fn local_pid_override_flows_through() {
        struct WithPid {
            inner: MockMitmContext,
            pid: u32,
        }
        impl MitmContext for WithPid {
            fn local_ca(&self) -> &LocalCa {
                self.inner.local_ca()
            }
            fn llm_domain_extras(&self) -> &LlmDomainExtras {
                self.inner.llm_domain_extras()
            }
            fn gateway_mode(&self) -> GatewayMode {
                self.inner.gateway_mode()
            }
            fn device_tool_policy(
                &self,
            ) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
                self.inner.device_tool_policy()
            }
            fn emit_tool_call_observed(&self, e: &ToolCallObserved<'_>) {
                self.inner.emit_tool_call_observed(e)
            }
            fn emit_tool_call_decision(&self, d: &ToolCallDecisionEvent<'_>) {
                self.inner.emit_tool_call_decision(d)
            }
            fn local_pid(&self) -> Option<u32> {
                Some(self.pid)
            }
        }
        let with_pid = WithPid {
            inner: MockMitmContext::default(),
            pid: 4242,
        };
        assert_eq!(with_pid.local_pid(), Some(4242));
    }

    #[test]
    fn mock_satisfies_mitm_context_trait() {
        let ctx = MockMitmContext::default();
        takes_ctx(&ctx);

        // Exercise every accessor so the method signatures are
        // proved consistent end-to-end at compile time.
        let _ca: &LocalCa = ctx.local_ca();
        let _extras: &LlmDomainExtras = ctx.llm_domain_extras();
        assert_eq!(ctx.gateway_mode(), GatewayMode::Observe);
        assert!(ctx.device_tool_policy().is_none());

        let observed = ToolCallObserved {
            tool_call_id: "tc_1",
            tool_name: "bash",
            arguments_hash: [0u8; 32],
            arguments_size_bytes: 42,
            provider: "openai",
            tenant_id: Some("tenant-a"),
            device_id: None,
            agent_id: Some("agent-a"),
            session_id: None,
            host: "api.openai.com",
        };
        ctx.emit_tool_call_observed(&observed);

        let decision = ToolCallDecisionEvent {
            tool_call_id: "tc_1",
            tool_name: "bash",
            allowed: false,
            would_block: false,
            reason: "arg_blocklist:/rm -rf/",
            provider: "openai",
            streaming: false,
            mode: GatewayMode::Observe,
            tenant_id: Some("tenant-a"),
            device_id: None,
            agent_id: Some("agent-a"),
            session_id: None,
            host: "api.openai.com",
            resource: None,
            server_id: None,
            shell: None,
        };
        ctx.emit_tool_call_decision(&decision);

        assert_eq!(
            ctx.emitted_tool_call_observed.lock().unwrap().as_slice(),
            ["bash"]
        );
        assert_eq!(
            ctx.emitted_tool_call_decisions.lock().unwrap().as_slice(),
            ["bash|arg_blocklist:/rm -rf/"]
        );
    }

    // ── GR-03 Phase 4: transport-agnostic evaluate_non_streaming_body ──────

    /// Anthropic response carrying one tool_use block (stop_reason=tool_use).
    fn anthropic_tool_use_body() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-3",
            "stop_reason": "tool_use",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "Bash",
                    "input": { "command": "ls" }
                }
            ]
        }))
        .unwrap()
    }

    fn deny_all(
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> std::future::Ready<agentum_llm_filter::ToolCallVerdict> {
        std::future::ready(agentum_llm_filter::ToolCallVerdict::plain(false))
    }
    fn permit_all(
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> std::future::Ready<agentum_llm_filter::ToolCallVerdict> {
        std::future::ready(agentum_llm_filter::ToolCallVerdict::plain(true))
    }

    #[tokio::test]
    async fn evaluate_non_streaming_body_denies_rewrites() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        // Declared so Gate-1 passes; the Cedar policy_check (deny_all) is the
        // gate under test.
        let declared = ["Bash".to_string()];
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            deny_all,
        )
        .await;
        let bytes = rewritten.expect("deny-all must rewrite a tool-use response");
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // Anthropic stop_reason rewritten away from tool_use on full deny.
        assert_eq!(
            v.get("stop_reason").and_then(|s| s.as_str()),
            Some("end_turn")
        );
        // eP1d-nonstream: the decisions vector carries the REAL per-tool outcome —
        // a denied tool is `allowed=false` (so the behavior-dataset tool_sequence
        // records it correctly instead of hardcoding `allowed=true`).
        assert!(!decisions.is_empty(), "a tool-use body yields decisions");
        assert!(
            decisions.iter().all(|d| !d.allowed),
            "deny-all must mark every tool decision blocked"
        );
    }

    #[tokio::test]
    async fn evaluate_non_streaming_body_permits_returns_none() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let declared = ["Bash".to_string()];
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(rewritten.is_none(), "permit-all must not rewrite");
        // eP1d-nonstream: permitted tools still flow back as decisions, marked
        // `allowed=true` (the body is unchanged, but the sequence is recorded).
        assert!(
            decisions.iter().all(|d| d.allowed),
            "permit-all must mark every tool decision allowed"
        );
    }

    #[tokio::test]
    async fn evaluate_non_streaming_body_no_tool_call_returns_none() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            ..Default::default()
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "msg_2",
            "type": "message",
            "role": "assistant",
            "model": "claude-3",
            "stop_reason": "end_turn",
            "content": [ { "type": "text", "text": "hi" } ]
        }))
        .unwrap();
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &[],
            "",
            &ctx,
            "api.anthropic.com",
            deny_all,
        )
        .await;
        assert!(rewritten.is_none(), "non-tool-call body must not rewrite");
        assert!(
            decisions.is_empty(),
            "a body with no tool calls yields no decisions"
        );
    }

    // ── GOVERNED-CAPABILITY-LIFECYCLE Phase A.2 — posture flows through the
    //    `MitmContext::governance_posture()` seam into the Gate-1 fence ────────

    /// The trait default is `Inherit` — every existing impl that does NOT
    /// override `governance_posture()` keeps the EXACT legacy fence. This pins
    /// the backward-compat invariant at the seam.
    #[test]
    fn governance_posture_defaults_to_inherit() {
        let ctx = MockMitmContext::default();
        assert_eq!(ctx.governance_posture(), GovernancePosture::Inherit);
    }

    /// Inherit (the legacy fence) + an EMPTY declared set is unconstrained: the
    /// undeclared `Bash` tool is allowed, no would_block. Byte-for-byte today.
    #[tokio::test]
    async fn posture_inherit_empty_declared_unconstrained_through_seam() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            governance_posture: GovernancePosture::Inherit,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &[], // empty declared
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten.is_none(),
            "inherit + empty declared = unconstrained"
        );
        assert!(decisions.iter().all(|d| d.allowed && !d.would_block));
    }

    /// Observe posture, NON-EMPTY declared set NOT containing the called tool:
    /// the undeclared `Bash` tool is allowed through (no rewrite) but carries
    /// `would_block = true` — the would-deny signal the audit layer records.
    #[tokio::test]
    async fn posture_observe_undeclared_would_block_no_rewrite_through_seam() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            governance_posture: GovernancePosture::Observe,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let declared = ["some_other_tool".to_string()];
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten.is_none(),
            "observe must NEVER block / rewrite the response"
        );
        assert!(!decisions.is_empty(), "a tool-use body yields decisions");
        assert!(
            decisions.iter().all(|d| d.allowed && d.would_block),
            "observe allows the undeclared tool but flags would_block"
        );
    }

    /// Enforce posture, NON-EMPTY declared set NOT containing the called tool:
    /// the undeclared `Bash` tool is hard-blocked (the body is rewritten,
    /// `allowed=false`), independent of Gate-2 (here permit_all).
    #[tokio::test]
    async fn posture_enforce_undeclared_blocks_through_seam() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            governance_posture: GovernancePosture::Enforce,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let declared = ["some_other_tool".to_string()];
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten.is_some(),
            "enforce hard-blocks the undeclared tool → rewrite"
        );
        assert!(
            decisions.iter().all(|d| !d.allowed),
            "enforce marks the undeclared tool blocked"
        );
    }

    /// Enforce posture + EMPTY declared = deny-ALL-tools: even with no declared
    /// set, the tool is blocked (empty is NOT treated as unconstrained here).
    #[tokio::test]
    async fn posture_enforce_empty_declared_denies_all_through_seam() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            governance_posture: GovernancePosture::Enforce,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &[], // empty declared
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten.is_some(),
            "enforce + empty declared must deny ALL tools (not unconstrained)"
        );
        assert!(decisions.iter().all(|d| !d.allowed));
    }

    // ── GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 1) — the per-agent posture
    //    is authoritative over the GLOBAL proxy mode on the STRIP path ──────────

    /// (a) posture=Enforce + GLOBAL Observe → the undeclared tool is STRIPPED
    /// (rewritten). Before GAP 1 the strip gated on the global mode alone, so a
    /// per-agent enforce posture would NOT have blocked under global observe.
    #[tokio::test]
    async fn gap1_posture_enforce_strips_under_global_observe() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Observe,             // GLOBAL observe
            governance_posture: GovernancePosture::Enforce, // per-agent enforce
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let declared = ["some_other_tool".to_string()];
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten.is_some(),
            "per-agent enforce must STRIP the undeclared tool even under global observe"
        );
        assert!(decisions.iter().all(|d| !d.allowed));
    }

    /// (b) posture=Observe + GLOBAL Enforce → the undeclared tool is NOT stripped
    /// (learning mode never blocks) and the decision carries `would_block=true`.
    #[tokio::test]
    async fn gap1_posture_observe_never_strips_under_global_enforce() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,             // GLOBAL enforce
            governance_posture: GovernancePosture::Observe, // per-agent observe
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let declared = ["some_other_tool".to_string()];
        let (rewritten, decisions) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten.is_none(),
            "per-agent observe must NEVER strip, even under global enforce"
        );
        assert!(
            decisions.iter().all(|d| d.allowed && d.would_block),
            "observe allows the undeclared tool but flags would_block"
        );
    }

    /// (c) posture=Inherit → follows the GLOBAL mode (byte-for-byte legacy).
    /// Under global Enforce the undeclared tool is stripped; under global
    /// Observe it is not.
    #[tokio::test]
    async fn gap1_posture_inherit_follows_global_mode() {
        let body = anthropic_tool_use_body();
        let declared = ["some_other_tool".to_string()];

        // Inherit + global Enforce → strip (legacy non-empty fence blocks undeclared).
        let ctx_enforce = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            governance_posture: GovernancePosture::Inherit,
            ..Default::default()
        };
        let (rewritten_enforce, _) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx_enforce,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten_enforce.is_some(),
            "inherit + global enforce = legacy strip"
        );

        // Inherit + global Observe → no strip (legacy observe never rewrites).
        let ctx_observe = MockMitmContext {
            gateway_mode: GatewayMode::Observe,
            governance_posture: GovernancePosture::Inherit,
            ..Default::default()
        };
        let (rewritten_observe, _) = crate::body_filter::evaluate_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx_observe,
            "api.anthropic.com",
            permit_all,
        )
        .await;
        assert!(
            rewritten_observe.is_none(),
            "inherit + global observe = legacy no-strip"
        );
    }

    /// eP1d-nonstream: a tool blocked by Gate-2 (deny-all policy_check) appears
    /// in the behavior-dataset `tool_sequence` with `allowed=false` + a `reason`
    /// — not the old hardcoded `allowed=true`. The args are DLP-masked inside
    /// `build_tool_sequence`. Mirrors the streaming `tool_sequence` shape.
    #[tokio::test]
    async fn filter_non_streaming_body_blocked_tool_recorded_allowed_false() {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            ..Default::default()
        };
        let body = anthropic_tool_use_body();
        let declared = ["Bash".to_string()];
        let mut client_sink: Vec<u8> = Vec::new();
        let slot: std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));

        let rewritten = crate::body_filter::filter_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &body,
            &[], // headers
            &mut client_sink,
            "agent",
            "sess",
            "tenant",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            deny_all,
            Some(std::sync::Arc::clone(&slot)),
        )
        .await
        .expect("filter ran without I/O error");
        assert!(rewritten, "deny-all in Enforce mode must rewrite the body");

        let seq = slot
            .lock()
            .unwrap()
            .take()
            .expect("tool_sequence slot must be populated when the slot is Some");
        let arr = seq.as_array().expect("tool_sequence is a JSON array");
        assert!(
            !arr.is_empty(),
            "the blocked tool must appear in the sequence"
        );
        for item in arr {
            assert_eq!(
                item.get("allowed").and_then(|v| v.as_bool()),
                Some(false),
                "a Gate-2-denied tool must be recorded allowed=false, not the old hardcoded true"
            );
            assert!(
                item.get("reason").map(|r| !r.is_null()).unwrap_or(false),
                "a blocked tool must carry a deny reason"
            );
            // args_masked is present (DLP-masking home); never the raw key field.
            assert!(item.get("args_masked").is_some());
        }
    }

    // ── H9: rewritten (blocked) non-streaming response framing ─────────────

    /// Anthropic tool_use response with a usage block — the E2E evidence
    /// showed the client receiving exactly Content-Length bytes that ended
    /// `…"output_tokens":10` (the last 2 bytes, `}}`, missing).
    fn anthropic_tool_use_body_with_usage() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-3",
            "stop_reason": "tool_use",
            "content": [
                { "type": "tool_use", "id": "toolu_1", "name": "Bash",
                  "input": { "command": "rm -rf /" } }
            ],
            "usage": { "input_tokens": 12, "output_tokens": 10 }
        }))
        .unwrap()
    }

    /// Parse a raw HTTP/1.1 response the way a strict client does: headers
    /// up to the FIRST blank line, then exactly Content-Length body bytes.
    /// Returns (lower-cased header lines, body, trailing bytes).
    fn parse_h1_response(raw: &[u8]) -> (Vec<String>, Vec<u8>, Vec<u8>) {
        let end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator");
        let head = std::str::from_utf8(&raw[..end]).unwrap();
        let lines: Vec<String> = head.split("\r\n").map(|l| l.to_ascii_lowercase()).collect();
        let cl: usize = lines
            .iter()
            .find_map(|l| l.strip_prefix("content-length:"))
            .expect("rewritten response must carry Content-Length")
            .trim()
            .parse()
            .unwrap();
        let rest = &raw[end + 4..];
        assert!(rest.len() >= cl, "fewer body bytes than Content-Length");
        (lines, rest[..cl].to_vec(), rest[cl..].to_vec())
    }

    async fn run_blocked_through_h1(headers: &[u8], body: &[u8]) -> (bool, Vec<u8>) {
        let ctx = MockMitmContext {
            gateway_mode: GatewayMode::Enforce,
            ..Default::default()
        };
        let declared = ["Bash".to_string()];
        let mut out: Vec<u8> = Vec::new();
        let rewritten = crate::body_filter::filter_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            body,
            headers,
            &mut out,
            "agent",
            "",
            "",
            &declared,
            "",
            &ctx,
            "api.anthropic.com",
            deny_all,
            None,
        )
        .await
        .expect("no io error");
        (rewritten, out)
    }

    #[tokio::test]
    async fn h9_blocked_content_length_response_is_valid_json() {
        let body = anthropic_tool_use_body_with_usage();
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nrequest-id: req_1\r\n\r\n",
            body.len()
        );
        let (rewritten, out) = run_blocked_through_h1(headers.as_bytes(), &body).await;
        assert!(rewritten);
        let (lines, body_out, trailing) = parse_h1_response(&out);
        assert!(
            trailing.is_empty(),
            "bytes beyond Content-Length: {trailing:?}"
        );
        let v: serde_json::Value =
            serde_json::from_slice(&body_out).expect("client-visible body must be valid JSON");
        assert_eq!(v["stop_reason"], "end_turn");
        assert!(lines.iter().any(|l| l.starts_with("request-id:")));
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("content-length:"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn h9_blocked_chunked_response_is_rewritten_with_content_length() {
        let body = anthropic_tool_use_body_with_usage();
        // Split into two chunks with a chunk extension on the first.
        let (a, b) = body.split_at(body.len() / 2);
        let mut chunked = Vec::new();
        chunked.extend_from_slice(format!("{:x};ext=1\r\n", a.len()).as_bytes());
        chunked.extend_from_slice(a);
        chunked.extend_from_slice(b"\r\n");
        chunked.extend_from_slice(format!("{:X}\r\n", b.len()).as_bytes());
        chunked.extend_from_slice(b);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let headers =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (rewritten, out) = run_blocked_through_h1(headers, &chunked).await;
        assert!(
            rewritten,
            "chunked non-streaming body must still be enforced"
        );
        let (lines, body_out, trailing) = parse_h1_response(&out);
        assert!(trailing.is_empty());
        assert!(!lines.iter().any(|l| l.starts_with("transfer-encoding:")));
        let v: serde_json::Value = serde_json::from_slice(&body_out).expect("valid JSON");
        assert_eq!(v["stop_reason"], "end_turn");
    }

    #[tokio::test]
    async fn h9_blocked_gzip_response_is_rewritten_without_content_encoding() {
        use std::io::Write;
        let body = anthropic_tool_use_body_with_usage();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&body).unwrap();
        let gz = enc.finish().unwrap();
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        );
        let (rewritten, out) = run_blocked_through_h1(headers.as_bytes(), &gz).await;
        assert!(rewritten, "gzip non-streaming body must still be enforced");
        let (lines, body_out, trailing) = parse_h1_response(&out);
        assert!(trailing.is_empty());
        assert!(!lines.iter().any(|l| l.starts_with("content-encoding:")));
        let v: serde_json::Value = serde_json::from_slice(&body_out).expect("valid JSON");
        assert_eq!(v["stop_reason"], "end_turn");
    }

    /// PDP R22 contract (`agentum-pdp/src/proxy.rs`): empty `headers_bytes`
    /// → the writer receives `"\r\n"` + the JSON body.
    #[tokio::test]
    async fn h9_empty_headers_keep_pdp_sentinel() {
        let body = anthropic_tool_use_body_with_usage();
        let (rewritten, out) = run_blocked_through_h1(&[], &body).await;
        assert!(rewritten);
        assert!(out.starts_with(b"\r\n"));
        let _: serde_json::Value = serde_json::from_slice(&out[2..]).expect("valid JSON");
    }

    #[test]
    fn h9_dechunk_rejects_malformed() {
        assert!(crate::body_filter::dechunk_body(b"zz\r\nabc\r\n0\r\n\r\n").is_none());
        assert!(crate::body_filter::dechunk_body(b"5\r\nab").is_none());
        assert_eq!(
            crate::body_filter::dechunk_body(b"3\r\nabc\r\n0\r\n\r\n").as_deref(),
            Some(&b"abc"[..])
        );
    }
}
