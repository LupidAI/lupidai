//! `MitmContext` implementation for the Shield endpoint proxy.
//!
//! Lightweight struct carrying only the state the body parser needs:
//! local CA, LLM domain extras, the local PDP and the posture. (The Gate-3
//! argument rules it used to carry are retired, R23 §8.1: argument rules are
//! Cedar rules the PDP evaluates.)
//! No DB pool, no JWT verifier, no Cedar `PolicyEngine`, no capability
//! token issuer, no shadow probe, no data classifier, no FlightRecorder.
//!
//! Audit events route through `agentum_audit_endpoint::endpoint::try_emit` — the
//! same pipeline the Shield daemon already operates.

use std::sync::Arc;

use agentum_audit_endpoint::endpoint::{
    AuditEvent, EventKind, PromptRetention, RedactedMessage, ToolDecisionDetail,
};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{
    EnforcementPosture, GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved,
};

/// Endpoint-side MITM context. Constructed once at startup; shared via
/// `Arc` across all connections.
pub struct EndpointMitmContext {
    pub local_ca: Arc<LocalCa>,
    pub llm_domain_extras: LlmDomainExtras,
    /// Cedar PDP engine for Gate 2 tool-call authorization. `None` when
    /// `AGENTUM__AGENT_ID` is not set — the proxy then operates in
    /// fail-CLOSED mode and Gate 2 denies all tool calls (see
    /// `mitm.rs` gate2_allow / cedar_check construction).
    pub pdp_engine: Option<Arc<agentum_pdp::engine::LocalEngine>>,
    /// Agent UUID used as the Cedar principal in Gate 2 decisions.
    pub agent_id: Option<String>,
    /// R42c — originating local PID for the connection being scanned.
    /// `None` for the long-lived shared instance built at startup; the
    /// per-connection clone in `handle_connection` populates this from
    /// the `ConnectionOwnerResolver` on each accept so the body parser
    /// can resolve the R42b four-field process-identity tuple onto the
    /// audit events it emits.
    pub local_pid: Option<u32>,
    /// Enforcement posture for the endpoint MITM decision paths. Production
    /// builds construct this as [`GatewayMode::Enforce`] (the endpoint always
    /// enforces — see `gateway_mode()`), but it is a real field rather than a
    /// constant so the VG-17-S4 mode-gate (Enforce → deny-with-audit on the
    /// MCP/ws fail-closed paths; Observe → forward + `would_block` signal)
    /// is exercisable in tests and honoured uniformly across the H1/H2 split.
    pub gateway_mode: GatewayMode,
    /// Task G: live endpoint governance posture for the bound agent, read by
    /// the Gate-2 tool-call closures at decision time. R01 §4: Observe is
    /// audit-only — every deny except the central kill switch is softened, and
    /// the body filter downgrades request-side DLP blocks through
    /// [`MitmContext::enforcement_posture`]. The request-side MCP
    /// `tools/call`, `ws.connect` and WebSocket prompt gates (H1 and H2) read
    /// it too (`mitm::request_deny_disposition`). Independent of
    /// `gateway_mode` (the legacy VG-17-S4 mode-gate). Clones share the cell,
    /// so a bundle refresh reaches every connection.
    pub posture: crate::posture::EndpointPosture,
}

impl MitmContext for EndpointMitmContext {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }

    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.llm_domain_extras
    }

    /// Endpoint defaults to enforce (production constructs `gateway_mode`
    /// as [`GatewayMode::Enforce`]). The posture is carried as a field so the
    /// VG-17-S4 fail-closed flip can honour an Observe posture (forward +
    /// `would_block`) without special-casing — see the MCP/ws decision paths
    /// in `mitm.rs` / `mitm_h2.rs`.
    fn gateway_mode(&self) -> GatewayMode {
        self.gateway_mode
    }

    /// Endpoint does not carry a `DeviceToolPolicy` struct in-process.
    /// Gate 2 authorization runs directly via `pdp_engine` in `mitm.rs`.
    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        None
    }

    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        emit_endpoint_event(
            event.tenant_id,
            event.device_id,
            event.session_id,
            event.agent_id,
            self.local_pid,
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
        // H10: the full decision detail (tool, call id, host, reason) is
        // logged locally so a deny is attributable on the device even though
        // the `DecisionEmitted` wire variant (owned by
        // `agentum-audit-endpoint`) has no slots for it yet.
        if decision.allowed {
            tracing::debug!(
                tool = decision.tool_name,
                tool_call_id = decision.tool_call_id,
                host = decision.host,
                provider = decision.provider,
                streaming = decision.streaming,
                would_block = decision.would_block,
                reason = decision.reason,
                "endpoint tool-call decision: allow"
            );
        } else {
            tracing::warn!(
                tool = decision.tool_name,
                tool_call_id = decision.tool_call_id,
                host = decision.host,
                provider = decision.provider,
                streaming = decision.streaming,
                reason = decision.reason,
                "endpoint tool-call decision: DENY"
            );
        }
        emit_endpoint_event(
            decision.tenant_id,
            decision.device_id,
            decision.session_id,
            decision.agent_id,
            self.local_pid,
            decision_event_kind(decision),
        );
    }

    /// R01 §4 — the live endpoint posture, read per call (so a bundle flip and
    /// the staleness reversion reach in-flight connections). Drives the
    /// request-side DLP downgrade and the `posture` / `args_redacted` audit
    /// fields in `mitm-core`.
    fn enforcement_posture(&self) -> Option<EnforcementPosture> {
        Some(match self.posture.mode() {
            crate::posture::PostureMode::Observe => EnforcementPosture::Observe,
            crate::posture::PostureMode::Enforce => EnforcementPosture::Enforce,
        })
    }

    /// R42c — surface the originating local PID resolved at accept
    /// time. `None` when no resolver was wired (dev mode, non-Linux
    /// endpoint) or when the resolver couldn't recover the PID
    /// (connection raced the inode → fd scan, EACCES on a foreign
    /// /proc entry). The body filter tolerates `None` by emitting
    /// events with empty identity — never dropping them.
    fn local_pid(&self) -> Option<u32> {
        self.local_pid
    }
}

impl EndpointMitmContext {
    /// EP-WS-H1 P2.1 — emit a [`EventKind::PromptCaptured`] event for a
    /// decoded + PII-redacted WebSocket prompt (the codex WS-over-h1 path).
    ///
    /// The h1 WS tap reassembles a complete WS text message, runs it through
    /// the same provider-aware extraction + DLP redaction used by the
    /// non-streaming request path (`redact_request_messages`), and hands the
    /// already-masked `messages` here. This thin delegator mirrors the
    /// `PromptCaptured` shape that `scan_request_prompts*` emits internally so
    /// the WS prompt lands in the same console view as a plain HTTPS prompt.
    ///
    /// `retention` is always `Redacted` on this path — the endpoint has no
    /// per-tenant capture config wired into `MitmContext` yet; `Redacted` is
    /// the safe-by-default mode. `transport_truncated` is always `false` for
    /// WS: each prompt is one complete reassembled message (no per-PID
    /// reassembler prefix cap involved).
    pub fn emit_prompt_captured(&self, messages: Vec<RedactedMessage>, model: Option<String>) {
        if messages.is_empty() {
            return;
        }
        emit_endpoint_event(
            None, // tenant_id — filled from DeviceContext inside emit
            None, // device_id — filled from DeviceContext inside emit
            None, // session_id
            self.agent_id.as_deref(),
            self.local_pid,
            EventKind::PromptCaptured {
                messages,
                model,
                retention: PromptRetention::Redacted,
                transport_truncated: false,
            },
        );
    }
}

/// H10 — map a Gate-1/2/3 tool-call decision onto the endpoint wire
/// variant. `decision` carries allow/deny, `detail` carries WHICH tool and
/// why (so a blocked call is distinguishable in `endpoint_audit_events`);
/// the deny `reason` also stays on `matched_policy_ids` for existing
/// consumers (an empty reason yields an empty list rather than `[""]`).
pub(crate) fn decision_event_kind(decision: &ToolCallDecisionEvent<'_>) -> EventKind {
    let audit_decision = if decision.allowed {
        agentum_audit_endpoint::endpoint::Decision::Allow
    } else {
        agentum_audit_endpoint::endpoint::Decision::Deny
    };
    let matched_policy_ids = if decision.reason.is_empty() {
        Vec::new()
    } else {
        vec![decision.reason.to_string()]
    };
    EventKind::DecisionEmitted {
        decision: audit_decision,
        matched_policy_ids,
        gate1_ok: decision.allowed,
        gate2_ok: decision.allowed,
        gate3_ok: decision.allowed,
        eval_duration_ns: 0,
        detail: Some(ToolDecisionDetail {
            tool_name: decision.tool_name.to_string(),
            tool_call_id: decision.tool_call_id.to_string(),
            reason: decision.reason.to_string(),
            host: decision.host.to_string(),
            provider: decision.provider.to_string(),
            would_block: decision.would_block,
            streaming: decision.streaming,
            // Task B — every evaluated shell sub-action + the command, which
            // the body filter already DLP-redacted (never the raw command).
            sub_actions: decision
                .shell
                .map(|s| s.sub_actions().to_vec())
                .unwrap_or_default(),
            command_redacted: decision
                .shell
                .and_then(|s| s.command_redacted().map(str::to_string)),
            unanalyzable_reason: decision
                .shell
                .and_then(|s| s.unanalyzable_reason().map(str::to_string)),
            // R01 §4/§5 — posture, the would-deny reason of an observe-softened
            // call and credential-masked non-shell arguments.
            posture: decision.shell.and_then(|s| s.posture().map(str::to_string)),
            would_deny_reason: decision
                .shell
                .and_then(|s| s.would_deny_reason().map(str::to_string)),
            args_redacted: decision
                .shell
                .and_then(|s| s.args_redacted().map(str::to_string)),
            // R23 §8.1: Gate 3, which set it, is retired.
            arg_rule_warn: None,
            // R01 §5 — non-shell tools' redacted files/net facts, and a shell
            // call's `@unanalyzable` reason codes (per-sub-action facts ride
            // on `sub_actions`).
            facts: decision.shell.and_then(|s| s.facts().cloned()),
            unanalyzable_reasons: decision
                .shell
                .map(|s| s.unanalyzable_reasons().to_vec())
                .unwrap_or_default(),
        }),
    }
}

/// Build + emit an audit event through the endpoint pipeline. No-op
/// when no pipeline is installed (standalone / test mode).
///
/// R52 — `local_pid` is the originating process PID resolved at accept
/// time (R42c). When present and `/proc` resolution succeeds we stamp
/// the `(exec_path, exec_hash, parent_launcher)` identity tuple onto the
/// event so central's `resolve_agent_ids` can content-address the binary
/// and find-or-create the `agent_id`. On any `/proc` failure (non-Linux,
/// raced inode, EACCES) the tuple is `None` and the event still emits —
/// unresolved, matching today's behavior. We never drop an event.
fn emit_endpoint_event(
    tenant_id: Option<&str>,
    device_id: Option<&str>,
    session_id: Option<&str>,
    agent_id: Option<&str>,
    local_pid: Option<u32>,
    kind: EventKind,
) {
    // shield-proxy threads `""` (not `None`) for tenant/session/device
    // through the MITM seam — `Some("")` must not defeat the
    // DeviceContext fallback or `decision_emitted` rows land in
    // ClickHouse with blank attributes.
    fn nonempty(s: Option<&str>) -> Option<&str> {
        s.filter(|v| !v.is_empty())
    }
    let ctx = agentum_audit_endpoint::endpoint::device_context();
    let tid = nonempty(tenant_id)
        .map(str::to_string)
        .or_else(|| ctx.map(|c| c.tenant_id.clone()))
        .unwrap_or_default();
    let did = nonempty(device_id)
        .map(str::to_string)
        .or_else(|| ctx.map(|c| c.device_id.clone()))
        .unwrap_or_default();

    let mut ev = AuditEvent::new(tid, did, kind);
    if let Some(sid) = nonempty(session_id) {
        ev = ev.with_session(sid);
    }
    if let Some(aid) = nonempty(agent_id) {
        ev = ev.with_agent(aid);
    }
    // R52 — resolve the originating PID into the process-identity tuple
    // central needs to map this event onto a real `agent_id`. Best-effort:
    // `None` leaves the event unresolved (today's behavior) rather than
    // dropping it. Process lineage stays empty — the proxy only resolves
    // the immediate (exec, parent) pair, not the full ancestry chain.
    if let Some(pid) = local_pid {
        if let Some(id) = crate::proc_identity::resolve_proc_identity(pid) {
            ev = ev.with_endpoint_identity(
                Some(id.exec_path),
                Some(id.exec_hash),
                id.parent_launcher,
                Vec::new(),
            );
        } else {
            // W4-S1 — a PID was resolved for the connection but
            // `resolve_proc_identity` still returned None (e.g. blake3 hash
            // read failed on the target binary). Counting this separately
            // from the `local_pid=None` case disambiguates the parked
            // EP-ATTRIBUTION Fault-5. Diagnostics only — the event still
            // emits unresolved, matching today's behavior.
            metrics::counter!("agentum_endpoint_pid_present_but_proc_identity_none").increment(1);
        }
    }
    let _ = agentum_audit_endpoint::endpoint::try_emit(ev);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prove EndpointMitmContext satisfies the trait at compile time.
    fn takes_ctx<C: MitmContext>(_: &C) {}

    #[test]
    fn endpoint_ctx_satisfies_mitm_context() {
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        let ctx = EndpointMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: None,
            local_pid: None,
            gateway_mode: GatewayMode::Enforce,
            posture: crate::posture::EndpointPosture::enforce(),
        };
        takes_ctx(&ctx);
        assert_eq!(ctx.gateway_mode(), GatewayMode::Enforce);
        assert!(ctx.device_tool_policy().is_none());
        assert!(ctx.local_pid().is_none());
    }

    /// R01 §4 — the context reports the LIVE posture (shared cell): a bundle
    /// flip, and the 24 h staleness reversion, reach an already-built context.
    #[test]
    fn endpoint_ctx_reports_live_posture() {
        let posture = crate::posture::EndpointPosture::enforce();
        let ctx = EndpointMitmContext {
            local_ca: Arc::new(LocalCa::generate().expect("generate test CA")),
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: None,
            local_pid: None,
            gateway_mode: GatewayMode::Enforce,
            posture: posture.clone(),
        };
        assert_eq!(ctx.enforcement_posture(), Some(EnforcementPosture::Enforce));
        posture.set(crate::posture::PostureMode::Observe);
        assert_eq!(ctx.enforcement_posture(), Some(EnforcementPosture::Observe));
        posture.set(crate::posture::PostureMode::Enforce);
        assert_eq!(ctx.enforcement_posture(), Some(EnforcementPosture::Enforce));
    }

    /// R01 §4/§5 — a decision with no audit bag (cloud-style / hook events)
    /// maps to a `ToolDecisionDetail` with every new field absent, so old
    /// consumers see the same JSON as before.
    #[test]
    fn decision_event_without_audit_bag_has_no_new_fields() {
        let ev = ToolCallDecisionEvent {
            tool_call_id: "t1",
            tool_name: "Read",
            allowed: true,
            would_block: false,
            reason: "",
            provider: "anthropic",
            streaming: false,
            mode: GatewayMode::Enforce,
            tenant_id: None,
            device_id: None,
            agent_id: None,
            session_id: None,
            host: "api.anthropic.com",
            resource: None,
            server_id: None,
            shell: None,
        };
        let EventKind::DecisionEmitted {
            detail: Some(d), ..
        } = decision_event_kind(&ev)
        else {
            panic!("expected DecisionEmitted with detail");
        };
        assert!(d.posture.is_none());
        assert!(d.would_deny_reason.is_none());
        assert!(d.args_redacted.is_none());
        assert!(d.arg_rule_warn.is_none());
        let json = serde_json::to_value(&d).expect("serialize");
        for k in [
            "posture",
            "would_deny_reason",
            "args_redacted",
            "arg_rule_warn",
        ] {
            assert!(json.get(k).is_none(), "{k} must be omitted");
        }
    }

    /// R42c — when the per-connection clone is built with
    /// `local_pid = Some(pid)`, the trait surface returns it.
    #[test]
    fn endpoint_ctx_surfaces_local_pid() {
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        let ctx = EndpointMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: None,
            local_pid: Some(4242),
            gateway_mode: GatewayMode::Enforce,
            posture: crate::posture::EndpointPosture::enforce(),
        };
        assert_eq!(ctx.local_pid(), Some(4242));
    }

    /// R52 — when the local PID resolves through `/proc`, the identity
    /// tuple gets stamped onto the event. We use our own PID (always
    /// resolvable) and build the event the same way `emit_endpoint_event`
    /// does, asserting `with_endpoint_identity` populated the fields.
    #[cfg(target_os = "linux")]
    #[test]
    fn endpoint_event_carries_identity_when_pid_resolves() {
        let pid = std::process::id();
        let id = crate::proc_identity::resolve_proc_identity(pid)
            .expect("self pid must resolve on linux");
        let ev = AuditEvent::new(
            "tenant-1",
            "dev-a",
            EventKind::ToolCallObserved {
                tool_call_id: "tc-1".into(),
                tool_name: "bash".into(),
                arguments_hash: [0u8; 32],
                arguments_size_bytes: 0,
                provider: "anthropic".into(),
            },
        )
        .with_endpoint_identity(
            Some(id.exec_path.clone()),
            Some(id.exec_hash.clone()),
            id.parent_launcher.clone(),
            Vec::new(),
        );
        let json = serde_json::to_value(&ev).expect("serialize event");
        assert_eq!(
            json.get("exec_path").and_then(|v| v.as_str()),
            Some(id.exec_path.as_str())
        );
        assert_eq!(
            json.get("exec_hash").and_then(|v| v.as_str()),
            Some(id.exec_hash.as_str())
        );
        // exec_hash is a 64-char blake3 hex digest.
        assert_eq!(id.exec_hash.len(), 64);
    }

    fn decision(allowed: bool, reason: &str) -> ToolCallDecisionEvent<'_> {
        ToolCallDecisionEvent {
            tool_call_id: "toolu_1",
            tool_name: "Bash",
            allowed,
            would_block: false,
            reason,
            provider: "anthropic",
            streaming: false,
            mode: GatewayMode::Enforce,
            tenant_id: None,
            device_id: None,
            agent_id: None,
            session_id: None,
            host: "api.anthropic.com",
            resource: None,
            server_id: None,
            shell: None,
        }
    }

    /// Task B — a shell decision's detail carries every evaluated sub-action
    /// and the (already DLP-redacted) command; non-shell details omit both.
    #[test]
    fn decision_kind_carries_shell_sub_actions() {
        let cfg = agentum_llm_filter::ShellToolConfig::default();
        let eval = agentum_llm_filter::evaluate_shell_call(
            &cfg,
            "Bash",
            r#"{"command":"curl -u admin:Passw0rd x"}"#,
            |a: &str| {
                if a == "tool:Bash" {
                    agentum_llm_filter::SubActionCheck::allow()
                } else {
                    agentum_llm_filter::SubActionCheck::forbidden()
                }
            },
        );
        let audit = agentum_mitm_core::body_filter::shell_call_audit(None, &eval);
        let ev = ToolCallDecisionEvent {
            shell: Some(&audit),
            ..decision(
                false,
                "shell command not authorized by policy: tool:Bash:curl",
            )
        };
        let v = serde_json::to_value(decision_event_kind(&ev)).expect("serialize");
        assert_eq!(v["detail"]["sub_actions"][0]["action"], "tool:Bash");
        assert_eq!(v["detail"]["sub_actions"][1]["decision"], "deny");
        assert_eq!(v["detail"]["sub_actions"][1]["forbid"], true);
        assert_eq!(
            v["detail"]["command_redacted"],
            "curl -u admin:[REDACTED:credential] x"
        );
        let plain = serde_json::to_value(decision_event_kind(&decision(true, ""))).expect("ser");
        assert!(plain["detail"].get("sub_actions").is_none());
        assert!(plain["detail"].get("command_redacted").is_none());
    }

    /// H10 — a deny must serialize as `decision = "deny"` with the reason,
    /// distinguishable from an allow.
    #[test]
    fn decision_kind_distinguishes_deny_from_allow() {
        let deny = serde_json::to_value(decision_event_kind(&decision(false, "cedar_deny")))
            .expect("serialize");
        assert_eq!(deny["type"], "decision_emitted");
        assert_eq!(deny["decision"], "deny");
        assert_eq!(deny["matched_policy_ids"][0], "cedar_deny");
        assert_eq!(deny["gate2_ok"], false);

        let allow = serde_json::to_value(decision_event_kind(&decision(true, ""))).expect("ser");
        assert_eq!(allow["decision"], "allow");
        assert_eq!(
            allow["matched_policy_ids"].as_array().map(Vec::len),
            Some(0),
            "empty reason must not produce [\"\"]"
        );
    }

    /// H10 — the payload carries WHICH tool was decided and why, so a
    /// blocked `Bash` is distinguishable from an allowed `Read` downstream.
    #[test]
    fn decision_kind_carries_tool_detail() {
        let deny = serde_json::to_value(decision_event_kind(&decision(false, "cedar_deny")))
            .expect("serialize");
        assert_eq!(deny["detail"]["tool_name"], "Bash");
        assert_eq!(deny["detail"]["tool_call_id"], "toolu_1");
        assert_eq!(deny["detail"]["reason"], "cedar_deny");
        assert_eq!(deny["detail"]["host"], "api.anthropic.com");
        assert_eq!(deny["detail"]["provider"], "anthropic");

        let allow = serde_json::to_value(decision_event_kind(&decision(true, ""))).expect("ser");
        assert_eq!(allow["detail"]["tool_name"], "Bash");
        assert!(
            allow["detail"].get("reason").is_none(),
            "empty reason is omitted"
        );
    }
}
