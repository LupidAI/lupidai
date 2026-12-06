//! Public library surface of the Shield endpoint daemon.
//!
//! The crate is primarily a binary (`src/main.rs`). A small set of modules
//! are exposed as a library so that:
//! - integration tests can drive them against in-process central instances,
//! - future operator tools (CLI helpers, diagnostics) can reuse them
//!   without linking the whole daemon.
//!
//! Anything not re-exported here stays private to the binary.

/// Mirror of the central `/policies/{id}?bundle=true` response shape +
/// conversion into the engine's `EnforcementBundle`. See module docs.
pub mod bundle_fetch;
/// Exec-layer — universal execve observation + Gate-3 enforcement
/// via process-rule matching. See the module docs.
pub mod exec;
/// Persisted device identity (single source of truth for the
/// enrolled `device_id` + `tenant_id`, shared by the daemon's audit
/// pipeline and the spawned shield-proxy).
pub mod identity;
/// Per-device KEK management for at-rest segment encryption.
pub mod key_sealing;
/// Local PDP: pulls signed policy bundles from central, swaps the
/// process-rule ArcSwap atomically.
pub mod policy_puller;
/// B1: endpoint-private live SSE subscriber to central's
/// `/api/v1/policy/stream`. Turns urgent events into immediate engine
/// suspend/activate mutations + re-pull wake-ups (sub-second control loop).
pub mod sse_client;
#[cfg(test)]
mod test_env;
/// Uncovered-agent classifier (audit + on-no-visibility knob).
pub mod uncovered;
/// Uprobe pipeline — plaintext capture via eBPF uprobes on libssl
/// + rustls. See the module docs for the submodule
/// breakdown.
pub mod uprobe;

// ── Back-compat re-exports ─────────────────────────────────────────────
//
// The module-hygiene refactor collapsed the five `uprobe_*`
// + three `process_rule*` / `exec_consumer` modules into subtrees.
// These `pub use` aliases keep the old module paths (and therefore
// existing integration-test imports + docs) working without changing
// their source. Remove once downstream callers are migrated.
pub use exec::consumer as exec_consumer;
pub use exec::rule as process_rule;
pub use exec::rule_loader as process_rule_loader;
pub use uprobe::attach as uprobe_attach;
pub use uprobe::bootstrap as uprobe_boot;
pub use uprobe::dlp_wire as uprobe_dlp_wire;
pub use uprobe::reassembler as uprobe_reassembler;
pub use uprobe::runtime as uprobe_runtime;

/// PDPC-B3: decode the optional service-principal HMAC secret from
/// `AGENTUM_SERVICE_SECRET_HEX`.
///
/// Returns `None` when the env var is unset/empty (the pullers stay on the
/// legacy `X-API-Key` operator path under central's dual-accept window) or when
/// the value is malformed (not 64 hex chars / 32 bytes) — in which case we WARN
/// and fall back rather than ship an unverifiable header. Shared by the daemon
/// (`main.rs`) and the uprobe bootstrap (`uprobe::bootstrap`) so both pull
/// surfaces resolve the credential identically.
/// R09 (issue #9) — the engine version this binary was built as. The release
/// build (`scripts/build-shield-artifacts.sh`) stamps `AGENTUM_ENGINE_VERSION`;
/// a plain `cargo build` falls back to the crate version.
pub const ENGINE_VERSION: &str = match option_env!("AGENTUM_ENGINE_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// R09 — the git commit the release build was made from (`dev` otherwise).
pub const ENGINE_BUILD_ID: &str = match option_env!("AGENTUM_ENGINE_BUILD_ID") {
    Some(v) if !v.is_empty() => v,
    _ => "dev",
};

/// R09 — this binary's bundle platform (`linux-x86_64` / `linux-aarch64`).
pub fn engine_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[must_use]
pub fn resolve_service_secret_hex() -> Option<Vec<u8>> {
    let raw = agentum_core::env_non_empty("AGENTUM_SERVICE_SECRET_HEX")?;
    match hex::decode(raw.trim()) {
        Ok(bytes) if bytes.len() == 32 => Some(bytes),
        Ok(bytes) => {
            tracing::warn!(
                got_bytes = bytes.len(),
                "AGENTUM_SERVICE_SECRET_HEX must be 64 hex chars (32 bytes) — \
                 falling back to legacy operator credential"
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "AGENTUM_SERVICE_SECRET_HEX is not valid hex — falling back to \
                 legacy operator credential"
            );
            None
        }
    }
}

/// Production `MitmContext` implementation for the uprobe path.
///
/// Shared here rather than in `uprobe_boot` so tests + helpers can
/// construct it without pulling in the daemon bootstrap wiring. Does
/// the same job `shield-proxy::uprobe_ctx::UprobeMitmContext` does on
/// the proxy side, but lives in the shield crate for cleanliness
/// (the proxy crate is spawned as a subprocess and doesn't own the
/// uprobe pipeline — the daemon does).
///
/// # Audit emission
///
/// The three `emit_*` methods route through
/// [`agentum_audit_endpoint::endpoint::try_emit`] into the process-global
/// pipeline that `shield/audit.rs::init_audit_pipeline` installs at
/// daemon startup. Before this was wired the methods were no-ops,
/// which silently dropped every DLP event the uprobe pipeline
/// produced — breaking end-to-end audit on the uprobe path.
///
/// tenant_id / device_id default to the globally-installed
/// [`DeviceContext`] when the per-event fields are `None`; the
/// body-filter path threads those fields explicitly when
/// it has them.
pub struct UprobeMitmCtx {
    pub local_ca: std::sync::Arc<agentum_local_ca::LocalCa>,
    pub llm_domain_extras: agentum_llm_domains::LlmDomainExtras,
    pub gateway_mode: agentum_mitm_core::GatewayMode,
    /// Embedded Cedar engine for the real Gate-2 evaluation (GR-06b).
    /// `None` ⇒ Gate-2 fails CLOSED (deny). Shares the `Arc` the daemon's
    /// policy-sync loop drives, so synced policy + bundle are visible here.
    pub pdp_engine: Option<std::sync::Arc<agentum_pdp::engine::LocalEngine>>,
    /// Enrolled agent id. `OnceLock` because the uprobe pipeline boots
    /// before enrollment yields the id; the daemon sets it right after
    /// enrollment succeeds.
    pub agent_id: std::sync::Arc<std::sync::OnceLock<String>>,
}

/// Gate-2 truth for the uprobe audit path. Fail-CLOSED: a missing engine,
/// unset agent_id, or no loaded policy yields `false` (deny). Action format
/// `tool:<name>` and resource = host mirror the H1 closure conventions in
/// shield-proxy's `mitm.rs` (GR-06b).
pub(crate) fn uprobe_gate2_ok(
    engine: Option<&agentum_pdp::engine::LocalEngine>,
    agent_id: Option<&str>,
    tool_name: &str,
    host: &str,
) -> bool {
    match (engine, agent_id) {
        (Some(e), Some(a)) if !a.is_empty() => {
            // R21 / R23: the complete context v3 of the tool call's base
            // request, described like on the MITM path (the loaded bundle's
            // tool descriptors and registered MCP servers, so an MCP wire
            // name of an unregistered server is a `~` identity), so a policy
            // that reads `context.*` evaluates here as it does there. The
            // arguments are not available at this seam, so the argument
            // facets are the defaults.
            let inputs = e.describe_inputs();
            let context = agentum_mitm_core::endpoint_describe::endpoint_tool_context(
                &inputs.descriptors,
                &inputs.mcp,
                tool_name,
                "",
            );
            e.authorize_with_context(a, &format!("tool:{tool_name}"), host, &context)
                .decision
                == "allow"
        }
        _ => false,
    }
}

impl agentum_mitm_core::MitmContext for UprobeMitmCtx {
    fn local_ca(&self) -> &agentum_local_ca::LocalCa {
        &self.local_ca
    }
    fn llm_domain_extras(&self) -> &agentum_llm_domains::LlmDomainExtras {
        &self.llm_domain_extras
    }
    fn gateway_mode(&self) -> agentum_mitm_core::GatewayMode {
        self.gateway_mode
    }
    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        None
    }

    fn emit_tool_call_observed(&self, event: &agentum_mitm_core::ToolCallObserved<'_>) {
        emit_endpoint_event(
            event.tenant_id,
            event.device_id,
            event.session_id,
            None,
            agentum_audit_endpoint::endpoint::EventKind::ToolCallObserved {
                tool_call_id: event.tool_call_id.to_string(),
                tool_name: event.tool_name.to_string(),
                arguments_hash: event.arguments_hash,
                arguments_size_bytes: event.arguments_size_bytes,
                provider: event.provider.to_string(),
            },
        );
    }

    fn emit_tool_call_decision(&self, decision: &agentum_mitm_core::ToolCallDecisionEvent<'_>) {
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
            agentum_audit_endpoint::endpoint::EventKind::DecisionEmitted {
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

/// Route an endpoint audit event through the globally-installed
/// `agentum-audit` pipeline. Mirrors the helper in
/// `shield-proxy::uprobe_ctx::emit_endpoint_event` so both endpoint
/// contexts (daemon-owned + subprocess-owned) emit identically; kept
/// local rather than shared because the two may diverge in future
/// sprints (e.g. annotating events with a pid the proxy doesn't have).
///
/// When the event carries no explicit tenant/device we fall back to
/// the globally-installed [`agentum_audit_endpoint::endpoint::DeviceContext`]
/// — set by `shield/audit.rs::init_audit_pipeline` at daemon start.
fn emit_endpoint_event(
    tenant_id: Option<&str>,
    device_id: Option<&str>,
    session_id: Option<&str>,
    agent_id: Option<&str>,
    kind: agentum_audit_endpoint::endpoint::EventKind,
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

    let mut ev = agentum_audit_endpoint::endpoint::AuditEvent::new(tid, did, kind);
    if let Some(sid) = session_id {
        ev = ev.with_session(sid);
    }
    if let Some(aid) = agent_id {
        ev = ev.with_agent(aid);
    }
    let _ = agentum_audit_endpoint::endpoint::try_emit(ev);
}

#[cfg(test)]
mod gate2_tests {
    use super::uprobe_gate2_ok;
    use agentum_pdp::engine::LocalEngine;
    use agentum_pdp::state::EnforcementBundle;

    const PERMIT_ALL: &str = r#"permit(principal, action, resource);"#;
    const FORBID_BASH: &str = r#"permit(principal, action, resource);
forbid(principal, action == Agentum::Action::"tool:Bash", resource);"#;

    #[test]
    fn no_engine_is_deny() {
        assert!(!uprobe_gate2_ok(
            None,
            Some("agent"),
            "Bash",
            "api.openai.com"
        ));
    }

    #[test]
    fn engine_without_policy_is_deny() {
        let engine = LocalEngine::new();
        assert!(!uprobe_gate2_ok(
            Some(&engine),
            Some("agent"),
            "Bash",
            "api.openai.com"
        ));
    }

    #[test]
    fn unset_or_empty_agent_id_is_deny() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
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
    fn permit_all_allows() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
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
    fn evaluates_policies_that_read_the_context() {
        let engine = LocalEngine::new();
        engine
            .load(
                r#"permit(principal, action, resource) when { context.kind == "base" && context.files.write == [] };
forbid(principal, action, resource) when { context.mcp.server == "~github" };"#,
                EnforcementBundle::default(),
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
    fn forbid_bash_denies_bash_allows_others() {
        let engine = LocalEngine::new();
        engine
            .load(FORBID_BASH, EnforcementBundle::default())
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
