//! `MitmContext` adapter for the MCP gateway — sprint M.1.
//!
//! MCP is NOT a MITM-style TLS-interception path (the agent speaks
//! directly to the Agentum MCP gateway over plaintext / gateway-
//! managed TLS). Still, the body-parser helpers in
//! `agentum_mitm_core::body_filter` were designed around the
//! `MitmContext` trait and reusing that surface keeps the DLP /
//! observability audit shape identical between the LLM
//! MITM pipeline and the MCP JSON-RPC pipeline — dashboards do NOT
//! have to double-implement finding-count queries.
//!
//! This module wires `McpGatewayState` + an `Arc<FlightRecorder>`
//! into the trait. Three concrete methods (`local_ca`,
//! `llm_domain_extras`, `device_tool_policy`) are not reachable from
//! the MCP helpers in `body_filter.rs` — they're guarded by the
//! `tools/call` detection that bounds the helper's surface. The
//! stubs returned here would panic in MITM code paths; MCP never
//! calls those paths, and the unit tests assert the helpers only
//! touch the methods MCP legitimately needs (`gateway_mode`,
//! `emit_tool_call_observed`, `emit_tool_call_decision`). A rule on MCP
//! tool arguments is a Cedar rule the enforcer evaluates (R23: there is no
//! Gate 3).

use std::sync::Arc;

use agentum_audit::FlightRecorder;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved};
use once_cell::sync::Lazy;

/// Process-wide stub `LocalCa` + `LlmDomainExtras`. The MCP helpers in
/// `body_filter.rs` never touch either — they're here only because the
/// `MitmContext` trait requires the accessors to type-check.
///
/// `LocalCa::generate()` costs ~5 ms the first time; once-per-process
/// is fine. Panicking the process on generate-failure is acceptable
/// for a placeholder — the CA is never actually used for cert issuance.
static STUB_LOCAL_CA: Lazy<LocalCa> =
    Lazy::new(|| LocalCa::generate().expect("generate stub LocalCa for MCP adapter"));

static STUB_LLM_EXTRAS: Lazy<LlmDomainExtras> = Lazy::new(LlmDomainExtras::default);

/// Adapter that makes `McpGatewayState` look like a `MitmContext` for
/// the purpose of feeding DLP / observability events through
/// `agentum_mitm_core::body_filter::*`.
///
/// Owns:
/// - `recorder` — the cloud `FlightRecorder` the enforcer pipeline
///   already uses, shared via `Arc`.
/// - `enforce` — mirrors `McpGatewayState::enforce`; maps to
///   `GatewayMode::Enforce` / `GatewayMode::Observe`.
pub struct McpMitmAdapter {
    pub recorder: Arc<FlightRecorder>,
    pub enforce: bool,
}

impl McpMitmAdapter {
    pub fn new(recorder: Arc<FlightRecorder>, enforce: bool) -> Self {
        Self { recorder, enforce }
    }
}

impl MitmContext for McpMitmAdapter {
    fn local_ca(&self) -> &LocalCa {
        &STUB_LOCAL_CA
    }

    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &STUB_LLM_EXTRAS
    }

    fn gateway_mode(&self) -> GatewayMode {
        if self.enforce {
            GatewayMode::Enforce
        } else {
            GatewayMode::Observe
        }
    }

    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        None
    }

    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        let arg_hash_hex = event
            .arguments_hash
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();
        self.recorder.emit_blocking(AuditEvent {
            event_type: AuditEventType::McpToolCall,
            agent_id: event.agent_id.unwrap_or_default().to_string(),
            tenant_id: event.tenant_id.unwrap_or_default().to_string(),
            session_id: event.session_id.unwrap_or_default().to_string(),
            actor: event.agent_id.unwrap_or_default().to_string(),
            tool: event.tool_name.to_string(),
            outcome: "observed".to_string(),
            detail: serde_json::json!({
                "gate": "mcp_observed",
                "tool_call_id": event.tool_call_id,
                "arguments_hash": arg_hash_hex,
                "arguments_size_bytes": event.arguments_size_bytes,
                "provider": event.provider,
                "host": event.host,
            }),
            ..AuditEvent::default()
        });
    }

    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
        // Route observational DLP decisions (empty reason or dlp:*
        // prefixes) as `McpToolCall` records with `outcome=observed`.
        // Dashboards that already filter `reason =~ "^dlp:mcp:"`
        // pick them up.
        let outcome = if decision.allowed {
            "observed"
        } else {
            "denied"
        };
        self.recorder.emit_blocking(AuditEvent {
            event_type: AuditEventType::McpToolCall,
            agent_id: decision.agent_id.unwrap_or_default().to_string(),
            tenant_id: decision.tenant_id.unwrap_or_default().to_string(),
            session_id: decision.session_id.unwrap_or_default().to_string(),
            actor: decision.agent_id.unwrap_or_default().to_string(),
            tool: decision.tool_name.to_string(),
            outcome: outcome.to_string(),
            detail: serde_json::json!({
                "gate": "mcp_dlp",
                "tool_call_id": decision.tool_call_id,
                "reason": decision.reason,
                "provider": decision.provider,
                "streaming": decision.streaming,
                "host": decision.host,
            }),
            ..AuditEvent::default()
        });
    }
}

// Adapter unit tests live in `crates/agentum-mitm-core/tests/m1_mcp_dlp.rs`
// — they exercise the helper emissions through a test-local
// `MitmContext` without needing a real `FlightRecorder` stack. Full
// integration coverage of the adapter's trait dispatch lives in the
// MCP gateway's e2e tests (follow-up sprint; `agentum-mcp` has no
// tests/ directory today).
