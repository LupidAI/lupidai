//! `MitmContext` implementation for `GatewayState`.
//!
//! Pure glue: every method delegates to an existing `GatewayState` field.
//! No new behavior, no new I/O paths. See sprint P.1c step 2.

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{
    GatewayMode as MitmGatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved,
};

use crate::proxy::{GatewayMode, GatewayState};

// ── GatewayMode conversion ──────────────────────────────────────────

impl From<GatewayMode> for MitmGatewayMode {
    fn from(m: GatewayMode) -> Self {
        match m {
            GatewayMode::Observe => MitmGatewayMode::Observe,
            GatewayMode::Enforce => MitmGatewayMode::Enforce,
        }
    }
}

// ── MitmContext for GatewayState ────────────────────────────────────

impl MitmContext for GatewayState {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }

    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.llm_domain_extras
    }

    fn gateway_mode(&self) -> MitmGatewayMode {
        self.mode.into()
    }

    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        self.device_tool_policy.as_ref()
    }

    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        tracing::debug!(
            tool_name = event.tool_name,
            tool_call_id = event.tool_call_id,
            provider = event.provider,
            args_size = event.arguments_size_bytes,
            "tool call observed"
        );
    }

    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
        let event_type = if decision.allowed {
            AuditEventType::LlmToolCallAllowed
        } else {
            AuditEventType::LlmToolCallBlocked
        };
        self.recorder.emit_blocking(AuditEvent {
            event_type,
            agent_id: decision.agent_id.unwrap_or_default().to_string(),
            tenant_id: decision.tenant_id.unwrap_or_default().to_string(),
            session_id: decision.session_id.unwrap_or_default().to_string(),
            actor: decision.agent_id.unwrap_or_default().to_string(),
            tool: decision.tool_name.to_string(),
            resource: decision.host.to_string(),
            outcome: if decision.allowed { "allow" } else { "deny" }.to_string(),
            detail: serde_json::json!({
                "tool_call_id": decision.tool_call_id,
                "provider": decision.provider,
                "reason": decision.reason,
                "mode": format!("{:?}", decision.mode),
                "streaming": decision.streaming,
                // GAP 2: persist the observe-mode would-deny signal (defaults
                // false on the cloud gateway, which runs the legacy Inherit
                // posture). Keeps the audit shape coherent across planes.
                "would_block": decision.would_block,
            }),
            ..AuditEvent::default()
        });
    }
}
