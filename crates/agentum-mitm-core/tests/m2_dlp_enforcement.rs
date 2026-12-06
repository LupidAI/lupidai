//! Integration tests for sprint M.2 — operator-configurable per-severity
//! DLP enforcement. Exercises the env-var → [`DlpOutcome::Block`] path
//! end-to-end through the request-side scanners.
//!
//! ## Why a dedicated test binary
//!
//! The action table is a process-scoped `Lazy<DlpActionTable>` loaded
//! from env vars. Setting the env vars in a single test binary fixes
//! the table for that binary's process, so all tests in this file
//! share one configuration (`AGENTUM_DLP_ACTION_CRITICAL=block`,
//! `AGENTUM_DLP_ACTION_HIGH=block`). Other binaries (e.g.
//! `tests/prompt_dlp.rs`, `tests/d4_dlp.rs`, `tests/m1_mcp_dlp.rs`)
//! don't set the vars so their scans stay on the default warn-all
//! path — that's how they verify the pre-M.2 baseline is preserved.
//!
//! See the M.2 sprint doc for the full rationale.

#![allow(clippy::needless_borrow)]

use std::sync::Mutex;
use std::sync::Once;

use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_core::tier_limits::PromptCaptureMode;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::LlmProvider;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{
    body_filter::{
        scan_request_prompts, scan_request_tool_call_arguments, scan_request_tool_results,
        DlpOutcome,
    },
    GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved,
};

/// Set env vars BEFORE the Lazy static in body_filter fires. Every test
/// in this file calls this as its first line so the order between tests
/// doesn't matter.
static ENV_INIT: Once = Once::new();
fn init_block_on_high_and_critical() {
    ENV_INIT.call_once(|| {
        std::env::set_var("AGENTUM_DLP_ACTION_CRITICAL", "block");
        std::env::set_var("AGENTUM_DLP_ACTION_HIGH", "block");
        // low + medium stay at default (warn) — implicit.
    });
}

struct CapturingCtx {
    local_ca: LocalCa,
    llm_domain_extras: LlmDomainExtras,
    gateway_mode: GatewayMode,
    decisions: Mutex<Vec<String>>,
}

impl CapturingCtx {
    fn new_with_mode(mode: GatewayMode) -> Self {
        Self {
            local_ca: LocalCa::generate().expect("generate test CA"),
            llm_domain_extras: LlmDomainExtras::default(),
            gateway_mode: mode,
            decisions: Mutex::new(Vec::new()),
        }
    }
}

impl MitmContext for CapturingCtx {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }
    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.llm_domain_extras
    }
    fn gateway_mode(&self) -> GatewayMode {
        self.gateway_mode
    }
    fn device_tool_policy(&self) -> Option<&DeviceToolPolicy> {
        None
    }
    fn emit_tool_call_observed(&self, _e: &ToolCallObserved<'_>) {}
    fn emit_tool_call_decision(&self, d: &ToolCallDecisionEvent<'_>) {
        self.decisions.lock().unwrap().push(d.reason.to_string());
    }
}

// ── Prompt surface ───────────────────────────────────────────────────────

#[test]
fn prompt_with_aws_key_returns_block_outcome() {
    init_block_on_high_and_critical();

    let ctx = CapturingCtx::new_with_mode(GatewayMode::Enforce);
    // AWS secret access key is a Critical severity classifier.
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": "Here is my key: AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        }]
    })
    .to_string();

    let outcome = scan_request_prompts(
        LlmProvider::OpenAi,
        body.as_bytes(),
        &ctx,
        "",
        "",
        "",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    match outcome {
        DlpOutcome::Block {
            severity, reason, ..
        } => {
            // Surface identifier namespaces the prompt seam.
            assert!(reason.starts_with("dlp:prompt:user:"), "reason={reason:?}");
            // Severity must be at least High (AWS key is Critical).
            assert!(severity >= agentum_dlp::Severity::High);
        }
        DlpOutcome::Pass => panic!("expected Block outcome for AWS key in prompt"),
    }

    // Audit event still fires (observational discipline preserved).
    let d = ctx.decisions.lock().unwrap();
    assert!(
        d.iter().any(|r| r.starts_with("dlp:prompt:user:")),
        "expected a prompt-DLP audit decision, got {d:?}"
    );
}

#[test]
fn prompt_with_benign_text_returns_pass() {
    init_block_on_high_and_critical();

    let ctx = CapturingCtx::new_with_mode(GatewayMode::Enforce);
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is the weather in Paris today?"}]
    })
    .to_string();

    let outcome = scan_request_prompts(
        LlmProvider::OpenAi,
        body.as_bytes(),
        &ctx,
        "",
        "",
        "",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    assert_eq!(outcome, DlpOutcome::Pass);
}

// ── Tool-result surface (response body echoed back into next request) ───

#[test]
fn tool_result_with_aws_key_returns_block_outcome() {
    init_block_on_high_and_critical();

    let ctx = CapturingCtx::new_with_mode(GatewayMode::Enforce);
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "tool",
            "tool_call_id": "call_42",
            "content": "Fetched secret: AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        }]
    })
    .to_string();

    let outcome = scan_request_tool_results(
        LlmProvider::OpenAi,
        body.as_bytes(),
        &ctx,
        "",
        "",
        "",
        "api.openai.com",
    );

    assert!(
        matches!(outcome, DlpOutcome::Block { .. }),
        "expected Block, got {outcome:?}"
    );
    if let DlpOutcome::Block { reason, .. } = outcome {
        assert!(reason.starts_with("dlp:tool_result:"));
    }
}

// ── Tool-call arguments surface (D.4 gap) ───────────────────────────────

#[test]
fn tool_call_args_with_openai_key_returns_block_outcome() {
    init_block_on_high_and_critical();

    let ctx = CapturingCtx::new_with_mode(GatewayMode::Enforce);
    // assistant message carrying a tool_call whose arguments leak an
    // OpenAI key (Critical severity classifier).
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call_leak",
                "type": "function",
                "function": {
                    "name": "send_message",
                    "arguments": "{\"body\": \"secret=sk-proj-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"
                }
            }]
        }]
    })
    .to_string();

    let outcome = scan_request_tool_call_arguments(
        LlmProvider::OpenAi,
        body.as_bytes(),
        &ctx,
        "",
        "",
        "",
        "api.openai.com",
        None,
    );

    assert!(
        matches!(outcome, DlpOutcome::Block { .. }),
        "expected Block for OpenAI key in tool-call args, got {outcome:?}"
    );
    if let DlpOutcome::Block { reason, .. } = outcome {
        assert!(
            reason.starts_with("dlp:tool_call_args:send_message"),
            "reason={reason:?}"
        );
    }
}

// ── Observe-mode contract ────────────────────────────────────────────────

#[test]
fn observe_mode_still_returns_block_outcome_but_callers_ignore_it() {
    // The scanner's return value is independent of GatewayMode; the
    // caller decides whether to honor it. Under Observe, shield-proxy
    // + gateway are documented to ignore `Block` and proceed.
    init_block_on_high_and_critical();

    let ctx = CapturingCtx::new_with_mode(GatewayMode::Observe);
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": "SSN 555-44-3333 please store"
        }]
    })
    .to_string();

    let outcome = scan_request_prompts(
        LlmProvider::OpenAi,
        body.as_bytes(),
        &ctx,
        "",
        "",
        "",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    // SSN is High severity; AGENTUM_DLP_ACTION_HIGH=block is in effect
    // so the scanner surfaces a Block — the caller under Observe
    // should ignore it. This test asserts the scanner's behavior is
    // mode-independent; the shield-proxy mitm_e2e test covers the
    // caller's Observe-ignores-block contract separately.
    match outcome {
        DlpOutcome::Block { severity, .. } => {
            assert!(severity >= agentum_dlp::Severity::High);
        }
        DlpOutcome::Pass => {
            panic!("SSN at action=block should surface Block regardless of GatewayMode")
        }
    }
}
