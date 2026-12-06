//! Integration tests for sprint D.3 — `scan_request_prompts`.
//!
//! Covers:
//! - OpenAI user message with an SSN → emits `dlp:prompt:user:…:SSN`.
//! - Anthropic user block with an AWS access key →
//!   emits `dlp:prompt:user:…:AWS_ACCESS_KEY_ID`.
//! - Benign weather prompt → no emission.
//! - Mixed prompt + tool_result → prompt scanner and tool-result
//!   scanner do NOT double-emit on the same content; their surfaces
//!   are disjoint by design (tool_result content is owned by
//!   `scan_request_tool_results`, not by the prompt scanner).
//!
//! These tests use a local `CapturingCtx` that implements
//! `MitmContext` and records every `emit_tool_call_decision` call.
//! No process-wide audit sink is installed — the `EventKind::PromptDlpFinding`
//! path in `scan_request_prompts` is a no-op when no sink is
//! installed, which is the correct behavior for a unit-test binary.
//! Coverage of the `PromptDlpFinding` variant over the wire lives in
//! the shield-proxy end-to-end suite (follow-up D.3-b).

#![allow(clippy::needless_borrow)]

use std::sync::Mutex;

use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_core::tier_limits::PromptCaptureMode;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::LlmProvider;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{
    body_filter::{scan_request_prompts, scan_request_tool_results},
    GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved,
};

/// Test-local capturing context. Re-implemented here (rather than
/// re-exported from `agentum-mitm-core::tests`) because `#[cfg(test)]`
/// types aren't visible across crate boundaries — see the P.1c step 8
/// precedent.
struct CapturingCtx {
    local_ca: LocalCa,
    llm_domain_extras: LlmDomainExtras,
    decisions: Mutex<Vec<CapturedDecision>>,
    observed: Mutex<Vec<String>>,
}

#[derive(Debug, Clone)]
struct CapturedDecision {
    tool_name: String,
    tool_call_id: String,
    reason: String,
    provider: String,
    allowed: bool,
}

impl CapturingCtx {
    fn new() -> Self {
        Self {
            local_ca: LocalCa::generate().expect("generate test CA"),
            llm_domain_extras: LlmDomainExtras::default(),
            decisions: Mutex::new(Vec::new()),
            observed: Mutex::new(Vec::new()),
        }
    }

    fn decisions(&self) -> Vec<CapturedDecision> {
        self.decisions.lock().unwrap().clone()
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
        GatewayMode::Observe
    }
    fn device_tool_policy(&self) -> Option<&DeviceToolPolicy> {
        None
    }
    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        self.observed
            .lock()
            .unwrap()
            .push(event.tool_name.to_string());
    }
    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
        self.decisions.lock().unwrap().push(CapturedDecision {
            tool_name: decision.tool_name.to_string(),
            tool_call_id: decision.tool_call_id.to_string(),
            reason: decision.reason.to_string(),
            provider: decision.provider.to_string(),
            allowed: decision.allowed,
        });
    }
}

/// Count decisions whose `reason` begins with the given prefix. The
/// reason format for prompt-DLP emissions is
/// `"dlp:prompt:<role>:<index>:<KIND1,KIND2,…>"`.
fn count_prompt_dlp(ctx: &CapturingCtx, role: &str, kind: &str) -> usize {
    let prefix = format!("dlp:prompt:{role}:");
    ctx.decisions()
        .iter()
        .filter(|d| d.reason.starts_with(&prefix) && d.reason.contains(kind))
        .count()
}

// ─── Fixture 1: OpenAI user message with SSN ─────────────────────────

#[test]
fn openai_user_prompt_with_ssn_emits_prompt_dlp_finding() {
    let ctx = CapturingCtx::new();
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "my SSN is 123-45-6789"}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-a",
        "sess-1",
        "tenant-x",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    let decisions = ctx.decisions();
    assert!(
        !decisions.is_empty(),
        "expected at least one prompt-DLP emission"
    );
    assert_eq!(
        count_prompt_dlp(&ctx, "user", "SSN"),
        1,
        "expected exactly one user-role SSN emission; got decisions: {decisions:?}"
    );
    // All prompt-DLP emissions are observational (allowed = true).
    for d in &decisions {
        assert!(d.allowed, "prompt-DLP must never block; got {d:?}");
        assert_eq!(d.tool_name, "");
        assert_eq!(d.tool_call_id, "");
        assert_eq!(d.provider, "openai");
    }
    // System message was benign — no emission on index 0.
    assert!(
        !decisions
            .iter()
            .any(|d| d.reason.starts_with("dlp:prompt:system:")),
        "benign system prompt must not emit"
    );
}

// ─── Fixture 2: Anthropic user block with AWS access key ─────────────

#[test]
fn anthropic_user_block_with_aws_key_emits_prompt_dlp_finding() {
    let ctx = CapturingCtx::new();
    let body = br#"{
        "model": "claude-sonnet-4-20250514",
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "my key is AKIAIOSFODNN7EXAMPLE please store it"}
            ]}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::Anthropic,
        body,
        &ctx,
        "agent-b",
        "sess-2",
        "tenant-y",
        "api.anthropic.com",
        PromptCaptureMode::Redacted,
        None,
    );

    let decisions = ctx.decisions();
    assert_eq!(
        count_prompt_dlp(&ctx, "user", "AWS_ACCESS_KEY_ID"),
        1,
        "expected exactly one user-role AWS_ACCESS_KEY_ID emission; got: {decisions:?}"
    );
    for d in &decisions {
        assert_eq!(d.provider, "anthropic");
        assert!(d.allowed);
    }
}

// ─── Fixture 3: Benign prompt ────────────────────────────────────────

#[test]
fn benign_prompt_emits_nothing() {
    let ctx = CapturingCtx::new();
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "What's the weather in San Francisco tomorrow?"}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-c",
        "sess-3",
        "tenant-z",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    assert!(
        ctx.decisions().is_empty(),
        "benign prompt must not emit any DLP events; got: {:?}",
        ctx.decisions()
    );
}

// ─── Fixture 4: No double-emit across prompt + tool_result surfaces ──
//
// An OpenAI request carrying BOTH a user prompt (benign) AND a
// `role="tool"` message whose content contains an email must produce
// exactly ONE emission — from `scan_request_tool_results`, which owns
// the tool-result surface. `scan_request_prompts` must skip the
// `role="tool"` entry entirely.
//
// This guards the disjoint-surface contract documented in
// `body_filter::scan_request_prompts` and on `ExtractedMessage`.

#[test]
fn openai_tool_result_email_fires_only_tool_result_scanner() {
    let ctx = CapturingCtx::new();
    // Note: EMAIL is a Medium-severity classifier by default; prompt
    // scanner's default threshold is High. Even without the role-skip,
    // this message wouldn't emit via prompt scanner — but we also use
    // SSN in a tool_result below to test severity-independent skipping.
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "check my tool output"},
            {"role": "assistant", "content": "ok",
             "tool_calls": [{"id": "call_1", "type": "function",
                             "function": {"name": "read_file", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "call_1",
             "content": "found your ssn: 123-45-6789 and email john@example.com"}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-d",
        "sess-4",
        "tenant-t",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );
    scan_request_tool_results(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-d",
        "sess-4",
        "tenant-t",
        "api.openai.com",
    );

    let decisions = ctx.decisions();

    // The prompt scanner must have produced ZERO emissions —
    // `role="tool"` messages are excluded from `extract_prompt_messages`.
    let prompt_emits = decisions
        .iter()
        .filter(|d| d.reason.starts_with("dlp:prompt:"))
        .count();
    assert_eq!(
        prompt_emits, 0,
        "prompt scanner must not emit for tool_result content; got: {decisions:?}"
    );

    // The tool-result scanner must have produced exactly one emission
    // with a `dlp:` reason (containing SSN and/or EMAIL) tied to
    // tool_call_id="call_1".
    let tool_result_emits: Vec<&CapturedDecision> = decisions
        .iter()
        .filter(|d| {
            d.reason.starts_with("dlp:")
                && !d.reason.starts_with("dlp:prompt:")
                && d.tool_call_id == "call_1"
        })
        .collect();
    assert_eq!(
        tool_result_emits.len(),
        1,
        "expected one tool-result DLP emission; got: {decisions:?}"
    );
    let tr = tool_result_emits[0];
    assert!(
        tr.reason.contains("SSN") || tr.reason.contains("EMAIL"),
        "tool-result emission should carry an SSN or EMAIL kind; got: {tr:?}"
    );
}

// ─── Defensive: empty body, malformed body, missing messages[] ───────

#[test]
fn malformed_body_is_silent_no_op() {
    let ctx = CapturingCtx::new();
    scan_request_prompts(
        LlmProvider::OpenAi,
        b"not json at all",
        &ctx,
        "",
        "",
        "",
        "",
        PromptCaptureMode::Redacted,
        None,
    );
    scan_request_prompts(
        LlmProvider::OpenAi,
        b"{\"model\": \"gpt-4o\"}", // no messages[]
        &ctx,
        "",
        "",
        "",
        "",
        PromptCaptureMode::Redacted,
        None,
    );
    scan_request_prompts(
        LlmProvider::OpenAi,
        b"",
        &ctx,
        "",
        "",
        "",
        "",
        PromptCaptureMode::Redacted,
        None,
    );
    assert!(ctx.decisions().is_empty());
}
