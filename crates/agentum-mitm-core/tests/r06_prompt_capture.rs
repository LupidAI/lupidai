//! R06 — endpoint prompt-body capture (DLP-redacted by default).
//!
//! Three required tests from the spec's Verification block:
//! - `redacts_pii_inline` — OpenAI request with an email →
//!   `PromptCaptured.messages[0].content` carries `[REDACTED:email]`.
//! - `truncates_at_8kb` — 12 KB user message → `original_size_bytes ==
//!   12288`, `truncated == true`, content len within cap + marker.
//! - `respects_capture_disabled` — `capture_prompt_body = none` → no
//!   `PromptCaptured` event emitted (existing `PromptDlpFinding` path
//!   stays as it was).
//!
//! Audit sink: installed once per test binary via `OnceLock`. Each test
//! drains-and-filters the rx channel by event kind, so mutual ordering
//! between tests doesn't matter.

#![allow(clippy::needless_borrow)]

use std::sync::{Mutex, OnceLock};

use agentum_audit_endpoint::endpoint::{
    self as audit_endpoint, AuditEvent, AuditSink, AuditSinkConfig, EventKind,
};
use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_core::tier_limits::PromptCaptureMode;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::LlmProvider;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{
    body_filter::scan_request_prompts, GatewayMode, MitmContext, ToolCallDecisionEvent,
    ToolCallObserved,
};
use flume::Receiver;

// ─── One-shot global sink installer ─────────────────────────────────

static SINK_RX: OnceLock<Mutex<Receiver<agentum_audit_endpoint::endpoint::event::SharedEvent>>> =
    OnceLock::new();

fn ensure_sink() -> &'static Mutex<Receiver<agentum_audit_endpoint::endpoint::event::SharedEvent>> {
    SINK_RX.get_or_init(|| {
        let (sink, rx) = AuditSink::new(&AuditSinkConfig::default());
        // First-installer wins; subsequent test binaries that already
        // have a sink installed (shouldn't happen in this crate) get
        // ignored gracefully.
        let _ = audit_endpoint::install_global(sink);
        Mutex::new(rx)
    })
}

/// Drain the sink and return all `PromptCaptured` events emitted since
/// the last drain. Other event kinds (e.g. `PromptDlpFinding`) are
/// discarded so co-located tests don't observe each other's noise.
fn drain_prompt_captured() -> Vec<AuditEvent> {
    let lock = ensure_sink().lock().unwrap();
    let mut out = Vec::new();
    while let Ok(ev) = lock.try_recv() {
        if matches!(ev.kind, EventKind::PromptCaptured { .. }) {
            out.push((*ev).clone());
        }
    }
    out
}

/// Drain everything (used by tests that just want to assert "nothing
/// PromptCaptured was emitted" without leaving residue for sibling
/// tests).
fn drain_all() {
    let lock = ensure_sink().lock().unwrap();
    while lock.try_recv().is_ok() {}
}

/// EP-ATTRIBUTION fault 3 — drain the sink and return all
/// `PromptDlpFinding` events for `tenant` (no other test in this binary
/// emits that kind, and the tenant filter keeps co-located tests from
/// observing each other's noise).
fn drain_prompt_dlp_finding(tenant: &str) -> Vec<AuditEvent> {
    let lock = ensure_sink().lock().unwrap();
    let mut out = Vec::new();
    while let Ok(ev) = lock.try_recv() {
        if matches!(ev.kind, EventKind::PromptDlpFinding { .. }) && ev.tenant_id == tenant {
            out.push((*ev).clone());
        }
    }
    out
}

// ─── Minimal MitmContext for the unit tests ─────────────────────────

struct TestCtx {
    local_ca: LocalCa,
    llm_domain_extras: LlmDomainExtras,
}

impl TestCtx {
    fn new() -> Self {
        Self {
            local_ca: LocalCa::generate().expect("generate test CA"),
            llm_domain_extras: LlmDomainExtras::default(),
        }
    }
}

impl MitmContext for TestCtx {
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
    fn emit_tool_call_observed(&self, _event: &ToolCallObserved<'_>) {}
    fn emit_tool_call_decision(&self, _decision: &ToolCallDecisionEvent<'_>) {}
}

// ─── Tests ──────────────────────────────────────────────────────────

#[test]
fn redacts_pii_inline() {
    drain_all(); // start clean
    let ctx = TestCtx::new();
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "my email is alice@x.com"}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-r06",
        "sess-r06",
        "tenant-r06",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    let events = drain_prompt_captured();
    assert_eq!(
        events.len(),
        1,
        "expected exactly one PromptCaptured event; got {}",
        events.len()
    );
    let ev = &events[0];
    let EventKind::PromptCaptured {
        messages,
        model,
        retention,
        transport_truncated,
    } = &ev.kind
    else {
        panic!("expected PromptCaptured kind, got {:?}", ev.kind);
    };
    assert!(
        !transport_truncated,
        "default scan path emits transport_truncated=false"
    );
    assert_eq!(model.as_deref(), Some("gpt-4o"));
    assert!(matches!(
        retention,
        agentum_audit_endpoint::endpoint::PromptRetention::Redacted
    ));
    assert_eq!(messages.len(), 1);
    let m0 = &messages[0];
    assert_eq!(m0.role, "user");
    assert_eq!(m0.message_index, 0);
    assert_eq!(
        m0.content, "my email is [REDACTED:email]",
        "inline redaction should swap the email span for the snake-case marker"
    );
    assert!(!m0.truncated);
    assert!(m0.pii_kinds.iter().any(|k| k == "email"));
}

#[test]
fn truncates_at_8kb() {
    drain_all();
    let ctx = TestCtx::new();
    // 12 KB ASCII body — well above the 8 KB cap. Use a single long
    // user message so the test asserts the per-message cap, not a
    // per-request total. Space-separated `a`s so the content is
    // redaction-benign (no 40+ char run for the coarse generic_high_entropy
    // heuristic) — otherwise Redacted mode would shrink it below the cap and
    // `truncated` would never be set, defeating the truncation assertion.
    let big = "a ".repeat(6 * 1024);
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": big}],
    })
    .to_string();

    scan_request_prompts(
        LlmProvider::OpenAi,
        body.as_bytes(),
        &ctx,
        "agent-r06",
        "sess-r06",
        "tenant-r06",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    let events = drain_prompt_captured();
    assert_eq!(events.len(), 1);
    let EventKind::PromptCaptured { messages, .. } = &events[0].kind else {
        panic!("expected PromptCaptured");
    };
    assert_eq!(messages.len(), 1);
    let m0 = &messages[0];
    assert_eq!(
        m0.original_size_bytes, 12_288,
        "original_size_bytes should reflect pre-cap byte length"
    );
    assert!(m0.truncated, "12 KB message must be marked truncated");
    // Cap (8 KiB) + marker `…(truncated 12 KB)` (≤ 32 bytes). The
    // function never writes more than `PROMPT_CAPTURE_CAP_BYTES + 32`.
    assert!(
        m0.content.len() <= 8 * 1024 + 32,
        "content length {} exceeded cap+marker budget",
        m0.content.len()
    );
    assert!(
        m0.content.contains("…(truncated 12 KB)"),
        "truncation marker missing; got tail: {:?}",
        &m0.content[m0.content.len().saturating_sub(40)..]
    );
}

/// EP-ATTRIBUTION fault 3 — a `PromptDlpFinding` emitted with a
/// resolvable originating PID must carry the process-identity tuple
/// (`exec_path` + `exec_hash`) so central can content-address the binary
/// and resolve a real `agent_id` instead of bailing at ingest on
/// `exec_hash = None`. Previously only `PromptCaptured` carried it.
///
/// Linux-only: the identity resolver reads `/proc/<pid>/exe`, which has no
/// portable off-Linux equivalent (the resolver returns empty fields there,
/// exactly like the cloud gateway).
#[cfg(target_os = "linux")]
#[test]
fn prompt_dlp_finding_carries_process_identity_when_pid_resolves() {
    drain_all();
    let ctx = TestCtx::new();
    // A Luhn-valid test card number → FindingKind::CreditCard →
    // Severity::High, which clears the default `high` prompt threshold and
    // fires a PromptDlpFinding (an email would only be Medium and stay
    // below the bar).
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "my card is 4111 1111 1111 1111"}
        ]
    }"#;

    // EP-ATTRIBUTION fault 4 — the caller now resolves the FULL process
    // identity (incl. the blake3 `exec_hash`) and threads it in. We mirror
    // the shield uprobe path: resolve the current test PID via the
    // `agentum-audit` identity resolver and hand the tuple to the scan.
    let resolved =
        agentum_audit_endpoint::endpoint::identity::Resolver::new().resolve(std::process::id());
    let identity = agentum_mitm_core::body_filter::EndpointProcIdentity {
        exec_path: resolved.exec_path.unwrap_or_default(),
        exec_hash: resolved.exec_hash.unwrap_or_default(),
        parent_launcher: resolved.parent_launcher,
    };
    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-ep3",
        "sess-ep3",
        "tenant-ep3",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        Some(identity),
    );

    let findings = drain_prompt_dlp_finding("tenant-ep3");
    assert_eq!(
        findings.len(),
        1,
        "expected exactly one PromptDlpFinding; got {}",
        findings.len()
    );
    let ev = &findings[0];
    let exec_hash = ev.exec_hash.as_deref().expect(
        "PromptDlpFinding emitted with a resolvable PID must carry exec_hash \
         (EP-ATTRIBUTION fault 3)",
    );
    assert_eq!(exec_hash.len(), 64, "exec_hash is a blake3 hex digest");
    assert!(exec_hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(
        ev.exec_path.is_some(),
        "exec_path resolved alongside exec_hash (identity is all-or-nothing)"
    );
}

/// EP-ATTRIBUTION fault 3 — the cloud / no-PID path is unchanged: with
/// `pid = None` the `PromptDlpFinding` carries no identity. Portable
/// (no `/proc` dependency) so it runs on every platform and pins the
/// "None leaves identity empty" contract.
#[test]
fn prompt_dlp_finding_without_pid_has_no_identity() {
    drain_all();
    let ctx = TestCtx::new();
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "my card is 4111 1111 1111 1111"}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-ep3n",
        "sess-ep3n",
        "tenant-ep3n",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );

    let findings = drain_prompt_dlp_finding("tenant-ep3n");
    assert_eq!(findings.len(), 1, "expected exactly one PromptDlpFinding");
    let ev = &findings[0];
    assert!(
        ev.exec_hash.is_none() && ev.exec_path.is_none(),
        "pid=None must leave the identity tuple empty (cloud/no-PID contract)"
    );
}

#[test]
fn respects_capture_disabled() {
    drain_all();
    let ctx = TestCtx::new();
    let body = br#"{
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "my email is alice@x.com"}
        ]
    }"#;

    scan_request_prompts(
        LlmProvider::OpenAi,
        body,
        &ctx,
        "agent-r06",
        "sess-r06",
        "tenant-r06",
        "api.openai.com",
        PromptCaptureMode::None,
        None,
    );

    let events = drain_prompt_captured();
    assert!(
        events.is_empty(),
        "capture_prompt_body=None must suppress PromptCaptured emissions; got {} events",
        events.len()
    );
}
