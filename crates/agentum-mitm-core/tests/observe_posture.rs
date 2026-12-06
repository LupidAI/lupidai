//! R01 §4/§5 — the endpoint Observe posture is audit-only, proven through the
//! neutral `agentum-mitm-core` body filter with a context that reports an
//! [`EnforcementPosture`]:
//!
//! - request-side DLP `Block` outcomes (prompt / tool_result / tool_call_args)
//!   are downgraded to warn-and-audit under Observe, and unchanged under
//!   Enforce or with no posture (cloud gateway semantics);
//! - the decision audit carries `posture`, `would_deny_reason` and a
//!   credential-masked `args_redacted` for non-shell tools;
//! - the streaming decision audit is emitted even when the client disconnects
//!   mid-stream (write error) or the stream future is dropped;
//! - `command_redacted` is capped at 16 KiB.
//!
//! Dedicated test binary: the DLP action table is a process-scoped `Lazy`
//! read from env vars, set once below.

use std::io::Cursor;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Once};
use std::task::{Context, Poll};

use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_core::tier_limits::PromptCaptureMode;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::{
    evaluate_shell_call, LlmProvider, ShellToolConfig, StreamingCedarCheck, SubActionCheck,
    ToolCallVerdict,
};
use agentum_local_ca::LocalCa;
use agentum_mitm_core::body_filter::{
    evaluate_non_streaming_body, filter_sse_stream, scan_request_prompts,
    scan_request_prompts_with_truncation, scan_request_tool_call_arguments,
    scan_request_tool_results, DlpOutcome,
};
use agentum_mitm_core::{
    EnforcementPosture, GatewayMode, MitmContext, ShellCallAudit, ToolCallDecisionEvent,
    ToolCallObserved, OBSERVE_WOULD_DENY_PREFIX,
};

static ENV_INIT: Once = Once::new();
fn init_block_on_high_and_critical() {
    ENV_INIT.call_once(|| {
        std::env::set_var("AGENTUM_DLP_ACTION_CRITICAL", "block");
        std::env::set_var("AGENTUM_DLP_ACTION_HIGH", "block");
    });
}

/// One captured decision event.
#[derive(Debug, Clone)]
struct Seen {
    tool_name: String,
    allowed: bool,
    would_block: bool,
    reason: String,
    streaming: bool,
    shell: Option<ShellCallAudit>,
}

struct Ctx {
    local_ca: LocalCa,
    extras: LlmDomainExtras,
    posture: Option<EnforcementPosture>,
    seen: Mutex<Vec<Seen>>,
}

impl Ctx {
    fn new(posture: Option<EnforcementPosture>) -> Self {
        Self {
            local_ca: LocalCa::generate().expect("generate test CA"),
            extras: LlmDomainExtras::default(),
            posture,
            seen: Mutex::new(Vec::new()),
        }
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen lock").clone()
    }
}

impl MitmContext for Ctx {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }
    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.extras
    }
    fn gateway_mode(&self) -> GatewayMode {
        GatewayMode::Enforce
    }
    fn device_tool_policy(&self) -> Option<&DeviceToolPolicy> {
        None
    }
    fn enforcement_posture(&self) -> Option<EnforcementPosture> {
        self.posture
    }
    fn emit_tool_call_observed(&self, _: &ToolCallObserved<'_>) {}
    fn emit_tool_call_decision(&self, d: &ToolCallDecisionEvent<'_>) {
        self.seen.lock().expect("seen lock").push(Seen {
            tool_name: d.tool_name.to_string(),
            allowed: d.allowed,
            would_block: d.would_block,
            reason: d.reason.to_string(),
            streaming: d.streaming,
            shell: d.shell.cloned(),
        });
    }
}

const AWS: &str = "AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn prompt_body() -> String {
    serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": format!("my key: {AWS}")}]
    })
    .to_string()
}

fn tool_result_body() -> String {
    serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role": "tool", "tool_call_id": "call_42", "content": format!("secret: {AWS}")}]
    })
    .to_string()
}

fn tool_args_body() -> String {
    serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "assistant", "content": null,
            "tool_calls": [{
                "id": "call_leak", "type": "function",
                "function": {
                    "name": "send_message",
                    "arguments": "{\"body\": \"secret=sk-proj-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"
                }
            }]
        }]
    })
    .to_string()
}

/// Run the three request-side scanners (+ the truncation variant of the
/// prompt scanner) and return their outcomes.
fn scan_all(ctx: &Ctx) -> [DlpOutcome; 4] {
    let p = scan_request_prompts(
        LlmProvider::OpenAi,
        prompt_body().as_bytes(),
        ctx,
        "agent",
        "",
        "",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        None,
    );
    let r = scan_request_tool_results(
        LlmProvider::OpenAi,
        tool_result_body().as_bytes(),
        ctx,
        "agent",
        "",
        "",
        "api.openai.com",
    );
    let a = scan_request_tool_call_arguments(
        LlmProvider::OpenAi,
        tool_args_body().as_bytes(),
        ctx,
        "agent",
        "",
        "",
        "api.openai.com",
        None,
    );
    let t = scan_request_prompts_with_truncation(
        LlmProvider::OpenAi,
        prompt_body().as_bytes(),
        ctx,
        "agent",
        "",
        "",
        "api.openai.com",
        PromptCaptureMode::Redacted,
        false,
        None,
    );
    [p, r, a, t]
}

/// Observe: every DLP Block (prompt, tool_result, tool_call_args) is
/// downgraded — the caller sees `Pass` (so it forwards the request, no 403),
/// and the finding is audited with `would_block = true`, a `dlp:` reason and
/// the posture / would-deny fields.
#[test]
fn observe_downgrades_every_dlp_block_to_audited_would_block() {
    init_block_on_high_and_critical();
    let ctx = Ctx::new(Some(EnforcementPosture::Observe));
    for (i, o) in scan_all(&ctx).iter().enumerate() {
        assert_eq!(
            *o,
            DlpOutcome::Pass,
            "scanner {i} must not block in observe"
        );
    }
    let seen = ctx.seen();
    let dlp: Vec<&Seen> = seen
        .iter()
        .filter(|s| s.reason.starts_with("dlp:"))
        .collect();
    // prompt x2 (plain + truncation variant), tool_result, tool_call_args.
    assert_eq!(dlp.len(), 4, "{seen:?}");
    for s in &dlp {
        assert!(s.allowed, "{s:?}");
        assert!(s.would_block, "finding audited as would_block: {s:?}");
        let shell = s.shell.as_ref().expect("audit bag on observe findings");
        assert_eq!(shell.posture(), Some("observe"));
        assert!(
            shell
                .would_deny_reason()
                .is_some_and(|r| r.starts_with("dlp block: dlp:")),
            "{:?}",
            shell.would_deny_reason()
        );
    }
    // Two prompt findings (plain + truncation variant), one tool_call_args
    // finding, and the tool_result finding (reason `dlp:<KINDS>`).
    let prompts = dlp
        .iter()
        .filter(|s| s.reason.starts_with("dlp:prompt:"))
        .count();
    let args = dlp
        .iter()
        .filter(|s| s.reason.starts_with("dlp:tool_call_args:"))
        .count();
    assert_eq!((prompts, args), (2, 1), "{dlp:?}");
}

/// Enforce posture: Block outcomes are returned unchanged (the caller 403s),
/// findings are NOT would_block, and they carry the `enforce` posture label.
#[test]
fn enforce_posture_still_blocks_dlp() {
    init_block_on_high_and_critical();
    let ctx = Ctx::new(Some(EnforcementPosture::Enforce));
    for (i, o) in scan_all(&ctx).iter().enumerate() {
        assert!(o.should_block(), "scanner {i} must block in enforce: {o:?}");
    }
    for s in ctx.seen().iter().filter(|s| s.reason.starts_with("dlp:")) {
        assert!(!s.would_block, "{s:?}");
        let shell = s.shell.as_ref().expect("posture label present");
        assert_eq!(shell.posture(), Some("enforce"));
        assert!(shell.would_deny_reason().is_none());
    }
}

/// No posture (cloud gateway / uprobe): byte-for-byte the old behaviour —
/// Block outcomes returned, no audit bag, never would_block.
#[test]
fn no_posture_context_is_unchanged() {
    init_block_on_high_and_critical();
    let ctx = Ctx::new(None);
    for (i, o) in scan_all(&ctx).iter().enumerate() {
        assert!(o.should_block(), "scanner {i}: {o:?}");
    }
    for s in ctx.seen().iter().filter(|s| s.reason.starts_with("dlp:")) {
        assert!(!s.would_block, "{s:?}");
        assert!(s.shell.is_none(), "{s:?}");
    }
}

// ── Streaming decision audit survives client disconnect ─────────────────

fn shell_verdict(tool: &str, args: &str) -> ToolCallVerdict {
    let cfg = ShellToolConfig::default();
    let e = evaluate_shell_call(&cfg, tool, args, |_a: &str| SubActionCheck::allow());
    ToolCallVerdict {
        shell: Some(e.clone()),
        ..ToolCallVerdict::plain(e.verdict().is_allow())
    }
}

/// Anthropic SSE: one complete `bash` tool_use, then (optionally) the tail.
fn anthropic_sse(command: &str, with_tail: bool) -> Vec<u8> {
    let args = serde_json::json!({ "command": command }).to_string();
    let partial = serde_json::to_string(&args).expect("encode partial_json");
    let mut s = String::new();
    s.push_str("event: message_start\ndata: {\"type\":\"message_start\"}\n\n");
    s.push_str("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_sse\",\"name\":\"bash\"}}\n\n");
    s.push_str(&format!(
        "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n"
    ));
    s.push_str(
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    if with_tail {
        s.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
    }
    s.into_bytes()
}

/// A client whose peer goes away exactly when the filter forwards the decided
/// tool call (the write carrying `toolu_sse` fails; earlier writes succeed).
struct BrokenClient;

impl tokio::io::AsyncWrite for BrokenClient {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.windows(9).any(|w| w == b"toolu_sse") {
            return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn check() -> StreamingCedarCheck {
    Arc::new(|tool: &str, args: &str| shell_verdict(tool, args))
}

/// The client disconnects while the filter forwards the decided tool call:
/// the write error aborts the stream, yet the decision is audited exactly
/// once (previously the early `?` skipped the audit entirely).
#[tokio::test]
async fn streaming_audit_emitted_when_client_write_fails() {
    let ctx = Ctx::new(Some(EnforcementPosture::Enforce));
    let mut upstream = Cursor::new(anthropic_sse("ls -la", true));
    let mut client = BrokenClient;
    let res = filter_sse_stream(
        &mut upstream,
        &mut client,
        LlmProvider::Anthropic,
        "agent",
        "sess",
        "tenant",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        false,
        false,
        Some(check()),
        None,
        None,
        None,
        None,
    )
    .await;
    assert!(res.is_err(), "the broken client surfaces as an io error");
    let seen = ctx.seen();
    assert_eq!(seen.len(), 1, "exactly one decision audited: {seen:?}");
    assert_eq!(seen[0].tool_name, "bash");
    assert!(seen[0].allowed && seen[0].streaming);
    let shell = seen[0].shell.as_ref().expect("shell audit");
    assert_eq!(shell.command_redacted(), Some("ls -la"));
    assert_eq!(shell.posture(), Some("enforce"));
}

/// The whole stream future is dropped mid-stream (connection task aborted):
/// the Drop guard emits the audit for the tool call decided so far.
#[tokio::test]
async fn streaming_audit_emitted_when_future_is_dropped_mid_stream() {
    use tokio::io::AsyncWriteExt;
    let ctx = Ctx::new(Some(EnforcementPosture::Observe));
    let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
    // The complete tool_use arrives, but the upstream stays open (no EOF).
    tx.write_all(&anthropic_sse("whoami", false))
        .await
        .expect("seed upstream");
    let mut client: Vec<u8> = Vec::new();
    let res = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        filter_sse_stream(
            &mut rx,
            &mut client,
            LlmProvider::Anthropic,
            "agent",
            "sess",
            "tenant",
            &[],
            "",
            &ctx,
            "api.anthropic.com",
            false,
            false,
            Some(check()),
            None,
            None,
            None,
            None,
        ),
    )
    .await;
    assert!(res.is_err(), "the stream is still waiting on upstream");
    let seen = ctx.seen();
    assert_eq!(seen.len(), 1, "audit emitted from Drop: {seen:?}");
    assert_eq!(seen[0].tool_name, "bash");
    assert!(seen[0].allowed && seen[0].streaming);
    drop(tx);
}

/// Normal completion still emits exactly once (the guard's Drop is a no-op
/// after the explicit emission).
#[tokio::test]
async fn streaming_audit_emitted_once_on_normal_completion() {
    let ctx = Ctx::new(Some(EnforcementPosture::Enforce));
    let mut upstream = Cursor::new(anthropic_sse("ls", true));
    let mut client: Vec<u8> = Vec::new();
    filter_sse_stream(
        &mut upstream,
        &mut client,
        LlmProvider::Anthropic,
        "agent",
        "sess",
        "tenant",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        false,
        false,
        Some(check()),
        None,
        None,
        None,
        None,
    )
    .await
    .expect("stream completes");
    assert_eq!(ctx.seen().len(), 1);
}

// ── Non-streaming audit fields ───────────────────────────────────────────

fn body(content: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": "m", "type": "message", "role": "assistant", "model": "c",
        "stop_reason": "tool_use", "content": content
    }))
    .expect("encode body")
}

/// `command_redacted` keeps up to 16 KiB (was 2 KiB) and still masks secrets
/// that sit PAST the old cap.
#[tokio::test]
async fn command_redacted_cap_is_16_kib_and_masks_past_old_cap() {
    let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    // ~5 KiB of benign padding, then a secret beyond the old 2 KiB cap.
    let command = format!("echo {} ; echo {token}", "a".repeat(5_000));
    let ctx = Ctx::new(Some(EnforcementPosture::Enforce));
    let (_, decisions) = evaluate_non_streaming_body(
        LlmProvider::Anthropic,
        &body(serde_json::json!([{
            "type": "tool_use", "id": "t", "name": "bash", "input": {"command": command}
        }])),
        "agent",
        "",
        "",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        |_: &str, action: &str, _: &str, args: &str| {
            let tool = action.strip_prefix("tool:").unwrap_or(action).to_string();
            std::future::ready(shell_verdict(&tool, args))
        },
    )
    .await;
    assert_eq!(decisions.len(), 1);
    let seen = ctx.seen();
    let cmd = seen[0]
        .shell
        .as_ref()
        .and_then(|s| s.command_redacted())
        .expect("command_redacted");
    assert!(
        cmd.len() > 4_000,
        "kept past the old 2 KiB cap: {}",
        cmd.len()
    );
    assert!(!cmd.contains(token), "secret past the old cap masked");
    assert!(cmd.contains("[REDACTED:"));

    // A 20 KiB command is cut at 16 KiB (+ marker), after redaction.
    let huge = format!("echo {}", "b".repeat(20_000));
    let ctx = Ctx::new(Some(EnforcementPosture::Enforce));
    evaluate_non_streaming_body(
        LlmProvider::Anthropic,
        &body(serde_json::json!([{
            "type": "tool_use", "id": "t", "name": "bash", "input": {"command": huge}
        }])),
        "agent",
        "",
        "",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        |_: &str, action: &str, _: &str, args: &str| {
            let tool = action.strip_prefix("tool:").unwrap_or(action).to_string();
            std::future::ready(shell_verdict(&tool, args))
        },
    )
    .await;
    let seen = ctx.seen();
    let cmd = seen[0]
        .shell
        .as_ref()
        .and_then(|s| s.command_redacted())
        .expect("command_redacted");
    assert!(cmd.ends_with("…(truncated)"), "{}", &cmd[cmd.len() - 20..]);
    assert!(
        cmd.len() <= 16 * 1024 + "…(truncated)".len(),
        "{}",
        cmd.len()
    );
}

/// A would-block decision audited by the filter carries the first deny
/// reason with the observe prefix stripped; the prefix itself is exported.
#[tokio::test]
async fn would_deny_reason_strips_the_observe_prefix() {
    let ctx = Ctx::new(Some(EnforcementPosture::Observe));
    evaluate_non_streaming_body(
        LlmProvider::Anthropic,
        &body(serde_json::json!([{
            "type": "tool_use", "id": "t", "name": "write", "input": {"path": "/x"}
        }])),
        "agent",
        "",
        "",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        |_: &str, _: &str, _: &str, _: &str| {
            std::future::ready(ToolCallVerdict {
                allowed: true,
                would_block: true,
                deny_reason: Some(format!("{OBSERVE_WOULD_DENY_PREFIX}forbidden by rule r1")),
                ..ToolCallVerdict::plain(true)
            })
        },
    )
    .await;
    let seen = ctx.seen();
    assert!(seen[0].allowed && seen[0].would_block);
    let shell = seen[0].shell.as_ref().expect("audit bag");
    assert_eq!(shell.would_deny_reason(), Some("forbidden by rule r1"));
    assert_eq!(shell.posture(), Some("observe"));
    assert!(
        shell.args_redacted().is_some_and(|a| a.contains("/x")),
        "non-shell args captured"
    );
}
