//! Task B (2026-10-07): a shell tool call's `ToolCallDecisionEvent` carries
//! every evaluated sub-action (allowed calls too) plus the DLP-redacted
//! command — never the raw command — on both the non-streaming and the
//! streaming paths.

use std::io::Cursor;
use std::sync::Mutex;

use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::{
    evaluate_shell_call, LlmProvider, ShellToolConfig, StreamingCedarCheck, SubActionCheck,
    ToolCallVerdict,
};
use agentum_local_ca::LocalCa;
use agentum_mitm_core::audit_endpoint::Decision;
use agentum_mitm_core::{
    body_filter::{filter_non_streaming_body, filter_sse_stream},
    GatewayMode, MitmContext, ShellCallAudit, ToolCallDecisionEvent, ToolCallObserved,
};

/// A 40-char GitHub classic PAT shape — the DLP `github_token` builtin.
const TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

struct Ctx {
    local_ca: LocalCa,
    llm_domain_extras: LlmDomainExtras,
    decisions: Mutex<Vec<(String, bool, Option<ShellCallAudit>)>>,
}

impl Ctx {
    fn new() -> Self {
        Self {
            local_ca: LocalCa::generate().expect("generate test CA"),
            llm_domain_extras: LlmDomainExtras::default(),
            decisions: Mutex::new(Vec::new()),
        }
    }
}

impl MitmContext for Ctx {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }
    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.llm_domain_extras
    }
    fn gateway_mode(&self) -> GatewayMode {
        GatewayMode::Enforce
    }
    fn device_tool_policy(&self) -> Option<&DeviceToolPolicy> {
        None
    }
    fn emit_tool_call_observed(&self, _: &ToolCallObserved<'_>) {}
    fn emit_tool_call_decision(&self, d: &ToolCallDecisionEvent<'_>) {
        self.decisions
            .lock()
            .unwrap()
            .push((d.tool_name.to_string(), d.allowed, d.shell.cloned()));
    }
}

/// Endpoint-style Gate-2: `tool:bash`, `ls`, `grep` permitted; `curl` an
/// explicit forbid; everything else default-deny.
fn shell_verdict(tool: &str, args: &str) -> ToolCallVerdict {
    let cfg = ShellToolConfig::default();
    let e = evaluate_shell_call(&cfg, tool, args, |a: &str| match a {
        "tool:bash" | "tool:bash:ls" | "tool:bash:grep" => SubActionCheck::allow(),
        "tool:bash:curl" => SubActionCheck::forbidden(),
        _ => SubActionCheck::default_deny(),
    });
    ToolCallVerdict {
        shell: Some(e.clone()),
        ..ToolCallVerdict::plain(e.verdict().is_allow())
    }
}

fn anthropic_body(command: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-3",
        "stop_reason": "tool_use",
        "content": [
            { "type": "tool_use", "id": "toolu_1", "name": "bash",
              "input": { "command": command } }
        ]
    }))
    .unwrap()
}

fn anthropic_sse(command: &str) -> Vec<u8> {
    let args = serde_json::json!({ "command": command }).to_string();
    let partial = serde_json::to_string(&args).unwrap();
    let mut s = String::new();
    s.push_str("event: message_start\ndata: {\"type\":\"message_start\"}\n\n");
    s.push_str("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_sse\",\"name\":\"bash\"}}\n\n");
    s.push_str(&format!(
        "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n"
    ));
    s.push_str(
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    s.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
    s.into_bytes()
}

async fn run_non_streaming(command: &str) -> Vec<(String, bool, Option<ShellCallAudit>)> {
    let ctx = Ctx::new();
    let mut out: Vec<u8> = Vec::new();
    filter_non_streaming_body(
        LlmProvider::Anthropic,
        &anthropic_body(command),
        &[],
        &mut out,
        "agent",
        "sess",
        "tenant",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        |_: &str, action: &str, _: &str, args: &str| {
            let tool = action.strip_prefix("tool:").unwrap_or(action).to_string();
            std::future::ready(shell_verdict(&tool, args))
        },
        None,
    )
    .await
    .expect("filter ran");
    let d = ctx.decisions.lock().unwrap().clone();
    d
}

async fn run_streaming(command: &str) -> Vec<(String, bool, Option<ShellCallAudit>)> {
    let ctx = Ctx::new();
    let check: StreamingCedarCheck =
        std::sync::Arc::new(|tool: &str, args: &str| shell_verdict(tool, args));
    let mut upstream = Cursor::new(anthropic_sse(command));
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
        Some(check),
        None,
        None,
        None,
        None,
    )
    .await
    .expect("stream completes");
    let d = ctx.decisions.lock().unwrap().clone();
    d
}

fn bash_shell(decisions: &[(String, bool, Option<ShellCallAudit>)]) -> (bool, ShellCallAudit) {
    let (_, allowed, shell) = decisions
        .iter()
        .find(|(name, _, _)| name == "bash")
        .cloned()
        .expect("a bash decision was emitted");
    (allowed, shell.expect("bash decision carries a shell audit"))
}

fn assert_masked(shell: &ShellCallAudit) {
    let cmd = shell.command_redacted().expect("redacted command");
    assert!(!cmd.contains(TOKEN), "raw secret leaked: {cmd}");
    assert!(cmd.contains("[REDACTED:"), "secret not masked: {cmd}");
}

#[tokio::test]
async fn non_streaming_allowed_call_lists_sub_actions_and_masks_secret() {
    let cmd = format!("grep {TOKEN} /etc/x | ls");
    let (allowed, shell) = bash_shell(&run_non_streaming(&cmd).await);
    assert!(allowed);
    let actions: Vec<(&str, Decision, bool)> = shell
        .sub_actions()
        .iter()
        .map(|s| (s.action.as_str(), s.decision, s.forbid))
        .collect();
    assert_eq!(
        actions,
        vec![
            ("tool:bash", Decision::Allow, false),
            ("tool:bash:grep", Decision::Allow, false),
            ("tool:bash:ls", Decision::Allow, false),
        ]
    );
    assert_masked(&shell);
    assert_eq!(shell.unanalyzable_reason(), None);
}

#[tokio::test]
async fn non_streaming_denied_call_lists_every_sub_action() {
    let cmd = format!("foo; curl -H 'Authorization: Bearer {TOKEN}' x | grep y");
    let (allowed, shell) = bash_shell(&run_non_streaming(&cmd).await);
    assert!(!allowed);
    let actions: Vec<(&str, Decision, bool)> = shell
        .sub_actions()
        .iter()
        .map(|s| (s.action.as_str(), s.decision, s.forbid))
        .collect();
    assert_eq!(
        actions,
        vec![
            ("tool:bash", Decision::Allow, false),
            ("tool:bash:foo", Decision::Deny, false),
            ("tool:bash:curl", Decision::Deny, true),
            ("tool:bash:grep", Decision::Allow, false),
        ]
    );
    assert_masked(&shell);
}

#[tokio::test]
async fn streaming_call_carries_shell_audit_and_masks_secret() {
    let cmd = format!("ls; echo {TOKEN}");
    let (allowed, shell) = bash_shell(&run_streaming(&cmd).await);
    assert!(!allowed, "echo is default-denied");
    assert_eq!(shell.sub_actions().len(), 3);
    assert_eq!(shell.sub_actions()[2].action, "tool:bash:echo");
    assert_eq!(shell.sub_actions()[2].decision, Decision::Deny);
    assert!(!shell.sub_actions()[2].forbid);
    assert_masked(&shell);
}

#[tokio::test]
async fn unanalyzable_call_records_reason_and_masked_command() {
    let cmd = format!("echo $(cat {TOKEN})");
    let (allowed, shell) = bash_shell(&run_non_streaming(&cmd).await);
    assert!(!allowed);
    assert_eq!(shell.sub_actions().len(), 1, "base action only");
    assert!(shell
        .unanalyzable_reason()
        .is_some_and(|r| r.contains("unanalyzable")));
    assert_masked(&shell);
}

#[tokio::test]
async fn non_shell_tool_has_no_shell_audit() {
    let ctx = Ctx::new();
    let mut out: Vec<u8> = Vec::new();
    let body = serde_json::to_vec(&serde_json::json!({
        "id": "m", "type": "message", "role": "assistant", "model": "c",
        "stop_reason": "tool_use",
        "content": [{ "type": "tool_use", "id": "t", "name": "Read", "input": {} }]
    }))
    .unwrap();
    filter_non_streaming_body(
        LlmProvider::Anthropic,
        &body,
        &[],
        &mut out,
        "agent",
        "sess",
        "tenant",
        &[],
        "",
        &ctx,
        "api.anthropic.com",
        |_: &str, _: &str, _: &str, _: &str| std::future::ready(ToolCallVerdict::plain(true)),
        None,
    )
    .await
    .expect("filter ran");
    let d = ctx.decisions.lock().unwrap().clone();
    assert!(d.iter().all(|(_, _, s)| s.is_none()));
}

/// Task B fix I2: shell-aware credential masking runs before the DLP pack, so
/// credentials the PII patterns miss never reach `command_redacted`.
#[test]
fn shell_credentials_are_masked_before_dlp() {
    use agentum_mitm_core::body_filter::shell_call_audit;
    let cfg = ShellToolConfig::default();
    // (command, secret substrings that must not survive, text that must survive)
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "mysql -uroot -pHunter2! -h db",
            &["Hunter2"],
            "mysql -uroot",
        ),
        (
            "mysqldump -p'Sp ace9' db",
            &["Sp ace9", "ace9"],
            "mysqldump",
        ),
        ("curl -u admin:Passw0rd https://x", &["Passw0rd"], "admin:"),
        ("curl --user=admin:Passw0rd x", &["Passw0rd"], "admin:"),
        ("sshpass -p S3cretPw ssh host", &["S3cretPw"], "ssh host"),
        ("sshpass -pS3cretPw ssh host", &["S3cretPw"], "ssh host"),
        (
            "git clone https://u:Pz9secret@host/r.git",
            &["Pz9secret"],
            "git clone",
        ),
        (
            "PGPASSWORD=PgS3cret psql -h db",
            &["PgS3cret"],
            "psql -h db",
        ),
        (
            "export MY_API_KEY='k3y val'; ls",
            &["k3y val", "k3y"],
            "; ls",
        ),
        ("aws_secret=AbCd123 x", &["AbCd123"], " x"),
        ("tool --password=Pw1x --verbose", &["Pw1x"], "--verbose"),
        ("tool --password Pw1x --verbose", &["Pw1x"], "--verbose"),
        ("tool --token tok123 ; ls", &["tok123"], "ls"),
        ("tool --client-secret cs123", &["cs123"], "tool"),
        ("tool --client_secret=cs123", &["cs123"], "tool"),
        ("tool --secret s3c", &["s3c"], "tool"),
        ("tool --api-key ak1 x", &["ak1"], " x"),
        ("tool --auth \"user pw9\" x", &["user pw9", "pw9"], " x"),
        (
            "curl -H 'Authorization: Basic dXNlcjpwdw' x",
            &["dXNlcjpwdw"],
            "Authorization:",
        ),
        ("curl -H \"X-Api-Key: zzKey9\" x", &["zzKey9"], "X-Api-Key:"),
        ("curl --header=Authorization:tokVal9 x", &["tokVal9"], " x"),
        // Fix round 2: whole-word masking, case-insensitive flags, header
        // whitespace, scheme-less userinfo.
        ("mysql -p'Hun'ter2! -h db", &["Hun", "ter2"], "-h db"),
        ("mysql -p\"Hun ter\"2 -h db", &["Hun", "ter"], "-h db"),
        ("curl --USER=admin:PW9x z", &["PW9x"], " z"),
        ("curl -U admin:PW9x z", &["PW9x"], " z"),
        ("curl --PASSWORD Pw1x z", &["Pw1x"], " z"),
        ("curl --header=Authorization: hdrVal9", &["hdrVal9"], "curl"),
        (
            "curl --header 'Authorization:  Bearer  hdrVal9' z",
            &["hdrVal9", "Bearer"],
            " z",
        ),
        ("curl -H Authorization:\\ hdrVal9 z", &["hdrVal9"], " z"),
        (
            "curl user:Passw0rd@ftp.example.com/f",
            &["Passw0rd"],
            "curl",
        ),
        (
            "git clone https://u:'Pz'9secret@host/r.git",
            &["Pz", "9secret"],
            "git clone",
        ),
        ("FOO_token=a'b c'd ls", &["b c"], " ls"),
        // Fix round 3: flag + value fused into one shell word.
        ("tool --password\\ secretVal9 z", &["secretVal9"], " z"),
        ("curl --user\\ admin:secretVal9 z", &["secretVal9"], " z"),
        (
            "curl --header\\ Authorization:secretVal9 z",
            &["secretVal9"],
            " z",
        ),
        ("tool \"--password secretVal9\" z", &["secretVal9"], " z"),
        ("tool '--token tok9' z", &["tok9"], " z"),
        ("tool '-p secretVal9' z", &["secretVal9"], "tool"),
    ];
    for (cmd, secrets, keep) in cases {
        let args = serde_json::json!({ "command": cmd }).to_string();
        let eval = evaluate_shell_call(&cfg, "bash", &args, |_: &str| SubActionCheck::allow());
        let audit = shell_call_audit(None, &eval);
        let out = audit.command_redacted().unwrap_or_default();
        for s in *secrets {
            assert!(!out.contains(s), "{cmd:?}: secret {s:?} leaked in {out:?}");
        }
        assert!(
            out.contains(keep),
            "{cmd:?}: over-masked, {keep:?} missing in {out:?}"
        );
        assert!(out.contains("[REDACTED:"), "{cmd:?}: no marker in {out:?}");
    }
    // Non-credential commands pass through untouched.
    let args =
        serde_json::json!({ "command": "kubectl get pods -n x -u me | grep Running" }).to_string();
    let eval = evaluate_shell_call(&cfg, "bash", &args, |_: &str| SubActionCheck::allow());
    assert_eq!(
        shell_call_audit(None, &eval).command_redacted(),
        Some("kubectl get pods -n x -u me | grep Running")
    );
}

/// Commands too large to scan are never emitted, even partially.
#[test]
fn oversized_command_is_not_emitted() {
    use agentum_mitm_core::body_filter::shell_call_audit;
    let cfg = ShellToolConfig::default();
    let big = format!("echo {}", "a ".repeat(70 * 1024));
    let args = serde_json::json!({ "command": big }).to_string();
    let eval = evaluate_shell_call(&cfg, "bash", &args, |_: &str| SubActionCheck::allow());
    let out = shell_call_audit(None, &eval)
        .command_redacted()
        .unwrap_or_default()
        .to_string();
    assert!(!out.contains("echo a a"), "{}", &out[..out.len().min(80)]);
    assert!(out.starts_with("[REDACTED:"), "{out}");
}

/// R01 §5: the redacted command keeps up to 16 KiB (was 2 KiB), the cap fires
/// AFTER redaction (a secret past the old cap is still masked) and an
/// over-cap command is cut with a marker.
#[test]
fn command_redacted_keeps_16_kib_and_masks_past_the_old_cap() {
    use agentum_mitm_core::body_filter::shell_call_audit;
    let cfg = ShellToolConfig::default();
    let run = |command: &str| {
        let args = serde_json::json!({ "command": command }).to_string();
        let eval = evaluate_shell_call(&cfg, "bash", &args, |_: &str| SubActionCheck::allow());
        shell_call_audit(None, &eval)
            .command_redacted()
            .unwrap_or_default()
            .to_string()
    };
    // 9 KiB of padding then a secret: kept past 2 KiB, secret masked.
    let out = run(&format!("echo {} ; echo {TOKEN}", "p".repeat(9 * 1024)));
    assert!(out.len() > 9 * 1024, "{}", out.len());
    assert!(!out.contains(TOKEN));
    assert!(out.contains("[REDACTED:"));
    // 30 KiB (still scannable) is cut at 16 KiB + marker.
    let out = run(&format!("echo {}", "q".repeat(30 * 1024)));
    assert!(out.ends_with("…(truncated)"));
    assert!(out.len() <= 16 * 1024 + "…(truncated)".len());
    assert!(
        out.len() > 16 * 1024 - 8,
        "cut near the cap, got {}",
        out.len()
    );
}
