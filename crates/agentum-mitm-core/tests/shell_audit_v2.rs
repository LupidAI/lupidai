//! R01 §5: the v2 shell audit projection. Each sub-action carries its
//! request `kind`, `origin`, `via`, `remote_via`, its redacted `facts` and its
//! `segment_redacted`; the event carries the `@unanalyzable` reason codes;
//! non-shell tool calls on posture-reporting hosts carry their redacted
//! `files` / `net` facts. Secrets never survive into any of them.

use std::sync::Mutex;

use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_llm_domains::LlmDomainExtras;
use agentum_llm_filter::{
    evaluate_shell_call_v2, LlmProvider, ShellEvaluation, ShellRequest, ShellToolConfig,
    SubActionCheck, ToolCallVerdict,
};
use agentum_local_ca::LocalCa;
use agentum_mitm_core::audit_endpoint::Decision;
use agentum_mitm_core::body_filter::{filter_non_streaming_body, shell_call_audit};
use agentum_mitm_core::{
    EnforcementPosture, GatewayMode, MitmContext, ShellCallAudit, ToolCallDecisionEvent,
    ToolCallObserved,
};

fn v2(command: &str) -> ShellEvaluation {
    let cfg = ShellToolConfig::default();
    let args = serde_json::json!({ "command": command }).to_string();
    evaluate_shell_call_v2(&cfg, "bash", &args, |r: &ShellRequest| {
        if r.action == "tool:bash:@unanalyzable" {
            SubActionCheck::default_deny()
        } else {
            SubActionCheck::allow()
        }
    })
}

/// Every audit string of one projection: the command, each segment and
/// each serialized facts object.
fn audit_text(a: &ShellCallAudit) -> String {
    let mut out = String::new();
    out.push_str(a.command_redacted().unwrap_or(""));
    for s in a.sub_actions() {
        out.push('\n');
        out.push_str(&serde_json::to_string(s).expect("serialize record"));
    }
    out
}

#[test]
fn sub_actions_carry_kind_origin_via_facts_and_segment() {
    let eval = v2("sudo kubectl --context r1 get pods -n prod | head -5");
    let a = shell_call_audit(None, &eval);
    let recs = a.sub_actions();
    assert_eq!(recs.len(), eval.sub_actions.len());
    assert_eq!(recs[0].action, "tool:bash");
    assert_eq!(recs[0].kind, "base");
    assert!(recs[0].segment_redacted.is_none(), "base has no segment");
    let kube = recs
        .iter()
        .find(|r| r.action == "tool:bash:kubectl:get")
        .expect("kubectl sub-action");
    assert_eq!(kube.kind, "exec");
    assert_eq!(kube.origin, "top");
    assert_eq!(kube.via, vec!["sudo".to_string()]);
    assert_eq!(kube.remote_via, "");
    assert_eq!(kube.decision, Decision::Allow);
    let facts = kube.facts.as_ref().expect("facts");
    assert_eq!(facts["kube"]["context"], "r1");
    assert_eq!(facts["kube"]["namespace"], "prod");
    assert!(facts.get("command").is_none() && facts.get("segment").is_none());
    let seg = kube.segment_redacted.as_deref().expect("segment");
    assert!(seg.contains("kubectl --context r1 get pods"), "{seg}");
    assert!(a.unanalyzable_reasons().is_empty());
}

#[test]
fn remote_ssm_sub_action_records_remote_via() {
    let eval = v2(
        r#"aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 --parameters 'commands=["df -h"]'"#,
    );
    let a = shell_call_audit(None, &eval);
    let df = a
        .sub_actions()
        .iter()
        .find(|r| r.action == "tool:bash:@ssm:df")
        .expect("remote df");
    assert_eq!(df.remote_via, "ssm");
    assert!(df.via.contains(&"ssm".to_string()), "{:?}", df.via);
    let facts = df.facts.as_ref().expect("facts");
    assert_eq!(facts["remote"]["via"], "ssm");
}

#[test]
fn unanalyzable_reasons_ride_on_the_event() {
    let eval = v2("$CMD --all");
    let a = shell_call_audit(None, &eval);
    assert!(
        a.unanalyzable_reasons()
            .contains(&"dynamic_command_name".to_string()),
        "{:?}",
        a.unanalyzable_reasons()
    );
    let u = a
        .sub_actions()
        .iter()
        .find(|r| r.action == "tool:bash:@unanalyzable")
        .expect("@unanalyzable sub-action");
    assert_eq!(u.kind, "unanalyzable");
    assert_eq!(u.decision, Decision::Deny);
    let reasons = &u.facts.as_ref().expect("facts")["reasons"];
    assert!(reasons
        .as_array()
        .expect("reasons set")
        .iter()
        .any(|r| r == "dynamic_command_name"));
}

/// The secrets of the R01 §1.4 examples never reach the facts, the
/// segments or the command (credential masker + DLP over every leaf).
#[test]
fn secrets_never_survive_into_facts_or_segments() {
    let cases: &[(&str, &[&str])] = &[
        (
            r#"curl -H "Authorization: Bearer xyzS3cretBearerTok42" https://api.example.com/v1"#,
            &["xyzS3cretBearerTok42"],
        ),
        (
            "curl -u admin:Passw0rdQ https://api.example.com/x",
            &["Passw0rdQ"],
        ),
        (
            "mysql -h db.internal -uroot -pMyS3cretPw -e 'select 1'",
            &["MyS3cretPw"],
        ),
        (
            "mongosh mongodb://dbuser:M0ngoPassw@mongo.internal:27017/app --eval 'db.stats()'",
            &["M0ngoPassw"],
        ),
        (
            "psql postgresql://pguser:PgPa55word@pg.internal/app -c 'select 1'",
            &["PgPa55word"],
        ),
        (
            "PGPASSWORD=PgEnvS3cret psql -h db -c 'select 1'",
            &["PgEnvS3cret"],
        ),
        ("redis-cli -h cache -a R3disAuthPw ping", &["R3disAuthPw"]),
        (
            "git clone https://u:GitPz9secret@host/r.git",
            &["GitPz9secret"],
        ),
        (
            "curl https://api.example.com/x?token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            &["ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
        ),
        (
            "ssh deploy@bastion 'curl -H \"X-Api-Key: K3yInsideSsh\" https://x.example.com'",
            &["K3yInsideSsh"],
        ),
    ];
    for (cmd, secrets) in cases {
        let a = shell_call_audit(None, &v2(cmd));
        let text = audit_text(&a);
        for s in *secrets {
            assert!(!text.contains(s), "secret {s:?} of {cmd:?} leaked:\n{text}");
        }
        assert!(
            a.sub_actions().iter().any(|r| r.kind == "exec"),
            "{cmd}: analysed"
        );
    }
}

#[test]
fn facts_keep_boolean_types_of_credential_named_keys() {
    // `kube.credential_override` is a fact, not a secret: the facts redactor
    // must not replace credential-NAMED keys wholesale.
    let a = shell_call_audit(None, &v2("kubectl --token abcdefTok get pods"));
    let kube = a
        .sub_actions()
        .iter()
        .find(|r| r.action == "tool:bash:kubectl:get")
        .expect("kubectl");
    let facts = kube.facts.as_ref().expect("facts");
    assert_eq!(facts["kube"]["credential_override"], true);
    assert!(!audit_text(&a).contains("abcdefTok"));
}

#[test]
fn facts_are_capped_per_event() {
    // 60 distinct `ls` executions over long paths: each projection is a few
    // KiB, far more than the 32 KiB event budget in total.
    let long = "d".repeat(300);
    let cmd: Vec<String> = (0..60)
        .map(|i| format!("ls /{long}/{i}/a /{long}/{i}/b /{long}/{i}/c"))
        .collect();
    let a = shell_call_audit(None, &v2(&cmd.join("; ")));
    let mut total = 0usize;
    let mut markers = 0usize;
    for r in a.sub_actions() {
        if let Some(f) = &r.facts {
            let n = f.to_string().len();
            assert!(n <= 4 * 1024, "item over 4 KiB: {n}");
            total += n;
            if f.get("truncated").is_some() {
                markers += 1;
            }
        } else {
            markers += 1;
        }
        if let Some(s) = &r.segment_redacted {
            assert!(s.len() <= 512, "segment over 512 B: {}", s.len());
        }
    }
    assert!(total <= 32 * 1024, "event facts over 32 KiB: {total}");
    assert!(markers > 0, "the event cap must have fired");
}

#[test]
fn long_segment_is_capped_at_512_bytes() {
    let cmd = format!("echo {}", "x".repeat(900));
    let a = shell_call_audit(None, &v2(&cmd));
    let echo = a
        .sub_actions()
        .iter()
        .find(|r| r.action == "tool:bash:echo")
        .expect("echo");
    let seg = echo.segment_redacted.as_deref().expect("segment");
    assert!(seg.len() <= 512, "{}", seg.len());
    assert!(seg.ends_with("…(truncated)"), "{seg}");
}

// ─── Non-shell tool facts (posture-reporting host) ──────────────────────────

struct PostureCtx {
    local_ca: LocalCa,
    llm_domain_extras: LlmDomainExtras,
    decisions: Mutex<Vec<(String, Option<ShellCallAudit>)>>,
}

impl MitmContext for PostureCtx {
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
            .expect("lock")
            .push((d.tool_name.to_string(), d.shell.cloned()));
    }
    fn enforcement_posture(&self) -> Option<EnforcementPosture> {
        Some(EnforcementPosture::Enforce)
    }
}

async fn non_shell_audit(tool: &str, input: serde_json::Value) -> ShellCallAudit {
    let ctx = PostureCtx {
        local_ca: LocalCa::generate().expect("generate test CA"),
        llm_domain_extras: LlmDomainExtras::default(),
        decisions: Mutex::new(Vec::new()),
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-3",
        "stop_reason": "tool_use",
        "content": [{ "type": "tool_use", "id": "toolu_1", "name": tool, "input": input }]
    }))
    .expect("body");
    let mut out: Vec<u8> = Vec::new();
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
    let d = ctx.decisions.lock().expect("lock").clone();
    d.into_iter()
        .find(|(n, _)| n == tool)
        .and_then(|(_, a)| a)
        .expect("non-shell decision carries an audit bag")
}

#[tokio::test]
async fn non_shell_read_carries_files_facts() {
    let a = non_shell_audit(
        "Read",
        serde_json::json!({ "file_path": "/etc/ssh/sshd_config" }),
    )
    .await;
    let facts = a.facts().expect("facts");
    assert_eq!(facts["files"]["read"][0], "/etc/ssh/sshd_config");
    assert!(facts["files"]["ancestors"]
        .as_array()
        .expect("ancestors")
        .iter()
        .any(|x| x == "/etc/ssh"));
    assert!(facts.get("net").is_some());
    assert!(a.sub_actions().is_empty());
}

#[tokio::test]
async fn non_shell_webfetch_facts_drop_url_secrets() {
    let a = non_shell_audit(
        "WebFetch",
        serde_json::json!({
            "url": "https://user:UrlPassw0rd@api.example.com/p?token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        }),
    )
    .await;
    let facts = a.facts().expect("facts");
    assert_eq!(facts["net"]["hosts"][0], "api.example.com");
    let text = facts.to_string();
    assert!(!text.contains("UrlPassw0rd"), "{text}");
    assert!(
        !text.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
        "{text}"
    );
}
