//! `remote::*`: the AWS profile / region of the command that opened an SSM
//! channel, and the container of a `kubectl exec` (R23 §5.3).

use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::mcp::McpDirectory;
use serde_json::json;

use super::{actions, bash, call_with, ctx, descriptor, program};

const SEND: &str = "ssm send-command --document-name AWS-RunShellScript --instance-ids i-0aaa";

#[test]
fn ssm_inner_request_has_profile_region() {
    let cmd =
        format!("aws --profile r0 --region ap-south-1 {SEND} --parameters 'commands=[\"df -h\"]'");
    let d = bash(&cmd);
    assert_eq!(
        actions(&d),
        vec![
            "tool:bash",
            "tool:bash:aws:ssm:send-command",
            "tool:bash:@ssm:df"
        ]
    );
    // The command that runs on the instance says which credentials reached
    // it …
    let inner = ctx(&d, "tool:bash:@ssm:df");
    assert_eq!(
        inner["remote"],
        json!({
            "via": "ssm",
            "targets": ["i-0aaa"],
            "document": "AWS-RunShellScript",
            "user": "root",
            "interactive": false,
            "parameters": ["commands"],
            "profile": "r0",
            "region": "ap-south-1",
            "container": ""
        })
    );
    // … and so does the request that opens the channel.
    let outer = ctx(&d, "tool:bash:aws:ssm:send-command");
    assert_eq!(outer["remote"]["profile"], "r0");
    assert_eq!(outer["remote"]["region"], "ap-south-1");
    assert_eq!(outer["aws"]["profile"], "r0");
    // From an env prefix, as `aws.profile` reads it; `""` = not given.
    let d = bash(&format!(
        "AWS_PROFILE=infra AWS_REGION=us-east-1 aws {SEND} --parameters 'commands=[\"df -h\"]'"
    ));
    let inner = ctx(&d, "tool:bash:@ssm:df");
    assert_eq!(inner["remote"]["profile"], "infra");
    assert_eq!(inner["remote"]["region"], "us-east-1");
    let d = bash(&format!("aws {SEND} --parameters 'commands=[\"df -h\"]'"));
    let inner = ctx(&d, "tool:bash:@ssm:df");
    assert_eq!(inner["remote"]["profile"], "");
    assert_eq!(inner["remote"]["region"], "");
    // The flag wins over the env prefix (as for `aws.profile`).
    let d = bash(&format!(
        "AWS_PROFILE=infra aws --profile r0 {SEND} --parameters 'commands=[\"df -h\"]'"
    ));
    assert_eq!(ctx(&d, "tool:bash:@ssm:df")["remote"]["profile"], "r0");
}

#[test]
fn runtime_profile_is_star() {
    // A value only known at run time.
    let d = bash(&format!(
        "aws --profile \"$P\" {SEND} --parameters 'commands=[\"df -h\"]'"
    ));
    assert_eq!(ctx(&d, "tool:bash:@ssm:df")["remote"]["profile"], "*");
    assert_eq!(
        ctx(&d, "tool:bash:aws:ssm:send-command")["remote"]["profile"],
        "*"
    );
    // A variable the script itself assigned: every later `aws` uses it.
    let d = bash(&format!(
        "export AWS_PROFILE=prod; export AWS_REGION=eu-west-1; aws {SEND} --parameters 'commands=[\"df -h\"]'"
    ));
    let inner = ctx(&d, "tool:bash:@ssm:df");
    assert_eq!(inner["remote"]["profile"], "*");
    assert_eq!(inner["remote"]["region"], "*");
    let outer = ctx(&d, "tool:bash:aws:ssm:send-command");
    assert_eq!(outer["aws"]["profile"], "*");
    assert_eq!(outer["remote"]["profile"], "*");
}

#[test]
fn nested_ssm_ssh_keeps_outer_profile() {
    let d = bash(&format!(
        "aws --profile r0 --region ap-south-1 {SEND} --parameters 'commands=[\"ssh db1 df -h\"]'"
    ));
    assert_eq!(
        actions(&d),
        vec![
            "tool:bash",
            "tool:bash:aws:ssm:send-command",
            "tool:bash:@ssm:ssh",
            "tool:bash:@ssm:@ssh:df"
        ]
    );
    let df = ctx(&d, "tool:bash:@ssm:@ssh:df");
    assert_eq!(df["remote"]["via"], "ssm:ssh");
    // The ssh hop has its own target; the profile and region stay the ones
    // of the aws command that opened the outer channel.
    assert_eq!(df["remote"]["targets"], json!(["db1"]));
    assert_eq!(df["remote"]["profile"], "r0");
    assert_eq!(df["remote"]["region"], "ap-south-1");
    // An `aws` run ON the instance with another profile does not replace
    // them for what it runs in turn.
    let d = bash(&format!(
        "aws --profile r0 {SEND} --parameters \
         'commands=[\"aws --profile prod ssm start-session --target i-0ccc\"]'"
    ));
    let nested = ctx(&d, "tool:bash:@ssm:aws:ssm:start-session");
    assert_eq!(nested["aws"]["profile"], "prod");
    assert_eq!(nested["remote"]["profile"], "r0");
    // A plain ssh / local command carries none.
    let c = program("ssh db1 df -h", "tool:bash:@ssh:df");
    assert_eq!(c["remote"]["profile"], "");
    assert_eq!(c["remote"]["region"], "");
    let c = program("df -h", "tool:bash:df");
    assert_eq!(c["remote"]["via"], "");
    assert_eq!(c["remote"]["profile"], "");
}

#[test]
fn container_exported() {
    let c = program(
        "kubectl exec web-1 -c app -- cat /etc/hosts",
        "tool:bash:@kexec:cat",
    );
    assert_eq!(c["remote"]["via"], "kexec");
    assert_eq!(c["remote"]["targets"], json!(["web-1"]));
    assert_eq!(c["remote"]["container"], "app");
    assert_eq!(c["remote"]["profile"], "");
    let c = program(
        "kubectl exec web-1 -- cat /etc/hosts",
        "tool:bash:@kexec:cat",
    );
    assert_eq!(c["remote"]["container"], "");
}

/// A `remote` block whose call names no target (no `targets_arg`, and the
/// `remote_target` argument left out) runs on a target that is not known:
/// `["*"]`, never the empty set an allow-list is vacuously satisfied by.
#[test]
fn remote_without_named_target_is_star() {
    let ssm_run = descriptor(json!({
        "id": "op:ssm_run",
        "source": "operator",
        "match": { "names": ["ssm_run"] },
        "kind": "shell",
        "args": {
            "command": { "type": "string" },
            "instance_id": { "type": "string" }
        },
        "roles": [
            { "arg": "/command", "role": "shell_command" },
            { "arg": "/instance_id", "role": "remote_target" }
        ],
        "roles_confirmed": true,
        "remote": { "via": "ssm" }
    }));
    let ds = DescriptorSet::with_overrides(&[ssm_run]);
    let d = call_with(
        &ds,
        McpDirectory::empty(),
        "ssm_run",
        &json!({ "command": "cat /etc/shadow; uptime" }),
    );
    let mut remote = 0;
    for r in &d.requests {
        if r.action.contains(":@ssm:") {
            assert_eq!(
                r.context.value["remote"]["targets"],
                json!(["*"]),
                "{}",
                r.action
            );
            remote += 1;
        }
    }
    assert_eq!(remote, 2, "{:?}", actions(&d));
    let d = call_with(
        &ds,
        McpDirectory::empty(),
        "ssm_run",
        &json!({ "command": "cat /etc/shadow", "instance_id": "i-0aaa" }),
    );
    assert_eq!(
        ctx(&d, "tool:ssm_run:@ssm:cat")["remote"]["targets"],
        json!(["i-0aaa"])
    );
}
