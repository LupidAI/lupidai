//! `describe::*`: the describer, and parity with the pre-R23 output.
//!
//! # The parity golden
//!
//! `tests/fixtures/r23_parity_golden.json` was written by the PRE-R23
//! analyzer (wave base `9f8340c`): for every string literal of the R01 /
//! R21 fixture files (`shell_model/tests*.rs`, `shell_v2/tests*.rs`; 2189
//! commands) the output of `shell_requests("bash", …)`, and for a list of
//! non-shell calls the output of `tool_call_context`. Per request it holds
//! the action, a hash of the context without `v`, `args` and `flags`, and
//! those two sets. It is data about the old code: it is never regenerated.
//!
//! # Documented deltas (R23 §5.1, §5.2)
//!
//! Only `args` and `flags` of a program WITH an option table may differ:
//!
//! 1. the value of an option the table says takes one moved from `args`
//!    to `flag_values`;
//! 2. a word after an option the generic list took for a credential
//!    (`-u`, `-p`, `-a`, `-H`, …) but the table does not mark secret is no
//!    longer `<redacted>` in `args`;
//! 3. `flags`: the attached value of a short option is no longer read as
//!    more option letters, a cluster is read on past a boolean letter the
//!    generic list took for a credential, and a single-dash long option
//!    (`find -name`) is also there under its own name. No long (`--x`)
//!    option name is lost; one is new only where the old model had
//!    swallowed the word as a `<redacted>` value (delta 2).
//!
//! Requests that used to be merged because they differed only in an
//! option value are now separate (their contexts differ in
//! `flag_values`), so the comparison is over the distinct
//! `(action, context)` pairs in first-occurrence order.

use std::collections::BTreeSet;

use agentum_policy_model::args::hash_args;
use agentum_policy_model::context::{CallMeta, Plane};
use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::hash::canonical_json_string;
use agentum_policy_model::mask::scrub_value;
use agentum_policy_model::mcp::McpDirectory;
use agentum_policy_model::program::spec_for;
use serde_json::{json, Map, Value};

use super::{actions, bash, call, call_with, ctx, descriptor, request};
use crate::describe::tool_call;
use crate::shell_parse::{shell_requests, tool_call_context, ShellRequestKind};

const GOLDEN: &str = include_str!("../../tests/fixtures/r23_parity_golden.json");

/// The keys of a v2 context (pre-R23 `skeleton`), without `v`, `args` and
/// `flags`.
const V2_CORE_KEYS: &[&str] = &[
    "tool",
    "kind",
    "bin",
    "verb",
    "subverb",
    "origin",
    "depth",
    "cwd",
    "via",
    "remote",
    "dynamic_args",
    "env",
    "stdin",
    "files",
    "net",
    "kube",
    "aws",
    "db",
    "code",
    "mcp",
    "opts",
    "floor",
    "reasons",
    "segment",
    "command",
];
const V2_REMOTE_KEYS: &[&str] = &[
    "via",
    "targets",
    "document",
    "user",
    "interactive",
    "parameters",
];
const V2_MCP_KEYS: &[&str] = &["server", "tool", "transport", "host", "path"];

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn keep(record: &Value, keys: &[&str]) -> Value {
    let mut out = Map::new();
    for k in keys {
        if let Some(v) = record.get(*k) {
            out.insert((*k).to_string(), v.clone());
        }
    }
    Value::Object(out)
}

/// Hash of the v2 part of a v3 context, as the golden hashed the v2
/// context: every v2 key but `v`, `args`, `flags`; `remote` and `mcp`
/// with their v2 keys.
fn v2_core_hash(context: &Value) -> String {
    let mut out = Map::new();
    for k in V2_CORE_KEYS {
        let v = match *k {
            "remote" => keep(&context["remote"], V2_REMOTE_KEYS),
            "mcp" => keep(&context["mcp"], V2_MCP_KEYS),
            _ => context[*k].clone(),
        };
        assert!(!v.is_null(), "v2 key {k} is missing");
        out.insert((*k).to_string(), v);
    }
    // Key-sorted text, as the golden was written. `serde_json` maps are
    // key-sorted on their own, but not in a build where a dependency turns
    // on its `preserve_order` feature (cedar-policy does, so this crate's
    // tests see it when they are built together with the endpoint crates).
    fnv(&canonical_json_string(&Value::Object(out)))
}

fn string_set(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// One request reduced to what parity compares.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    action: String,
    core: String,
    args: BTreeSet<String>,
    flags: BTreeSet<String>,
    local: String,
}

fn golden_rows(requests: &Value) -> Vec<Row> {
    requests
        .as_array()
        .expect("requests")
        .iter()
        .map(|r| Row {
            action: r[0].as_str().expect("action").to_string(),
            core: r[1].as_str().expect("hash").to_string(),
            args: string_set(&r[2]),
            flags: string_set(&r[3]),
            local: r[4].as_str().expect("local").to_string(),
        })
        .collect()
}

/// The distinct `(action, core)` pairs, in first-occurrence order.
fn distinct(rows: &[Row]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for r in rows {
        let pair = (r.action.clone(), r.core.clone());
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

/// The documented `args` / `flags` deltas of one request (module docs).
fn assert_documented_delta(cmd: &str, old: &Row, new: &Row, context: &Value) -> bool {
    if old.args == new.args && old.flags == new.flags {
        return false;
    }
    let bin = context["bin"].as_str().unwrap_or("");
    assert!(
        spec_for(bin).is_some(),
        "{cmd:?} {}: args / flags of a program without an option table changed:\n old {old:?}\n new {new:?}",
        new.action
    );
    let truncated = |s: &BTreeSet<String>| s.contains("…truncated");
    if truncated(&old.args) || truncated(&new.args) {
        return true;
    }
    let values: BTreeSet<String> = context["flag_values"]
        .as_object()
        .map(|m| m.values().flat_map(string_set).collect())
        .unwrap_or_default();
    let masked = !string_set(&context["masked_flags"]).is_empty()
        || values.iter().any(|v| v.contains("<redacted>"));
    // An option the program reads once keeps its LAST value only: an
    // earlier one is in neither set.
    let replaced = spec_for(bin).is_some_and(|spec| {
        spec.value_flags().any(|flag| {
            flag.repeat == agentum_policy_model::program::Repeat::Last
                && context["flag_values"].get(flag.canonical()).is_some()
        })
    });
    // 1. A word that left `args` is now an option value.
    for gone in old.args.difference(&new.args) {
        let bound = values.contains(gone) || values.contains(&scrub_value(gone).0);
        assert!(
            bound || masked || replaced || gone == "<redacted>",
            "{cmd:?} {}: {gone:?} left args and is no option value: {values:?}",
            new.action
        );
    }
    // 2. A word that is new in `args` was `<redacted>` there before.
    let added = new.args.difference(&old.args).count();
    assert!(
        added == 0 || old.args.contains("<redacted>"),
        "{cmd:?} {}: new words in args: old {:?} new {:?}",
        new.action,
        old.args,
        new.args
    );
    // 3. No long option name is lost; one is new only where the old
    //    model had swallowed the word as a `<redacted>` value.
    let long = |s: &BTreeSet<String>| -> BTreeSet<String> {
        s.iter().filter(|f| f.starts_with("--")).cloned().collect()
    };
    let (old_long, new_long) = (long(&old.flags), long(&new.flags));
    assert!(
        old_long.is_subset(&new_long),
        "{cmd:?} {}: a long option name was lost: {old_long:?} -> {new_long:?}",
        new.action
    );
    // (Or where a `--` is the VALUE of an option, as the program reads it:
    // the old generic model stopped reading options there.)
    assert!(
        old_long == new_long || old.args.contains("<redacted>") || values.contains("--"),
        "{cmd:?} {}: long option names changed: {old_long:?} -> {new_long:?}",
        new.action
    );
    true
}

#[test]
fn parity_with_shell_requests() {
    let golden: Value = serde_json::from_str(GOLDEN).expect("golden");
    let cases = golden["shell"].as_array().expect("shell");
    assert!(cases.len() > 2000, "the corpus is the R01 fixtures");
    let (mut requests, mut deltas) = (0usize, 0usize);
    for case in cases {
        let cmd = case["cmd"].as_str().expect("cmd");
        let old = golden_rows(&case["requests"]);
        let described = bash(cmd);
        let new: Vec<Row> = described
            .requests
            .iter()
            .map(|r| Row {
                action: r.action.clone(),
                core: v2_core_hash(&r.context.value),
                args: string_set(&r.context.value["args"]),
                flags: string_set(&r.context.value["flags"]),
                local: r.local_equivalent.clone(),
            })
            .collect();
        // Reasons, and the raw command, as before.
        let reasons: Vec<&str> = case["reasons"]
            .as_array()
            .expect("reasons")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if reasons.contains(&"too_many_commands") {
            // More distinct requests may reach the cap first.
            continue;
        }
        assert_eq!(described.reasons, reasons, "{cmd:?}");
        // Actions, order and every v2 key.
        assert_eq!(distinct(&old), distinct(&new), "{cmd:?}");
        for pair in distinct(&old) {
            let of = |rows: &[Row]| -> Vec<Row> {
                rows.iter()
                    .filter(|r| (r.action.clone(), r.core.clone()) == pair)
                    .cloned()
                    .collect()
            };
            let (o, n) = (of(&old), of(&new));
            requests += 1;
            if let ([o], [n]) = (o.as_slice(), n.as_slice()) {
                assert_eq!(o.local, n.local, "{cmd:?}");
                let context = &described
                    .requests
                    .iter()
                    .find(|r| r.action == n.action && v2_core_hash(&r.context.value) == n.core)
                    .expect("request")
                    .context
                    .value;
                if assert_documented_delta(cmd, o, n, context) {
                    deltas += 1;
                }
            }
        }
    }
    assert!(requests > 3000, "{requests} requests compared");
    // The deltas are real, and they are the exception.
    assert!(
        deltas > 50 && deltas * 4 < requests,
        "{deltas} of {requests}"
    );
}

/// The pre-R23 entry point is a wrapper: same output for every shell tool
/// name and argument shape (`DEFAULT_SHELL_TOOLS`, `COMMAND_ARG_KEYS`, the
/// "both keys" rule), with no delta at all (none of these has an option
/// value).
#[test]
fn shell_requests_wrapper_parity_for_tool_names_and_argument_shapes() {
    let golden: Value = serde_json::from_str(GOLDEN).expect("golden");
    for case in golden["shell_shapes"].as_array().expect("shapes") {
        let tool = case["tool"].as_str().expect("tool");
        let arguments = case["arguments"].as_str().expect("arguments");
        let (entries, reasons, raw) = shell_requests(tool, arguments);
        let new: Vec<Row> = entries
            .iter()
            .map(|(r, _, local)| Row {
                action: r.action.clone(),
                core: v2_core_hash(&r.context),
                args: string_set(&r.context["args"]),
                flags: string_set(&r.context["flags"]),
                local: local.clone(),
            })
            .collect();
        assert_eq!(new, golden_rows(&case["requests"]), "{tool} {arguments}");
        assert_eq!(json!(reasons), case["reasons"], "{tool} {arguments}");
        assert_eq!(json!(raw), case["raw"], "{tool} {arguments}");
    }
}

/// `tests_facts.rs:188-195` and the rest of the non-shell list: the facts
/// the built-in descriptors give are the facts `tool_call_context` had.
#[test]
fn non_shell_parity_with_tool_call_context() {
    let golden: Value = serde_json::from_str(GOLDEN).expect("golden");
    let cases = golden["non_shell"].as_array().expect("non_shell");
    assert!(cases.len() >= 40);
    for case in cases {
        let tool = case["tool"].as_str().expect("tool");
        let arguments = case["arguments"].as_str().expect("arguments");
        // The wrapper: every v2 key, the R21 `mcp` record included.
        let wrapped = tool_call_context(tool, arguments);
        assert_eq!(
            v2_core_hash(&wrapped),
            case["core"].as_str().expect("core"),
            "{tool} {arguments}"
        );
        assert_eq!(wrapped["args"], json!([]));
        assert_eq!(wrapped["flags"], json!([]));
        // The describer: one base request with the same facts.
        let described = tool_call(
            DescriptorSet::builtin(),
            McpDirectory::empty(),
            Plane::Endpoint,
            tool,
            arguments,
            &CallMeta::default(),
        );
        if DescriptorSet::builtin().is_shell(tool) {
            continue;
        }
        assert_eq!(described.requests.len(), 1, "{tool}");
        let base = &described.requests[0];
        assert_eq!(base.kind, ShellRequestKind::Base);
        assert_eq!(base.action, format!("tool:{tool}"));
        let c = &base.context.value;
        assert_eq!(c["files"], case["files"], "{tool} {arguments}");
        assert_eq!(c["net"], case["net"], "{tool} {arguments}");
        assert_eq!(c["kind"], case["kind"]);
        assert_eq!(c["tool"], case["tool_key"]);
        assert_eq!(c["v"], 3);
    }
}

#[test]
fn custom_descriptor_makes_tool_a_shell() {
    let arguments = json!({ "script": "kubectl delete pod x; ls -l" });
    // Without a descriptor `run_cmd` is an unknown tool: one request.
    let unknown = call("run_cmd", &arguments);
    assert_eq!(actions(&unknown), vec!["tool:run_cmd"]);
    assert_eq!(unknown.raw_command, None);
    assert_eq!(
        ctx(&unknown, "tool:run_cmd")["descriptor"],
        json!({ "id": "", "kind": "tool", "known": false, "source": "" })
    );

    let run_cmd = descriptor(json!({
        "id": "op:run_cmd",
        "source": "operator",
        "match": { "names": ["run_cmd"] },
        "kind": "shell",
        "args": { "script": { "type": "string" } },
        "roles": [ { "arg": "/script", "role": "shell_command" } ],
        "roles_confirmed": true
    }));
    let ds = DescriptorSet::with_overrides(&[run_cmd]);
    assert!(ds.is_shell("run_cmd"));
    let d = call_with(&ds, McpDirectory::empty(), "run_cmd", &arguments);
    assert_eq!(
        actions(&d),
        vec![
            "tool:run_cmd",
            "tool:run_cmd:kubectl:delete",
            "tool:run_cmd:ls"
        ]
    );
    assert_eq!(
        d.raw_command.as_deref(),
        Some("kubectl delete pod x; ls -l")
    );
    for r in &d.requests {
        let c = &r.context.value;
        assert_eq!(
            c["descriptor"],
            json!({ "id": "op:run_cmd", "kind": "shell", "known": true, "source": "operator" }),
            "{}",
            r.action
        );
        assert_eq!(c["tool"], "run_cmd");
        assert_eq!(c["command"], "kubectl delete pod x; ls -l");
    }
    let delete = ctx(&d, "tool:run_cmd:kubectl:delete");
    assert_eq!(delete["family"], "program");
    assert_eq!(delete["bin"], "kubectl");
    assert_eq!(delete["kube"]["resources"], json!(["pods"]));
    assert_eq!(
        request(&d, "tool:run_cmd:kubectl:delete").local_equivalent,
        "tool:run_cmd:kubectl:delete"
    );
    // The command argument is missing: fail closed, as for `bash`.
    let d = call_with(&ds, McpDirectory::empty(), "run_cmd", &json!({ "x": 1 }));
    assert_eq!(
        actions(&d),
        vec!["tool:run_cmd", "tool:run_cmd:@unanalyzable"]
    );
    assert_eq!(d.reasons, vec!["invalid_arguments"]);
    // Roles that nobody confirmed produce no facts and no analysis … of a
    // tool that is not declared a shell.
    let guessed = descriptor(json!({
        "id": "mcp:x/run",
        "source": "mcp_import",
        "match": { "names": ["run_it"] },
        "kind": "tool",
        "args": { "script": { "type": "string" } },
        "roles": [ { "arg": "/script", "role": "shell_command" } ],
        "roles_confirmed": false
    }));
    let ds = DescriptorSet::with_overrides(&[guessed]);
    let d = call_with(&ds, McpDirectory::empty(), "run_it", &arguments);
    assert_eq!(actions(&d), vec!["tool:run_it"]);
    assert_eq!(ctx(&d, "tool:run_it")["descriptor"]["known"], true);
}

#[test]
fn mcp_tool_with_remote_block_emits_at_ssm_requests() {
    let ssm_run = descriptor(json!({
        "id": "mcp:ops/ssm_run",
        "source": "operator",
        "match": { "mcp": { "server": "ops", "tool": "ssm_run" } },
        "kind": "shell",
        "args": {
            "command": { "type": "string" },
            "instance_ids": { "type": "set_string" },
            "user": { "type": "string" }
        },
        "roles": [ { "arg": "/command", "role": "shell_command" } ],
        "roles_confirmed": true,
        "remote": {
            "via": "ssm",
            "targets_arg": "/instance_ids",
            "user_arg": "/user",
            "document": "AWS-RunShellScript"
        }
    }));
    let ds = DescriptorSet::with_overrides(&[ssm_run]);
    let mut dir = McpDirectory::new();
    dir.add_server("ops", "srv-ops", "");
    let arguments = json!({
        "command": "systemctl status nginx; ssh db1 df -h",
        "instance_ids": ["i-0aaa", "i-0bbb"],
        "user": "ec2-user"
    });
    let name = "mcp__ops__ssm_run";
    let d = call_with(&ds, &dir, name, &arguments);
    assert_eq!(
        actions(&d),
        vec![
            "tool:mcp__ops__ssm_run",
            "tool:mcp__ops__ssm_run:@ssm:systemctl:status",
            "tool:mcp__ops__ssm_run:@ssm:ssh",
            "tool:mcp__ops__ssm_run:@ssm:@ssh:df",
        ]
    );
    // The base request is a member of the canonical MCP id.
    let base = request(&d, "tool:mcp__ops__ssm_run");
    assert_eq!(base.canonical.as_deref(), Some("tool:mcp:ops:ssm_run"));
    for r in &d.requests {
        let mcp = &r.context.value["mcp"];
        assert_eq!(mcp["server"], "ops", "{}", r.action);
        assert_eq!(mcp["tool"], "ssm_run");
        assert_eq!(mcp["server_id"], "srv-ops");
        assert_eq!(mcp["registered"], true);
        assert_eq!(r.context.value["descriptor"]["id"], "mcp:ops/ssm_run");
    }
    // The same facts an `aws ssm send-command` script gets.
    let status = ctx(&d, "tool:mcp__ops__ssm_run:@ssm:systemctl:status");
    assert_eq!(status["remote"]["via"], "ssm");
    assert_eq!(status["remote"]["targets"], json!(["i-0aaa", "i-0bbb"]));
    assert_eq!(status["remote"]["document"], "AWS-RunShellScript");
    assert_eq!(status["remote"]["user"], "ec2-user");
    assert_eq!(status["via"], json!(["ssm"]));
    assert_eq!(status["verb"], "status");
    let df = ctx(&d, "tool:mcp__ops__ssm_run:@ssm:@ssh:df");
    assert_eq!(df["remote"]["via"], "ssm:ssh");
    assert_eq!(df["remote"]["targets"], json!(["db1"]));
    assert_eq!(
        request(&d, "tool:mcp__ops__ssm_run:@ssm:@ssh:df")
            .facts
            .remote_via,
        "ssm:ssh"
    );
    // Targets the call does not show are not known.
    let d = call_with(&ds, &dir, name, &json!({ "command": "uptime" }));
    assert_eq!(
        ctx(&d, "tool:mcp__ops__ssm_run:@ssm:uptime")["remote"]["targets"],
        json!(["*"])
    );
    // A server that is only CALLED "ops" is not the registered one: no
    // descriptor, no canonical membership of `tool:mcp:ops:*`.
    let d = call_with(&ds, McpDirectory::empty(), name, &arguments);
    assert_eq!(actions(&d), vec!["tool:mcp__ops__ssm_run"]);
    let base = request(&d, "tool:mcp__ops__ssm_run");
    assert_eq!(base.canonical.as_deref(), Some("tool:mcp:~ops:ssm_run"));
    assert_eq!(base.context.value["mcp"]["server"], "~ops");
    assert_eq!(base.context.value["mcp"]["registered"], false);
    assert_eq!(base.context.value["mcp"]["client_name"], "ops");
    assert_eq!(base.context.value["descriptor"]["known"], false);
}

#[test]
fn unknown_tool_has_descriptor_known_false_and_projection() {
    let arguments = json!({
        "count": 5,
        "name": "report",
        "api_key": "sk-0123456789abcdefghijklmnop",
        "ratio": 0.5,
        "tags": ["a", "b"],
        "nested": { "ids": [1, 2], "note": null },
        "file_path": "/etc/passwd"
    });
    let d = call("frobnicate", &arguments);
    assert_eq!(actions(&d), vec!["tool:frobnicate"]);
    let c = ctx(&d, "tool:frobnicate");
    assert_eq!(c["v"], 3);
    assert_eq!(c["family"], "tool");
    assert_eq!(c["plane"], "endpoint");
    assert_eq!(c["kind"], "base");
    assert_eq!(
        c["descriptor"],
        json!({ "id": "", "kind": "tool", "known": false, "source": "" })
    );
    // Typed, masked, null-free.
    let a = &c["arguments"];
    assert_eq!(a["count"], 5);
    assert_eq!(a["name"], "report");
    assert_eq!(a["api_key"], "<redacted>");
    assert_eq!(a["ratio"], "0.5");
    assert_eq!(a["tags"], json!(["a", "b"]));
    assert_eq!(a["nested"], json!({ "ids": [1, 2] }));
    let meta = &c["arguments_meta"];
    assert_eq!(meta["present"], true);
    assert_eq!(meta["unparsed"], false);
    assert_eq!(meta["masked"], json!(["/api_key"]));
    assert!(string_set(&meta["keys"]).contains("file_path"));
    let text = c["arguments_text"].as_str().expect("text");
    assert!(text.contains("\"name\":\"report\"") && !text.contains("sk-0123"));
    assert_eq!(c["arguments_hash"], json!(hash_args(&arguments)));
    assert_eq!(
        request(&d, "tool:frobnicate").context.arguments_hash,
        hash_args(&arguments)
    );
    // As before R23, an argument named like a path is a touched path.
    assert_eq!(c["files"]["touched"], json!(["/etc/passwd"]));
    assert_eq!(c["files"]["read"], json!([]));
    // Unparseable arguments: nothing is shown, and the context says so.
    let d = tool_call(
        DescriptorSet::builtin(),
        McpDirectory::empty(),
        Plane::Sdk,
        "frobnicate",
        "not json",
        &CallMeta::default(),
    );
    let c = &d.requests[0].context.value;
    assert_eq!(c["plane"], "sdk");
    assert_eq!(c["arguments"], json!({}));
    assert_eq!(c["arguments_meta"]["unparsed"], true);
}

#[test]
fn arguments_on_base_and_exec_requests() {
    let arguments = json!({
        "command": "ls; cat /etc/hosts; eval $X",
        "timeout": 5,
        "description": "look around"
    });
    let d = call("Bash", &arguments);
    assert_eq!(
        actions(&d),
        vec![
            "tool:Bash",
            "tool:Bash:@unanalyzable",
            "tool:Bash:ls",
            "tool:Bash:cat"
        ]
    );
    let base = &d.requests[0];
    assert_eq!(base.context.arguments_hash, hash_args(&arguments));
    assert_eq!(base.context.value["arguments"]["timeout"], 5);
    assert_eq!(
        base.context.value["arguments"]["command"],
        "ls; cat /etc/hosts; eval $X"
    );
    for r in &d.requests {
        for key in [
            "arguments",
            "arguments_meta",
            "arguments_text",
            "arguments_hash",
            "descriptor",
            "tool",
            "mcp",
            "command",
        ] {
            assert_eq!(
                r.context.value[key], base.context.value[key],
                "{} {key}",
                r.action
            );
        }
        assert_eq!(r.context.arguments_hash, base.context.arguments_hash);
        assert_eq!(
            r.context.value["descriptor"]["id"],
            "builtin:claude-code/Bash"
        );
    }
    // Two calls that differ only in an argument have different digests:
    // a decision cache keyed on the digest keeps them apart.
    let other = call(
        "Bash",
        &json!({ "command": "ls; cat /etc/hosts; eval $X", "timeout": 6 }),
    );
    for (a, b) in d.requests.iter().zip(&other.requests) {
        assert_eq!(a.action, b.action);
        assert_ne!(a.context.digest, b.context.digest, "{}", a.action);
    }
}

/// The audit projection never carries the command text: not as `command`
/// or `segment`, and not as the command argument inside `arguments`.
#[test]
fn audit_projection_has_no_command_text() {
    let d = call(
        "Bash",
        &json!({ "command": "mysql -pS3cr3tPw app", "timeout": 5 }),
    );
    for r in &d.requests {
        let facts = &r.facts.facts;
        let text = facts.to_string();
        assert!(!text.contains("S3cr3tPw"), "{}: {text}", r.action);
        assert!(facts.get("command").is_none() && facts.get("segment").is_none());
        assert!(facts.get("arguments_text").is_none());
        // What is not the command stays.
        assert_eq!(facts["arguments"]["timeout"], 5);
        assert_eq!(facts["arguments"]["command"], "<redacted>");
        // A context nothing was cut from has no `truncated` marker.
        assert!(facts.get("truncated").is_none(), "{}", r.action);
        assert_eq!(r.context.value["truncated"], json!([]));
    }
}

#[test]
fn cwd_and_env_roles_reach_every_local_program() {
    let tool = descriptor(json!({
        "id": "op:sh",
        "source": "operator",
        "match": { "names": ["sh_in"] },
        "kind": "shell",
        "args": {
            "command": { "type": "string" },
            "workdir": { "type": "string" },
            "env": { "type": "record" }
        },
        "roles": [
            { "arg": "/command", "role": "shell_command" },
            { "arg": "/workdir", "role": "cwd" },
            { "arg": "/env", "role": "env" }
        ],
        "roles_confirmed": true
    }));
    let ds = DescriptorSet::with_overrides(&[tool]);
    let d = call_with(
        &ds,
        McpDirectory::empty(),
        "sh_in",
        &json!({
            "command": "aws s3 ls; cd /tmp && ls; ssh h uptime",
            "workdir": "/srv/app",
            "env": { "AWS_PROFILE": "prod", "LD_PRELOAD": "/tmp/x.so" }
        }),
    );
    let base = ctx(&d, "tool:sh_in");
    assert_eq!(base["cwd"], "/srv/app");
    assert_eq!(base["env"], json!(["AWS_PROFILE", "LD_PRELOAD"]));
    // The tool's environment is the program's environment.
    let aws = ctx(&d, "tool:sh_in:aws:s3:ls");
    assert_eq!(aws["cwd"], "/srv/app");
    assert_eq!(aws["aws"]["profile"], "prod");
    assert!(string_set(&aws["env"]).contains("LD_PRELOAD"));
    assert!(string_set(&aws["floor"]).contains("dangerous_env"));
    // After a `cd` the program's own directory stands.
    let ls = ctx(&d, "tool:sh_in:ls");
    assert_eq!(ls["cwd"], "/tmp");
    // A program that runs somewhere else does not get them.
    let remote = ctx(&d, "tool:sh_in:@ssh:uptime");
    assert_eq!(remote["env"], json!([]));
    assert_eq!(remote["cwd"], "");
}

/// An argv-form command is not analyzed before R26: fail closed.
#[test]
fn shell_argv_is_invalid_arguments() {
    let d = call(
        "local_shell",
        &json!({ "command": ["bash", "-lc", "rm -rf /"], "workdir": "/tmp" }),
    );
    assert_eq!(
        actions(&d),
        vec!["tool:local_shell", "tool:local_shell:@unanalyzable"]
    );
    assert_eq!(d.reasons, vec!["invalid_arguments"]);
    assert_eq!(d.raw_command, None);
    let u = ctx(&d, "tool:local_shell:@unanalyzable");
    assert_eq!(u["family"], "unanalyzable");
    assert_eq!(u["reasons"], json!(["invalid_arguments"]));
    assert_eq!(ctx(&d, "tool:local_shell")["cwd"], "/tmp");
}

#[test]
fn roles_of_non_shell_tools_give_file_net_and_db_facts() {
    // A conditional role: the Anthropic text editor reads on `view`, writes
    // otherwise.
    let view = call(
        "str_replace_based_edit_tool",
        &json!({ "command": "view", "path": "/etc/hosts" }),
    );
    let c = ctx(&view, "tool:str_replace_based_edit_tool");
    assert_eq!(c["files"]["read"], json!(["/etc/hosts"]));
    assert_eq!(c["files"]["write"], json!([]));
    let edit = call(
        "str_replace_based_edit_tool",
        &json!({ "command": "str_replace", "path": "/etc/hosts", "old_str": "a", "new_str": "b" }),
    );
    let c = ctx(&edit, "tool:str_replace_based_edit_tool");
    assert_eq!(c["files"]["write"], json!(["/etc/hosts"]));
    assert_eq!(c["files"]["write_count"], 1);
    // `command` is an ordinary argument of this tool, not a shell command.
    assert_eq!(actions(&edit), vec!["tool:str_replace_based_edit_tool"]);
    // A patch: the paths are inside the text.
    let patch = call(
        "apply_patch",
        &json!({ "input": "*** Update File: /etc/x\n" }),
    );
    let c = ctx(&patch, "tool:apply_patch");
    assert_eq!(c["files"]["dynamic"], true);
    assert_eq!(c["files"]["write_count"], 1);
    // SQL and a URL of an operator-described tool.
    let query = descriptor(json!({
        "id": "op:query",
        "source": "operator",
        "match": { "names": ["run_query"] },
        "kind": "tool",
        "args": { "sql": { "type": "string" }, "endpoint": { "type": "string" } },
        "roles": [
            { "arg": "/sql", "role": "sql", "engine": "postgres" },
            { "arg": "/endpoint", "role": "url" },
            { "role": "http_method", "value": "post" }
        ],
        "roles_confirmed": true
    }));
    let ds = DescriptorSet::with_overrides(&[query]);
    let d = call_with(
        &ds,
        McpDirectory::empty(),
        "run_query",
        &json!({ "sql": "DROP TABLE users", "endpoint": "https://db.example.com:8443/q" }),
    );
    let c = ctx(&d, "tool:run_query");
    assert_eq!(c["db"]["engine"], "postgres");
    assert!(string_set(&c["db"]["statements"]).contains("drop"));
    assert!(!string_set(&c["db"]["classes"]).contains("read"));
    assert_eq!(c["net"]["hosts"], json!(["db.example.com"]));
    assert_eq!(c["net"]["ports"], json!(["8443"]));
    assert_eq!(c["net"]["methods"], json!(["POST"]));
    let d = call_with(
        &ds,
        McpDirectory::empty(),
        "run_query",
        &json!({ "sql": "select 1" }),
    );
    let c = ctx(&d, "tool:run_query");
    assert_eq!(c["db"]["classes"], json!(["read"]));
    // No URL, so no request and no method.
    assert_eq!(c["net"]["methods"], json!([]));
}
