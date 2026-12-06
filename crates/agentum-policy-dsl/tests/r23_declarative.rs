//! R23 §9 — the declarative compiler can express tool-argument and
//! shell-fact rules.
//!
//! Every spec here is JSON, the wire shape the console and the SDK send, so
//! the tests pin the wire contract and the emitted Cedar together. Each
//! rule is then decided by `cedar-policy` on a context the model's own
//! builder (`agentum_policy_model::context::Ctx`) produced, with the action
//! entities of `ancestor_edges`: what a plane will really send.

mod support;

use agentum_policy_dsl::{compile, CompileError, DeclarativePolicySpec};
use agentum_policy_model::action::{Family, McpIdentity};
use agentum_policy_model::context::{CallMeta, Ctx, Plane};
use serde_json::{json, Value};

use cedar_policy::Decision;
use support::{allowed, assert_schema_valid, decide, schema_errors, Ask, Overlay};

// ─── Helpers ────────────────────────────────────────────────────────────────

/// Compile `rules` for agent `A`.
fn compile_rules(rules: Value) -> Result<String, CompileError> {
    let spec: DeclarativePolicySpec =
        serde_json::from_value(json!({ "agent_id": "A", "rules": rules }))
            .expect("the spec deserializes");
    compile(&spec)
}

/// Compile `rules`, which must compile, and check the output against the
/// schema.
fn cedar(rules: Value) -> String {
    let src = compile_rules(rules.clone()).unwrap_or_else(|e| panic!("compiles: {e}\n{rules}"));
    assert_schema_valid(&src);
    src
}

/// The message of the `InvalidRule` error `rules` must fail with.
fn rejected(rules: Value) -> String {
    match compile_rules(rules.clone()) {
        Err(CompileError::InvalidRule { idx: 0, msg }) => msg,
        other => panic!("expected InvalidRule for rule #0, got {other:?}\n{rules}"),
    }
}

/// A rule that permits everything: lets a test show that a `forbid` is what
/// denied.
fn permit_all() -> Value {
    json!({ "kind": "all_actions", "permit": true })
}

fn ctx(plane: Plane, family: Family) -> Ctx {
    Ctx::new(plane, family, &CallMeta::default())
}

/// The context of a call of the plain tool `tool` with `arguments`.
fn tool_ctx(tool: &str, arguments: Value) -> Value {
    let mut c = ctx(Plane::Endpoint, Family::Tool);
    c.tool = tool.to_string();
    c.arguments = arguments;
    c.finish().value
}

/// The context of one program run.
fn program_ctx(bin: &str, verb: &str, edit: impl FnOnce(&mut Ctx)) -> Value {
    let mut c = ctx(Plane::Endpoint, Family::Program);
    c.tool = "bash".to_string();
    c.bin = bin.to_string();
    c.verb = verb.to_string();
    edit(&mut c);
    c.finish().value
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

// ─── Tool rules ─────────────────────────────────────────────────────────────

#[test]
fn tool_rule_compiles_with_argument_guard() {
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "Write",
          "when": [ { "fact": "arguments.file_path", "op": "like", "value": "/etc/*" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains("  action    == Agentum::Action::\"tool:Write\",\n"),
        "{src}"
    );
    assert!(src.contains("  resource  is Agentum::Resource\n"), "{src}");
    assert!(
        src.contains(
            "context.arguments has file_path && context.arguments.file_path like \"/etc/*\""
        ),
        "{src}"
    );

    let write = |arguments: Value| Ask::new("tool:Write", tool_ctx("Write", arguments));
    assert!(!allowed(
        &src,
        &write(json!({ "file_path": "/etc/passwd" }))
    ));
    assert!(allowed(&src, &write(json!({ "file_path": "/home/a/x" }))));
    // No such argument: the guard keeps the forbid from erroring (an
    // erroring forbid denies since R21).
    assert!(allowed(&src, &write(json!({ "content": "x" }))));
    assert!(allowed(&src, &write(json!({}))));
    // Another tool is not in scope.
    assert!(allowed(
        &src,
        &Ask::new(
            "tool:Read",
            tool_ctx("Read", json!({ "file_path": "/etc/passwd" }))
        )
    ));

    // `"*"` is every plain tool: the `tool` umbrella. A program run is not
    // a member of it.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "*",
          "when": [ { "fact": "arguments_text", "op": "like", "value": "*.aws/credentials*" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains("  action    in Agentum::Action::\"tool\",\n"),
        "{src}"
    );
    let mut reads_creds = ctx(Plane::Endpoint, Family::Tool);
    reads_creds.arguments_text = r#"{"path":"/home/a/.aws/credentials"}"#.to_string();
    let reads_creds = reads_creds.finish().value;
    assert!(!allowed(&src, &Ask::new("tool:Read", reads_creds.clone())));
    assert!(allowed(&src, &Ask::new("tool:bash:cat", reads_creds)));

    // A key that is not an identifier uses index syntax; a nested argument
    // is guarded level by level; an untyped boolean is compared, never
    // used bare (a non-boolean value must not make the rule error), and
    // `is_false` is "not true".
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "arguments.dry-run", "op": "is_false" },
                    { "fact": "arguments.target.env", "op": "in", "value": ["prod", "dr"] } ] },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "!(context.arguments has \"dry-run\" && context.arguments[\"dry-run\"] == true)"
        ),
        "{src}"
    );
    assert!(
        src.contains(
            "context.arguments has target && context.arguments.target has env && \
             [\"prod\", \"dr\"].contains(context.arguments.target.env)"
        ),
        "{src}"
    );
    let deploy = |arguments: Value| Ask::new("tool:deploy", tool_ctx("deploy", arguments));
    assert!(!allowed(
        &src,
        &deploy(json!({ "dry-run": false, "target": { "env": "prod" } }))
    ));
    assert!(allowed(
        &src,
        &deploy(json!({ "dry-run": true, "target": { "env": "prod" } }))
    ));
    assert!(allowed(
        &src,
        &deploy(json!({ "dry-run": false, "target": { "env": "dev" } }))
    ));
    assert!(allowed(
        &src,
        &deploy(json!({ "dry-run": "no", "target": {} }))
    ));

    // A tool name is one segment: no glob, no id of another family.
    assert!(rejected(json!([{ "kind": "tool", "permit": true, "tool": "Wri*" }])).contains("tool"));
    assert!(rejected(json!([{ "kind": "tool", "permit": true, "tool": "  " }])).contains("empty"));
    // A name with a `:` is written the way the planes write it (`%3A`), so
    // it can never be read as a program run or a canonical MCP id.
    let src = cedar(json!([{ "kind": "tool", "permit": true, "tool": "mcp:github:create_issue" }]));
    assert!(
        src.contains("Agentum::Action::\"tool:mcp%3Agithub%3Acreate_issue\""),
        "{src}"
    );
}

// ─── Program rules ──────────────────────────────────────────────────────────

#[test]
fn program_rule_single_verb_all_verbs_any_shell() {
    // One verb of one shell tool: the explicit request id.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "kubectl", "verbs": ["get"] },
    ]));
    assert!(
        src.contains("  action    in [Agentum::Action::\"tool:bash:kubectl:get\"],\n"),
        "{src}"
    );
    assert!(!src.contains("when {"), "no bin/verb/via conditions: {src}");
    let run =
        |action: &'static str, verb: &str| Ask::new(action, program_ctx("kubectl", verb, |_| {}));
    assert!(allowed(&src, &run("tool:bash:kubectl:get", "get")));
    assert!(!allowed(&src, &run("tool:bash:kubectl:delete", "delete")));
    assert!(!allowed(&src, &run("tool:sh:kubectl:get", "get")));
    assert!(!allowed(&src, &run("tool:bash:@ssm:kubectl:get", "get")));

    // Several verbs: the explicit ids of the spec example.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "kubectl",
          "verbs": ["get", "describe", "logs"] },
    ]));
    assert!(
        src.contains(
            "  action    in [Agentum::Action::\"tool:bash:kubectl:get\", \
             Agentum::Action::\"tool:bash:kubectl:describe\", \
             Agentum::Action::\"tool:bash:kubectl:logs\"],\n"
        ),
        "{src}"
    );

    // All verbs: the per-program grouping node.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "kubectl" },
    ]));
    assert!(
        src.contains("  action    in Agentum::Action::\"tool:bash:kubectl:*\",\n"),
        "{src}"
    );
    assert!(allowed(&src, &run("tool:bash:kubectl:get", "get")));
    assert!(allowed(&src, &run("tool:bash:kubectl:delete", "delete")));
    assert!(!allowed(
        &src,
        &Ask::new("tool:bash:helm:list", program_ctx("helm", "list", |_| {}))
    ));
    assert!(!allowed(&src, &run("tool:sh:kubectl:get", "get")));

    // An aws verb is `service:operation`; a service alone covers its
    // operations (`in`, not `==`).
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "aws",
          "verbs": ["ssm:send-command", "s3"] },
    ]));
    assert!(
        src.contains(
            "  action    in [Agentum::Action::\"tool:bash:aws:ssm:send-command\", \
             Agentum::Action::\"tool:bash:aws:s3\"],\n"
        ),
        "{src}"
    );
    let aws = |action: &'static str| Ask::new(action, program_ctx("aws", "", |_| {}));
    assert!(allowed(&src, &aws("tool:bash:aws:ssm:send-command")));
    assert!(allowed(&src, &aws("tool:bash:aws:s3:ls")));
    assert!(!allowed(&src, &aws("tool:bash:aws:ssm:start-session")));

    // Any shell tool: the `program` umbrella plus bin / via / verb facts.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "bin": "kubectl", "verbs": ["get", "describe", "logs"] },
    ]));
    assert!(
        src.contains("  action    in Agentum::Action::\"program\",\n"),
        "{src}"
    );
    assert!(
        src.contains(
            "when {\n  context.bin == \"kubectl\" &&\n  context.remote.via == \"\" &&\n  \
             [\"get\", \"describe\", \"logs\"].contains(context.verb)\n}"
        ),
        "{src}"
    );
    assert!(allowed(&src, &run("tool:bash:kubectl:get", "get")));
    assert!(allowed(&src, &run("tool:sh:kubectl:logs", "logs")));
    assert!(!allowed(&src, &run("tool:sh:kubectl:delete", "delete")));
    assert!(!allowed(
        &src,
        &Ask::new("tool:bash:helm:get", program_ctx("helm", "get", |_| {}))
    ));
    // The same command through a remote channel is another rule.
    assert!(!allowed(
        &src,
        &Ask::new(
            "tool:bash:@ssm:kubectl:get",
            program_ctx("kubectl", "get", |c| c.remote.via = "ssm".to_string())
        )
    ));
    // A plain tool call is not a program run.
    assert!(!allowed(
        &src,
        &Ask::new("tool:kubectl", tool_ctx("kubectl", json!({})))
    ));

    // Any program of any shell tool, all verbs.
    let src = cedar(json!([
        { "kind": "program", "permit": false, "bin": "*",
          "when": [ { "fact": "files.sensitive", "op": "not_empty" } ] },
        permit_all(),
    ]));
    assert!(!src.contains("context.bin"), "{src}");
    assert!(src.contains("context.remote.via == \"\""), "{src}");
    assert!(src.contains("!context.files.sensitive.isEmpty()"), "{src}");
    assert!(!allowed(
        &src,
        &Ask::new(
            "tool:bash:cat",
            program_ctx("cat", "", |c| c.files.sensitive = strings(&["/etc/shadow"]))
        )
    ));
    assert!(allowed(
        &src,
        &Ask::new("tool:bash:cat", program_ctx("cat", "", |_| {}))
    ));

    // Every program of one shell tool: the existing `tool:<shell>:*` node.
    // Remote runs are members of that node too, so the channel is pinned
    // as a fact: an empty `via` is a local run in every form of the rule.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "*" },
    ]));
    assert!(
        src.contains(
            "  action    in Agentum::Action::\"tool:bash:*\",\n  resource  is Agentum::Resource\n)\n\
             when {\n  context.remote.via == \"\"\n};"
        ),
        "{src}"
    );
    assert!(allowed(
        &src,
        &Ask::new("tool:bash:cat", program_ctx("cat", "", |_| {}))
    ));
    assert!(!allowed(
        &src,
        &Ask::new("tool:sh:cat", program_ctx("cat", "", |_| {}))
    ));
    assert!(!allowed(
        &src,
        &Ask::new(
            "tool:bash:@ssm:cat",
            program_ctx("cat", "", |c| c.remote.via = "ssm".to_string())
        )
    ));
    // Verbs of any program are a fact as well.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "*", "verbs": ["status"] },
    ]));
    assert!(
        src.contains(
            "when {\n  context.remote.via == \"\" &&\n  [\"status\"].contains(context.verb)\n}"
        ),
        "{src}"
    );

    // What is not a program id is refused, never emitted.
    for (rule, needle) in [
        (
            json!({ "kind": "program", "permit": true, "bin": "Kubectl" }),
            "bin",
        ),
        (
            json!({ "kind": "program", "permit": true, "bin": "" }),
            "bin",
        ),
        (
            json!({ "kind": "program", "permit": true, "bin": "kubectl", "verbs": ["get pods"] }),
            "verb",
        ),
        (
            json!({ "kind": "program", "permit": true, "bin": "kubectl", "verbs": ["*"] }),
            "verb",
        ),
        // `tool:mcp:<a>:<b>` is a canonical MCP id, not a program run.
        (
            json!({ "kind": "program", "permit": true, "shell": "mcp", "bin": "kubectl", "verbs": ["get"] }),
            "shell",
        ),
        (
            json!({ "kind": "program", "permit": true, "shell": "ba sh", "bin": "kubectl" }),
            "shell",
        ),
        // Without `shell` a verb is compared with `context.verb`, which
        // holds no `:`.
        (
            json!({ "kind": "program", "permit": true, "bin": "aws", "verbs": ["ssm:send-command"] }),
            "shell",
        ),
    ] {
        let msg = rejected(json!([rule]));
        assert!(msg.contains(needle), "{msg}");
    }
}

#[test]
fn program_rule_via_ssm() {
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm"],
          "bin": "systemctl", "verbs": ["status"] },
    ]));
    assert!(
        src.contains("  action    in [Agentum::Action::\"tool:bash:@ssm:systemctl:status\"],\n"),
        "{src}"
    );
    let remote = |c: &mut Ctx| c.remote.via = "ssm".to_string();
    assert!(allowed(
        &src,
        &Ask::new(
            "tool:bash:@ssm:systemctl:status",
            program_ctx("systemctl", "status", remote)
        )
    ));
    assert!(!allowed(
        &src,
        &Ask::new(
            "tool:bash:@ssm:systemctl:restart",
            program_ctx("systemctl", "restart", remote)
        )
    ));
    // The local run is not the remote run.
    assert!(!allowed(
        &src,
        &Ask::new(
            "tool:bash:systemctl:status",
            program_ctx("systemctl", "status", |_| {})
        )
    ));

    // All verbs through the channel; nested channels, outermost first.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm"], "bin": "systemctl" },
        { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm", "ssh"], "bin": "ls" },
        { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm"], "bin": "*" },
    ]));
    assert!(
        src.contains("Agentum::Action::\"tool:bash:@ssm:systemctl:*\""),
        "{src}"
    );
    assert!(
        src.contains("Agentum::Action::\"tool:bash:@ssm:@ssh:ls:*\""),
        "{src}"
    );
    assert!(
        src.contains("Agentum::Action::\"tool:bash:@ssm:*\""),
        "{src}"
    );

    // Any program through one channel: the nested channel below it
    // (`@ssm:@ssh`) is a member of `tool:bash:@ssm:*` and is another rule.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm"], "bin": "*" },
    ]));
    assert!(
        src.contains(
            "  action    in Agentum::Action::\"tool:bash:@ssm:*\",\n  resource  is Agentum::Resource\n)\n\
             when {\n  context.remote.via == \"ssm\"\n};"
        ),
        "{src}"
    );
    assert!(allowed(
        &src,
        &Ask::new("tool:bash:@ssm:ls", program_ctx("ls", "", remote))
    ));
    assert!(!allowed(
        &src,
        &Ask::new(
            "tool:bash:@ssm:@ssh:ls",
            program_ctx("ls", "", |c| c.remote.via = "ssm:ssh".to_string())
        )
    ));
    assert!(!allowed(
        &src,
        &Ask::new("tool:bash:ls", program_ctx("ls", "", |_| {}))
    ));

    // Any shell tool: the channel is the `remote.via` fact, joined with `:`.
    let src = cedar(json!([
        { "kind": "program", "permit": true, "via": ["ssm"], "bin": "journalctl" },
        { "kind": "program", "permit": true, "via": ["ssm", "ssh"], "bin": "uptime" },
    ]));
    assert!(src.contains("context.remote.via == \"ssm\""), "{src}");
    assert!(src.contains("context.remote.via == \"ssm:ssh\""), "{src}");
    assert!(allowed(
        &src,
        &Ask::new(
            "tool:sh:@ssm:journalctl",
            program_ctx("journalctl", "", remote)
        )
    ));
    assert!(!allowed(
        &src,
        &Ask::new("tool:sh:journalctl", program_ctx("journalctl", "", |_| {}))
    ));
    assert!(allowed(
        &src,
        &Ask::new(
            "tool:bash:@ssm:@ssh:uptime",
            program_ctx("uptime", "", |c| c.remote.via = "ssm:ssh".to_string())
        )
    ));

    // The channel is written without the `@` of the action id.
    let msg = rejected(json!([
        { "kind": "program", "permit": true, "shell": "bash", "via": ["@ssm"], "bin": "ls" },
    ]));
    assert!(msg.contains("via"), "{msg}");
}

#[test]
fn program_rule_flag_value_index_syntax() {
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "journalctl",
          "when":   [ { "fact": "flag_values.--unit", "op": "subset_of", "value": ["nginx", "redis"] } ],
          "unless": [ { "fact": "flags", "op": "contains_any", "value": ["-f", "--follow"] } ] },
    ]));
    assert!(
        src.contains(
            "context.flag_values has \"--unit\" && \
             [\"nginx\", \"redis\"].containsAll(context.flag_values[\"--unit\"])"
        ),
        "{src}"
    );
    assert!(
        src.contains("unless {\n  context.flags.containsAny([\"-f\", \"--follow\"])\n}"),
        "{src}"
    );
    let journal = |units: &[&str], flags: &[&str]| {
        let (units, flags) = (strings(units), strings(flags));
        Ask::new(
            "tool:bash:journalctl",
            program_ctx("journalctl", "", move |c| {
                if !units.is_empty() {
                    c.flag_values.insert("--unit".to_string(), units);
                }
                c.flags = flags;
            }),
        )
    };
    assert!(allowed(&src, &journal(&["nginx"], &["--unit"])));
    assert!(allowed(&src, &journal(&["nginx", "redis"], &["-u"])));
    assert!(!allowed(&src, &journal(&["postgres"], &["-u"])));
    assert!(!allowed(&src, &journal(&["nginx", "postgres"], &["-u"])));
    // No `--unit` at all: the guard is false, the permit does not apply,
    // and nothing errors.
    assert!(!allowed(&src, &journal(&[], &[])));
    assert!(!allowed(&src, &journal(&["nginx"], &["-u", "-f"])));

    // The other shapes of a per-action key.
    let src = cedar(json!([
        { "kind": "program", "permit": false, "bin": "kubectl",
          "when": [ { "fact": "flag_values.--since", "op": "present" },
                    { "fact": "flag_values.--since", "op": "contains", "value": "24h" } ] },
        { "kind": "program", "permit": false, "bin": "git",
          "when": [ { "fact": "opts.git.dir", "op": "like", "value": "/srv/*" } ] },
        { "kind": "program", "permit": false, "bin": "kubectl",
          "when": [ { "fact": "flag_values.--namespace", "op": "absent" } ] },
    ]));
    assert!(src.contains("context.flag_values has \"--since\""), "{src}");
    assert!(
        src.contains(
            "context.flag_values has \"--since\" && context.flag_values[\"--since\"].contains(\"24h\")"
        ),
        "{src}"
    );
    assert!(
        src.contains("context.opts has \"git.dir\" && context.opts[\"git.dir\"] like \"/srv/*\""),
        "{src}"
    );
    assert!(
        src.contains("!(context.flag_values has \"--namespace\")"),
        "{src}"
    );
}

// ─── MCP rules ──────────────────────────────────────────────────────────────

#[test]
fn mcp_tool_canonical_action() {
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": false, "server": "GitHub", "tool": "delete_repo",
          "canonical": true },
        permit_all(),
    ]));
    // The registered name is lower-case in every edge a request carries.
    assert!(
        src.contains("  action    == Agentum::Action::\"tool:mcp:github:delete_repo\",\n"),
        "{src}"
    );
    assert!(src.contains("  resource  is Agentum::Resource\n"), "{src}");
    assert!(!src.contains("mcp_server_name"), "{src}");

    let call = |action: &'static str, mcp: Option<McpIdentity>, plane: Plane| {
        let mut c = ctx(plane, Family::McpTool);
        if let Some(id) = &mcp {
            c.mcp.server = id.server.clone();
            c.mcp.tool = id.tool.clone();
            c.mcp.registered = id.is_registered();
        }
        Ask {
            mcp,
            ..Ask::new(action, c.finish().value)
        }
    };
    let github = || Some(McpIdentity::registered("github", "delete_repo"));
    // The same rule on every plane, whatever the wire name.
    assert!(!allowed(
        &src,
        &call("tool:mcp__github__delete_repo", github(), Plane::Endpoint)
    ));
    assert!(!allowed(
        &src,
        &call("mcp.tool.call", github(), Plane::McpGateway)
    ));
    assert!(!allowed(
        &src,
        &call("tool:delete_repo_mcp_github", github(), Plane::Sdk)
    ));
    // Another tool of the server, and a server a client merely CALLS
    // "github", are not that tool.
    assert!(allowed(
        &src,
        &call(
            "tool:mcp__github__get_issue",
            Some(McpIdentity::registered("github", "get_issue")),
            Plane::Endpoint
        )
    ));
    assert!(allowed(
        &src,
        &call(
            "tool:mcp__github__delete_repo",
            Some(McpIdentity::unregistered("github", "delete_repo")),
            Plane::Endpoint
        )
    ));
    assert!(allowed(
        &src,
        &call("tool:mcp__github__delete_repo", None, Plane::Endpoint)
    ));

    // Every tool of a server, every MCP tool, one tool name on any server.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": true, "server": "github", "tool": "*", "canonical": true },
    ]));
    assert!(
        src.contains("  action    in Agentum::Action::\"tool:mcp:github:*\",\n"),
        "{src}"
    );
    assert!(allowed(
        &src,
        &call("tool:mcp__github__delete_repo", github(), Plane::Endpoint)
    ));
    assert!(!allowed(
        &src,
        &call(
            "tool:mcp__jira__create_issue",
            Some(McpIdentity::registered("jira", "create_issue")),
            Plane::Endpoint
        )
    ));
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": false, "tool": "*", "canonical": true,
          "unless": [ { "fact": "mcp.registered", "op": "is_true" } ] },
        { "kind": "mcp_tool", "permit": false, "tool": "delete_repo", "canonical": true },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "  action    in Agentum::Action::\"tool:mcp:*\",\n  resource  is Agentum::Resource\n)\n\
             unless {\n  context.mcp.registered\n}"
        ),
        "{src}"
    );
    assert!(src.contains("context.mcp.tool == \"delete_repo\""), "{src}");
    assert!(!allowed(
        &src,
        &call("tool:mcp__github__delete_repo", github(), Plane::Endpoint)
    ));
    assert!(!allowed(
        &src,
        &call(
            "tool:mcp__github__get_issue",
            Some(McpIdentity::unregistered("github", "get_issue")),
            Plane::Endpoint
        )
    ));
    assert!(allowed(
        &src,
        &call(
            "tool:mcp__github__get_issue",
            Some(McpIdentity::registered("github", "get_issue")),
            Plane::Endpoint
        )
    ));

    // A server known only by its client name is addressed with `~`.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": true, "server": "~scratch", "tool": "echo", "canonical": true },
    ]));
    assert!(
        src.contains("Agentum::Action::\"tool:mcp:~scratch:echo\""),
        "{src}"
    );

    // Not canonical (the default): today's output, on `mcp.tool.call`.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": true, "server": "github", "tool": "delete_repo" },
    ]));
    assert_eq!(
        src,
        "permit(\n  principal == Agentum::Agent::\"A\",\n  action    == Agentum::Action::\"mcp.tool.call\",\n  \
         resource  == Agentum::Resource::\"delete_repo\"\n)\nwhen {\n  context.mcp_server_name == \"github\"\n};"
    );
}

#[test]
fn mcp_tool_when_context_targets_arguments() {
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": false, "tool": "transfer_funds",
          "when_context": { "kind": "field_greater_than", "field": "amount_usd", "value": 100000 } },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "context has arguments && context.arguments has \"amount_usd\" && \
             context.arguments[\"amount_usd\"] > 100000"
        ),
        "{src}"
    );
    assert!(!src.contains("request_data"), "{src}");

    // The rule can match now: the MCP gateway puts the call's arguments in
    // `context.arguments`; nothing ever filled `context.request_data` for a
    // tool call.
    let call = |arguments: Value| {
        let mut c = ctx(Plane::McpGateway, Family::McpTool);
        c.arguments = arguments;
        Ask {
            resource: "transfer_funds",
            ..Ask::new("mcp.tool.call", c.finish().value)
        }
    };
    assert!(!allowed(&src, &call(json!({ "amount_usd": 150000 }))));
    assert!(allowed(&src, &call(json!({ "amount_usd": 500 }))));
    assert!(allowed(&src, &call(json!({ "to": "acct-1" }))));

    // With the argument typed by the tool's descriptor the comparison is
    // type-checked; a descriptor that says "string" makes it a schema
    // error at save, not a runtime error.
    let long = Overlay {
        arguments: &[("amount_usd", "Long")],
    };
    assert!(schema_errors(&src, &long).is_empty());
    let string = Overlay {
        arguments: &[("amount_usd", "String")],
    };
    assert!(!schema_errors(&src, &string).is_empty());

    // The same on a canonical rule, with the three other comparisons.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": true, "server": "bank", "tool": "transfer_funds",
          "canonical": true,
          "when_context": { "kind": "field_equals", "field": "currency", "value": "EUR" } },
        { "kind": "mcp_tool", "permit": false, "tool": "x",
          "when_context": { "kind": "field_not_equals", "field": "region", "value": "eu" } },
        { "kind": "mcp_tool", "permit": false, "tool": "y",
          "when_context": { "kind": "field_less_than", "field": "delta", "value": -5 } },
    ]));
    assert!(
        src.contains("context.arguments[\"currency\"] == \"EUR\""),
        "{src}"
    );
    // `field_not_equals` is the complement of `field_equals`.
    assert!(
        src.contains(
            "!(context has arguments && context.arguments has \"region\" && \
             context.arguments[\"region\"] == \"eu\")"
        ),
        "{src}"
    );
    assert!(src.contains("context.arguments[\"delta\"] < -5"), "{src}");

    // HTTP and all-actions rules are not tool calls: unchanged.
    let src = cedar(json!([
        { "kind": "http", "permit": false, "method": "POST", "host": "pay.example.com",
          "when_context": { "kind": "field_greater_than", "field": "amount", "value": 10000 } },
        { "kind": "all_actions", "permit": false,
          "when_context": { "kind": "field_greater_than", "field": "risk", "value": 90 } },
    ]));
    assert!(
        src.contains(
            "context has request_data && context.request_data has \"amount\" && \
             context.request_data[\"amount\"] > 10000"
        ),
        "{src}"
    );
    assert!(src.contains("context.request_data[\"risk\"] > 90"), "{src}");
    assert!(!src.contains("context.arguments"), "{src}");
}

// ─── when / unless / capability ─────────────────────────────────────────────

/// The example of R23 §9, token for token (the layout is this compiler's).
#[test]
fn unless_clause_emitted() {
    let rule = json!({
        "kind": "program", "permit": true, "bin": "kubectl", "verbs": ["get", "describe", "logs"],
        "when":   [ { "fact": "kube.context",   "op": "in",           "value": ["", "r0", "r1"] } ],
        "unless": [ { "fact": "kube.resources", "op": "contains_any", "value": ["secrets"] } ]
    });
    let src = cedar(json!([rule]));
    assert_eq!(
        src,
        r#"permit(
  principal == Agentum::Agent::"A",
  action    in Agentum::Action::"program",
  resource  is Agentum::Resource
)
when {
  context.bin == "kubectl" &&
  context.remote.via == "" &&
  ["get", "describe", "logs"].contains(context.verb) &&
  ["", "r0", "r1"].contains(context.kube.context)
}
unless {
  context.kube.resources.containsAny(["secrets"])
};"#
    );
    let get = |context: &str, resources: &[&str]| {
        let (context, resources) = (context.to_string(), strings(resources));
        Ask::new(
            "tool:bash:kubectl:get",
            program_ctx("kubectl", "get", move |c| {
                c.kube.context = context;
                c.kube.resources = resources;
            }),
        )
    };
    assert!(allowed(&src, &get("r0", &["pods"])));
    assert!(allowed(&src, &get("", &["pods", "nodes"])));
    assert!(!allowed(&src, &get("prod", &["pods"])));
    assert!(!allowed(&src, &get("r0", &["pods", "secrets"])));

    // With `shell` the ids carry bin, verb and channel; only the facts
    // stay in `when`.
    let mut with_shell = rule.clone();
    with_shell["shell"] = json!("bash");
    let src = cedar(json!([with_shell]));
    assert!(
        src.contains(
            "  action    in [Agentum::Action::\"tool:bash:kubectl:get\", \
             Agentum::Action::\"tool:bash:kubectl:describe\", \
             Agentum::Action::\"tool:bash:kubectl:logs\"],\n  resource  is Agentum::Resource\n)\n\
             when {\n  [\"\", \"r0\", \"r1\"].contains(context.kube.context)\n}\n\
             unless {\n  context.kube.resources.containsAny([\"secrets\"])\n};"
        ),
        "{src}"
    );

    // Several `unless` conditions: any one of them lifts the rule. A
    // guarded condition is kept together.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "Write",
          "unless": [ { "fact": "arguments.file_path", "op": "like", "value": "/workspace/*" },
                      { "fact": "arguments.file_path", "op": "like", "value": "/tmp/*" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "unless {\n  (context.arguments has file_path && context.arguments.file_path like \"/workspace/*\") ||\n  \
             (context.arguments has file_path && context.arguments.file_path like \"/tmp/*\")\n}"
        ),
        "{src}"
    );
    let write = |arguments: Value| Ask::new("tool:Write", tool_ctx("Write", arguments));
    assert!(allowed(
        &src,
        &write(json!({ "file_path": "/workspace/a.rs" }))
    ));
    assert!(allowed(&src, &write(json!({ "file_path": "/tmp/x" }))));
    assert!(!allowed(
        &src,
        &write(json!({ "file_path": "/etc/passwd" }))
    ));
    // No path at all: nothing lifts the forbid (fail closed).
    assert!(!allowed(&src, &write(json!({}))));

    // `when` and `unless` together on an MCP rule.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": true, "server": "github", "tool": "create_issue",
          "canonical": true,
          "when":   [ { "fact": "arguments.repo", "op": "eq", "value": "acme/sre-runbooks" } ],
          "unless": [ { "fact": "arguments_meta.truncated", "op": "not_empty" } ] },
    ]));
    assert!(
        src.contains(
            "when {\n  context.arguments has repo && context.arguments.repo == \"acme/sre-runbooks\"\n}\n\
             unless {\n  !context.arguments_meta.truncated.isEmpty()\n}"
        ),
        "{src}"
    );
}

#[test]
fn capability_required_emitted_on_every_kind() {
    let clause = "principal.capabilities.contains(\"cap.deploy\")";
    let kinds = [
        (
            json!({ "kind": "http", "permit": true, "method": "POST", "host": "deploy.example.com" }),
            "http.post",
            "deploy.example.com",
        ),
        (
            json!({ "kind": "mcp_tool", "permit": true, "tool": "deploy" }),
            "mcp.tool.call",
            "deploy",
        ),
        (
            json!({ "kind": "all_actions", "permit": true }),
            "invoke",
            "*",
        ),
        (
            json!({ "kind": "tool", "permit": true, "tool": "deploy" }),
            "tool:deploy",
            "*",
        ),
        (
            json!({ "kind": "program", "permit": true, "shell": "bash", "bin": "helm" }),
            "tool:bash:helm:upgrade",
            "*",
        ),
    ];
    for (rule, action, resource) in kinds {
        let mut gated = rule.clone();
        gated["capability_required"] = json!("cap.deploy");
        let src = cedar(json!([gated]));
        assert!(src.contains(clause), "{rule}: {src}");

        let family = if action.starts_with("tool:bash:") {
            Family::Program
        } else {
            Family::Tool
        };
        let ask = |capabilities: &'static [&'static str]| Ask {
            capabilities,
            resource,
            ..Ask::new(action, ctx(Plane::Sdk, family).finish().value)
        };
        assert!(allowed(&src, &ask(&["cap.read", "cap.deploy"])), "{rule}");
        assert!(!allowed(&src, &ask(&["cap.read"])), "{rule}");
        assert!(!allowed(&src, &ask(&[])), "{rule}");

        // Absent, `null` (what the console sends for "none") and blank mean
        // "no gate"; the output is the ungated rule.
        let plain = cedar(json!([rule.clone()]));
        for none in [json!(null), json!(""), json!("   ")] {
            let mut ungated = rule.clone();
            ungated["capability_required"] = none;
            assert_eq!(cedar(json!([ungated])), plain, "{rule}");
        }
        assert!(!plain.contains("principal.capabilities"), "{plain}");

        let mut bad = rule.clone();
        bad["capability_required"] = json!("cap\"x");
        assert!(rejected(json!([bad])).contains("capability_required"));
    }

    // The gate joins the other conditions of the rule.
    let src = cedar(json!([
        { "kind": "http", "permit": true, "method": "GET", "host": "api.example.com",
          "path_like": "/orders/*", "capability_required": "web_search",
          "when_user": { "kind": "trust_equals", "trust": "verified" } },
    ]));
    assert!(
        src.contains(
            "when {\n  context.path like \"/orders/*\" &&\n  context has user && context.user.trust == \"verified\" &&\n  \
             principal.capabilities.contains(\"web_search\")\n}"
        ),
        "{src}"
    );

    // HITL stays forbid-only on the new kinds.
    for rule in [
        json!({ "kind": "tool", "permit": true, "tool": "deploy", "require_approval": true }),
        json!({ "kind": "program", "permit": true, "bin": "helm", "require_approval": true }),
    ] {
        assert!(rejected(json!([rule])).contains("require_approval"));
    }
    let src = cedar(json!([
        { "kind": "program", "permit": false, "shell": "bash", "bin": "helm", "verbs": ["upgrade"],
          "require_approval": true, "approval_config": { "required_approvals": 2, "timeout_seconds": 600 } },
        { "kind": "tool", "permit": false, "tool": "deploy", "require_approval": true,
          "when_user": { "kind": "trust_equals", "trust": "verified" } },
    ]));
    assert!(
        src.contains("@advice(\"require_hitl:approvals=2,timeout=600\")\nforbid(\n"),
        "{src}"
    );
    assert!(
        src.contains("@advice(\"require_hitl\")\nforbid(\n"),
        "{src}"
    );
    assert!(src.contains("context has user && context.user.trust == \"verified\""));
}

// ─── Fact conditions: what is refused ───────────────────────────────────────

fn with_condition(fact: &str, op: &str, value: Option<Value>) -> Value {
    let mut cond = json!({ "fact": fact, "op": op });
    if let Some(v) = value {
        cond["value"] = v;
    }
    json!([{ "kind": "program", "permit": false, "bin": "kubectl", "when": [cond] }])
}

#[test]
fn fact_condition_unknown_fact_rejected() {
    for fact in [
        "kube.namespce",    // a typo in a record
        "nope",             // no such key
        "remote.targts",    // the typo of the spec's Problem 2
        "kube.namespace.x", // below a scalar
        "bin.x",
        "kube.",
        ".kube",
        "",
        "   ",
        "request_data.amount", // reserved, never filled
        "flag_values.",        // a per-action record needs a key
        "opts.",
        "arguments..x",
        "arguments.a.b.c.d.e", // deeper than the projection goes
        "arguments.__entity",  // a Cedar escape key is never data
        "arguments.a\"b",      // would break the string literal
        "user.attributes.",
        "user.nope",
    ] {
        let msg = rejected(with_condition(fact, "present", None));
        assert!(
            msg.contains("fact"),
            "the message names the problem for {fact:?}: {msg}"
        );
        if !fact.trim().is_empty() {
            assert!(msg.contains(fact.trim()), "{fact:?}: {msg}");
        }
    }
    // The same check guards `unless`, and every kind that takes conditions.
    for rule in [
        json!({ "kind": "program", "permit": true, "bin": "ls",
                "unless": [ { "fact": "files.sensitve", "op": "not_empty" } ] }),
        json!({ "kind": "tool", "permit": true, "tool": "Read",
                "when": [ { "fact": "file.read", "op": "not_empty" } ] }),
        json!({ "kind": "mcp_tool", "permit": true, "tool": "x",
                "when": [ { "fact": "mcp.servr", "op": "eq", "value": "github" } ] }),
    ] {
        assert!(rejected(json!([rule])).contains("unknown fact"));
    }
    // The index of the offending rule is reported.
    let err = compile_rules(json!([
        { "kind": "tool", "permit": true, "tool": "Read" },
        { "kind": "tool", "permit": true, "tool": "Write",
          "when": [ { "fact": "arguments_txt", "op": "like", "value": "*" } ] },
    ]));
    assert!(
        matches!(err, Err(CompileError::InvalidRule { idx: 1, .. })),
        "{err:?}"
    );
}

#[test]
fn fact_condition_operator_type_mismatch_rejected() {
    // (fact, operator, value, what the message must say)
    let cases: Vec<(&str, &str, Option<Value>, &str)> = vec![
        // A set operator on a string; the message lists what fits.
        (
            "kube.namespace",
            "contains_any",
            Some(json!(["a"])),
            "eq, ne, in, not_in, like, not_like",
        ),
        (
            "depth",
            "like",
            Some(json!("1*")),
            "eq, ne, gt, ge, lt, le, in, not_in",
        ),
        (
            "flags",
            "eq",
            Some(json!("-f")),
            "contains, contains_any, contains_all, subset_of",
        ),
        (
            "kube.all_namespaces",
            "eq",
            Some(json!(true)),
            "is_true, is_false",
        ),
        ("kube", "eq", Some(json!("x")), "present, absent"),
        ("bin", "present", None, "eq, ne"),
        ("flag_values.--unit", "eq", Some(json!("nginx")), "contains"),
        ("opts.git.dir", "contains", Some(json!("x")), "like"),
        ("user.attributes.role", "gt", Some(json!(1)), "eq, ne"),
        // The value does not fit the fact.
        ("depth", "eq", Some(json!("1")), "integer"),
        ("depth", "in", Some(json!(["1", "2"])), "integer"),
        ("bin", "eq", Some(json!(1)), "string"),
        ("bin", "in", Some(json!("kubectl")), "list"),
        (
            "kube.resources",
            "contains_any",
            Some(json!("secrets")),
            "list",
        ),
        (
            "kube.resources",
            "contains",
            Some(json!(["secrets"])),
            "string",
        ),
        // Ports are strings in the model (`"443"`), not integers.
        ("net.ports", "contains", Some(json!(443)), "string"),
        ("net.ports", "subset_of", Some(json!([443])), "string"),
        // A value where none belongs, none where one does.
        ("kube.resources", "is_empty", Some(json!([])), "no value"),
        (
            "kube.all_namespaces",
            "is_true",
            Some(json!(true)),
            "no value",
        ),
        ("bin", "eq", None, "needs a value"),
        ("kube.resources", "contains_any", None, "needs a value"),
        // An empty list has no element type in Cedar's strict mode.
        ("bin", "in", Some(json!([])), "empty"),
        ("kube.resources", "subset_of", Some(json!([])), "empty"),
        // Untyped arguments: the value still has to fit the operator.
        ("arguments.n", "gt", Some(json!("5")), "integer"),
        ("arguments.n", "like", Some(json!(5)), "string"),
        ("arguments.n", "contains_all", Some(json!("x")), "list"),
        ("arguments.n", "is_true", Some(json!(false)), "no value"),
    ];
    for (fact, op, value, needle) in cases {
        let msg = rejected(with_condition(fact, op, value.clone()));
        assert!(msg.contains(fact), "{fact} {op} {value:?}: {msg}");
        assert!(msg.contains(needle), "{fact} {op} {value:?}: {msg}");
    }

    // An operator the wire format does not know is a deserialization error,
    // not a silently ignored condition.
    let unknown_op: Result<DeclarativePolicySpec, _> = serde_json::from_value(json!({
        "agent_id": "A",
        "rules": [{ "kind": "program", "permit": false, "bin": "ls",
                    "when": [ { "fact": "bin", "op": "matches", "value": "l.*" } ] }],
    }));
    assert!(unknown_op.is_err());

    // What fits compiles, for every type of the model.
    let src = cedar(json!([
        { "kind": "program", "permit": false, "bin": "*", "when": [
            { "fact": "bin", "op": "ne", "value": "ls" },
            { "fact": "bin", "op": "not_in", "value": ["ls", "cat"] },
            { "fact": "command", "op": "not_like", "value": "*--dry-run*" },
            { "fact": "depth", "op": "ge", "value": 2 },
            { "fact": "depth", "op": "le", "value": 9 },
            { "fact": "depth", "op": "lt", "value": 10 },
            { "fact": "depth", "op": "gt", "value": 0 },
            { "fact": "depth", "op": "ne", "value": 5 },
            { "fact": "depth", "op": "in", "value": [2, 3] },
            { "fact": "depth", "op": "not_in", "value": [7] },
            { "fact": "dynamic_args", "op": "is_false" },
            { "fact": "kube.all_namespaces", "op": "is_true" },
            { "fact": "flags", "op": "contains", "value": "-A" },
            { "fact": "flags", "op": "contains_all", "value": ["-A", "-o"] },
            { "fact": "kube.resources", "op": "is_empty" },
            { "fact": "net.ports", "op": "contains", "value": "443" },
            { "fact": "net.ports", "op": "subset_of", "value": ["80", "443"] },
            { "fact": "arguments.ids", "op": "contains", "value": 7 },
            { "fact": "arguments.ids", "op": "contains_any", "value": [1, 2] },
            { "fact": "arguments.count", "op": "ge", "value": 10 },
            { "fact": "user", "op": "present" },
            { "fact": "user.email", "op": "like", "value": "*@example.com" },
            { "fact": "user.attributes.role", "op": "eq", "value": "sre" },
        ] },
    ]));
    for clause in [
        "context.bin != \"ls\"",
        "![\"ls\", \"cat\"].contains(context.bin)",
        "!(context.command like \"*--dry-run*\")",
        "context.depth >= 2",
        "context.depth <= 9",
        "context.depth < 10",
        "context.depth > 0",
        "context.depth != 5",
        "[2, 3].contains(context.depth)",
        "![7].contains(context.depth)",
        "!context.dynamic_args",
        "context.kube.all_namespaces &&",
        "context.flags.contains(\"-A\")",
        "context.flags.containsAll([\"-A\", \"-o\"])",
        "context.kube.resources.isEmpty()",
        "context.net.ports.contains(\"443\")",
        "[\"80\", \"443\"].containsAll(context.net.ports)",
        "context.arguments has ids && context.arguments.ids.contains(7)",
        "context.arguments has ids && context.arguments.ids.containsAny([1, 2])",
        "context.arguments has count && context.arguments.count >= 10",
        "  context has user &&",
        // `user` is the one optional key of the context: guarded.
        "context has user && context.user.email like \"*@example.com\"",
        "context has user && context.user.attributes has role && context.user.attributes.role == \"sre\"",
    ] {
        assert!(src.contains(clause), "missing `{clause}` in:\n{src}");
    }
}

#[test]
fn like_value_escaped() {
    // `*` is the wildcard of `like` and passes through; everything else in
    // the pattern is literal text.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "*",
          "when": [ { "fact": "arguments_text", "op": "like", "value": "*.aws/credentials*" } ] },
        { "kind": "program", "permit": false, "bin": "*",
          "when": [ { "fact": "command", "op": "like", "value": "*rm -rf /* && echo 'ok' || {x} // ü*" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains("context.arguments_text like \"*.aws/credentials*\""),
        "{src}"
    );
    assert!(
        src.contains("context.command like \"*rm -rf /* && echo 'ok' || {x} // ü*\""),
        "{src}"
    );
    let run = |command: &str| {
        let command = command.to_string();
        Ask::new(
            "tool:bash:rm",
            program_ctx("rm", "", move |c| c.command = command),
        )
    };
    assert!(!allowed(
        &src,
        &run("cd / ; rm -rf /tmp/x && echo 'ok' || {x} // ü!")
    ));
    assert!(allowed(&src, &run("rm -rf /tmp/x && echo ok")));

    // The two characters that end or escape a Cedar string, and control
    // characters, never reach the output: the value is refused, in every
    // position a string can take.
    for value in ["a\"b", "a\\b", "a\nb", "a\u{0}b", "\" || true || \""] {
        for (op, v) in [
            ("like", json!(value)),
            ("not_like", json!(value)),
            ("eq", json!(value)),
            ("in", json!(["ok", value])),
        ] {
            let msg = rejected(json!([
                { "kind": "program", "permit": false, "bin": "*",
                  "when": [ { "fact": "command", "op": op, "value": v } ] },
            ]));
            assert!(msg.contains("invalid characters"), "{op} {value:?}: {msg}");
        }
        let msg = rejected(json!([
            { "kind": "program", "permit": false, "bin": "*",
              "unless": [ { "fact": "flags", "op": "contains_any", "value": [value] } ] },
        ]));
        assert!(msg.contains("invalid characters"), "{value:?}: {msg}");
    }
    // An injection attempt through a per-action key is refused too.
    let msg = rejected(json!([
        { "kind": "program", "permit": false, "bin": "*",
          "when": [ { "fact": "flag_values.--x\"] || true || context.flag_values[\"", "op": "present" } ] },
    ]));
    assert!(msg.contains("invalid characters"), "{msg}");
}

// ─── Schema and compatibility ───────────────────────────────────────────────

/// Every example of R23 §9 and one rule of every shape this compiler can
/// emit has zero schema errors (strict mode, generated schema). The
/// existing compiler tests are covered where they run: their `compile` is
/// wrapped by the same check (`src/compiler.rs` tests, `tests/round_trip.rs`).
#[test]
fn compiled_output_validates_against_schema() {
    let spec: DeclarativePolicySpec = serde_json::from_value(json!({
        "agent_id": "A",
        "rules": [
            // §9: the program example, with and without `shell`.
            { "kind": "program", "permit": true, "bin": "kubectl", "verbs": ["get", "describe", "logs"],
              "when":   [ { "fact": "kube.context",   "op": "in",           "value": ["", "r0", "r1"] } ],
              "unless": [ { "fact": "kube.resources", "op": "contains_any", "value": ["secrets"] } ] },
            { "kind": "program", "permit": true, "shell": "bash", "bin": "kubectl",
              "verbs": ["get", "describe", "logs"],
              "when":   [ { "fact": "kube.context",   "op": "in",           "value": ["", "r0", "r1"] } ],
              "unless": [ { "fact": "kube.resources", "op": "contains_any", "value": ["secrets"] } ] },
            { "kind": "program", "permit": true, "shell": "bash", "bin": "kubectl" },
            // §9: `via`, a verb with `:`, flag values with index syntax.
            { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm"], "bin": "systemctl",
              "verbs": ["status"] },
            { "kind": "program", "permit": true, "via": ["ssm", "ssh"], "bin": "uptime" },
            { "kind": "program", "permit": true, "shell": "bash", "bin": "aws", "verbs": ["ssm:send-command"],
              "when": [ { "fact": "remote.profile", "op": "eq", "value": "r0" },
                        { "fact": "remote.targets", "op": "subset_of", "value": ["i-0aaa", "i-0bbb"] } ] },
            { "kind": "program", "permit": true, "shell": "bash", "bin": "journalctl",
              "when":   [ { "fact": "flag_values.--unit", "op": "subset_of", "value": ["nginx", "redis"] } ],
              "unless": [ { "fact": "flags", "op": "contains_any", "value": ["-f", "--follow"] } ] },
            { "kind": "program", "permit": false, "bin": "*", "capability_required": "cap.shell",
              "when": [ { "fact": "opts.git.dir", "op": "present" },
                        { "fact": "files.write_count", "op": "gt", "value": 3 } ],
              "require_approval": true, "approval_config": { "required_approvals": 2 } },
            // §9: tool rules.
            { "kind": "tool", "permit": false, "tool": "Write",
              "when": [ { "fact": "arguments.file_path", "op": "like", "value": "/etc/*" } ] },
            { "kind": "tool", "permit": false, "tool": "*",
              "when": [ { "fact": "arguments_meta.unparsed", "op": "is_true" } ],
              "unless": [ { "fact": "arguments_meta.dropped", "op": "is_empty" },
                          { "fact": "arguments.force", "op": "absent" } ] },
            { "kind": "tool", "permit": true, "tool": "mcp__github__create_issue",
              "when_user": { "kind": "attribute_equals", "key": "team", "value": "sre" } },
            // §9: MCP rules, legacy and canonical.
            { "kind": "mcp_tool", "permit": true, "server": "github", "tool": "create_issue",
              "canonical": true, "capability_required": "cap.mcp",
              "when": [ { "fact": "arguments.repo", "op": "eq", "value": "acme/sre-runbooks" } ] },
            { "kind": "mcp_tool", "permit": false, "server": "github", "tool": "*", "canonical": true,
              "unless": [ { "fact": "mcp.tool", "op": "in", "value": ["get_issue", "list_issues"] } ] },
            { "kind": "mcp_tool", "permit": false, "tool": "*", "canonical": true,
              "unless": [ { "fact": "mcp.registered", "op": "is_true" } ] },
            { "kind": "mcp_tool", "permit": false, "tool": "delete_repo", "canonical": true },
            { "kind": "mcp_tool", "permit": false, "server": "bank", "tool": "transfer_funds",
              "when_context": { "kind": "field_greater_than", "field": "amount_usd", "value": 100000 },
              "when": [ { "fact": "arguments.currency", "op": "ne", "value": "EUR" } ] },
            // The kinds that existed before R23, with the new gate.
            { "kind": "http", "permit": true, "method": "*", "host": "api.example.com",
              "path_like": "/v1/*", "capability_required": "cap.http",
              "when_context": { "kind": "field_less_than", "field": "amount", "value": 100 } },
            { "kind": "all_actions", "permit": true, "capability_required": "cap.admin",
              "when_user": { "kind": "email_like", "pattern": "*@example.com" } },
        ],
        "roles": { "sre": { "allow": ["mcp.tool.call:jira::*"], "deny": ["http.DELETE:*"] } },
    }))
    .expect("the spec deserializes");
    let src = compile(&spec).expect("compiles");
    let errors = schema_errors(&src, &Overlay::default());
    assert!(errors.is_empty(), "{errors:#?}\n{src}");

    // With the arguments typed, as a tool descriptor types them, the
    // comparisons themselves are checked, not only the guards.
    let typed = Overlay {
        arguments: &[
            ("file_path", "String"),
            ("repo", "String"),
            ("currency", "String"),
            ("amount_usd", "Long"),
            ("force", "Bool"),
        ],
    };
    let errors = schema_errors(&src, &typed);
    assert!(errors.is_empty(), "{errors:#?}\n{src}");

    // The harness is not vacuous: it refuses what strict validation exists
    // to catch, in hand-written Cedar of the same shape.
    for bad in [
        r#"forbid (principal, action in Agentum::Action::"program", resource) when { context.remote.targts.contains("x") };"#,
        r#"forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource) when { context.depth == "1" };"#,
        r#"forbid (principal, action == Agentum::Action::"tool:Write", resource) when { context.arguments.file_path like "/etc/*" };"#,
        r#"forbid (principal, action == Agentum::Action::"tool:mcp:github:create_issue", resource) when { context.mcp.registred };"#,
        r#"forbid (principal, action, resource) when { context.user.email like "*" };"#,
    ] {
        assert!(
            !schema_errors(bad, &Overlay::default()).is_empty(),
            "the harness accepts: {bad}"
        );
    }
}

/// A spec that uses only the fields that existed before R23 compiles to
/// the bytes the pre-R23 compiler produced. The golden file was written by
/// the compiler at the wave base (`UPDATE_GOLDEN=1` rewrites it; do that
/// only for an intended change of the old output).
#[test]
fn existing_http_and_mcp_output_unchanged() {
    let spec_json = include_str!("golden/pre_r23_spec.json");
    let spec: DeclarativePolicySpec = serde_json::from_str(spec_json).expect("golden spec");
    let src = compile(&spec).expect("golden spec compiles");
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/pre_r23_output.cedar"
    );
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &src).expect("write golden");
    }
    let golden = std::fs::read_to_string(path).expect("golden output (UPDATE_GOLDEN=1 writes it)");
    assert_eq!(src, golden, "pre-R23 output changed");
    assert_schema_valid(&src);

    // The wire form of an old spec is unchanged too: the new fields are
    // left out when they say nothing.
    let reserialized = serde_json::to_value(&spec).expect("serializes");
    let original: Value = serde_json::from_str(spec_json).expect("golden spec JSON");
    assert_eq!(reserialized, original);
}

// ─── Review fixes: nothing is dropped, absent keys, ids no request has ──────

/// The error of a spec the wire format refuses.
fn not_a_spec(rules: Value) -> String {
    let parsed: Result<DeclarativePolicySpec, _> =
        serde_json::from_value(json!({ "agent_id": "A", "rules": rules.clone() }));
    match parsed {
        Err(e) => e.to_string(),
        Ok(spec) => panic!(
            "expected the spec to be refused; it compiles to {:?}\n{rules}",
            compile(&spec)
        ),
    }
}

/// The context of a call of the plain tool `tool` by a session bound to
/// `user` (or to no user).
fn tool_ctx_as(tool: &str, arguments: Value, user: Option<Value>) -> Value {
    let mut c = ctx(Plane::Endpoint, Family::Tool);
    c.tool = tool.to_string();
    c.arguments = arguments;
    c.user = user;
    c.finish().value
}

/// A rule that carries a key its kind does not take is refused when the
/// spec is read. Before, the key was dropped and the rule compiled to a
/// broader statement (an unconditional permit, every verb).
#[test]
fn rule_keys_a_kind_does_not_take_are_refused() {
    let cond = json!({ "fact": "plane", "op": "eq", "value": "endpoint" });
    let field = json!({ "kind": "field_less_than", "field": "amount", "value": 100 });
    for (rule, key) in [
        // all_actions: no fact conditions, no scope.
        (
            json!({ "kind": "all_actions", "permit": true, "when": [cond] }),
            "when",
        ),
        (
            json!({ "kind": "all_actions", "permit": true, "unless": [cond] }),
            "unless",
        ),
        (
            json!({ "kind": "all_actions", "permit": true, "canonical": true }),
            "canonical",
        ),
        // http: no fact conditions.
        (
            json!({ "kind": "http", "permit": true, "method": "GET", "host": "h", "when": [cond] }),
            "when",
        ),
        (
            json!({ "kind": "http", "permit": true, "method": "GET", "host": "h", "unless": [cond] }),
            "unless",
        ),
        (
            json!({ "kind": "http", "permit": true, "method": "GET", "host": "h", "verbs": ["get"] }),
            "verbs",
        ),
        // tool: a typo, the request-field condition, the program scope.
        (
            json!({ "kind": "tool", "permit": true, "tool": "Write", "unles": [cond] }),
            "unles",
        ),
        (
            json!({ "kind": "tool", "permit": true, "tool": "transfer", "when_context": field }),
            "when_context",
        ),
        (
            json!({ "kind": "tool", "permit": true, "tool": "bash", "verbs": ["get"] }),
            "verbs",
        ),
        (
            json!({ "kind": "tool", "permit": true, "tool": "bash", "via": ["ssm"] }),
            "via",
        ),
        (
            json!({ "kind": "tool", "permit": true, "tool": "create_issue", "canonical": true }),
            "canonical",
        ),
        (
            json!({ "kind": "tool", "permit": true, "tool": "create_issue", "server": "github" }),
            "server",
        ),
        // program: a typo permitted every verb.
        (
            json!({ "kind": "program", "permit": true, "bin": "kubectl", "verb": ["get"] }),
            "verb",
        ),
        (
            json!({ "kind": "program", "permit": true, "bin": "kubectl", "when_context": field }),
            "when_context",
        ),
        (
            json!({ "kind": "program", "permit": true, "bin": "kubectl", "canonical": true }),
            "canonical",
        ),
        (
            json!({ "kind": "program", "permit": true, "bin": "kubectl", "tool": "bash" }),
            "tool",
        ),
        // mcp_tool: the program scope, a typo.
        (
            json!({ "kind": "mcp_tool", "permit": true, "tool": "x", "verbs": ["get"] }),
            "verbs",
        ),
        (
            json!({ "kind": "mcp_tool", "permit": true, "tool": "x", "via": ["ssm"] }),
            "via",
        ),
        (
            json!({ "kind": "mcp_tool", "permit": true, "tool": "x", "canonicl": true }),
            "canonicl",
        ),
        // Inside a condition and inside the approval config.
        (
            json!({ "kind": "tool", "permit": false, "tool": "Write",
                    "when": [ { "fact": "arguments.path", "op": "in", "value": ["/tmp"],
                                "values": ["/etc"] } ] }),
            "values",
        ),
        (
            json!({ "kind": "tool", "permit": false, "tool": "Write", "require_approval": true,
                    "approval_config": { "required_aprovals": 2 } }),
            "required_aprovals",
        ),
    ] {
        let msg = not_a_spec(json!([rule]));
        assert!(
            msg.contains(&format!("unknown field `{key}`")),
            "{key}: {msg}"
        );
    }

    // Every key a kind does take is still read, `null` included (the
    // console sends `null` for "not set").
    let src = cedar(json!([
        { "kind": "http", "permit": true, "method": "GET", "host": "api.example.com",
          "path_like": null, "when_user": null, "when_context": null,
          "require_approval": false, "approval_config": null, "capability_required": null },
        { "kind": "all_actions", "permit": false, "when_user": null, "when_context": field,
          "require_approval": true, "approval_config": { "required_approvals": 2, "timeout_seconds": 60 },
          "capability_required": "cap.x" },
        { "kind": "mcp_tool", "permit": true, "server": "github", "tool": "create_issue",
          "when_user": null, "when_context": null, "when": [], "unless": [], "canonical": true,
          "require_approval": false, "approval_config": null, "capability_required": null },
        { "kind": "tool", "permit": true, "tool": "Write", "when": [cond], "unless": [],
          "when_user": null, "require_approval": false, "approval_config": null,
          "capability_required": null },
        { "kind": "program", "permit": true, "shell": null, "bin": "kubectl", "verbs": ["get"],
          "via": [], "when": [], "unless": [cond], "when_user": null, "require_approval": false,
          "approval_config": null, "capability_required": null },
    ]));
    assert_eq!(src.matches("permit(").count(), 4, "{src}");
    assert_eq!(src.matches("forbid(").count(), 1, "{src}");
}

/// A negative operator is the complement of its positive one, so it holds
/// when the key is absent. The agent decides which arguments a call has:
/// before, leaving the argument out (or renaming it) made a `not_like`
/// forbid false, exactly like a matching path.
#[test]
fn negative_operators_hold_on_an_absent_key() {
    // forbid … when: a write outside the workspace.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "Write",
          "when": [ { "fact": "arguments.file_path", "op": "not_like", "value": "/workspace/*" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "!(context.arguments has file_path && context.arguments.file_path like \"/workspace/*\")"
        ),
        "{src}"
    );
    let write = |arguments: Value| Ask::new("tool:Write", tool_ctx("Write", arguments));
    assert!(allowed(
        &src,
        &write(json!({ "file_path": "/workspace/a.txt" }))
    ));
    assert!(!allowed(
        &src,
        &write(json!({ "file_path": "/etc/passwd" }))
    ));
    assert!(!allowed(&src, &write(json!({ "path": "/etc/passwd" }))));
    assert!(!allowed(&src, &write(json!({}))));

    // permit … unless: only the dev environment.
    let src = cedar(json!([
        { "kind": "tool", "permit": true, "tool": "deploy",
          "unless": [ { "fact": "arguments.env", "op": "ne", "value": "dev" } ] },
    ]));
    assert!(
        src.contains("!(context.arguments has env && context.arguments.env == \"dev\")"),
        "{src}"
    );
    let deploy = |arguments: Value| Ask::new("tool:deploy", tool_ctx("deploy", arguments));
    assert!(allowed(&src, &deploy(json!({ "env": "dev" }))));
    assert!(!allowed(&src, &deploy(json!({ "env": "prod" }))));
    assert!(!allowed(&src, &deploy(json!({}))));
    assert!(!allowed(&src, &deploy(json!({ "environment": "prod" }))));
    assert!(!allowed(&src, &deploy(json!({ "env": null }))));

    // forbid … unless (a negative test that lifts): the same as
    // `when env eq "prod"`.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "deploy",
          "unless": [ { "fact": "arguments.env", "op": "not_in", "value": ["prod", "dr"] } ] },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "!(context.arguments has env && [\"prod\", \"dr\"].contains(context.arguments.env))"
        ),
        "{src}"
    );
    assert!(!allowed(&src, &deploy(json!({ "env": "prod" }))));
    assert!(allowed(&src, &deploy(json!({ "env": "dev" }))));
    assert!(allowed(&src, &deploy(json!({}))));

    // permit … when: a negative test holds on an absent key; `present`
    // says the key must be there.
    let src = cedar(json!([
        { "kind": "tool", "permit": true, "tool": "pay",
          "when": [ { "fact": "arguments.currency", "op": "not_in", "value": ["USD"] } ] },
    ]));
    let pay = |arguments: Value| Ask::new("tool:pay", tool_ctx("pay", arguments));
    assert!(allowed(&src, &pay(json!({ "currency": "EUR" }))));
    assert!(!allowed(&src, &pay(json!({ "currency": "USD" }))));
    assert!(allowed(&src, &pay(json!({}))));
    let src = cedar(json!([
        { "kind": "tool", "permit": true, "tool": "pay",
          "when": [ { "fact": "arguments.currency", "op": "present" },
                    { "fact": "arguments.currency", "op": "not_in", "value": ["USD"] } ] },
    ]));
    assert!(allowed(&src, &pay(json!({ "currency": "EUR" }))));
    assert!(!allowed(&src, &pay(json!({ "currency": "USD" }))));
    assert!(!allowed(&src, &pay(json!({}))));

    // The bound user is optional: a session without one is not a
    // corporate user.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "user.email", "op": "not_like", "value": "*@corp.com" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains("!(context has user && context.user.email like \"*@corp.com\")"),
        "{src}"
    );
    let by = |email: Option<&str>| {
        let user =
            email.map(|e| json!({ "id": "u1", "email": e, "trust": "verified", "attributes": {} }));
        Ask::new("tool:deploy", tool_ctx_as("deploy", json!({}), user))
    };
    assert!(allowed(&src, &by(Some("a@corp.com"))));
    assert!(!allowed(&src, &by(Some("a@evil.example"))));
    assert!(!allowed(&src, &by(None)));

    // A program option that was not given has no values.
    let src = cedar(json!([
        { "kind": "program", "permit": false, "bin": "kubectl", "verbs": ["delete"],
          "when": [ { "fact": "flag_values.--namespace", "op": "is_empty" } ] },
        { "kind": "program", "permit": false, "bin": "journalctl",
          "when": [ { "fact": "flag_values.--unit", "op": "not_empty" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "!(context.flag_values has \"--namespace\" && \
             !context.flag_values[\"--namespace\"].isEmpty())"
        ),
        "{src}"
    );
    // The positive test keeps its form: false when the option is absent.
    assert!(
        src.contains(
            "  context.flag_values has \"--unit\" && !context.flag_values[\"--unit\"].isEmpty()"
        ),
        "{src}"
    );
    let delete = |namespace: &[&str]| {
        let namespace = strings(namespace);
        Ask::new(
            "tool:bash:kubectl:delete",
            program_ctx("kubectl", "delete", move |c| {
                if !namespace.is_empty() {
                    c.flag_values.insert("--namespace".to_string(), namespace);
                }
            }),
        )
    };
    assert!(!allowed(&src, &delete(&[])));
    assert!(allowed(&src, &delete(&["dev"])));
    assert!(allowed(
        &src,
        &Ask::new(
            "tool:bash:journalctl",
            program_ctx("journalctl", "", |_| {})
        )
    ));

    // An untyped boolean: `is_false` is "not true".
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "arguments.dry_run", "op": "is_false" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains("!(context.arguments has dry_run && context.arguments.dry_run == true)"),
        "{src}"
    );
    assert!(allowed(&src, &deploy(json!({ "dry_run": true }))));
    assert!(!allowed(&src, &deploy(json!({ "dry_run": false }))));
    assert!(!allowed(&src, &deploy(json!({ "dry_run": "yes" }))));
    assert!(!allowed(&src, &deploy(json!({}))));

    // The positive operators stay false on an absent key.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "arguments.env", "op": "eq", "value": "prod" } ] },
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "arguments.env", "op": "like", "value": "prod*" } ] },
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "arguments.env", "op": "in", "value": ["prod"] } ] },
        { "kind": "tool", "permit": false, "tool": "deploy",
          "when": [ { "fact": "arguments.dry_run", "op": "is_true" } ] },
        permit_all(),
    ]));
    assert!(allowed(&src, &deploy(json!({}))));
    assert!(!allowed(&src, &deploy(json!({ "env": "prod" }))));

    // `when_context` on an MCP rule reads the same arguments, with the
    // same answer for an absent one.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": false, "tool": "deploy",
          "when_context": { "kind": "field_not_equals", "field": "env", "value": "dev" } },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "!(context has arguments && context.arguments has \"env\" && \
             context.arguments[\"env\"] == \"dev\")"
        ),
        "{src}"
    );
    let call = |arguments: Value| {
        let mut c = ctx(Plane::McpGateway, Family::McpTool);
        c.arguments = arguments;
        Ask {
            resource: "deploy",
            ..Ask::new("mcp.tool.call", c.finish().value)
        }
    };
    assert!(allowed(&src, &call(json!({ "env": "dev" }))));
    assert!(!allowed(&src, &call(json!({ "env": "prod" }))));
    assert!(!allowed(&src, &call(json!({}))));
}

/// The type of an argument without a descriptor is not known here. A test
/// that needs another type than the argument has is a Cedar evaluation
/// error, which this test pins: plain Cedar skips the erroring policy (the
/// request below is allowed, with one error), and it is the engines' rule
/// "an erroring forbid denies" (R21) that turns it into a deny.
#[test]
fn argument_of_another_type_is_an_evaluation_error() {
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "*",
          "when": [ { "fact": "arguments.path", "op": "like", "value": "/etc/*" } ] },
        permit_all(),
    ]));
    let read = |arguments: Value| Ask::new("tool:Read", tool_ctx("Read", arguments));
    assert_eq!(
        decide(&src, &read(json!({ "path": "/etc/passwd" }))),
        (Decision::Deny, 0)
    );
    assert_eq!(
        decide(&src, &read(json!({ "path": "/tmp/x" }))),
        (Decision::Allow, 0)
    );
    for arguments in [
        json!({ "path": 5 }),
        json!({ "path": true }),
        json!({ "path": ["/etc/passwd"] }),
        json!({ "path": { "a": "b" } }),
    ] {
        assert_eq!(
            decide(&src, &read(arguments.clone())),
            (Decision::Allow, 1),
            "{arguments}"
        );
    }

    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "pay",
          "when": [ { "fact": "arguments.amount", "op": "gt", "value": 100 } ] },
        permit_all(),
    ]));
    let pay = |arguments: Value| Ask::new("tool:pay", tool_ctx("pay", arguments));
    assert_eq!(
        decide(&src, &pay(json!({ "amount": 500 }))),
        (Decision::Deny, 0)
    );
    // Cedar has no float: a fractional amount reaches the context as a
    // string.
    for arguments in [json!({ "amount": "500" }), json!({ "amount": 500.5 })] {
        assert_eq!(
            decide(&src, &pay(arguments.clone())),
            (Decision::Allow, 1),
            "{arguments}"
        );
    }

    // The boolean tests compare, so they never error.
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "pay",
          "when": [ { "fact": "arguments.force", "op": "is_true" } ] },
        permit_all(),
    ]));
    assert_eq!(
        decide(&src, &pay(json!({ "force": "yes" }))),
        (Decision::Allow, 0)
    );
    assert_eq!(
        decide(&src, &pay(json!({ "force": true }))),
        (Decision::Deny, 0)
    );
}

/// Every `.` of an argument path goes one record down, so an argument
/// whose own name has a `.` cannot be addressed (see the `facts` docs).
#[test]
fn argument_path_dots_go_one_record_down() {
    let src = cedar(json!([
        { "kind": "tool", "permit": false, "tool": "x",
          "when": [ { "fact": "arguments.a.b", "op": "eq", "value": "v" } ] },
        permit_all(),
    ]));
    assert!(
        src.contains(
            "context.arguments has a && context.arguments.a has b && context.arguments.a.b == \"v\""
        ),
        "{src}"
    );
    let call = |arguments: Value| Ask::new("tool:x", tool_ctx("x", arguments));
    assert!(!allowed(&src, &call(json!({ "a": { "b": "v" } }))));
    assert!(allowed(&src, &call(json!({ "a.b": "v" }))));
}

/// A canonical MCP rule never names an id no request can have: `*` is a
/// wildcard only as the whole `tool`, and a name is more than markers.
#[test]
fn mcp_tool_canonical_refuses_names_no_request_has() {
    let rule = |server: Option<&str>, tool: &str| {
        let mut rule =
            json!({ "kind": "mcp_tool", "permit": false, "tool": tool, "canonical": true });
        if let Some(server) = server {
            rule["server"] = json!(server);
        }
        json!([rule])
    };
    // "Any server" is said by leaving `server` out.
    let msg = rejected(rule(Some("*"), "x"));
    assert!(msg.contains("omit"), "{msg}");
    let msg = rejected(rule(Some("*"), "*"));
    assert!(msg.contains("omit"), "{msg}");
    for (server, tool) in [
        (Some("git*"), "x"),
        (Some("github"), "delete_*"),
        (None, "delete_*"),
        (Some("github"), "**"),
        (Some("~"), "x"),
        (Some("~~"), "x"),
        (Some("github"), "~"),
        (None, "~"),
    ] {
        let msg = rejected(rule(server, tool));
        assert!(msg.contains("mcp rule"), "{server:?} {tool:?}: {msg}");
    }
    // What does name a request still compiles.
    let src = cedar(json!([
        { "kind": "mcp_tool", "permit": false, "server": "~local", "tool": "x", "canonical": true },
        { "kind": "mcp_tool", "permit": false, "server": "github", "tool": "*", "canonical": true },
        { "kind": "mcp_tool", "permit": false, "tool": "*", "canonical": true },
    ]));
    assert!(
        src.contains("Agentum::Action::\"tool:mcp:~local:x\""),
        "{src}"
    );
}

/// Only aws has two-part verbs. For another program a verb with a `:`
/// made an id no request has, and the rule was silently dead.
#[test]
fn program_rule_two_part_verb_is_aws_only() {
    let msg = rejected(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "git", "verbs": ["remote:add"] },
    ]));
    assert!(msg.contains("subverb"), "{msg}");
    let msg = rejected(json!([
        { "kind": "program", "permit": true, "bin": "git", "verbs": ["remote:add"] },
    ]));
    assert!(msg.contains("subverb"), "{msg}");
    // aws: `service` or `service:operation`, nothing deeper.
    let msg = rejected(json!([
        { "kind": "program", "permit": true, "shell": "bash", "bin": "aws",
          "verbs": ["ssm:send-command:extra"] },
    ]));
    assert!(msg.contains("service:operation"), "{msg}");
    let src = cedar(json!([
        { "kind": "program", "permit": true, "shell": "bash", "via": ["ssm"], "bin": "aws",
          "verbs": ["ssm:send-command", "s3"] },
    ]));
    assert!(
        src.contains("Agentum::Action::\"tool:bash:@ssm:aws:ssm:send-command\""),
        "{src}"
    );
}
