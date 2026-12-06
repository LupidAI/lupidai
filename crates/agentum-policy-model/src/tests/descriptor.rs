use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::action::McpIdentity;
use crate::descriptor::*;

/// `DEFAULT_SHELL_TOOLS` of `agentum-llm-filter` before R23.
const LEGACY_SHELL_TOOLS: &[&str] = &["bash", "shell", "Bash", "exec_command", "run_shell_command"];
/// `COMMAND_ARG_KEYS` of `agentum-llm-filter` before R23.
const LEGACY_COMMAND_KEYS: &[&str] = &["command", "cmd"];

#[test]
fn builtins_parse_and_validate() {
    let all = builtin_descriptors().expect("the shipped file parses");
    assert!(all.len() >= 20);
    let errors = validate_set(&all);
    assert!(errors.is_empty(), "{errors:?}");
    let mut ids = BTreeSet::new();
    for d in &all {
        assert!(ids.insert(d.id.as_str()), "duplicate id {}", d.id);
        assert!(d.id.starts_with("builtin:"), "{}", d.id);
        assert_eq!(d.source, DescriptorSource::Builtin, "{}", d.id);
        assert!(d.roles_confirmed, "{}", d.id);
        assert!(
            d.matcher.mcp.is_none() && !d.matcher.names.is_empty(),
            "{}",
            d.id
        );
        // Every role points at a declared argument (or carries a constant).
        for r in &d.roles {
            if r.value.is_some() {
                continue;
            }
            let top = pointer_segments(&r.arg)
                .and_then(|s| s.first().cloned())
                .expect("pointer");
            assert!(
                d.args.contains_key(&top),
                "{}: role on undeclared `{top}`",
                d.id
            );
        }
    }
    let set = DescriptorSet::builtin();
    assert_eq!(set.len(), all.len());
    // The sets of R23 §4.2 are all there.
    for name in [
        "bash",
        "shell",
        "exec_command",
        "run_shell_command",
        "read",
        "attach",
        "ls",
        "LS",
        "write",
        "edit",
        "multi_edit",
        "Bash",
        "Read",
        "Write",
        "NotebookEdit",
        "Edit",
        "MultiEdit",
        "Glob",
        "Grep",
        "WebFetch",
        "WebSearch",
        "Task",
        "TodoWrite",
        "BashOutput",
        "KillShell",
        "local_shell",
        "apply_patch",
        "web_search",
        "file_search",
        "code_interpreter",
        "computer_use_preview",
        "str_replace_based_edit_tool",
        "text_editor",
        "web_fetch",
        "computer",
        "code_execution",
        "read_file",
        "write_file",
        "replace",
        "glob",
        "search_file_content",
    ] {
        assert!(set.resolve(name, None).is_some(), "{name}");
    }
    assert!(set.resolve("no_such_tool", None).is_none());
    // The wire form round-trips, and the documented example parses.
    let bash = set.resolve("Bash", None).expect("Bash");
    assert_eq!(bash.id, "builtin:claude-code/Bash");
    let back: ToolDescriptor =
        serde_json::from_value(serde_json::to_value(bash).expect("json")).expect("round trip");
    assert_eq!(&back, bash);
    let v = serde_json::to_value(bash).expect("json");
    assert_eq!(v["match"]["names"], json!(["Bash", "bash"]));
    assert_eq!(v["kind"], "shell");
    assert_eq!(
        v["roles"][0],
        json!({"arg": "/command", "role": "shell_command"})
    );
}

/// What `tool_call_context` (before R23) took from the arguments.
#[derive(Debug, Default, PartialEq, Eq)]
struct Facts {
    read: BTreeSet<String>,
    write: BTreeSet<String>,
    roots: BTreeSet<String>,
    urls: BTreeSet<String>,
    methods: BTreeSet<String>,
}

fn legacy_facts(tool: &str, args: &Value) -> Facts {
    let mut f = Facts::default();
    let Some(o) = args.as_object() else { return f };
    let paths: Vec<String> = LEGACY_PATH_KEYS
        .iter()
        .filter_map(|k| o.get(*k).and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    match tool {
        "read" | "Read" | "attach" | "LS" | "ls" => f.read.extend(paths),
        "write" | "Write" | "NotebookEdit" | "notebook_edit" => f.write.extend(paths),
        "edit" | "Edit" | "MultiEdit" | "multi_edit" => {
            f.read.extend(paths.iter().cloned());
            f.write.extend(paths);
        }
        "Glob" | "glob" | "Grep" | "grep" => {
            if paths.is_empty() {
                f.roots.insert("rel:.".to_string());
            }
            f.read.extend(paths.iter().cloned());
            f.roots.extend(paths);
        }
        "WebFetch" | "web_fetch" | "fetch" => {
            if let Some(u) = o.get("url").and_then(Value::as_str) {
                f.urls.insert(u.to_string());
                f.methods.insert("GET".to_string());
            }
        }
        _ => {}
    }
    f
}

fn descriptor_facts(d: &ToolDescriptor, args: &Value) -> Facts {
    let mut f = Facts::default();
    let hits = d.role_values(args);
    let has_url = hits
        .iter()
        .any(|h| h.role == Role::Url && h.as_str().is_some());
    for h in &hits {
        let Some(s) = h.as_str() else { continue };
        let s = s.to_string();
        match h.role {
            Role::PathRead => {
                f.read.insert(s);
            }
            Role::PathWrite => {
                f.write.insert(s);
            }
            Role::PathSearchRoot => {
                f.roots.insert(s);
            }
            Role::Url => {
                f.urls.insert(s);
            }
            // As before R23, the method is recorded with the URL.
            Role::HttpMethod if has_url => {
                f.methods.insert(s);
            }
            _ => {}
        }
    }
    f
}

#[test]
fn builtin_parity_with_legacy_lists() {
    let set = DescriptorSet::builtin();
    // Every legacy shell tool is a shell, with the legacy command keys.
    for name in LEGACY_SHELL_TOOLS {
        let d = set.resolve(name, None).expect("a built-in");
        assert_eq!(d.kind, DescriptorKind::Shell, "{name}");
        assert!(set.is_shell(name), "{name}");
        let keys: Vec<&str> = d
            .roles
            .iter()
            .filter(|r| r.role == Role::ShellCommand)
            .map(|r| r.arg.trim_start_matches('/'))
            .collect();
        assert_eq!(keys, LEGACY_COMMAND_KEYS, "{name}");
        // One key: one command. Both keys: two hits, which the describer
        // treats as ambiguous (as `extract_command` did).
        let one = json!({"command": "ls"});
        let hits = d.role_values(&one);
        assert_eq!(hits.len(), 1, "{name}");
        assert_eq!(hits[0].as_str(), Some("ls"));
        assert_eq!(d.role_values(&json!({"cmd": "ls"})).len(), 1, "{name}");
        assert_eq!(
            d.role_values(&json!({"command": "ls", "cmd": "id"})).len(),
            2,
            "{name}"
        );
        assert!(d.role_values(&json!({})).is_empty(), "{name}");
        // A command that is not a string is still a hit: the describer
        // refuses it ("command argument is not a string").
        let argv = json!({"command": ["ls", "-l"]});
        let hits = d.role_values(&argv);
        assert_eq!(hits.len(), 1, "{name}");
        assert_eq!(hits[0].as_str(), None, "{name}");
    }
    assert_eq!(
        set.shell_tool_names(),
        vec![
            "Bash",
            "bash",
            "exec_command",
            "local_shell",
            "run_shell_command",
            "shell"
        ]
    );
    // No other legacy name became a shell, and Read is not one.
    assert!(!set.is_shell("Read") && !set.is_shell("unknown"));

    // The names `tool_call_context` knew get the same facts from every
    // argument shape it handled.
    let legacy_tools = [
        "read",
        "Read",
        "attach",
        "LS",
        "ls",
        "write",
        "Write",
        "NotebookEdit",
        "notebook_edit",
        "edit",
        "Edit",
        "MultiEdit",
        "multi_edit",
        "Glob",
        "glob",
        "Grep",
        "grep",
        "WebFetch",
        "web_fetch",
        "fetch",
    ];
    let mut shapes = vec![
        json!({}),
        json!({"url": "https://example.com/x"}),
        json!({"url": 7}),
        json!({"file_path": "/a", "path": "/b", "notebook_path": "/c", "filePath": "/d"}),
        json!({"file_path": "/a", "url": "https://example.com", "pattern": "x"}),
        json!({"file_path": null, "path": 5}),
        json!({"pattern": "*.rs"}),
    ];
    for k in LEGACY_PATH_KEYS {
        shapes.push(json!({ *k: "/etc/passwd" }));
    }
    for tool in legacy_tools {
        let d = set
            .resolve(tool, None)
            .unwrap_or_else(|| panic!("{tool} has no descriptor"));
        assert_eq!(d.kind, DescriptorKind::Tool, "{tool}");
        for args in &shapes {
            assert_eq!(
                descriptor_facts(d, args),
                legacy_facts(tool, args),
                "{tool} {args}"
            );
        }
    }
}

#[test]
fn conditional_role_text_editor() {
    let d = DescriptorSet::builtin()
        .resolve("str_replace_based_edit_tool", None)
        .expect("built-in");
    let roles =
        |args: Value| -> Vec<Role> { d.role_values(&args).iter().map(|h| h.role).collect() };
    assert_eq!(
        roles(json!({"command": "view", "path": "/etc/hosts"})),
        vec![Role::PathRead]
    );
    for cmd in [
        "create",
        "str_replace",
        "insert",
        "undo_edit",
        "something_new",
    ] {
        assert_eq!(
            roles(json!({"command": cmd, "path": "/etc/hosts"})),
            vec![Role::PathWrite],
            "{cmd}"
        );
    }
    // No command, or one that is not a string: a write (fail closed).
    assert_eq!(roles(json!({"path": "/etc/hosts"})), vec![Role::PathWrite]);
    assert_eq!(
        roles(json!({"command": 1, "path": "/etc/hosts"})),
        vec![Role::PathWrite]
    );
    assert!(roles(json!({"command": "view"})).is_empty());
    assert_eq!(
        DescriptorSet::builtin()
            .resolve("text_editor", None)
            .map(|x| x.id.as_str()),
        Some(d.id.as_str())
    );

    // `in` (the form of the spec) and array walking with `*`.
    let custom: ToolDescriptor = serde_json::from_value(json!({
        "id": "t:multi",
        "match": {"names": ["multi"]},
        "kind": "tool",
        "args": {"mode": {"type": "string"}},
        "roles": [
            {"arg": "/edits/*/file_path", "role": "path_write", "when": {"arg": "/mode", "in": ["create", "str_replace", "insert"]}},
            {"arg": "/q", "role": "sql", "engine": "postgres"}
        ],
        "roles_confirmed": true
    }))
    .expect("descriptor");
    assert!(custom.validate().is_empty(), "{:?}", custom.validate());
    assert_eq!(custom.source, DescriptorSource::Operator);
    assert_eq!(custom.version, 1);
    let args = json!({"mode": "insert", "edits": [{"file_path": "/a"}, {"other": 1}, {"file_path": "/b"}], "q": "select 1"});
    let hits = custom.role_values(&args);
    let got: Vec<(&str, Option<&str>)> = hits
        .iter()
        .map(|h| (h.pointer.as_str(), h.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("/edits/0/file_path", Some("/a")),
            ("/edits/2/file_path", Some("/b")),
            ("/q", Some("select 1"))
        ]
    );
    assert_eq!(hits[2].engine, Some("postgres"));
    assert_eq!(
        custom
            .role_values(&json!({"mode": "view", "edits": [{"file_path": "/a"}]}))
            .len(),
        0
    );
    // A patch: the paths are inside the value.
    let patch = DescriptorSet::builtin()
        .resolve("apply_patch", None)
        .expect("built-in");
    let args = json!({"input": "*** Begin Patch"});
    let hits = patch.role_values(&args);
    assert!(hits.len() == 1 && hits[0].dynamic && hits[0].role == Role::PathWrite);
    // A role value that is an array or a number.
    let hit = RoleHit {
        role: Role::RemoteTarget,
        pointer: String::new(),
        value: RoleValue::Arg(&json!(["i-1", 22, null])),
        engine: None,
        dynamic: false,
    };
    assert_eq!(hit.strings(), vec!["i-1".to_string(), "22".to_string()]);
}

fn github_schema() -> Value {
    json!({
        "type": "object",
        "required": ["repo"],
        "properties": {
            "repo": {"type": "string"},
            "count": {"type": "integer"},
            "ratio": {"type": "number"},
            "draft": {"type": "boolean"},
            "labels": {"type": "array", "items": {"type": "string"}},
            "ids": {"type": "array", "items": {"type": "integer"}},
            "scores": {"type": "array", "items": {"type": "number"}},
            "objs": {"type": "array", "items": {"type": "object"}},
            "state": {"type": "string", "enum": ["open", "closed"]},
            "maybe": {"type": ["string", "null"]},
            "either": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
            "untyped": {},
            "opts": {"type": "object", "properties": {
                "a": {"type": "string"},
                "l2": {"type": "object", "properties": {
                    "l3": {"type": "object", "properties": {
                        "l4": {"type": "object", "properties": {"deep": {"type": "string"}}},
                        "ok": {"type": "integer"}
                    }}
                }}
            }},
            "path": {"type": "string"},
            "URL": {"type": "string"},
            "command": {"type": "string"},
            "query": {"type": "string"},
            "file": {"type": "integer"}
        }
    })
}

#[test]
fn json_schema_import_types() {
    let d = from_json_schema("GitHub", "create_issue", &github_schema());
    assert_eq!(d.id, "mcp:github/create_issue");
    assert_eq!(d.source, DescriptorSource::McpImport);
    assert_eq!(d.kind, DescriptorKind::Mcp);
    assert_eq!(
        d.matcher.mcp,
        Some(McpMatch {
            server: "github".to_string(),
            tool: "create_issue".to_string()
        })
    );
    let ty = |k: &str| d.args.get(k).map(|a| a.ty);
    assert_eq!(ty("repo"), Some(ArgType::String));
    assert_eq!(ty("count"), Some(ArgType::Long));
    assert_eq!(ty("ratio"), Some(ArgType::String), "Cedar has no float");
    assert_eq!(ty("draft"), Some(ArgType::Bool));
    assert_eq!(ty("labels"), Some(ArgType::SetString));
    assert_eq!(ty("ids"), Some(ArgType::SetLong));
    assert_eq!(ty("scores"), Some(ArgType::SetString));
    assert_eq!(ty("state"), Some(ArgType::String));
    assert_eq!(ty("maybe"), Some(ArgType::String));
    assert_eq!(ty("opts"), Some(ArgType::Record));
    // Not declared: arrays of objects, anyOf, untyped.
    for k in ["objs", "either", "untyped"] {
        assert_eq!(ty(k), None, "{k}");
    }
    assert!(d.args["repo"].required && !d.args["count"].required);
    assert_eq!(
        d.args["state"].enum_values,
        vec!["open".to_string(), "closed".to_string()]
    );
    // Records to depth 4; the level below is not declared.
    let l3 = &d.args["opts"].properties["l2"].properties["l3"];
    assert_eq!(l3.ty, ArgType::Record);
    assert!(l3.properties.contains_key("ok") && !l3.properties.contains_key("l4"));
    assert!(d.validate().is_empty(), "{:?}", d.validate());

    // A whole `tools/list` result, in both shapes.
    let list = json!({"tools": [
        {"name": "create_issue", "inputSchema": github_schema()},
        {"name": "ping"},
        {"description": "no name"},
        {"name": ""}
    ]});
    let all = import_mcp_tools("github", &list);
    assert_eq!(
        all.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        vec!["mcp:github/create_issue", "mcp:github/ping"]
    );
    assert!(all[1].args.is_empty() && all[1].roles.is_empty());
    assert_eq!(import_mcp_tools("github", &list["tools"]).len(), 2);
    assert!(import_mcp_tools("github", &json!("nope")).is_empty());
    assert!(validate_set(&all).is_empty());
}

#[test]
fn inferred_roles_unconfirmed() {
    let d = from_json_schema("github", "create_issue", &github_schema());
    assert!(!d.roles_confirmed);
    let mut suggested: Vec<(&str, Role)> =
        d.roles.iter().map(|r| (r.arg.as_str(), r.role)).collect();
    suggested.sort_by_key(|(a, _)| *a);
    // By property name, case-insensitively, for string properties only
    // (`file` is an integer here).
    assert_eq!(
        suggested,
        vec![
            ("/URL", Role::Url),
            ("/command", Role::ShellCommand),
            ("/path", Role::PathRead),
            ("/query", Role::Sql)
        ]
    );
    // Unconfirmed roles produce no facts; the argument types still apply.
    let args = json!({"path": "/etc/passwd", "command": "rm -rf /", "URL": "https://x"});
    assert!(d.role_values(&args).is_empty());
    assert!(!d.cedar_args().is_empty());
    // Once an operator confirms them, they do.
    let mut confirmed = d.clone();
    confirmed.roles_confirmed = true;
    assert_eq!(confirmed.role_values(&args).len(), 3);
    // A suggested shell command does not make the tool a shell.
    assert_eq!(d.kind, DescriptorKind::Mcp);
}

#[test]
fn limits_rejected() {
    let base = || ToolDescriptor::env_shell("run_cmd");
    assert!(base().validate().is_empty());
    let has = |d: &ToolDescriptor, pointer: &str| d.validate().iter().any(|e| e.pointer == pointer);

    let mut d = base();
    for i in 0..=MAX_ARGS {
        d.args.insert(format!("a{i}"), ArgSpec::of(ArgType::String));
    }
    assert!(has(&d, "/args"), "more than 64 arguments");

    let mut d = base();
    d.roles = (0..=MAX_ROLES)
        .map(|_| RoleSpec::on("/command", Role::PathRead))
        .collect();
    assert!(has(&d, "/roles"), "more than 32 roles");

    let mut d = base();
    let mut deep = ArgSpec::of(ArgType::Record);
    for _ in 0..MAX_ARG_DEPTH {
        let mut outer = ArgSpec::of(ArgType::Record);
        outer.properties.insert("x".to_string(), deep);
        deep = outer;
    }
    d.args.insert("deep".to_string(), deep);
    assert!(has(&d, "/args"), "records deeper than 4");

    // The reserved tool name, `~` servers, bad pointers, bad names.
    let mut d = base();
    d.matcher.names = vec!["mcp".to_string()];
    assert!(has(&d, "/match/names/0"));
    let mut d = base();
    d.matcher.names = vec!["has space".to_string()];
    assert!(has(&d, "/match/names/0"));
    let mut d = base();
    d.matcher = DescriptorMatch {
        names: Vec::new(),
        mcp: Some(McpMatch {
            server: "~github".to_string(),
            tool: "x".to_string(),
        }),
    };
    assert!(has(&d, "/match/mcp/server"));
    let mut d = base();
    d.matcher.mcp = Some(McpMatch {
        server: "github".to_string(),
        tool: "x".to_string(),
    });
    assert!(has(&d, "/match"), "names and mcp");
    let mut d = base();
    d.matcher.names.clear();
    assert!(has(&d, "/match"), "neither names nor mcp");
    let mut d = base();
    d.roles = vec![RoleSpec::on("command", Role::ShellCommand)];
    assert!(has(&d, "/roles/0/arg"), "not a pointer");
    d.roles = vec![RoleSpec::on("/a/*/b/*", Role::PathRead)];
    assert!(has(&d, "/roles/0/arg"), "two stars");
    let mut d = base();
    let mut sql = RoleSpec::on("/command", Role::Sql);
    sql.engine = Some("oracle".to_string());
    d.roles = vec![sql];
    assert!(has(&d, "/roles/0/engine"));
    let mut d = base();
    d.remote = Some(RemoteSpec {
        via: "telnet".to_string(),
        ..RemoteSpec::default()
    });
    assert!(has(&d, "/remote/via"));
    d.remote = Some(RemoteSpec {
        via: "ssm".to_string(),
        targets_arg: "/instance_ids".to_string(),
        user_arg: "/user".to_string(),
        document: "AWS-RunShellScript".to_string(),
    });
    assert!(d.validate().is_empty(), "{:?}", d.validate());
    d.kind = DescriptorKind::Tool;
    assert!(has(&d, "/remote"), "remote is for shell descriptors");

    // Set limits: count, bytes, two descriptors for one tool.
    let many: Vec<ToolDescriptor> = (0..=MAX_DESCRIPTORS)
        .map(|i| ToolDescriptor::env_shell(&format!("t{i}")))
        .collect();
    assert!(validate_set(&many)
        .iter()
        .any(|e| e.message.contains("512")));
    let mut big = base();
    big.id = "x".repeat(200);
    for i in 0..60 {
        let mut a = ArgSpec::of(ArgType::String);
        a.enum_values = vec!["v".repeat(120); 40];
        big.args.insert(format!("a{i}"), a);
    }
    assert!(big.validate().is_empty());
    let mut bigs = Vec::new();
    for i in 0..2 {
        let mut b = big.clone();
        b.matcher.names = vec![format!("big{i}")];
        bigs.push(b);
    }
    assert!(validate_set(&bigs)
        .iter()
        .any(|e| e.message.contains("larger")));
    let dup = vec![base(), base()];
    assert!(validate_set(&dup)
        .iter()
        .any(|e| e.pointer == "/1/match/names"));
}

#[test]
fn resolution_order_and_overrides() {
    let operator: ToolDescriptor = serde_json::from_value(json!({
        "id": "op:run_cmd",
        "source": "operator",
        "match": {"names": ["run_cmd"]},
        "kind": "shell",
        "args": {"script": {"type": "string"}},
        "roles": [{"arg": "/script", "role": "shell_command"}],
        "roles_confirmed": true
    }))
    .expect("descriptor");
    let mcp: ToolDescriptor = serde_json::from_value(json!({
        "id": "op:ssm_run",
        "match": {"mcp": {"server": "Ops", "tool": "ssm_run"}},
        "kind": "shell",
        "roles": [{"arg": "/command", "role": "shell_command"}],
        "roles_confirmed": true,
        "remote": {"via": "ssm", "targets_arg": "/instance_ids", "document": "AWS-RunShellScript"}
    }))
    .expect("descriptor");
    let read_override: ToolDescriptor = serde_json::from_value(json!({
        "id": "op:Read",
        "match": {"names": ["Read"]},
        "kind": "tool"
    }))
    .expect("descriptor");
    let extra = vec![operator, mcp, read_override];
    assert!(
        validate_set(&extra).is_empty(),
        "{:?}",
        validate_set(&extra)
    );
    let set = DescriptorSet::with_overrides(&extra);

    // A bundle descriptor makes a custom tool a shell (no env var).
    assert!(set.is_shell("run_cmd"));
    assert!(!DescriptorSet::builtin().is_shell("run_cmd"));
    // It wins over a built-in for the same name; the other names of that
    // built-in keep it.
    assert_eq!(
        set.resolve("Read", None).map(|d| d.id.as_str()),
        Some("op:Read")
    );
    assert_eq!(
        set.resolve("LS", None).map(|d| d.id.as_str()),
        Some("builtin:claude-code/Read")
    );
    // An MCP match on the RESOLVED server wins over a name match, and an
    // unregistered server never gets it.
    let registered = McpIdentity::registered("ops", "ssm_run");
    let unregistered = McpIdentity::unregistered("ops", "ssm_run");
    assert_eq!(
        set.resolve("mcp__ops__ssm_run", Some(&registered))
            .map(|d| d.id.as_str()),
        Some("op:ssm_run")
    );
    assert_eq!(
        set.resolve("Read", Some(&registered))
            .map(|d| d.id.as_str()),
        Some("op:ssm_run")
    );
    assert!(set
        .resolve("mcp__ops__ssm_run", Some(&unregistered))
        .is_none());
    assert!(set.resolve("mcp__ops__ssm_run", None).is_none());
    assert_eq!(
        set.resolve("mcp__ops__ssm_run", Some(&registered))
            .and_then(|d| d.remote.as_ref())
            .map(|r| r.via.as_str()),
        Some("ssm")
    );
    assert_eq!(set.len(), DescriptorSet::builtin().len() + 3);

    // The deprecated env list: only names without a descriptor get one.
    let env = vec![
        "legacy_sh".to_string(),
        "Read".to_string(),
        "bash".to_string(),
        String::new(),
    ];
    let set = DescriptorSet::with_overrides_and_env(&extra, &env);
    let d = set.resolve("legacy_sh", None).expect("synthetic");
    assert_eq!(
        (d.source, d.kind),
        (DescriptorSource::Env, DescriptorKind::Shell)
    );
    assert_eq!(d.id, "env:legacy_sh");
    assert!(!set.is_shell("Read"), "a real descriptor is not replaced");
    assert_eq!(
        set.resolve("bash", None).map(|d| d.source),
        Some(DescriptorSource::Builtin)
    );
    assert!(
        DescriptorSet::empty().is_empty() && DescriptorSet::empty().resolve("bash", None).is_none()
    );
}
