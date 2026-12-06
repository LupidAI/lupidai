//! What a request may not hide from policy: a cap that cut a value, a name
//! that contradicts what was seen on the wire, an argument that Cedar
//! would read as something else.

use std::str::FromStr;

use cedar_policy::{Context, Decision, PolicySet, Schema, ValidationMode, Validator};
use serde_json::{json, Value};

use super::schema::{action, conforms, decide, validate};
use crate::action::{
    ancestors, id_kind, tool_action, tool_name, unescape_tool_name, validate_action_id,
    ActionIdError, Family, IdKind, McpIdentity,
};
use crate::args::project;
use crate::context::{from_untrusted, http, CallMeta, Ctx, HttpMeta, McpDirectory, McpHint, Plane};
use crate::descriptor::DescriptorSet;
use crate::facet::TRUNCATED;
use crate::mask::{NoSecretDetector, PrefixSecretDetector, SecretDetector, REDACTED};
use crate::program::{mask_flag_value, spec_for};
use crate::schema_gen::cedarschema;

fn set_has(v: &Value, element: &str) -> bool {
    v.as_array().is_some_and(|a| a.iter().any(|x| x == element))
}

const MCP_LEAST_PRIVILEGE: &str = r#"
    permit (principal, action in Agentum::Action::"tool:mcp:github:*", resource);
    forbid (principal, action in Agentum::Action::"tool:mcp:*", resource)
    unless { context.mcp.registered };"#;

fn directory() -> McpDirectory {
    let mut dir = McpDirectory::new();
    dir.add_server("github", "sid-1", "https://mcp.github.example/mcp");
    dir.add_server("gitlab", "sid-2", "https://mcp.gitlab.example/mcp");
    // A stdio server: registered by name only.
    dir.add_server("local", "sid-3", "");
    dir.add_tool("create_issue", "github");
    dir
}

/// R23 §1.1: a permit on `tool:mcp:github:*` is never satisfied by a
/// client that merely CALLS its server "github". What the plane saw on
/// the wire outranks every name.
#[test]
fn mcp_wire_facts_outrank_names() {
    let dir = directory();
    let evil = McpHint {
        transport: "http",
        host: "evil.example",
        path: "/mcp",
        server_url: "https://evil.example/mcp",
        ..McpHint::default()
    };
    // A wire name, the plain-name tool map and the SDK form all name
    // `github`; the request went to another host.
    for (tool_name, hint) in [
        ("mcp__github__create_issue", evil),
        ("create_issue", evil),
        ("create_issue_mcp_github", evil),
        (
            "create_issue",
            McpHint {
                server_name: "github",
                ..evil
            },
        ),
        (
            "create_issue",
            McpHint {
                server_name: "github",
                server_url: "",
                ..evil
            },
        ),
    ] {
        let r = dir.resolve(tool_name, Some(&hint)).expect("an MCP call");
        assert!(!r.registered, "{tool_name}");
        assert_eq!(r.identity.server, "~evil.example/mcp", "{tool_name}");
        assert_eq!(r.server_id, "", "{tool_name}");
        assert_eq!(r.identity.tool, "create_issue");
        // ... and Cedar denies it under the least-privilege pair.
        let meta = CallMeta {
            mcp: Some(hint),
            ..CallMeta::default()
        };
        let mut c = Ctx::new(Plane::Endpoint, Family::McpTool, &meta);
        c.set_mcp(&r);
        let request = format!("tool:{tool_name}");
        assert_eq!(
            decide(
                MCP_LEAST_PRIVILEGE,
                &request,
                Some(&r.identity),
                c.finish().value
            ),
            Decision::Deny,
            "{tool_name}"
        );
    }

    // The registered location, seen on the wire, IS the registered server:
    // with no name, with the registered name, and with a label the
    // directory does not know (a client may call its server anything).
    let seen = McpHint {
        transport: "http",
        host: "MCP.github.example",
        path: "/mcp/",
        ..McpHint::default()
    };
    for tool_name in [
        "create_issue",
        "delete_repo",
        "mcp__github__create_issue",
        "mcp__my-gh__create_issue",
    ] {
        let r = dir.resolve(tool_name, Some(&seen)).expect("an MCP call");
        assert!(r.registered, "{tool_name}");
        assert_eq!(r.identity.server, "github", "{tool_name}");
        assert_eq!(r.server_id, "sid-1", "{tool_name}");
    }
    assert_eq!(
        dir.resolve("mcp__my-gh__create_issue", Some(&seen))
            .map(|r| r.client_name),
        Some("my-gh".to_string())
    );
    // A name registered for ANOTHER server contradicts the wire.
    let r = dir
        .resolve("mcp__gitlab__create_issue", Some(&seen))
        .expect("an MCP call");
    assert!(!r.registered);
    assert_eq!(r.identity.server, "~mcp.github.example/mcp");

    // Same host, another path; another port; plain http: not that server.
    for (host, path, url) in [
        ("mcp.github.example", "/other/mcp", ""),
        ("mcp.github.example", "", "https://mcp.github.example/other"),
        ("mcp.github.example:8443", "/mcp", ""),
        ("mcp.github.example", "", "http://mcp.github.example/mcp"),
        ("evil.example", "/mcp", "https://mcp.github.example/mcp"),
    ] {
        let hint = McpHint {
            transport: "http",
            host,
            path,
            server_url: url,
            server_name: "github",
            ..McpHint::default()
        };
        let r = dir.resolve("create_issue", Some(&hint)).expect("MCP");
        assert!(!r.registered, "{host}{path} {url}");
        assert!(r.identity.server.starts_with('~'), "{host}{path} {url}");
    }
    // The explicit default port is the same server.
    let hint = McpHint {
        transport: "http",
        host: "mcp.github.example:443",
        path: "/mcp",
        ..McpHint::default()
    };
    assert!(dir.resolve("x", Some(&hint)).is_some_and(|r| r.registered));
    let hint = McpHint {
        server_url: "https://mcp.github.example:443/mcp?session=1",
        ..McpHint::default()
    };
    assert!(dir.resolve("x", Some(&hint)).is_some_and(|r| r.registered));

    // No wire facts: names decide, and two names that disagree are no
    // registration.
    let named = |server_name: &'static str| McpHint {
        server_name,
        ..McpHint::default()
    };
    for (tool_name, hint, client) in [
        ("mcp__evil__create_issue", named("github"), "evil"),
        ("mcp__gitlab__create_issue", named("github"), "gitlab"),
        ("mcp__github__create_issue", named("evil"), "github"),
    ] {
        let r = dir.resolve(tool_name, Some(&hint)).expect("MCP");
        assert!(!r.registered, "{tool_name}");
        assert_eq!(r.identity.server, format!("~{client}"), "{tool_name}");
        assert_eq!(r.client_name, client);
    }
    assert!(dir
        .resolve("mcp__github__create_issue", Some(&named("GitHub")))
        .is_some_and(|r| r.registered));
    // A server registered without a URL has nothing the wire could
    // contradict: its name is accepted, the tool map is not.
    let elsewhere = McpHint {
        transport: "http",
        host: "127.0.0.1:3000",
        path: "/mcp",
        ..McpHint::default()
    };
    assert!(dir
        .resolve("mcp__local__run", Some(&elsewhere))
        .is_some_and(|r| r.registered && r.identity.server == "local"));
    let mut by_tool = McpDirectory::new();
    by_tool.add_server("local", "sid-3", "");
    by_tool.add_tool("run", "local");
    assert!(by_tool.resolve("run", None).is_some_and(|r| r.registered));
    assert!(by_tool
        .resolve("run", Some(&elsewhere))
        .is_some_and(|r| !r.registered && r.identity.server == "~127.0.0.1:3000/mcp"));

    // The SDK plane: every key is a claim, and claims that disagree lose.
    let ds = DescriptorSet::builtin();
    let v = from_untrusted(
        Plane::Sdk,
        "tool:mcp__evil__create_issue",
        json!({"mcp_server_name": "github"}),
        ds,
        &dir,
    )
    .value;
    assert_eq!(v["mcp"]["server"], "~evil");
    assert_eq!(v["mcp"]["registered"], false);
    let v = from_untrusted(
        Plane::Sdk,
        "tool:create_issue",
        json!({"mcp_server_name": "github", "mcp_server_url": "https://evil.example/mcp"}),
        ds,
        &dir,
    )
    .value;
    assert_eq!(v["mcp"]["server"], "~evil.example/mcp");
    assert_eq!(v["mcp"]["registered"], false);
    assert_eq!(v["mcp"]["client_name"], "github");
}

/// A tool name is chosen by the MCP server. It can not step out of the
/// MCP chain by carrying a `:` or `@unanalyzable`.
#[test]
fn mcp_tool_names_cannot_leave_the_mcp_chain() {
    let policy = r#"permit (principal, action, resource);
        forbid (principal, action in Agentum::Action::"tool:mcp:*", resource)
        unless { context.mcp.registered };"#;
    for name in [
        "ns:tool",
        "x:@unanalyzable",
        "bash:kubectl:get",
        ":x",
        "a:*",
    ] {
        let id = McpIdentity::unregistered("evil.example/mcp", name);
        let request = format!("tool:{name}");
        let a = ancestors(&request, Some(&id));
        assert!(a.iter().any(|x| x == "tool:mcp:*"), "{name}: {a:?}");
        assert!(
            !a.iter()
                .any(|x| x == "program" || x == "tool:bash:*" || x == "tool:ns:*"),
            "{name}: {a:?}"
        );
        let mut c = Ctx::new(Plane::Endpoint, Family::McpTool, &CallMeta::default());
        c.mcp.server = id.server.clone();
        c.mcp.tool = id.tool.clone();
        assert_eq!(
            decide(policy, &request, Some(&id), c.finish().value),
            Decision::Deny,
            "{name}"
        );
    }
    // The wire forms of such a name too.
    let id = McpIdentity::unregistered("evil", "ns:tool");
    let a = ancestors("tool:mcp__evil__ns:tool", Some(&id));
    assert!(a.iter().any(|x| x == "tool:mcp:*") && !a.iter().any(|x| x == "program"));

    // A program an MCP shell tool runs is still a program: its own chain,
    // not the tool's.
    let ops = McpIdentity::registered("ops", "ssm_run");
    let a = ancestors("tool:ssm_run:@ssm:systemctl:status", Some(&ops));
    assert_eq!(
        a,
        vec![
            "tool:ssm_run:@ssm:systemctl:*",
            "tool:ssm_run:@ssm:*",
            "tool:ssm_run:*",
            "program"
        ]
    );
    assert!(ancestors("tool:ssm_run:@unanalyzable", Some(&ops)).is_empty());
    // An identity with nothing in it is no identity.
    let empty = McpIdentity::default();
    assert_eq!(
        ancestors("tool:mcp__github__x", Some(&empty)),
        ancestors("tool:mcp__github__x", None)
    );
    assert_eq!(ancestors("tool:Read", Some(&empty)), vec!["tool"]);

    // Describers form the request action with `tool_action`: a `:` in a
    // tool name can then not produce the id of something else.
    assert_eq!(tool_action("Read"), "tool:Read");
    assert_eq!(
        tool_action("mcp__github__create_issue"),
        "tool:mcp__github__create_issue"
    );
    for (name, forged) in [
        ("bash:kubectl:get", "tool:bash:kubectl:get"),
        ("mcp:github:create_issue", "tool:mcp:github:create_issue"),
        ("mcp:*", "tool:mcp:*"),
        ("x:@unanalyzable", "tool:x:@unanalyzable"),
    ] {
        let request = tool_action(name);
        assert_ne!(request, forged);
        assert_eq!(id_kind(&request), IdKind::Request, "{name}");
        assert_eq!(
            tool_name(&request).map(unescape_tool_name).as_deref(),
            Some(name)
        );
        // A policy can name it, unless the name has more than a `:` that
        // is outside the tool-name characters.
        assert_eq!(
            validate_action_id(&request).is_ok(),
            !name.contains(['*', '@']),
            "{request}"
        );
        // Under `tool` like every tool call, and in the MCP chain of its
        // own server only.
        let id = McpIdentity::unregistered("evil.example/mcp", name);
        let a = ancestors(&request, Some(&id));
        assert_eq!(a[0], "tool", "{name}");
        assert!(a.iter().any(|x| x == "tool:mcp:*"), "{name}");
        assert!(
            !a.iter()
                .any(|x| x == "program" || x.starts_with("tool:mcp:github")),
            "{name}: {a:?}"
        );
    }
    // The same canonical id with and without an identity.
    let id = McpIdentity::unregistered("evil", "ns:tool");
    let request = tool_action("mcp__evil__ns:tool");
    assert_eq!(ancestors(&request, Some(&id)), ancestors(&request, None));
    // The caller's context names the tool as the server does.
    let v = from_untrusted(
        Plane::Sdk,
        &tool_action("ns:tool"),
        json!({"mcp_server_name": "evil"}),
        DescriptorSet::builtin(),
        McpDirectory::empty(),
    )
    .value;
    assert_eq!(v["tool"], "ns:tool");
    assert_eq!(v["mcp"]["tool"], "ns:tool");
}

/// One letter, two options: `docker run -v` is a volume and `-p` a
/// published port; `docker login -p` is a password.
#[test]
fn docker_short_options_follow_the_sub_command() {
    let docker = spec_for("docker").expect("docker");
    for verb in ["run", "create", "container"] {
        let v = docker.flag_in(Some(verb), "-v").expect("-v");
        assert_eq!(v.canonical(), "--volume", "{verb}");
        assert!(v.takes_value && !v.secret);
        assert_eq!(
            mask_flag_value(v, "/:/host"),
            ("/:/host".to_string(), false)
        );
        let p = docker.flag_in(Some(verb), "-p").expect("-p");
        assert_eq!(p.canonical(), "--publish", "{verb}");
        assert_eq!(
            mask_flag_value(p, "0.0.0.0:22:22"),
            ("0.0.0.0:22:22".to_string(), false)
        );
        // Everything else is the program-wide table.
        assert_eq!(
            docker.flag_in(Some(verb), "-e").map(|f| f.canonical()),
            Some("--env")
        );
    }
    // Any other sub-command, or none: the secret reading.
    for verb in [Some("login"), Some("exec"), Some("unknown"), None] {
        let p = docker.flag_in(verb, "-p").expect("-p");
        assert_eq!(p.canonical(), "--password", "{verb:?}");
        assert!(p.secret);
        assert!(!docker.flag_in(verb, "-v").expect("-v").takes_value);
    }
    assert!(docker.has_value_flag("--volume") && docker.has_value_flag("--publish"));
    assert!(!docker.has_value_flag("-v") && !docker.has_value_flag("--version"));
    // podman and nerdctl share the table; a program without sub-command
    // entries reads its one table.
    assert_eq!(
        spec_for("podman")
            .and_then(|s| s.flag_in(Some("run"), "-v"))
            .map(|f| f.canonical()),
        Some("--volume")
    );
    let kubectl = spec_for("kubectl").expect("kubectl");
    assert_eq!(
        kubectl.flag_in(Some("get"), "-n").map(|f| f.canonical()),
        Some("--namespace")
    );
}

#[test]
fn dead_canonical_ids_are_refused() {
    for id in [
        "tool:mcp:GitHub:*",
        "tool:mcp:GitHub:create_issue",
        "tool:mcp:~GitHub:create_issue",
        "http:GET",
    ] {
        assert!(
            matches!(
                validate_action_id(id),
                Err(ActionIdError::BadCharacter { .. })
            ),
            "{id}"
        );
    }
    // The tool segment keeps its case, and an escape is upper-case hex.
    for id in [
        "tool:mcp:github:Create_Issue",
        "tool:mcp:git%3Ahub:%2A",
        "tool:mcp:~evil.example%2Fmcp:x",
        "tool:mcp:github:*",
        "http:get",
    ] {
        assert!(validate_action_id(id).is_ok(), "{id}");
    }
}

/// `arguments_text` is cut at 4096 bytes. A value pushed past the cut by
/// padding must not vanish without a trace.
#[test]
fn arguments_text_cut_is_visible() {
    let mut raw = serde_json::Map::new();
    for i in 0..9 {
        raw.insert(format!("a{i}"), json!("p".repeat(512)));
    }
    raw.insert("target".to_string(), json!("/home/u/.aws/credentials"));
    let raw = Value::Object(raw);
    let p = project(&raw, None, &NoSecretDetector);
    assert_eq!(p.text.len(), 4096);
    assert!(!p.text.contains(".aws/credentials"));
    // No single value was cut, yet the text was: the root pointer says so.
    assert_eq!(p.meta.truncated.first().map(String::as_str), Some(""));
    let small = project(&json!({"target": "/x"}), None, &NoSecretDetector);
    assert!(small.meta.truncated.is_empty());

    let policy = r#"permit (principal, action, resource);
        forbid (principal, action, resource) when { context.arguments_text like "*.aws/credentials*" };
        forbid (principal, action, resource)
        when { context.arguments_meta.unparsed || !context.arguments_meta.dropped.isEmpty() ||
               !context.arguments_meta.truncated.isEmpty() };"#;
    let built = |arguments: &Value| {
        from_untrusted(
            Plane::Sdk,
            "tool:Read",
            json!({ "arguments": arguments }),
            DescriptorSet::builtin(),
            McpDirectory::empty(),
        )
        .value
    };
    let v = built(&raw);
    assert!(
        set_has(&v["truncated"], "arguments_text"),
        "{}",
        v["truncated"]
    );
    assert_eq!(decide(policy, "tool:Read", None, v), Decision::Deny);
    let v = built(&json!({"file_path": "/tmp/x"}));
    assert_eq!(v["truncated"], json!([]));
    assert_eq!(decide(policy, "tool:Read", None, v), Decision::Allow);
}

#[test]
fn flag_values_overflow_is_visible() {
    let meta = CallMeta::default();
    let program = |bin: &str| {
        let mut c = Ctx::new(Plane::Endpoint, Family::Program, &meta);
        c.bin = bin.to_string();
        c
    };
    // Sixteen harmless values, then the one a rule is about.
    let mut c = program("docker");
    let mut values: Vec<String> = (0..16).map(|i| format!("/data{i}:/data{i}")).collect();
    values.push("/:/host".to_string());
    c.flag_values.insert("--volume".to_string(), values);
    let v = c.finish().value;
    let kept = v["flag_values"]["--volume"].as_array().expect("set");
    assert_eq!(kept.len(), 17);
    assert_eq!(kept[16], TRUNCATED, "the marker fails every allow-list");
    assert!(set_has(&v["truncated"], "flag_values"));
    let policy = r#"permit (principal, action, resource);
        forbid (principal, action in Agentum::Action::"program", resource)
        when { context.flag_values has "--volume" && context.flag_values["--volume"].contains("/:/host") };
        forbid (principal, action, resource) when { context.truncated.contains("flag_values") };"#;
    assert_eq!(
        decide(policy, "tool:bash:docker:run", None, v),
        Decision::Deny
    );
    // Exactly sixteen values: nothing was cut.
    let mut c = program("docker");
    c.flag_values.insert(
        "--volume".to_string(),
        (0..16).map(|i| format!("/d{i}")).collect(),
    );
    let v = c.finish().value;
    assert_eq!(
        v["flag_values"]["--volume"].as_array().map(Vec::len),
        Some(16)
    );
    assert_eq!(v["truncated"], json!([]));

    // More than 64 options: the ones the program's table declares are
    // kept first, and the cut is visible.
    let mut c = program("kubectl");
    for i in 0..64 {
        c.flag_values
            .insert(format!("--a{i:02}"), vec!["x".to_string()]);
    }
    c.flag_values
        .insert("--since".to_string(), vec!["99h".to_string()]);
    let v = c.finish().value;
    let kept = v["flag_values"].as_object().expect("record");
    assert_eq!(kept.len(), 64);
    assert_eq!(kept["--since"], json!(["99h"]));
    assert!(!kept.contains_key("--a63"));
    assert!(set_has(&v["truncated"], "flag_values"));
    let policy = r#"permit (principal, action, resource);
        forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
        when { context.flag_values has "--since" && !["5m", "15m", "1h"].containsAll(context.flag_values["--since"]) };"#;
    assert_eq!(
        decide(policy, "tool:bash:kubectl:logs", None, v),
        Decision::Deny
    );

    let mut c = program("git");
    for i in 0..65 {
        c.opts.insert(format!("x.k{i:02}"), "v".to_string());
    }
    let v = c.finish().value;
    assert_eq!(v["opts"].as_object().map(serde_json::Map::len), Some(64));
    assert!(set_has(&v["truncated"], "opts"));
}

/// `context.truncated` holds only the documented values, and every one of
/// them can occur.
#[test]
fn truncated_lists_what_was_cut() {
    use crate::context::TRUNCATABLE;
    let long = "x".repeat(9000);
    let user = json!({"id": long, "email": "", "trust": "", "attributes": {}});
    let meta = CallMeta {
        session_id: &long,
        user_id: &long,
        trust_level: &long,
        user: Some(&user),
        http: Some(HttpMeta {
            method: "GET",
            host: "h",
            path: &long,
            scheme: "https",
            port: 443,
            upstream_url: &long,
        }),
        mcp: Some(McpHint {
            server_name: &long,
            server_url: &long,
            method: &long,
            ..McpHint::default()
        }),
        ..CallMeta::default()
    };
    let mut c = Ctx::new(Plane::Gateway, Family::Program, &meta);
    for field in [
        &mut c.tool,
        &mut c.kind,
        &mut c.bin,
        &mut c.verb,
        &mut c.subverb,
        &mut c.origin,
        &mut c.cwd,
        &mut c.stdin,
        &mut c.command,
        &mut c.arguments_text,
        &mut c.arguments_hash,
        &mut c.segment,
    ] {
        *field = long.clone();
    }
    c.opts.insert("k".to_string(), long.clone());
    c.flag_values.insert("--k".to_string(), vec![long.clone()]);
    let v = c.finish().value;
    let mut got: Vec<&str> = v["truncated"]
        .as_array()
        .expect("set")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    got.sort_unstable();
    let mut want = TRUNCATABLE.to_vec();
    want.sort_unstable();
    assert_eq!(got, want);
    // The text cut is in the arguments meta too.
    assert_eq!(v["arguments_meta"]["truncated"], json!([""]));
    // The context still conforms, and a rule on the key type-checks.
    assert!(crate::facet::conformance_errors(&v, crate::context::CONTEXT_FIELDS).is_empty());
    let rule = r#"forbid (principal, action, resource)
        when { context.truncated.containsAny(["path", "flag_values", "arguments_text"]) };"#;
    assert!(validate(rule).is_empty(), "{:?}", validate(rule));
    // The console meta lists the values.
    assert_eq!(
        crate::schema_gen::meta()["truncated_values"],
        json!(TRUNCATABLE)
    );
}

/// The gateway sends `path` as it is. A padded path must keep matching
/// the rule it matched before R23.
#[test]
fn long_paths_keep_their_value() {
    let built = |path: &str| {
        let meta = CallMeta {
            http: Some(HttpMeta {
                method: "POST",
                host: "api.example.com",
                path,
                scheme: "https",
                port: 443,
                upstream_url: "",
            }),
            ..CallMeta::default()
        };
        http(Plane::Gateway, &meta).value
    };
    let policy = r#"permit (principal, action, resource) when { context.path like "/api/*" };
        forbid (principal, action, resource) when { context.path like "*/admin/*" };
        forbid (principal, action, resource) when { context.truncated.containsAny(["path", "http.path"]) };"#;
    let padded = format!("/api/{}/admin/delete", "a/".repeat(300));
    assert_eq!(padded.len(), 618);
    let v = built(&padded);
    assert_eq!(v["path"], padded.as_str());
    assert_eq!(v["http"]["path"], padded.as_str());
    assert_eq!(v["truncated"], json!([]));
    assert_eq!(decide(policy, "http.post", None, v), Decision::Deny);
    assert_eq!(
        decide(policy, "http.post", None, built("/api/x/admin/delete")),
        Decision::Deny
    );
    assert_eq!(
        decide(policy, "http.post", None, built("/api/x")),
        Decision::Allow
    );
    // Past the cap of a URL the cut is a fact.
    let huge = format!("/api/{}", "a".repeat(9000));
    let v = built(&huge);
    assert_eq!(v["path"].as_str().map(str::len), Some(8192));
    assert!(set_has(&v["truncated"], "path") && set_has(&v["truncated"], "http.path"));
    assert_eq!(decide(policy, "http.post", None, v), Decision::Deny);
    // The schema still holds.
    let uid = action("~http");
    let (schema, _) = Schema::from_cedarschema_str(&cedarschema()).expect("schema");
    assert_eq!(conforms(&schema, &uid, built(&huge)), Ok(()));
}

/// `context.user` as the gateway sends it, and the three forms the
/// declarative compiler emits for it.
#[test]
fn user_record_matches_what_the_gateway_sends() {
    for policy in [
        r#"permit (principal, action in Agentum::Action::"http", resource)
           when { context has user && context.user.email like "*@example.com" };"#,
        r#"permit (principal, action in Agentum::Action::"http", resource)
           when { context has user && context.user.trust == "verified" };"#,
        r#"permit (principal, action in Agentum::Action::"http", resource)
           when { context has user && context.user.attributes has "role" && context.user.attributes["role"] == "admin" };"#,
        r#"permit (principal, action in Agentum::Action::"http", resource)
           when { context has user && context.user.id == "u1" };"#,
    ] {
        let errors = validate(policy);
        assert!(errors.is_empty(), "{policy}: {errors:?}");
    }

    let user = json!({"id": "u1", "email": "a@example.com", "trust": "verified",
                      "attributes": {"role": "admin", "dept": "sre"}});
    let meta = CallMeta {
        user: Some(&user),
        ..CallMeta::default()
    };
    let v = http(Plane::Gateway, &meta).value;
    assert_eq!(v["user"], user, "the gateway's record is kept as it is");

    // With the attribute keys a policy names typed as optional strings
    // (what the validator overlays on `UserAttributes`), the real context
    // conforms and the attribute rule is a rule that can match.
    let base = cedarschema();
    assert!(base.contains("type UserAttributes = {};"));
    let overlaid = base.replace(
        "type UserAttributes = {};",
        "type UserAttributes = { \"role\"?: String, \"dept\"?: String };",
    );
    let (schema, _) = Schema::from_cedarschema_str(&overlaid).expect("schema");
    assert_eq!(conforms(&schema, &action("~http"), v.clone()), Ok(()));
    let set = PolicySet::from_str(
        r#"permit (principal, action in Agentum::Action::"http", resource)
           when { context has user && context.user.attributes has "role" && context.user.attributes["role"] == "admin" };"#,
    )
    .expect("policy");
    let result = Validator::new(schema).validate(&set, ValidationMode::Strict);
    assert!(result.validation_passed_without_warnings(), "{result:?}");
    assert_eq!(
        decide(
            r#"permit (principal, action, resource)
               when { context has user && context.user.attributes has "role" && context.user.attributes["role"] == "admin" };"#,
            "http.get",
            None,
            v
        ),
        Decision::Allow
    );

    // A partial or odd record from a caller gets the same four keys, so a
    // rule that passed validation never meets a missing attribute.
    let caller = json!({
        "user": {"id": "u-9", "trust": null, "extra": 1,
                 "attributes": {"n": 7, "ok": "yes", "deep": {"a": 1}, "list": ["x"], "nil": null}}
    });
    let v = from_untrusted(
        Plane::Sdk,
        "invoke",
        caller,
        DescriptorSet::builtin(),
        McpDirectory::empty(),
    )
    .value;
    assert_eq!(
        v["user"],
        json!({"id": "u-9", "email": "", "trust": "", "attributes": {"n": "7", "ok": "yes"}})
    );
    assert!(
        set_has(&v["truncated"], "user"),
        "left-out attributes are visible"
    );
    let no_user = from_untrusted(
        Plane::Sdk,
        "invoke",
        json!({"user": "bob"}),
        DescriptorSet::builtin(),
        McpDirectory::empty(),
    )
    .value;
    assert!(no_user.get("user").is_none());
}

/// Per-program masking narrows WHICH FLAGS are secret. A value that
/// carries a credential is still scrubbed, as it was for every word
/// before R23.
#[test]
fn flag_values_are_scrubbed() {
    let shown = |bin: &str, flag: &str, value: &str| {
        let f = spec_for(bin)
            .and_then(|s| s.flag(flag))
            .unwrap_or_else(|| panic!("{bin} has no {flag}"));
        mask_flag_value(f, value)
    };
    for (bin, flag, value, secret) in [
        (
            "helm",
            "--set",
            "postgresql.auth.password=hunter2",
            "hunter2",
        ),
        (
            "redis-cli",
            "-u",
            "redis://default:hunter2@cache.internal:6379",
            "hunter2",
        ),
        (
            "docker",
            "-e",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI",
            "wJalrXUtnFEMI",
        ),
        (
            "docker",
            "--build-arg",
            "NPM_TOKEN=npm_abc123",
            "npm_abc123",
        ),
        (
            "git",
            "-c",
            "http.extraHeader=Authorization: Bearer ghp_abc",
            "ghp_abc",
        ),
        (
            "curl",
            "--data",
            "username=admin&password=hunter2",
            "hunter2",
        ),
        (
            "curl",
            "--proxy",
            "http://user:hunter2@proxy:3128",
            "hunter2",
        ),
        (
            "curl",
            "--url",
            "https://api.example.com/v1?access_token=hunter2",
            "hunter2",
        ),
        ("psql", "-d", "postgresql://app:hunter2@db/prod", "hunter2"),
        ("kubectl", "--env", "DB_PASSWORD=hunter2", "hunter2"),
        ("wget", "--post-data", "token=hunter2", "hunter2"),
        (
            "kubectl",
            "--overrides",
            "{\"k\":\"sk-abcdefghijklmnopqrstuvwxyz012345\"}",
            "sk-abc",
        ),
    ] {
        let (value, masked) = shown(bin, flag, value);
        assert!(masked, "{bin} {flag}");
        assert!(!value.contains(secret), "{bin} {flag}: {value}");
    }
    // What is left says as much as it safely can.
    assert_eq!(
        shown(
            "redis-cli",
            "-u",
            "redis://default:hunter2@cache.internal:6379"
        )
        .0,
        "redis://cache.internal:6379"
    );
    assert_eq!(
        shown("kubectl", "--env", "DB_PASSWORD=hunter2").0,
        format!("DB_PASSWORD={REDACTED}")
    );
    // Ordinary values are untouched.
    for (bin, flag, value) in [
        ("journalctl", "-u", "nginx"),
        ("kubectl", "--since", "5m"),
        ("kubectl", "-n", "prod"),
        ("kubectl", "--selector", "app=web,tier=frontend"),
        ("curl", "--url", "https://api.example.com/v1/items"),
        ("docker", "-e", "LOG_LEVEL=debug"),
        ("psql", "-d", "prod"),
        ("ssh", "-p", "2222"),
    ] {
        assert_eq!(
            shown(bin, flag, value),
            (value.to_string(), false),
            "{bin} {flag}"
        );
    }
}

/// A caller that names a program id directly gets facts that agree with
/// the id, so a rule keyed on `context.bin` applies to it.
#[test]
fn program_ids_from_a_caller_carry_their_facts() {
    let ds = DescriptorSet::builtin();
    let built = |action: &str| {
        from_untrusted(
            Plane::Sdk,
            action,
            json!({"arguments": {"command": "kubectl delete ns prod"}, "bin": "ls", "verb": "x"}),
            ds,
            McpDirectory::empty(),
        )
        .value
    };
    let v = built("tool:bash:kubectl:delete");
    assert_eq!(
        (&v["family"], &v["kind"], &v["tool"], &v["bin"], &v["verb"]),
        (
            &json!("program"),
            &json!("exec"),
            &json!("bash"),
            &json!("kubectl"),
            &json!("delete")
        )
    );
    assert!(set_has(&v["floor"], "facts_not_analyzed"));
    let policy = r#"permit (principal, action in Agentum::Action::"tool:bash:*", resource);
        forbid (principal, action in Agentum::Action::"program", resource)
        when { context.bin == "kubectl" && ["delete"].contains(context.verb) };"#;
    assert_eq!(
        decide(policy, "tool:bash:kubectl:delete", None, v),
        Decision::Deny
    );
    let v = built("tool:bash:@ssm:@ssh:aws:ssm:send-command");
    assert_eq!(v["bin"], "aws");
    assert_eq!(v["verb"], "ssm");
    assert_eq!(v["remote"]["via"], "ssm:ssh");
    let v = built("exec:kubectl:get");
    assert_eq!(
        (&v["tool"], &v["bin"], &v["verb"]),
        (&json!(""), &json!("kubectl"), &json!("get"))
    );
    // A group id names no program run.
    let v = built("tool:bash:kubectl:*");
    assert_eq!(v["bin"], "kubectl");
    assert_eq!(v["verb"], "");
    // A plain tool call raises nothing.
    assert_eq!(built("tool:Read")["floor"], json!([]));
}

/// Cedar's JSON escapes (`__entity`, `__extn`, `__expr`) in data must not
/// become entities or extension values, nor fail the whole context.
#[test]
fn cedar_json_escapes_are_not_values() {
    let ds = DescriptorSet::builtin();
    let policy = r#"permit (principal, action, resource);
        forbid (principal, action, resource)
        when { context.arguments has target && context.arguments.target like "/etc/*" };
        forbid (principal, action, resource) when { !context.arguments_meta.dropped.isEmpty() };"#;
    for (arguments, dropped) in [
        (
            json!({"target": {"__entity": {"type": "Agentum::Agent", "id": "x"}}}),
            "/target/__entity",
        ),
        (
            json!({"other": {"__extn": {"fn": "decimal", "arg": "zzz"}}, "target": "/tmp/x"}),
            "/other/__extn",
        ),
        (json!({"__expr": "1", "target": "/tmp/x"}), "/__expr"),
    ] {
        let caller = json!({
            "arguments": arguments,
            "custom": {"__extn": {"fn": "ip", "arg": "zzz"}, "keep": 1},
            "user": {"id": {"__entity": {"type": "Agentum::Agent", "id": "x"}}}
        });
        let v = from_untrusted(
            Plane::Sdk,
            "tool:unknown_tool",
            caller,
            ds,
            McpDirectory::empty(),
        )
        .value;
        assert!(
            set_has(&v["arguments_meta"]["dropped"], dropped),
            "{}",
            v["arguments_meta"]
        );
        assert_eq!(v["custom"], json!({"keep": 1}));
        assert_eq!(v["user"]["id"], "");
        let ctx = Context::from_json_value(v.clone(), None);
        assert!(
            ctx.is_ok(),
            "{dropped}: {:?}",
            ctx.err().map(|e| e.to_string())
        );
        assert_eq!(
            decide(policy, "tool:unknown_tool", None, v),
            Decision::Deny,
            "{dropped}"
        );
    }
    let p = project(
        &json!({"a": {"__entity": 1, "b": 2}}),
        None,
        &NoSecretDetector,
    );
    assert_eq!(p.arguments, json!({"a": {"b": 2}}));
}

/// The 64-key budget goes to the arguments the descriptor declares first.
#[test]
fn declared_arguments_keep_their_place() {
    let write = DescriptorSet::builtin()
        .resolve("Write", None)
        .expect("built-in");
    let mut raw = serde_json::Map::new();
    for i in 0..64 {
        raw.insert(format!("A{i:02}"), json!(1));
    }
    raw.insert("file_path".to_string(), json!("/etc/shadow"));
    raw.insert("content".to_string(), json!("x"));
    let p = project(&Value::Object(raw), Some(write), &NoSecretDetector);
    assert_eq!(p.arguments["file_path"], "/etc/shadow");
    assert_eq!(p.arguments["content"], "x");
    assert_eq!(p.arguments.as_object().map(serde_json::Map::len), Some(64));
    assert_eq!(p.meta.dropped, vec!["/A62".to_string(), "/A63".to_string()]);
    // The text is canonical whatever order the keys were taken in.
    assert!(p.text.starts_with("{\"A00\":1,"));
}

#[test]
fn argument_names_and_values_that_are_credentials() {
    let raw = json!({
        "private_key": "0x4c0883a69102937d6231471b5dbb6204fe512961",
        "privateKey": "0x4c08",
        "passphrase": "correct horse",
        "pwd": "hunter2",
        "db_pass": "hunter2",
        "access_key": "abc",
        "secret_key": "abc",
        "access_token": "abc",
        "tokens": ["abc"],
        "max_tokens": 4096,
        "token_count": 12,
        "secret_name": "prod/db",
        "session_cookie_name": "sid",
        "password_file": "/run/secrets/pw",
        "bypass": true
    });
    let p = project(&raw, None, &NoSecretDetector);
    let a = &p.arguments;
    for k in [
        "private_key",
        "privateKey",
        "passphrase",
        "pwd",
        "db_pass",
        "access_key",
        "secret_key",
        "access_token",
        "tokens",
    ] {
        assert_eq!(a[k], REDACTED, "{k}");
    }
    assert_eq!(a["max_tokens"], 4096);
    assert_eq!(a["token_count"], 12);
    assert_eq!(a["secret_name"], "prod/db");
    assert_eq!(a["session_cookie_name"], "sid");
    assert_eq!(a["password_file"], "/run/secrets/pw");
    assert_eq!(a["bypass"], true);

    let det = PrefixSecretDetector;
    for s in [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "Authorization: Bearer abcdefghijklmnop0123456789",
        "bearer 0123456789abcdefABCDEF.-_~+/=",
        "glpat-abcdefghij0123456789",
        "AIzaSyA-abcdefghijklmnopqrstuvwxyz01234",
        "sk-0123456789abcdef0123456789abcdef",
    ] {
        assert!(det.is_secret(s), "{s}");
    }
    for s in [
        "sk-learn-tutorial-notebook-v2",
        "the bearer of bad news",
        "eyJ is how base64 JSON starts",
        "glpat-short",
        "AIza",
    ] {
        assert!(!det.is_secret(s), "{s}");
    }
}

/// A name in the deprecated `AGENTUM_SHELL_TOOLS` list can not create a
/// shell tool whose program ids collide with the canonical MCP ids.
#[test]
fn env_shell_names_are_checked() {
    let env: Vec<String> = ["mcp", "a:b", "ok_tool", "sp ace"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let set = DescriptorSet::with_overrides_and_env(&[], &env);
    assert!(set.is_shell("ok_tool"));
    for bad in ["mcp", "a:b", "sp ace"] {
        assert!(set.resolve(bad, None).is_none(), "{bad}");
    }
}
