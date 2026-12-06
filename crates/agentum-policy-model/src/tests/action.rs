use crate::action::*;

fn info(id: &str) -> (Family, IdKind) {
    (classify(id).family, id_kind(id))
}

#[test]
fn classify_table() {
    use Family::*;
    use IdKind::*;
    // Every row of R23 §1.1.
    let rows: &[(&str, Family, IdKind)] = &[
        ("tool:Read", Tool, Request),
        ("tool", Tool, Group),
        ("tool:bash:kubectl:get", Program, Request),
        ("tool:bash:ls", Program, Request),
        ("tool:bash:aws:ssm:send-command", Program, Request),
        ("tool:bash:aws:ssm", Program, Request),
        ("tool:bash:@ssm:systemctl:status", Program, Request),
        ("tool:bash:@ssm:@ssh:df", Program, Request),
        ("exec:kubectl:get", Program, Request),
        ("exec:@ssm:ls", Program, Request),
        ("tool:bash:kubectl:*", Program, Group),
        ("tool:bash:aws:*", Program, Group),
        ("tool:bash:@ssm:*", Program, Group),
        ("tool:bash:@ssm:ls:*", Program, Group),
        ("tool:bash:*", Program, Group),
        ("exec:kubectl:*", Program, Group),
        ("exec:*", Program, Group),
        ("program", Program, Group),
        ("tool:bash:@unanalyzable", Unanalyzable, Request),
        ("tool:mcp__github__create_issue", McpTool, Request),
        ("tool:abc____read_file____mcp", McpTool, Request),
        ("tool:read_file_mcp_fs", McpTool, Request),
        ("tool:mcp:github:create_issue", McpTool, Canonical),
        ("tool:mcp:~github:create_issue", McpTool, Canonical),
        ("tool:mcp:github:*", McpTool, Group),
        ("tool:mcp:*", McpTool, Group),
        ("mcp.tool.call", McpWire, Request),
        ("mcp.tools.list", McpWire, Request),
        ("mcp", McpWire, Group),
        ("http.get", Http, Request),
        ("http:get", Http, Canonical),
        ("http", Http, Group),
        ("llm:chat.completion", Llm, Request),
        ("llm:openai:gpt-4o", Llm, Request),
        ("llm:openai:*", Llm, Group),
        ("prompt", Llm, Group),
        ("ws.connect", Ws, Request),
        ("file:read", File, Request),
        ("file:exec", File, Request),
        ("file", File, Group),
        ("net:connect", Net, Request),
        ("net:send", Net, Request),
        ("net", Net, Group),
        ("flow", Flow, Request),
        ("invoke", Custom, Request),
        ("read", Custom, Request),
        ("toolbox:X", Custom, Request),
    ];
    for (id, family, kind) in rows {
        assert_eq!(info(id), (*family, *kind), "{id}");
        assert_eq!(classify(id).is_group, *kind == Group, "{id}");
        assert!(validate_action_id(id).is_ok(), "{id}");
    }
    // Ids that start like a family but do not fit its grammar.
    for id in [
        "tool::x",
        "tool:",
        "tool:*",
        "tool:bash:kubectl:*:x",
        "tool:bash:*:x",
        "tool:bash::get",
        "tool:bash:@ssm:*:x",
        "tool:bash:kubectl:@ssm",
        "tool:mcp:a",
        "tool:mcp:a:b:c",
        "tool:mcp::b",
        "exec:",
        "exec:@ssm",
        "http.",
        "http:*",
        "llm:",
        "file:chmod",
        "net:listen",
        "",
    ] {
        assert_eq!(id_kind(id), Malformed, "{id}");
        assert_eq!(classify(id).family, Custom, "{id}");
        assert!(ancestor_edges(id, None).is_empty(), "{id}");
        assert_eq!(
            validate_action_id(id),
            Err(ActionIdError::Malformed),
            "{id}"
        );
    }
    // The parts of a program id.
    let i = classify("tool:bash:@ssm:@ssh:aws:ssm:send-command");
    assert_eq!(i.shell.as_deref(), Some("bash"));
    assert_eq!(i.vias, vec!["ssm".to_string(), "ssh".to_string()]);
    assert_eq!(i.bin.as_deref(), Some("aws"));
    assert_eq!(i.verb.as_deref(), Some("ssm:send-command"));
    let g = classify("tool:bash:kubectl:*");
    assert_eq!(
        (g.bin.as_deref(), g.verb.as_deref()),
        (Some("kubectl"), None)
    );
    assert_eq!(classify("exec:kubectl:get").shell, None);
    assert_eq!(tool_name("tool:Read"), Some("Read"));
    assert_eq!(tool_name("tool:bash:ls"), None);
    assert!(is_canonical_only("tool:mcp:github:create_issue"));
    assert!(is_canonical_only("http:get"));
    assert!(!is_canonical_only("tool"));
    assert!(!is_canonical_only("tool:mcp:github:*"));
    assert!(!is_canonical_only("tool:mcp__github__create_issue"));
    // Strict character sets are for policy authoring only.
    assert!(matches!(
        validate_action_id("tool:bash:Kubectl:get"),
        Err(ActionIdError::BadCharacter { .. })
    ));
    assert!(matches!(
        validate_action_id("tool:my tool"),
        Err(ActionIdError::BadCharacter { .. })
    ));
    // ... a request with such a name still has its umbrella.
    assert_eq!(ancestors("tool:my tool", None), vec!["tool".to_string()]);
}

fn is_subsequence(needle: &[&str], hay: &[String]) -> bool {
    let mut it = hay.iter();
    needle.iter().all(|n| it.any(|h| h == n))
}

#[test]
fn ancestor_edges_match_r01_chains() {
    // The seven chains documented before R23 (`entities.rs`): each must be
    // a subsequence of the new chain, so every old permit still matches.
    let old: &[(&str, &[&str])] = &[
        ("tool:t:curl", &["tool:t:*"]),
        ("tool:t:kubectl:get", &["tool:t:*"]),
        ("tool:t:aws:s3:ls", &["tool:t:aws:s3", "tool:t:*"]),
        ("tool:t:@ssm:df", &["tool:t:@ssm:*", "tool:t:*"]),
        (
            "tool:t:@ssm:systemctl:status",
            &["tool:t:@ssm:*", "tool:t:*"],
        ),
        (
            "tool:t:@ssm:aws:s3:ls",
            &["tool:t:@ssm:aws:s3", "tool:t:@ssm:*", "tool:t:*"],
        ),
        (
            "tool:t:@ssm:@ssh:df",
            &["tool:t:@ssm:@ssh:*", "tool:t:@ssm:*", "tool:t:*"],
        ),
        ("tool:t:@ssm:@ssh:*", &["tool:t:@ssm:*", "tool:t:*"]),
        ("tool:t:@ssm", &["tool:t:@ssm:*", "tool:t:*"]),
    ];
    for (id, chain) in old {
        let new = ancestors(id, None);
        assert!(is_subsequence(chain, &new), "{id}: {new:?}");
    }
    // `@unanalyzable` anywhere: no edges at all.
    for id in [
        "tool:t:@unanalyzable",
        "tool:t:@ssm:@unanalyzable",
        "tool:t:kubectl:@unanalyzable",
    ] {
        assert!(ancestor_edges(id, None).is_empty(), "{id}");
        assert_eq!(classify(id).family, Family::Unanalyzable, "{id}");
    }
    // The exact chains of R23 §1.2.
    let exact: &[(&str, &[&str])] = &[
        (
            "tool:bash:kubectl:get",
            &["tool:bash:kubectl:*", "tool:bash:*", "program"],
        ),
        (
            "tool:bash:ls",
            &["tool:bash:ls:*", "tool:bash:*", "program"],
        ),
        (
            "tool:bash:aws:ssm:send-command",
            &[
                "tool:bash:aws:ssm",
                "tool:bash:aws:*",
                "tool:bash:*",
                "program",
            ],
        ),
        (
            "tool:bash:@ssm:systemctl:status",
            &[
                "tool:bash:@ssm:systemctl:*",
                "tool:bash:@ssm:*",
                "tool:bash:*",
                "program",
            ],
        ),
        ("tool:bash:kubectl:*", &["tool:bash:*", "program"]),
        ("tool:bash:*", &["program"]),
        ("http.get", &["http:get", "http"]),
        ("http.POST", &["http:post", "http"]),
        ("tool:Read", &["tool"]),
        ("tool.Read", &["tool"]),
        ("llm:chat.completion", &["prompt"]),
        ("llm:openai:gpt-4o", &["llm:openai:*", "prompt"]),
        ("prompt.x", &["prompt"]),
        ("mcp.tool.call", &["mcp"]),
        ("mcp:custom", &["mcp"]),
        ("exec:kubectl:get", &["exec:kubectl:*", "exec:*", "program"]),
        ("file:read", &["file"]),
        ("net:connect", &["net"]),
        ("ws.connect", &[]),
        ("invoke", &[]),
        ("flow", &[]),
        ("tool", &[]),
        ("program", &[]),
    ];
    for (id, chain) in exact {
        let want: Vec<String> = chain.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(ancestors(id, None), want, "{id}");
    }
    // Edges are (child, parent) pairs that chain from the request.
    let edges = ancestor_edges("tool:bash:kubectl:get", None);
    assert_eq!(edges[0].0, "tool:bash:kubectl:get");
    for w in edges.windows(2) {
        assert_eq!(w[0].1, w[1].0);
    }
}

#[test]
fn grouping_nodes() {
    let a = ancestors("tool:bash:kubectl:get", None);
    for node in ["tool:bash:kubectl:*", "tool:bash:*", "program"] {
        assert!(a.iter().any(|x| x == node), "{node}");
    }
    assert!(ancestors("tool:bash:@ssm:ls", None)
        .iter()
        .any(|x| x == "tool:bash:@ssm:ls:*"));
    // No program chain reaches `tool`, and none reaches the MCP nodes.
    for id in [
        "tool:bash:kubectl:get",
        "tool:bash:ls",
        "tool:bash:aws:ssm:send-command",
        "tool:bash:@ssm:systemctl:status",
        "tool:bash:@ssm:@ssh:df",
        "tool:bash:*",
        "tool:bash:kubectl:*",
        "exec:kubectl:get",
        "tool:mcp:github:create_issue",
        "tool:mcp:github:*",
    ] {
        let a = ancestors(id, None);
        assert!(!a.iter().any(|x| x == "tool" || x == "mcp"), "{id}: {a:?}");
    }
    // A program group node is never its own ancestor.
    for id in ["tool:bash:kubectl:*", "tool:bash:@ssm:*", "tool:bash:*"] {
        assert!(!ancestors(id, None).iter().any(|x| x == id), "{id}");
    }
}

#[test]
fn mcp_wire_names() {
    let pair = |s: &str, t: &str| Some((s.to_string(), t.to_string()));
    assert_eq!(parse_mcp_wire_name("mcp__a__b"), pair("a", "b"));
    assert_eq!(parse_mcp_wire_name("mcp__a__b__c"), pair("a", "b__c"));
    assert_eq!(parse_mcp_wire_name("a____b____mcp"), pair("a", "b"));
    assert_eq!(parse_mcp_wire_name("b_mcp_a"), pair("a", "b"));
    for plain in [
        "get_weather",
        "mcp__",
        "mcp__a__",
        "____mcp",
        "_mcp_",
        "x_mcp_",
        "Read",
    ] {
        assert_eq!(parse_mcp_wire_name(plain), None, "{plain}");
    }

    // Registered server: the wire action is a member of the canonical id.
    let github = McpIdentity::registered("GitHub", "create_issue");
    assert_eq!(github.server, "github");
    assert_eq!(canonical_mcp(&github), "tool:mcp:github:create_issue");
    let want = vec![
        "tool".to_string(),
        "tool:mcp:github:create_issue".to_string(),
        "tool:mcp:github:*".to_string(),
        "tool:mcp:*".to_string(),
    ];
    assert_eq!(
        ancestors("tool:mcp__github__create_issue", Some(&github)),
        want
    );
    // `mcp.tool.call` and the endpoint gate's plain `tool:<tool>`: the same
    // canonical chain, next to their own umbrella.
    let a = ancestors("mcp.tool.call", Some(&github));
    assert_eq!(a[0], "mcp");
    assert_eq!(a[1..], want[1..]);
    assert_eq!(ancestors("tool:create_issue", Some(&github)), want);

    // A server the client merely names: the `~` segment.
    let unknown = McpIdentity::unregistered("GitHub", "create_issue");
    assert_eq!(canonical_mcp(&unknown), "tool:mcp:~github:create_issue");
    assert!(!unknown.is_registered());
    let a = ancestors("tool:mcp__github__create_issue", Some(&unknown));
    assert!(a.iter().any(|x| x == "tool:mcp:~github:*"));
    assert!(!a.iter().any(|x| x == "tool:mcp:github:*"));
    assert!(!a.iter().any(|x| x == "tool:mcp:github:create_issue"));
    // Without an identity a wire name still lands under `~<client>`, so a
    // forbid on `tool:mcp:*` covers it.
    let a = ancestors("tool:mcp__github__create_issue", None);
    assert!(a.iter().any(|x| x == "tool:mcp:~github:create_issue"));
    assert!(a.iter().any(|x| x == "tool:mcp:*"));
    assert!(!a.iter().any(|x| x == "tool:mcp:github:*"));
    // An ordinary tool has no MCP chain.
    assert_eq!(ancestors("tool:Read", None), vec!["tool".to_string()]);

    // `tool:mcp:*` has no umbrella parent.
    assert!(ancestor_edges("tool:mcp:*", None).is_empty());
    assert_eq!(
        ancestors("tool:mcp:github:create_issue", None),
        vec!["tool:mcp:github:*".to_string(), "tool:mcp:*".to_string()]
    );
    assert_eq!(
        parse_canonical_mcp("tool:mcp:github:create_issue"),
        Some(github)
    );
    assert_eq!(parse_canonical_mcp("tool:mcp:github:*"), None);

    // Names can not forge structure: `:` and `*` are escaped, one-to-one.
    let odd = McpIdentity::registered("git:hub", "*");
    let id = canonical_mcp(&odd);
    assert_eq!(id, "tool:mcp:git%3Ahub:%2A");
    assert_eq!(id_kind(&id), IdKind::Canonical);
    assert_eq!(parse_canonical_mcp(&id), Some(odd));
    for s in ["a_b", "a:b", "a%3Ab", "é", "", "a b", "100%"] {
        assert_eq!(unescape_segment(&escape_segment(s)), s);
    }
    assert_ne!(escape_segment("a:b"), escape_segment("a%3Ab"));
}
