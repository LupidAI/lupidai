//! Tests of `schema.rs` (R23 WP-B acceptance tests).

use super::*;
use cedar_policy::{Authorizer, Context, Decision, EntityId, EntityTypeName, Request};

const SRE_AGENT: &str = include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar");
const SRE_AGENT_OBSERVE: &str =
    include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent-observe.cedar");
const ENDPOINT_DEFAULT: &str =
    include_str!("../../agentum-policy-bundle/src/templates/endpoint_default.cedar");
const ENDPOINT_DEFAULT_V1: &str =
    include_str!("../../agentum-policy-bundle/src/templates/endpoint_default_v1.cedar");
/// `routes/sdk.rs::DEFAULT_PERMIT_POLICY`.
const DEFAULT_PERMIT_POLICY: &str = "permit(principal, action, resource);\n";

fn check(policy: &str) -> Vec<PolicyDiagnostic> {
    validate(policy, &SchemaOverlay::default()).expect("the validator itself must not fail")
}

fn errors(diagnostics: &[PolicyDiagnostic]) -> Vec<&PolicyDiagnostic> {
    diagnostics.iter().filter(|d| d.is_error()).collect()
}

fn warnings(diagnostics: &[PolicyDiagnostic]) -> Vec<&PolicyDiagnostic> {
    diagnostics.iter().filter(|d| !d.is_error()).collect()
}

fn codes(diagnostics: &[&PolicyDiagnostic]) -> Vec<String> {
    diagnostics.iter().map(|d| d.code.clone()).collect()
}

fn assert_clean(label: &str, policy: &str) {
    let diagnostics = check(policy);
    let errs = errors(&diagnostics);
    assert!(
        errs.is_empty(),
        "{label}: expected no errors, got {}: {:#?}",
        errs.len(),
        errs.iter().take(5).collect::<Vec<_>>()
    );
}

/// 1-based line and column of the first occurrence of `needle`.
fn position(text: &str, needle: &str) -> (u32, u32) {
    let at = text.find(needle).expect("needle is in the text");
    line_col(text, at)
}

fn dim(attribute: &str, ty: OverlayType) -> OverlayDim {
    OverlayDim {
        attribute: attribute.to_string(),
        ty,
        enum_values: None,
    }
}

#[test]
fn shipped_policies_validate_clean() {
    for (label, policy) in [
        ("sre-agent.cedar", SRE_AGENT),
        ("sre-agent-observe.cedar", SRE_AGENT_OBSERVE),
        ("endpoint_default.cedar", ENDPOINT_DEFAULT),
        ("endpoint_default_v1.cedar", ENDPOINT_DEFAULT_V1),
        ("DEFAULT_PERMIT_POLICY", DEFAULT_PERMIT_POLICY),
    ] {
        assert_clean(label, policy);
    }
}

/// The spec's own examples (§1.4, §3, §5) are valid policies.
#[test]
fn spec_examples_validate_clean() {
    let examples = r#"
forbid (principal, action in Agentum::Action::"program", resource)
when { context.bin == "kubectl" && !["", "r0", "r1"].contains(context.kube.context) };

permit (principal == Agentum::Agent::"A", action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { ["get", "describe", "logs", "top"].contains(context.verb) };

forbid (principal, action in Agentum::Action::"tool:mcp:*", resource)
unless { context.mcp.registered };

forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
unless { ["get_issue", "list_issues", "search_code", "create_issue"].contains(context.mcp.tool) };

forbid (principal, action == Agentum::Action::"tool:Write", resource)
when { context.arguments has file_path && context.arguments.file_path like "/etc/*" };

forbid (principal, action in Agentum::Action::"tool", resource)
when { context.arguments_text like "*.aws/credentials*" };

forbid (principal, action in Agentum::Action::"tool", resource)
when { context.arguments_meta.unparsed || context.arguments_meta.dropped != [] };

permit (principal == Agentum::Agent::"A",
        action in [Agentum::Action::"tool:bash:journalctl", Agentum::Action::"tool:bash:@ssm:journalctl"], resource)
when { context.flag_values has "--unit" && ["nginx", "redis"].containsAll(context.flag_values["--unit"]) &&
       !context.flags.containsAny(["-f", "--follow"]) };

forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { context.flag_values has "--since" && !["5m", "15m", "1h"].containsAll(context.flag_values["--since"]) };

forbid (principal, action in Agentum::Action::"tool:bash:@ssm:*", resource)
unless { (context.remote.profile == "r0"    && ["i-0aaa", "i-0bbb"].containsAll(context.remote.targets)) ||
         (context.remote.profile == "infra" && ["tag:SreAgentTarget=true"].containsAll(context.remote.targets)) };
"#;
    let diagnostics = check(examples);
    assert!(
        diagnostics.is_empty(),
        "expected no diagnostics at all, got {diagnostics:#?}"
    );
}

#[test]
fn typo_is_error_with_line_col() {
    let policy = "permit (principal, action == Agentum::Action::\"tool:bash:@ssm:ls\", resource)\nwhen {\n    [\"i-0aaa\"].containsAll(context.remote.targts)\n};\n";
    let diagnostics = check(policy);
    let errs = errors(&diagnostics);
    assert_eq!(errs.len(), 1, "{diagnostics:#?}");
    let e = errs[0];
    assert!(e.code.contains("AttributeAccess"), "{e:?}");
    assert_eq!(e.code, "UnsafeAttributeAccess");
    assert!(e.message.contains("targts"), "{e:?}");
    assert!(!e.message.contains('~'), "{e:?}");
    assert_eq!(e.policy_id.as_deref(), Some("policy0"));
    // Line 3, and the column where `context.remote.targts` starts
    // (4 spaces + `["i-0aaa"].containsAll(` = 27 characters before it).
    assert_eq!(position(policy, "context.remote.targts"), (3, 28));
    assert_eq!((e.line, e.column), (Some(3), Some(28)), "{e:?}");
    assert_eq!(
        (e.end_line, e.end_column),
        (Some(3), Some(28 + "context.remote.targts".len() as u32)),
        "{e:?}"
    );
    assert!(e.hint.is_some());
}

/// The position is right for the second policy of a text with comments,
/// string literals holding `;` and non-ASCII characters before it.
#[test]
fn error_position_survives_comments_strings_and_unicode() {
    let policy = "// allow; everything — «reads»\n@id(\"a;b\")\npermit (principal, action, resource);\n\nforbid (principal, action, resource)\nwhen { context.cwd == \"é;\" && context.depht > 1 };\n";
    let diagnostics = check(policy);
    let errs = errors(&diagnostics);
    assert_eq!(errs.len(), 1, "{diagnostics:#?}");
    assert_eq!(errs[0].policy_id.as_deref(), Some("policy1"));
    let want = position(policy, "context.depht");
    assert_eq!(want.0, 6);
    assert_eq!((errs[0].line, errs[0].column), (Some(want.0), Some(want.1)));
}

#[test]
fn wrong_type_is_error() {
    for (label, condition) in [
        ("Long compared with a String", r#"context.depth == "1""#),
        ("like on a Set", r#"context.args like "x""#),
        ("a Long in a Set<String>", "context.flags.contains(1)"),
    ] {
        let policy = format!(
            "forbid (principal, action in Agentum::Action::\"program\", resource)\nwhen {{ {condition} }};\n"
        );
        let diagnostics = check(&policy);
        let errs = errors(&diagnostics);
        assert!(!errs.is_empty(), "{label}: no error: {diagnostics:#?}");
        for e in &errs {
            assert!(
                e.code == "UnexpectedType" || e.code == "IncompatibleTypes",
                "{label}: {e:?}"
            );
            assert_eq!(e.line, Some(2), "{label}: {e:?}");
        }
    }
}

#[test]
fn unknown_action_and_namespace() {
    // Another namespace: the engines never ask about it.
    let policy = "permit (principal, action == Lupid::Action::\"invoke\", resource);\n";
    let diagnostics = check(policy);
    let errs = errors(&diagnostics);
    assert_eq!(codes(&errs), ["unknown_namespace"], "{diagnostics:#?}");
    assert_eq!(
        (errs[0].line, errs[0].column),
        (Some(1), Some(position(policy, "Lupid::Action").1))
    );

    // An id that does not fit the grammar.
    for id in [
        "tool:bash:kubectl:*:x",
        "tool:mcp:a",
        "tool::x",
        "tool:mcp:a:b:c",
        "http:GET",
    ] {
        let policy = format!(
            "permit (principal,\n  action in [Agentum::Action::\"tool:Read\", Agentum::Action::\"{id}\"],\n  resource);\n"
        );
        let diagnostics = check(&policy);
        let errs = errors(&diagnostics);
        assert_eq!(codes(&errs), ["unknown_action"], "{id}: {diagnostics:#?}");
        assert!(errs[0].message.contains(id), "{id}: {:?}", errs[0]);
        assert_eq!(errs[0].line, Some(2), "{id}");
        assert_eq!(
            errs[0].column,
            Some(position(&policy, &format!("Agentum::Action::\"{id}\"")).1),
            "{id}"
        );
    }

    // A group id with `==` can never be the action of a request.
    let policy = "forbid (principal, action == Agentum::Action::\"tool:bash:*\", resource);\n";
    let diagnostics = check(policy);
    assert_eq!(
        codes(&errors(&diagnostics)),
        ["InvalidActionApplication"],
        "{diagnostics:#?}"
    );
    assert!(diagnostics[0]
        .hint
        .as_deref()
        .is_some_and(|h| h.contains("action in")));

    // A custom id in the right namespace is accepted with a warning.
    let policy = "permit (principal, action == Agentum::Action::\"invoke\", resource);\n";
    let diagnostics = check(policy);
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    assert_eq!(codes(&warnings(&diagnostics)), ["custom_action"]);

    // Every id of the vocabulary is accepted silently.
    let policy = r#"
permit (principal, action in [
    Agentum::Action::"tool", Agentum::Action::"mcp", Agentum::Action::"prompt",
    Agentum::Action::"program", Agentum::Action::"http",
    Agentum::Action::"tool:Read", Agentum::Action::"tool:mcp__github__create_issue",
    Agentum::Action::"tool:bash:kubectl:get", Agentum::Action::"tool:bash:kubectl:*",
    Agentum::Action::"tool:bash:*", Agentum::Action::"tool:bash:@ssm:*",
    Agentum::Action::"tool:bash:@ssm:systemctl:status", Agentum::Action::"tool:bash:aws:ssm:send-command",
    Agentum::Action::"tool:bash:@unanalyzable",
    Agentum::Action::"tool:mcp:github:create_issue", Agentum::Action::"tool:mcp:github:*",
    Agentum::Action::"tool:mcp:~github:*", Agentum::Action::"tool:mcp:*",
    Agentum::Action::"mcp.tool.call", Agentum::Action::"mcp.tools.list",
    Agentum::Action::"http.get", Agentum::Action::"http:get",
    Agentum::Action::"llm:chat.completion", Agentum::Action::"ws.connect"
], resource);
"#;
    let diagnostics = check(policy);
    assert!(diagnostics.is_empty(), "{diagnostics:#?}");
}

#[test]
fn arguments_typed_by_descriptor() {
    // Unguarded: every argument is optional, so the read is an error.
    let unguarded = "forbid (principal, action == Agentum::Action::\"tool:Write\", resource)\nwhen { context.arguments.file_path like \"/etc/*\" };\n";
    let diagnostics = check(unguarded);
    let errs = errors(&diagnostics);
    assert_eq!(
        codes(&errs),
        ["UnsafeOptionalAttributeAccess"],
        "{diagnostics:#?}"
    );
    assert_eq!(
        (errs[0].line, errs[0].column),
        (
            Some(2),
            Some(position(unguarded, "context.arguments.file_path").1)
        )
    );

    // Guarded: fine, and typed (a String).
    let guarded = "forbid (principal, action == Agentum::Action::\"tool:Write\", resource)\nwhen { context.arguments has file_path && context.arguments.file_path like \"/etc/*\" };\n";
    assert!(check(guarded).is_empty(), "{:#?}", check(guarded));
    let wrong = "forbid (principal, action == Agentum::Action::\"tool:Write\", resource)\nwhen { context.arguments has file_path && context.arguments.file_path > 3 };\n";
    assert_eq!(codes(&errors(&check(wrong))), ["UnexpectedType"]);

    // An argument no descriptor declares: legal, not type-checked.
    let unknown = "forbid (principal, action == Agentum::Action::\"tool:Write\", resource)\nwhen { context.arguments has nope && context.arguments.nope > 3 };\n";
    let diagnostics = check(unknown);
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    let warns = warnings(&diagnostics);
    assert_eq!(codes(&warns), ["untyped_argument"], "{diagnostics:#?}");
    assert_eq!(
        (warns[0].line, warns[0].column),
        (
            Some(2),
            Some(position(unknown, "context.arguments has nope").1)
        )
    );
    assert!(warns[0]
        .hint
        .as_deref()
        .is_some_and(|h| h.contains("descriptor")));

    // Under the umbrella no argument is typed.
    let umbrella = "forbid (principal, action in Agentum::Action::\"tool\", resource)\nwhen { context.arguments has file_path && context.arguments.file_path like \"/etc/*\" };\n";
    assert_eq!(codes(&warnings(&check(umbrella))), ["untyped_argument"]);
    assert!(errors(&check(umbrella)).is_empty());
}

/// A descriptor from the overlay types the arguments of a custom tool and
/// of a canonical MCP id.
#[test]
fn arguments_typed_by_overlay_descriptor() {
    let descriptors: Vec<ToolDescriptor> = serde_json::from_value(serde_json::json!([
        {
            "id": "mcp:github/create_issue", "source": "operator", "kind": "mcp",
            "match": { "mcp": { "server": "github", "tool": "create_issue" } },
            "args": { "repo": { "type": "string" }, "labels": { "type": "set_string" },
                      "priority": { "type": "long" } }
        },
        {
            "id": "op:deploy", "source": "operator", "kind": "tool",
            "match": { "names": ["deploy"] },
            "args": { "env": { "type": "string" }, "dry_run": { "type": "bool" },
                      "options": { "type": "record", "properties": { "replicas": { "type": "long" } } } }
        }
    ]))
    .expect("descriptors parse");
    let overlay = SchemaOverlay {
        dimensions: Vec::new(),
        descriptors,
    };
    let ok = r#"
permit (principal, action == Agentum::Action::"tool:mcp:github:create_issue", resource)
when { context.arguments has repo && context.arguments.repo == "acme/sre-runbooks" &&
       context.arguments has labels && context.arguments.labels.contains("bug") &&
       context.arguments has priority && context.arguments.priority < 3 };
permit (principal, action == Agentum::Action::"tool:deploy", resource)
when { context.arguments has dry_run && context.arguments.dry_run &&
       context.arguments has options && context.arguments.options has replicas &&
       context.arguments.options.replicas <= 3 };
"#;
    let diagnostics = validate(ok, &overlay).unwrap();
    assert!(diagnostics.is_empty(), "{diagnostics:#?}");

    let wrong = "permit (principal, action == Agentum::Action::\"tool:mcp:github:create_issue\", resource)\nwhen { context.arguments has priority && context.arguments.priority like \"1*\" };\n";
    assert_eq!(
        codes(&errors(&validate(wrong, &overlay).unwrap())),
        ["UnexpectedType"]
    );
    // Without the descriptor the same rule is only untyped.
    let diagnostics = check(wrong);
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    assert_eq!(codes(&warnings(&diagnostics)), ["untyped_argument"]);
    // A wire name is not typed by the descriptor of the registered
    // server: the client's "github" may be another server.
    let wire = "permit (principal, action == Agentum::Action::\"tool:mcp__github__create_issue\", resource)\nwhen { context.arguments has repo && context.arguments.repo == \"x\" };\n";
    assert_eq!(
        codes(&warnings(&validate(wire, &overlay).unwrap())),
        ["untyped_argument"]
    );
}

#[test]
fn flag_values_typed_by_spec() {
    let ok = "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource)\nwhen { context.flag_values has \"--unit\" && [\"nginx\"].containsAll(context.flag_values[\"--unit\"]) };\n";
    assert!(check(ok).is_empty(), "{:#?}", check(ok));

    // A typo behind a guard: legal, flagged.
    let guarded = "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource)\nwhen { context.flag_values has \"--untt\" && [\"nginx\"].containsAll(context.flag_values[\"--untt\"]) };\n";
    let diagnostics = check(guarded);
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    let warns = warnings(&diagnostics);
    assert_eq!(codes(&warns), ["untyped_argument"], "{diagnostics:#?}");
    assert_eq!(
        (warns[0].line, warns[0].column),
        (
            Some(2),
            Some(position(guarded, "context.flag_values has \"--untt\"").1)
        )
    );

    // The same typo unguarded is an error.
    let unguarded = "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource)\nwhen { [\"nginx\"].containsAll(context.flag_values[\"--untt\"]) };\n";
    assert_eq!(codes(&errors(&check(unguarded))), ["UnsafeAttributeAccess"]);
    // A real option unguarded: optional, so also an error.
    let optional = "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource)\nwhen { [\"nginx\"].containsAll(context.flag_values[\"--unit\"]) };\n";
    assert_eq!(
        codes(&errors(&check(optional))),
        ["UnsafeOptionalAttributeAccess"]
    );
    // `--unit` is journalctl's, not kubectl's: under kubectl it is untyped.
    let other = "permit (principal, action in Agentum::Action::\"tool:bash:kubectl:*\", resource)\nwhen { context.flag_values has \"--unit\" && context.flag_values[\"--unit\"].contains(\"x\") };\n";
    assert_eq!(codes(&warnings(&check(other))), ["untyped_argument"]);
    // Under a group of every program the union of all tables applies.
    let union = "permit (principal, action in Agentum::Action::\"tool:bash:*\", resource)\nwhen { context.flag_values has \"--unit\" && context.flag_values[\"--unit\"].contains(\"x\") };\n";
    assert!(check(union).is_empty(), "{:#?}", check(union));
    // A flag value is a set of strings.
    let wrong = "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource)\nwhen { context.flag_values has \"--unit\" && context.flag_values[\"--unit\"] == \"nginx\" };\n";
    assert!(!errors(&check(wrong)).is_empty());
}

/// D3: one complete context shape, so an unscoped rule reading a program
/// fact is valid on every family.
#[test]
fn unscoped_rule_checked_on_every_family() {
    let policy = "forbid (principal, action, resource) when { context.bin == \"aws\" };\n";
    assert!(check(policy).is_empty(), "{:#?}", check(policy));
    // …and an unscoped typo is caught although no action is named.
    let typo = "forbid (principal, action, resource) when { context.bim == \"aws\" };\n";
    assert_eq!(codes(&errors(&check(typo))), ["UnsafeAttributeAccess"]);
    // An unscoped rule next to scoped ones is checked against their
    // per-action contexts too, without a false error.
    let mixed = r#"
permit (principal, action == Agentum::Action::"tool:Write", resource);
permit (principal, action == Agentum::Action::"tool:bash:journalctl", resource);
forbid (principal, action, resource)
when { context.kube.resources.containsAny(["secrets"]) || context.floor.contains("sensitive_path") };
"#;
    assert!(check(mixed).is_empty(), "{:#?}", check(mixed));
}

#[test]
fn facet_outside_family_warns() {
    let policy = "forbid (principal, action in Agentum::Action::\"http:get\", resource)\nwhen { context.kube.namespace == \"prod\" };\n";
    let diagnostics = check(policy);
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    let warns = warnings(&diagnostics);
    assert_eq!(codes(&warns), ["facet_outside_family"], "{diagnostics:#?}");
    assert!(warns[0].message.contains("context.kube"), "{:?}", warns[0]);
    assert_eq!(
        (warns[0].line, warns[0].column),
        (Some(2), Some(position(policy, "context.kube").1))
    );
    // The same read under a program scope, or unscoped, is not flagged.
    for scope in [
        "action in Agentum::Action::\"tool:bash:kubectl:*\"",
        "action in Agentum::Action::\"program\"",
        "action",
    ] {
        let ok = format!(
            "forbid (principal, {scope}, resource)\nwhen {{ context.kube.namespace == \"prod\" }};\n"
        );
        assert!(check(&ok).is_empty(), "{scope}: {:#?}", check(&ok));
    }
    // `context.http` under a tool scope.
    let http = "forbid (principal, action == Agentum::Action::\"tool:Read\", resource)\nwhen { context.http.host == \"x\" };\n";
    assert_eq!(codes(&warnings(&check(http))), ["facet_outside_family"]);
}

#[test]
fn needs_engine_warns() {
    let overlay = SchemaOverlay::default();
    let old = ValidateOptions {
        oldest_engine_model: Some(2),
        ..ValidateOptions::default()
    };
    let v3_fact = "forbid (principal, action in Agentum::Action::\"tool:bash:@ssm:*\", resource)\nunless { context.remote.profile == \"r0\" };\n";
    let diagnostics = validate_with(v3_fact, &overlay, &old).unwrap();
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    let warns = warnings(&diagnostics);
    assert_eq!(codes(&warns), ["needs_engine"], "{diagnostics:#?}");
    assert!(
        warns[0].message.contains("context.remote.profile"),
        "{:?}",
        warns[0]
    );
    assert_eq!(warns[0].line, Some(2));

    // In enforce mode the same finding is an error.
    let enforce = ValidateOptions {
        needs_engine_is_error: true,
        ..old
    };
    assert_eq!(
        codes(&errors(
            &validate_with(v3_fact, &overlay, &enforce).unwrap()
        )),
        ["needs_engine"]
    );

    // A grouping node only R23 engines know.
    let group =
        "forbid (principal, action in Agentum::Action::\"tool:bash:kubectl:*\", resource);\n";
    let diagnostics = validate_with(group, &overlay, &old).unwrap();
    assert_eq!(codes(&warnings(&diagnostics)), ["needs_engine"]);
    assert!(diagnostics[0].message.contains("tool:bash:kubectl:*"));

    // Not reported: a current engine, an unknown engine, a rule that
    // needs nothing new, and a v3 fact behind a `context has` guard (the
    // way a converted Gate-3 rule stays inert on an old engine).
    let current = ValidateOptions {
        oldest_engine_model: Some(3),
        ..ValidateOptions::default()
    };
    assert!(validate_with(v3_fact, &overlay, &current)
        .unwrap()
        .is_empty());
    assert!(check(v3_fact).is_empty());
    let v2 = "forbid (principal, action in Agentum::Action::\"tool:bash:*\", resource)\nwhen { context.remote.via == \"ssm\" && context.kube.raw };\n";
    assert!(validate_with(v2, &overlay, &old).unwrap().is_empty());
    let guarded = "forbid (principal, action in Agentum::Action::\"tool\", resource)\nwhen { context has arguments_text && context.arguments_text like \"*secret*\" };\n";
    assert!(
        validate_with(guarded, &overlay, &old).unwrap().is_empty(),
        "{:#?}",
        validate_with(guarded, &overlay, &old)
    );
}

/// The repro (R23 §6.3): an agent WITH a live identity schema and the
/// shipped shell policy. Before R23 this answered 422.
#[test]
fn schema_agent_accepts_shell_policy() {
    let overlay = SchemaOverlay {
        dimensions: vec![
            dim("account", OverlayType::String),
            dim("seats", OverlayType::Long),
        ],
        descriptors: Vec::new(),
    };
    for (label, policy) in [
        ("sre-agent", SRE_AGENT),
        ("sre-agent-observe", SRE_AGENT_OBSERVE),
    ] {
        let diagnostics = validate(policy, &overlay).unwrap();
        let errs = errors(&diagnostics);
        assert!(
            errs.is_empty(),
            "{label}: {:#?}",
            errs.iter().take(5).collect::<Vec<_>>()
        );
    }
}

#[test]
fn dimension_overlay_on_context_and_principal() {
    let overlay = SchemaOverlay {
        dimensions: vec![
            dim("account", OverlayType::String),
            dim("seats", OverlayType::Long),
            dim("beta", OverlayType::Bool),
            // Named like keys the builders own: ignored, never retyped.
            dim("tool", OverlayType::Long),
            dim("status", OverlayType::Long),
        ],
        descriptors: Vec::new(),
    };
    let ok = r#"
permit (principal, action, resource)
when { context.account == "acme" && principal.account == "acme" && context.seats > 3 && context.beta };
permit (principal, action, resource)
when { context.tool == "Read" && principal.status == "active" };
"#;
    let diagnostics = validate(ok, &overlay).unwrap();
    assert!(diagnostics.is_empty(), "{diagnostics:#?}");

    // Wrong type.
    let wrong = "permit (principal, action, resource) when { context.seats == \"3\" };\n";
    assert!(!errors(&validate(wrong, &overlay).unwrap()).is_empty());
    // Only string dimensions are projected onto the principal.
    let long_on_principal = "permit (principal, action, resource) when { principal.seats > 3 };\n";
    assert_eq!(
        codes(&errors(&validate(long_on_principal, &overlay).unwrap())),
        ["UnsafeAttributeAccess"]
    );
    // Without the overlay the dimension is unknown: an error…
    let undeclared = "permit (principal, action, resource) when { context.account == \"acme\" };\n";
    assert_eq!(
        codes(&errors(&check(undeclared))),
        ["UnsafeAttributeAccess"]
    );
    // …unless the caller says it has no overlay for the agent.
    let lenient = ValidateOptions {
        lenient_unknown_attributes: true,
        ..ValidateOptions::default()
    };
    let diagnostics = validate_with(undeclared, &SchemaOverlay::default(), &lenient).unwrap();
    assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
    assert_eq!(codes(&warnings(&diagnostics)), ["unknown_attribute"]);
    let on_principal =
        "permit (principal, action, resource) when { principal.account == \"acme\" };\n";
    let diagnostics = validate_with(on_principal, &SchemaOverlay::default(), &lenient).unwrap();
    assert_eq!(codes(&warnings(&diagnostics)), ["unknown_attribute"]);
    assert!(errors(&diagnostics).is_empty());
    // Lenient never excuses a typo inside a record the schema knows.
    let nested =
        "permit (principal, action, resource) when { context.remote.targts == [\"x\"] };\n";
    assert_eq!(
        codes(&errors(
            &validate_with(nested, &SchemaOverlay::default(), &lenient).unwrap()
        )),
        ["UnsafeAttributeAccess"]
    );
}

#[test]
fn enum_dead_branch_warns_without_regex() {
    let overlay = SchemaOverlay {
        dimensions: vec![OverlayDim {
            attribute: "environment".to_string(),
            ty: OverlayType::String,
            enum_values: Some(vec!["prod".to_string(), "dev".to_string()]),
        }],
        descriptors: Vec::new(),
    };
    for policy in [
        "permit (principal, action, resource)\nwhen { context.environment ==\n   \"stage\" };\n",
        "permit (principal, action, resource)\nwhen { \"stage\" == context.environment };\n",
    ] {
        let diagnostics = validate(policy, &overlay).unwrap();
        assert!(errors(&diagnostics).is_empty(), "{diagnostics:#?}");
        let warns = warnings(&diagnostics);
        assert_eq!(codes(&warns), ["enum_dead_branch"], "{diagnostics:#?}");
        assert!(warns[0].message.contains("environment") && warns[0].message.contains("stage"));
    }
    let ok = "permit (principal, action, resource) when { context.environment == \"prod\" };\n";
    assert!(validate(ok, &overlay).unwrap().is_empty());
}

#[test]
fn syntax_error_has_line_col() {
    let policy = "permit (principal, action, resource);\n\nforbid (principal, action, resource)\nwhen { context.bin = \"aws\" };\n";
    let diagnostics = check(policy);
    assert!(!diagnostics.is_empty());
    for d in &diagnostics {
        assert_eq!(d.code, "syntax", "{d:?}");
        assert!(d.is_error());
        assert!(d.policy_id.is_none());
    }
    let first = &diagnostics[0];
    assert_eq!(first.line, Some(4), "{first:?}");
    // Cedar flags the whole comparison.
    assert_eq!(
        first.column,
        Some(position(policy, "context.bin = ").1),
        "{first:?}"
    );

    // Not Cedar at all.
    let garbage = check("this is not cedar at all <<<");
    assert!(garbage.iter().all(|d| d.code == "syntax" && d.is_error()));
    assert_eq!(garbage[0].line, Some(1));
}

#[test]
fn user_attributes_are_optional_strings() {
    let guarded = r#"
permit (principal, action, resource)
when { context has user && context.user.email like "*@example.com" &&
       context.user.attributes has role && context.user.attributes.role == "sre" };
"#;
    assert!(check(guarded).is_empty(), "{:#?}", check(guarded));
    let unguarded = "permit (principal, action, resource)\nwhen { context has user && context.user.attributes.role == \"sre\" };\n";
    assert_eq!(
        codes(&errors(&check(unguarded))),
        ["UnsafeOptionalAttributeAccess"]
    );
    // `user` itself is optional.
    let no_user_guard =
        "permit (principal, action, resource) when { context.user.email like \"*\" };\n";
    assert_eq!(
        codes(&errors(&check(no_user_guard))),
        ["UnsafeOptionalAttributeAccess"]
    );
}

/// Empty set literals: accepted where they compare with a set, and never
/// a way to hide another error in the same policy.
#[test]
fn empty_set_literals_are_typed() {
    for condition in [
        "context.env == []",
        "context.env != []",
        "[] == context.env",
        "context.flags.containsAll([])",
        "[].containsAll(context.flags)",
        "context.flags.containsAny([])",
        "[].contains(context.bin)",
        "context.arguments has k && context.env == [] && context.depth > 0",
    ] {
        let policy = format!(
            "forbid (principal, action in Agentum::Action::\"program\", resource)\nwhen {{ {condition} }};\n"
        );
        let diagnostics = check(&policy);
        assert!(
            errors(&diagnostics).is_empty(),
            "{condition}: {diagnostics:#?}"
        );
    }
    // A typo next to an empty set is still an error, with its position.
    let policy = "forbid (principal, action in Agentum::Action::\"program\", resource)\nwhen { context.env == [] && context.remote.targts == [] };\n";
    let diagnostics = check(policy);
    let errs = errors(&diagnostics);
    assert_eq!(codes(&errs), ["UnsafeAttributeAccess"], "{diagnostics:#?}");
    assert_eq!(
        (errs[0].line, errs[0].column),
        (Some(2), Some(position(policy, "context.remote.targts").1))
    );
    // Comparing a non-set with `[]` is a type error, not a pass.
    let policy = "forbid (principal, action in Agentum::Action::\"program\", resource)\nwhen { context.bin == [] };\n";
    assert!(!errors(&check(policy)).is_empty());
    // A guard in front of the empty set keeps protecting what follows.
    let policy = "forbid (principal, action == Agentum::Action::\"tool:Write\", resource)\nwhen { context.arguments has file_path && context.env == [] && context.arguments.file_path like \"/etc/*\" };\n";
    assert!(check(policy).is_empty(), "{:#?}", check(policy));
    // An empty set with no typed form stays an error.
    let policy = "forbid (principal, action in Agentum::Action::\"program\", resource)\nwhen { (if context.dynamic_args then [] else context.env).contains(\"x\") };\n";
    assert_eq!(codes(&errors(&check(policy))), ["EmptySetForbidden"]);
}

#[test]
fn validation_mode_parses() {
    assert_eq!(
        ValidationMode::parse(" Enforce "),
        Some(ValidationMode::Enforce)
    );
    assert_eq!(ValidationMode::parse("warn"), Some(ValidationMode::Warn));
    assert_eq!(ValidationMode::parse("OFF"), Some(ValidationMode::Off));
    assert_eq!(ValidationMode::parse("strict"), None);
    assert_eq!(ValidationMode::default(), ValidationMode::Warn);
    for mode in [
        ValidationMode::Off,
        ValidationMode::Warn,
        ValidationMode::Enforce,
    ] {
        assert_eq!(ValidationMode::parse(mode.as_str()), Some(mode));
        assert_eq!(
            serde_json::to_value(mode).unwrap(),
            serde_json::Value::String(mode.as_str().to_string())
        );
    }
}

/// The overlay is the bundle's wire shape (`schema_overlay` +
/// `tool_descriptors`), and a diagnostic serialises as a superset of the
/// pre-R23 422 payload (`severity`, `message`, `policy_id`).
#[test]
fn wire_shapes() {
    let overlay: SchemaOverlay = serde_json::from_value(serde_json::json!({
        "dimensions": [
            { "attribute": "account", "type": "String" },
            { "attribute": "seats", "type": "Long" },
            { "attribute": "beta", "type": "Boolean" },
            { "attribute": "env", "type": "String", "enum": ["prod", "dev"] }
        ]
    }))
    .unwrap();
    assert_eq!(overlay.dimensions.len(), 4);
    assert_eq!(overlay.dimensions[2].ty, OverlayType::Bool);
    assert_eq!(
        overlay.dimensions[3].enum_values.as_deref(),
        Some(&["prod".to_string(), "dev".to_string()][..])
    );
    assert!(overlay.descriptors.is_empty());

    let diagnostics = check("permit (principal, action, resource) when { context.bim == \"x\" };");
    let json = serde_json::to_value(&diagnostics[0]).unwrap();
    assert_eq!(json["severity"], "error");
    assert_eq!(json["policy_id"], "policy0");
    assert_eq!(json["code"], "UnsafeAttributeAccess");
    assert_eq!(json["line"], 1);
    assert!(json["message"].is_string() && json["column"].is_number());
    assert!(has_errors(&diagnostics));
}

/// The base schema with an overlay is a schema a built context conforms
/// to (the conformance check every plane's builder is held to).
#[test]
fn built_contexts_conform_to_the_schema() {
    use agentum_policy_model::context::{CallMeta, Ctx, Plane};
    let overlay = SchemaOverlay {
        dimensions: vec![dim("account", OverlayType::String)],
        descriptors: Vec::new(),
    };
    let base = PolicySchema::base().unwrap();
    let schema = base.cedar_schema(&SchemaOverlay::default()).unwrap();
    assert!(base.cedar_schema(&overlay).is_ok());
    assert_eq!(PolicySchema::version(), 3);
    let action_type = EntityTypeName::from_str(ACTION_TYPE).unwrap();
    for plane in Plane::ALL {
        for family in Family::ACTIVE {
            let built = Ctx::new(*plane, *family, &CallMeta::default()).finish();
            let context = Context::from_json_value(built.value, None).unwrap();
            let action = EntityUid::from_type_name_and_id(
                action_type.clone(),
                EntityId::new(family.representative_action()),
            );
            context
                .validate(&schema, &action)
                .unwrap_or_else(|e| panic!("{plane:?} / {family:?}: {e}"));
        }
    }
}

mod normalize {
    use super::*;

    fn uid(type_name: &str, id: &str) -> EntityUid {
        EntityUid::from_type_name_and_id(
            EntityTypeName::from_str(type_name).unwrap(),
            EntityId::new(id),
        )
    }

    fn decide(set: &PolicySet, action: &str, context: &Value) -> (Decision, Vec<String>) {
        let action = uid(ACTION_TYPE, action);
        let entities = crate::entities::action_hierarchy_entities_for(&action, context).unwrap();
        let cedar_context = match context {
            Value::Null => Context::empty(),
            other => Context::from_json_value(other.clone(), None).unwrap(),
        };
        let request = Request::new(
            uid("Agentum::Agent", "A"),
            action,
            uid("Agentum::Resource", "*"),
            cedar_context,
            None,
        )
        .unwrap();
        let response = Authorizer::new().is_authorized(&request, set, &entities);
        let mut reasons: Vec<String> = response
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        reasons.sort();
        (response.decision(), reasons)
    }

    #[test]
    fn canonical_eq_becomes_in_and_keeps_ids_and_annotations() {
        let text = r#"
@advice("require_hitl:approvals=2")
@id("create-issue")
permit (principal == Agentum::Agent::"A", action == Agentum::Action::"tool:mcp:github:create_issue", resource)
when { context.mcp.registered };

forbid (principal, action == Agentum::Action::"http:delete", resource);

permit (principal, action in [Agentum::Action::"tool:mcp:github:*"], resource);
"#;
        let set = PolicySet::from_str(text).unwrap();
        let normalized = normalize_action_scopes(&set).unwrap();

        let ids = |s: &PolicySet| {
            let mut v: Vec<String> = s.policies().map(|p| p.id().to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(ids(&set), ids(&normalized));
        assert_eq!(ids(&normalized), ["policy0", "policy1", "policy2"]);

        let p0 = normalized.policy(&PolicyId::new("policy0")).unwrap();
        match p0.action_constraint() {
            ActionConstraint::In(uids) => {
                assert_eq!(uids, vec![uid(ACTION_TYPE, "tool:mcp:github:create_issue")]);
            }
            other => panic!("expected `in`, got {other:?}"),
        }
        assert_eq!(p0.annotation("advice"), Some("require_hitl:approvals=2"));
        assert_eq!(p0.annotation("id"), Some("create-issue"));
        assert_eq!(p0.effect(), cedar_policy::Effect::Permit);
        let p1 = normalized.policy(&PolicyId::new("policy1")).unwrap();
        assert!(matches!(p1.action_constraint(), ActionConstraint::In(_)));
        assert_eq!(p1.effect(), cedar_policy::Effect::Forbid);

        // The rewritten rule matches its wire requests; the original
        // never did.
        let context = serde_json::json!({ "mcp": { "server": "github", "tool": "create_issue", "registered": true } });
        for action in ["tool:mcp__github__create_issue", "mcp.tool.call"] {
            assert_eq!(
                decide(&normalized, action, &context).0,
                Decision::Allow,
                "{action}"
            );
        }
        let original_only_eq = PolicySet::from_str(
            "permit (principal, action == Agentum::Action::\"tool:mcp:github:create_issue\", resource);",
        )
        .unwrap();
        assert_eq!(
            decide(&original_only_eq, "mcp.tool.call", &context).0,
            Decision::Deny
        );
        assert_eq!(
            decide(
                &normalize_action_scopes(&original_only_eq).unwrap(),
                "mcp.tool.call",
                &context
            )
            .0,
            Decision::Allow
        );
        // `http:delete` forbids the wire request `http.delete`.
        let http = PolicySet::from_str(
            "permit (principal, action, resource);\nforbid (principal, action == Agentum::Action::\"http:delete\", resource);",
        )
        .unwrap();
        assert_eq!(
            decide(&http, "http.delete", &Value::Null).0,
            Decision::Allow
        );
        let http = normalize_action_scopes(&http).unwrap();
        assert_eq!(decide(&http, "http.delete", &Value::Null).0, Decision::Deny);
        assert_eq!(decide(&http, "http.get", &Value::Null).0, Decision::Allow);
    }

    #[test]
    fn non_canonical_eq_untouched() {
        let text = r#"
permit (principal, action == Agentum::Action::"tool", resource);
permit (principal, action == Agentum::Action::"tool:Read", resource);
permit (principal, action == Agentum::Action::"tool:bash:kubectl:*", resource);
permit (principal, action == Agentum::Action::"tool:mcp:github:*", resource);
permit (principal, action == Agentum::Action::"mcp.tool.call", resource);
permit (principal, action == Lupid::Action::"tool:mcp:github:create_issue", resource);
permit (principal, action, resource) when { context has never };
"#;
        let set = PolicySet::from_str(text).unwrap();
        let normalized = normalize_action_scopes(&set).unwrap();
        assert_eq!(set.policies().count(), normalized.policies().count());
        for policy in set.policies() {
            let after = normalized.policy(policy.id()).unwrap();
            assert_eq!(
                format!("{:?}", policy.action_constraint()),
                format!("{:?}", after.action_constraint()),
                "{}",
                policy.id()
            );
            // Untouched policies keep their text.
            assert_eq!(policy.to_string(), after.to_string());
        }
        // `action == Action::"tool"` is NOT widened: a tool call is not
        // the umbrella.
        assert_eq!(
            decide(&normalized, "tool:Write", &Value::Null).0,
            Decision::Deny
        );
        assert_eq!(
            decide(&normalized, "tool:Read", &Value::Null).0,
            Decision::Allow
        );
    }

    /// A deterministic pseudo-random stream (no test dependency).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next() as usize) % items.len()]
        }
        fn chance(&mut self, one_in: u64) -> bool {
            self.next().is_multiple_of(one_in)
        }
    }

    /// Every action id a policy text names, plus requests it does not.
    fn action_pool(text: &str) -> Vec<String> {
        let mut pool: Vec<String> = text
            .split("Agentum::Action::\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .filter(|id| id_kind(id) == IdKind::Request)
            .map(str::to_string)
            .collect();
        for extra in [
            "tool:bash",
            "tool:Read",
            "tool:Write",
            "tool:bash:kubectl:get",
            "tool:bash:kubectl:delete",
            "tool:bash:aws:ssm:send-command",
            "tool:bash:@ssm:ls",
            "tool:bash:@ssm:rm",
            "tool:bash:@unanalyzable",
            "tool:Bash:ls",
            "tool:mcp__github__create_issue",
            "tool:create_issue",
            "mcp.tool.call",
            "mcp.tools.list",
            "http.get",
            "http.delete",
            "llm:chat.completion",
            "ws.connect",
            "invoke",
        ] {
            pool.push(extra.to_string());
        }
        pool.sort();
        pool.dedup();
        pool
    }

    fn random_context(rng: &mut Lcg) -> Value {
        use agentum_policy_model::context::{CallMeta, Ctx, Plane};
        let family = *rng.pick(Family::ACTIVE);
        let plane = *rng.pick(Plane::ALL);
        let mut context = Ctx::new(plane, family, &CallMeta::default()).finish().value;
        let words = [
            "",
            "aws",
            "kubectl",
            "ssm",
            "r0",
            "infra",
            "get",
            "status",
            "secrets",
            "--version",
            "--cli-input-json",
            "-f",
            "GET",
            "POST",
            "prod",
            "github",
            "create_issue",
        ];
        let obj = context.as_object_mut().expect("a context is an object");
        for key in ["bin", "verb", "subverb", "cwd"] {
            if rng.chance(2) {
                obj.insert(
                    key.to_string(),
                    Value::String((*rng.pick(&words)).to_string()),
                );
            }
        }
        for key in ["flags", "args", "env", "floor", "via"] {
            if rng.chance(2) {
                let n = rng.next() % 3;
                let set: Vec<Value> = (0..n)
                    .map(|_| Value::String((*rng.pick(&words)).to_string()))
                    .collect();
                obj.insert(key.to_string(), Value::Array(set));
            }
        }
        obj.insert("dynamic_args".to_string(), Value::Bool(rng.chance(3)));
        for (record, key) in [
            ("aws", "service"),
            ("aws", "profile"),
            ("kube", "context"),
            ("kube", "subverb"),
            ("remote", "document"),
            ("remote", "via"),
        ] {
            if rng.chance(2) {
                if let Some(r) = obj.get_mut(record).and_then(Value::as_object_mut) {
                    r.insert(
                        key.to_string(),
                        Value::String((*rng.pick(&words)).to_string()),
                    );
                }
            }
        }
        for (record, key) in [
            ("aws", "read_only"),
            ("aws", "secret_access"),
            ("kube", "raw"),
            ("kube", "credential_override"),
            ("net", "insecure"),
        ] {
            if let Some(r) = obj.get_mut(record).and_then(Value::as_object_mut) {
                r.insert(key.to_string(), Value::Bool(rng.chance(2)));
            }
        }
        if rng.chance(2) {
            let server = *rng.pick(&["github", "~github", "gitlab"]);
            let tool = *rng.pick(&["create_issue", "delete_repo"]);
            if let Some(mcp) = obj.get_mut("mcp").and_then(Value::as_object_mut) {
                mcp.insert("server".to_string(), Value::String(server.to_string()));
                mcp.insert("tool".to_string(), Value::String(tool.to_string()));
                mcp.insert(
                    "registered".to_string(),
                    Value::Bool(!server.starts_with('~')),
                );
            }
        }
        context
    }

    /// Property: normalization never changes a decision of a shipped
    /// policy (200 random requests each), and for a policy that has a
    /// canonical `==`, the normalized set decides like the same policy
    /// written with `in` by hand.
    #[test]
    fn roundtrip_shipped_policies_decide_identically() {
        const CANONICAL_EQ: &str = r#"
permit (principal, action in [Agentum::Action::"tool", Agentum::Action::"mcp", Agentum::Action::"http"], resource);
forbid (principal, action == Agentum::Action::"tool:mcp:github:delete_repo", resource);
forbid (principal, action == Agentum::Action::"http:delete", resource) when { context.plane != "sdk" };
@advice("require_hitl")
forbid (principal, action == Agentum::Action::"tool:mcp:github:create_issue", resource) unless { context.mcp.registered };
"#;
        let by_hand = CANONICAL_EQ
            .replace(
                "action == Agentum::Action::\"tool:mcp:github:delete_repo\"",
                "action in [Agentum::Action::\"tool:mcp:github:delete_repo\"]",
            )
            .replace(
                "action == Agentum::Action::\"http:delete\"",
                "action in [Agentum::Action::\"http:delete\"]",
            )
            .replace(
                "action == Agentum::Action::\"tool:mcp:github:create_issue\"",
                "action in [Agentum::Action::\"tool:mcp:github:create_issue\"]",
            );
        assert_ne!(by_hand, CANONICAL_EQ);

        // Every shipped policy with the canonical `==` rules appended, so
        // the rewrite runs on realistic text (annotations, `is`/`in`
        // principal scopes, `unless`, HITL advice, empty set literals)
        // and its forbids meet the shipped permits. A shipped policy
        // alone has no canonical `==`: normalizing it returns it as it
        // is (`nothing_to_rewrite_returns_the_same_policies`).
        let canonical_forbids: String = CANONICAL_EQ
            .lines()
            .filter(|l| !l.starts_with("permit"))
            .collect::<Vec<_>>()
            .join("\n");
        let forbids_by_hand: String = by_hand
            .lines()
            .filter(|l| !l.starts_with("permit"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut cases: Vec<(&str, String, String)> = [
            ("sre-agent", SRE_AGENT),
            ("sre-agent-observe", SRE_AGENT_OBSERVE),
            ("endpoint_default", ENDPOINT_DEFAULT),
            ("endpoint_default_v1", ENDPOINT_DEFAULT_V1),
            ("default_permit", DEFAULT_PERMIT_POLICY),
        ]
        .into_iter()
        .map(|(label, shipped)| {
            let shipped = shipped.replace("<AGENT_ID>", "A");
            (
                label,
                format!("{shipped}\n{canonical_forbids}\n"),
                format!("{shipped}\n{forbids_by_hand}\n"),
            )
        })
        .collect();
        cases.push(("canonical ==", CANONICAL_EQ.to_string(), by_hand.clone()));
        let mut rng = Lcg(0x5EED_0023);
        for (label, text, reference_text) in &cases {
            let set = PolicySet::from_str(text).unwrap();
            let normalized = normalize_action_scopes(&set).unwrap();
            // The rewrite ran: the canonical scopes (and only they) changed.
            let rewritten = set
                .policies()
                .filter(|p| {
                    normalized
                        .policy(p.id())
                        .is_some_and(|n| n.action_constraint() != p.action_constraint())
                })
                .count();
            assert_eq!(rewritten, 3, "{label}: three canonical `==` scopes");
            assert_eq!(
                normalized.policies().count(),
                set.policies().count(),
                "{label}"
            );
            let reference = PolicySet::from_str(reference_text).unwrap();
            let pool = action_pool(text);
            let (mut allows, mut denies) = (0u32, 0u32);
            for i in 0..200 {
                let action = rng.pick(&pool).clone();
                let context = random_context(&mut rng);
                let want = decide(&reference, &action, &context);
                let got = decide(&normalized, &action, &context);
                assert_eq!(got, want, "{label} #{i}: {action} with {context}");
                match got.0 {
                    Decision::Allow => allows += 1,
                    Decision::Deny => denies += 1,
                }
            }
            // The sample is not one-sided for the policies with rules on
            // both sides (a property that only ever saw denies proves
            // little).
            if *label != "default_permit" {
                assert!(denies > 0, "{label}: no deny in the sample");
            }
            if matches!(
                *label,
                "sre-agent-observe" | "endpoint_default" | "canonical =="
            ) {
                assert!(allows > 0, "{label}: no allow in the sample");
            }
        }
    }

    #[test]
    fn nothing_to_rewrite_returns_the_same_policies() {
        let set = PolicySet::from_str(&SRE_AGENT.replace("<AGENT_ID>", "A")).unwrap();
        let normalized = normalize_action_scopes(&set).unwrap();
        assert_eq!(set.policies().count(), normalized.policies().count());
        for policy in set.policies() {
            assert_eq!(
                normalized.policy(policy.id()).map(ToString::to_string),
                Some(policy.to_string())
            );
        }
        assert_eq!(
            normalize_action_scopes(&PolicySet::new())
                .unwrap()
                .policies()
                .count(),
            0
        );
    }
}

/// The per-context-type check (`Layout::Coalesced`) finds exactly what the
/// per-action check (`Layout::Full`) finds: same codes, severities,
/// policies and positions, for clean policies, broken ones, every overlay
/// kind, and rules that read `action` (checked per action either way).
#[test]
fn coalesced_layout_finds_what_the_per_action_check_finds() {
    type Key = (
        DiagnosticSeverity,
        String,
        Option<String>,
        Option<u32>,
        Option<u32>,
        Option<u32>,
        Option<u32>,
    );
    fn keys(diagnostics: Vec<PolicyDiagnostic>) -> Vec<Key> {
        diagnostics
            .into_iter()
            .map(|d| {
                (
                    d.severity,
                    d.code,
                    d.policy_id,
                    d.line,
                    d.column,
                    d.end_line,
                    d.end_column,
                )
            })
            .collect()
    }

    const SNIPPETS: &[&str] = &[
        // Typos, wrong types, unguarded optionals, in every scope form.
        "forbid (principal, action, resource) when { context.remote.targts.contains(\"i-0\") };",
        "forbid (principal, action, resource) when { context.depth == \"1\" };",
        "forbid (principal, action in Agentum::Action::\"tool:bash:*\", resource) when { context.args like \"x\" };",
        "forbid (principal, action == Agentum::Action::\"tool:bash:ls\", resource) when { context.flags.contains(1) };",
        "forbid (principal, action == Agentum::Action::\"tool:Write\", resource) when { context.arguments.file_path like \"/etc/*\" };",
        "forbid (principal, action == Agentum::Action::\"tool:Write\", resource) when { context.arguments has file_path && context.arguments.file_path > 3 };",
        "forbid (principal, action in Agentum::Action::\"tool\", resource) when { context.arguments has file_path && context.arguments.file_path like \"/etc/*\" };",
        "forbid (principal, action, resource) when { context.arguments has file_path && context.arguments.file_path like \"/etc/*\" };",
        "forbid (principal, action, resource) when { context.arguments.file_path like \"/etc/*\" };",
        "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource) when { context.flag_values has \"--unit\" && [\"nginx\"].containsAll(context.flag_values[\"--unit\"]) };",
        "permit (principal, action == Agentum::Action::\"tool:bash:journalctl\", resource) when { [\"nginx\"].containsAll(context.flag_values[\"--untt\"]) };",
        "permit (principal, action in Agentum::Action::\"tool:bash:kubectl:*\", resource) when { context.flag_values has \"--unit\" && context.flag_values[\"--unit\"].contains(\"x\") };",
        "permit (principal, action in Agentum::Action::\"tool:bash:*\", resource) when { context.flag_values has \"--unit\" && context.flag_values[\"--unit\"] == \"x\" };",
        "forbid (principal, action, resource) when { context.flag_values has \"--unit\" };",
        "permit (principal, action in [Agentum::Action::\"tool:bash:aws:ssm\", Agentum::Action::\"tool:bash:aws:*\"], resource) when { context.aws.read_only };",
        "permit (principal, action == Agentum::Action::\"tool:bash:aws:ssm:send-command\", resource);",
        // Scopes that can never match, namespaces, the vocabulary.
        "permit (principal, action == Agentum::Action::\"tool\", resource);",
        "permit (principal, action == Agentum::Action::\"tool:bash:*\", resource);",
        "permit (principal, action == Lupid::Action::\"invoke\", resource);",
        "permit (principal, action in [Agentum::Action::\"tool:bash:kubectl:*:x\", Agentum::Action::\"tool:Read\"], resource);",
        "permit (principal, action == Agentum::Action::\"invoke\", resource) when { context.plane == \"sdk\" };",
        "permit (principal, action in [Agentum::Action::\"prompt\", Agentum::Action::\"mcp\"], resource) when { context.mcp.registered };",
        "forbid (principal, action == Agentum::Action::\"tool:mcp:github:create_issue\", resource) when { context.arguments has priority && context.arguments.priority like \"1*\" };",
        "forbid (principal, action in Agentum::Action::\"tool:mcp:github:*\", resource) unless { context.mcp.registered };",
        "forbid (principal, action in Agentum::Action::\"http:get\", resource) when { context.kube.namespace == \"prod\" };",
        // Empty set literals, `has` on records, impossible rules.
        "forbid (principal, action, resource) when { context.env == [] && context has kube && context.kube.raw };",
        "forbid (principal, action, resource) when { context.env.containsAll([]) || [].contains(context.bin) };",
        "permit (principal, action == Agentum::Action::\"tool:Read\", resource) when { context has nope };",
        // Identity dimensions and user attributes.
        "permit (principal, action == Agentum::Action::\"tool:Read\", resource) when { context.account == \"acme\" && principal.account == \"acme\" };",
        "permit (principal, action, resource) when { context.seats > 3 && context.environment == \"stage\" };",
        "permit (principal, action, resource) when { context has user && context.user.attributes has team && context.user.attributes.team == \"sre\" };",
        // Rules that read `action`: checked per action.
        "forbid (principal, action, resource) when { action == Agentum::Action::\"tool:bash:rm\" && context.bim == \"x\" };",
        "forbid (principal, action in Agentum::Action::\"tool:bash:*\", resource) when { action in Agentum::Action::\"tool:bash:kubectl:*\" && context.flag_values has \"--namespace\" };",
        // `context` as a whole.
        "forbid (principal, action, resource) when { context == {} };",
    ];
    let descriptors: Vec<ToolDescriptor> = serde_json::from_value(serde_json::json!([
        {
            "id": "mcp:github/create_issue", "source": "operator", "kind": "mcp",
            "match": { "mcp": { "server": "github", "tool": "create_issue" } },
            "args": { "repo": { "type": "string" }, "priority": { "type": "long" } }
        },
        {
            "id": "op:deploy", "source": "operator", "kind": "tool",
            "match": { "names": ["deploy"] },
            "args": { "env": { "type": "string" } }
        }
    ]))
    .expect("descriptors parse");
    let overlays = [
        SchemaOverlay::default(),
        SchemaOverlay {
            dimensions: vec![
                dim("account", OverlayType::String),
                dim("seats", OverlayType::Long),
                OverlayDim {
                    attribute: "environment".to_string(),
                    ty: OverlayType::String,
                    enum_values: Some(vec!["prod".to_string(), "dev".to_string()]),
                },
            ],
            descriptors,
        },
    ];
    let mut texts: Vec<String> = SNIPPETS.iter().map(|s| (*s).to_string()).collect();
    // Every snippet in one set: rules see each other's actions.
    texts.push(SNIPPETS.join("\n"));
    // The shipped policies (slow per action in a debug build: once), and
    // every snippet in front of the largest.
    let shipped: Vec<String> = [
        SRE_AGENT,
        SRE_AGENT_OBSERVE,
        ENDPOINT_DEFAULT,
        ENDPOINT_DEFAULT_V1,
        DEFAULT_PERMIT_POLICY,
    ]
    .iter()
    .map(|t| t.replace("<AGENT_ID>", "A"))
    .chain(std::iter::once(format!(
        "{}\n{}",
        SNIPPETS.join("\n"),
        SRE_AGENT.replace("<AGENT_ID>", "A")
    )))
    .collect();

    let lenient = ValidateOptions {
        lenient_unknown_attributes: true,
        ..ValidateOptions::default()
    };
    let default_options = ValidateOptions::default();
    let mut runs: Vec<(&SchemaOverlay, &ValidateOptions, &String)> = Vec::new();
    for overlay in &overlays {
        for options in [&default_options, &lenient] {
            runs.extend(texts.iter().map(|text| (overlay, options, text)));
        }
    }
    runs.extend(
        shipped
            .iter()
            .map(|text| (&overlays[1], &default_options, text)),
    );
    let mut compared_errors = 0usize;
    for (overlay, options, text) in runs {
        let full = validate_impl(text, overlay, options, false).unwrap();
        let coalesced = validate_impl(text, overlay, options, true).unwrap();
        compared_errors += full.iter().filter(|d| d.is_error()).count();
        assert_eq!(
            keys(coalesced.clone()),
            keys(full.clone()),
            "{text}\ncoalesced: {coalesced:#?}\nfull: {full:#?}"
        );
    }
    assert!(
        compared_errors > 40,
        "the corpus has errors to compare: {compared_errors}"
    );
}

/// R23 Verification 5: what one validation of the shipped policies costs.
/// Run in release: `cargo test --release -p agentum-authz-core
/// validation_cost -- --ignored --nocapture`.
#[test]
#[ignore = "timing; run in release"]
fn validation_cost() {
    use std::time::{Duration, Instant};
    let mut slowest = Duration::ZERO;
    for (label, text) in [
        ("sre-agent.cedar", SRE_AGENT),
        ("sre-agent-observe.cedar", SRE_AGENT_OBSERVE),
        ("endpoint_default.cedar", ENDPOINT_DEFAULT),
        ("endpoint_default_v1.cedar", ENDPOINT_DEFAULT_V1),
    ] {
        let text = text.replace("<AGENT_ID>", "A");
        let mut runs: Vec<Duration> = (0..5)
            .map(|_| {
                let t = Instant::now();
                let diagnostics = validate(&text, &SchemaOverlay::default()).unwrap();
                assert!(!has_errors(&diagnostics));
                t.elapsed()
            })
            .collect();
        runs.sort();
        eprintln!(
            "validation_cost {label}: median {:?}, min {:?}, max {:?}",
            runs[2], runs[0], runs[4]
        );
        slowest = slowest.max(runs[2]);
    }
    if !cfg!(debug_assertions) {
        // A guard against the per-action fan-out coming back (it cost
        // ~600 ms for sre-agent.cedar), not the budget itself.
        assert!(slowest < Duration::from_millis(200), "{slowest:?}");
    }
}
