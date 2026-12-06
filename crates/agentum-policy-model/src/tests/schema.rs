use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Schema, ValidationMode,
    Validator,
};
use serde_json::{json, Value};

use crate::action::{ancestor_edges, Family, McpIdentity};
use crate::context::{CallMeta, Ctx, HttpMeta, McpHint, Plane, CONTEXT_FIELDS};
use crate::facet::Ty;
use crate::schema_gen::*;

const SCHEMA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/");

#[test]
fn schema_gate() {
    let files = [
        ("agentum.cedarschema", cedarschema()),
        ("agentum.schema.meta.json", meta_json()),
    ];
    if std::env::var("UPDATE_SCHEMA").is_ok_and(|v| v == "1") {
        for (name, content) in &files {
            std::fs::write(format!("{SCHEMA_DIR}{name}"), content).expect("write the schema file");
        }
        return;
    }
    for (name, content) in &files {
        let on_disk =
            std::fs::read_to_string(format!("{SCHEMA_DIR}{name}")).expect("read the schema file");
        assert!(
            on_disk == *content,
            "schema/{name} differs from the generator. Refresh it with:\n  \
             UPDATE_SCHEMA=1 cargo test -p agentum-policy-model schema_gate"
        );
    }
    // The copies compiled into the crate are the checked-in files.
    assert!(
        CEDARSCHEMA == cedarschema(),
        "rebuild after refreshing the schema"
    );
    assert!(
        META_JSON == meta_json(),
        "rebuild after refreshing the schema"
    );
    assert_eq!(
        schema_sha256(),
        crate::hash::sha256_hex(CEDARSCHEMA.as_bytes())
    );
    assert_eq!(schema_sha256().len(), 64);
    assert_eq!(crate::SCHEMA_VERSION, 3);
    // The generator is deterministic.
    assert_eq!(cedarschema(), cedarschema());
    assert_eq!(meta_json(), meta_json());
}

pub(super) fn schema() -> Schema {
    let (schema, warnings) =
        Schema::from_cedarschema_str(&cedarschema()).expect("the generated schema parses");
    let warnings: Vec<String> = warnings.map(|w| w.to_string()).collect();
    assert!(warnings.is_empty(), "{warnings:?}");
    schema
}

pub(super) fn action(id: &str) -> EntityUid {
    EntityUid::from_str(&format!(
        "Agentum::Action::{}",
        Value::String(id.to_string())
    ))
    .expect("action uid")
}

#[test]
fn schema_parses() {
    let schema = schema();
    let actions: Vec<String> = schema.actions().map(|a| a.to_string()).collect();
    for group in GROUP_ACTIONS {
        assert!(actions.contains(&action(group).to_string()), "{group}");
    }
    for family in REPRESENTED_FAMILIES {
        assert!(
            actions.contains(&action(family.representative_action()).to_string()),
            "{family:?}"
        );
    }
    let types: Vec<String> = schema.entity_types().map(|t| t.to_string()).collect();
    assert!(
        types.contains(&"Agentum::Agent".to_string())
            && types.contains(&"Agentum::Resource".to_string())
    );
    // One common type per record of the context.
    let text = cedarschema();
    for f in CONTEXT_FIELDS {
        if let Ty::Record(_) = f.ty {
            assert!(
                text.contains(&format!("  type {} = ", type_name(f.name))),
                "{}",
                f.name
            );
        }
    }
    assert_eq!(type_name("arguments_meta"), "ArgumentsMeta");
    assert!(text.contains("\"--unit\"?: Set<String>,"));
    assert!(text.contains("\"git.dir\"?: String,"));
    assert!(text.contains("\"user\"?: User,"));
    assert!(text.contains("action \"~program\" in [\"program\"] appliesTo"));
}

/// A context with something in every record (and in the two per-action
/// records the base schema types).
fn rich(plane: Plane, family: Family) -> Value {
    let user = json!({"id": "u1", "email": "a@example.com", "trust": "high", "attributes": {}});
    let meta = CallMeta {
        session_id: "s",
        user_id: "u1",
        trust_level: "high",
        session_active: true,
        user: Some(&user),
        http: Some(HttpMeta {
            method: "post",
            host: "h",
            path: "/p",
            scheme: "https",
            port: 8443,
            upstream_url: "https://h/p",
        }),
        mcp: Some(McpHint {
            transport: "http",
            host: "h",
            path: "/mcp",
            server_name: "github",
            server_url: "https://h/mcp",
            method: "tools/call",
            ..McpHint::default()
        }),
        ..CallMeta::default()
    };
    let mut c = Ctx::new(plane, family, &meta);
    c.tool = "bash".to_string();
    c.bin = "kubectl".to_string();
    c.verb = "get".to_string();
    c.depth = 2;
    c.via = vec!["sudo".to_string()];
    c.flags = vec!["-n".to_string()];
    c.args = vec!["pods".to_string()];
    c.env = vec!["KUBECONFIG".to_string()];
    c.floor = vec!["x".to_string()];
    c.reasons = vec!["y".to_string()];
    c.segment = "kubectl get pods".to_string();
    c.command = "kubectl get pods".to_string();
    c.remote.via = "ssm".to_string();
    c.remote.targets = vec!["i-1".to_string()];
    c.remote.profile = "r0".to_string();
    c.files.read = vec!["/etc/hosts".to_string()];
    c.files.write_count = 1;
    c.net.hosts = vec!["example.com".to_string()];
    c.kube.namespace = "prod".to_string();
    c.kube.resources = vec!["pods".to_string()];
    c.aws.service = "ssm".to_string();
    c.db.ops = vec!["select".to_string()];
    c.code.inline = true;
    c.opts.insert("git.dir".to_string(), "/repo".to_string());
    c.flag_values
        .insert("--namespace".to_string(), vec!["prod".to_string()]);
    c.flag_values
        .insert("--unit".to_string(), vec!["nginx".to_string()]);
    c.masked_flags = vec!["--token".to_string()];
    c.mcp.server = "github".to_string();
    c.mcp.registered = true;
    c.descriptor.known = true;
    c.arguments_meta.present = true;
    c.arguments_meta.keys = vec!["command".to_string()];
    c.arguments_text = "{}".to_string();
    c.arguments_hash = "abc".to_string();
    c.finish().value
}

/// Parse `value` as the context of `uid` and validate it against the
/// schema, as `Request::new` does.
pub(super) fn conforms(schema: &Schema, uid: &EntityUid, value: Value) -> Result<(), String> {
    let ctx = Context::from_json_value(value, Some((schema, uid))).map_err(|e| e.to_string())?;
    ctx.validate(schema, uid).map_err(|e| e.to_string())
}

#[test]
fn every_builder_output_conforms_to_the_schema() {
    let schema = schema();
    let meta = CallMeta::default();
    for plane in Plane::ALL {
        for family in REPRESENTED_FAMILIES {
            let uid = action(family.representative_action());
            let default = Ctx::new(*plane, *family, &meta).finish().value;
            for (what, value) in [("default", default), ("rich", rich(*plane, *family))] {
                let r = conforms(&schema, &uid, value);
                assert!(r.is_ok(), "{plane:?}/{family:?} {what}: {r:?}");
            }
        }
    }
    // The schema is not vacuous: a wrong type, a missing key and an
    // undeclared key are refused.
    let uid = action("~tool");
    let good = || {
        Ctx::new(Plane::Endpoint, Family::Tool, &meta)
            .finish()
            .value
    };
    let mut bad = good();
    bad["depth"] = json!("1");
    assert!(conforms(&schema, &uid, bad).is_err());
    let mut bad = good();
    bad["kube"]["namespace"] = json!(["x"]);
    assert!(conforms(&schema, &uid, bad).is_err());
    let mut missing = good();
    missing.as_object_mut().expect("object").remove("kube");
    assert!(conforms(&schema, &uid, missing).is_err());
    let mut extra = good();
    extra["no_such_key"] = json!(1);
    assert!(conforms(&schema, &uid, extra).is_err());
    // The base type of `arguments` is empty: a typed argument needs the
    // per-action type the validator adds from the tool's descriptor.
    let mut typed = good();
    typed["arguments"] = json!({"file_path": "/etc/x"});
    assert!(conforms(&schema, &uid, typed).is_err());
}

pub(super) fn validate(policy: &str) -> Vec<String> {
    let set = PolicySet::from_str(policy).expect("the policy parses");
    let result = Validator::new(schema()).validate(&set, ValidationMode::Strict);
    result.validation_errors().map(|e| e.to_string()).collect()
}

#[test]
fn policies_type_check_against_the_schema() {
    // Rules in the style of R23 §1.4, §3 and §5 on base-schema actions.
    let good = r#"
        forbid (principal, action in Agentum::Action::"program", resource)
        when { context.bin == "kubectl" && !["", "r0", "r1"].contains(context.kube.context) };

        forbid (principal, action in Agentum::Action::"tool", resource)
        when { context.arguments_text like "*.aws/credentials*" };

        forbid (principal, action in Agentum::Action::"tool", resource)
        when { context.arguments_meta.unparsed || context.arguments_meta.dropped.contains("/x") };

        permit (principal == Agentum::Agent::"A", action in Agentum::Action::"program", resource)
        when { context.flag_values has "--unit" && ["nginx", "redis"].containsAll(context.flag_values["--unit"]) &&
               !context.flags.containsAny(["-f", "--follow"]) };

        forbid (principal, action in Agentum::Action::"program", resource)
        unless { (context.remote.profile == "r0" && ["i-0aaa", "i-0bbb"].containsAll(context.remote.targets)) ||
                 context.remote.via == "" };

        // An unscoped rule is checked against every family (D3).
        forbid (principal, action, resource)
        when { context.bin == "aws" && context.files.write_count > 3 && context.v >= 3 };

        forbid (principal, action in Agentum::Action::"http", resource)
        when { context.http.port != 443 && context has user && context.user.id == "u" };

        permit (principal, action in Agentum::Action::"mcp", resource)
        when { context.mcp.registered && principal.capabilities.contains("cap.mcp") &&
               context.opts has "git.dir" && context.plane == "mcp_gateway" };
    "#;
    let errors = validate(good);
    assert!(errors.is_empty(), "{errors:?}");

    // What strict validation exists to catch.
    for bad in [
        r#"forbid (principal, action in Agentum::Action::"program", resource) when { context.remote.targts.contains("x") };"#,
        r#"forbid (principal, action in Agentum::Action::"program", resource) when { context.depth == "1" };"#,
        r#"forbid (principal, action in Agentum::Action::"program", resource) when { context.args like "x" };"#,
        r#"forbid (principal, action in Agentum::Action::"program", resource) when { context.flags.contains(1) };"#,
        r#"forbid (principal, action in Agentum::Action::"tool", resource) when { context.arguments.file_path like "/etc/*" };"#,
        r#"forbid (principal, action in Agentum::Action::"program", resource) when { context.flag_values["--untt"].contains("x") };"#,
        r#"forbid (principal, action in Agentum::Action::"http", resource) when { context.user.id == "u" };"#,
    ] {
        assert!(!validate(bad).is_empty(), "{bad}");
    }
}

/// The action entities `ancestor_edges` describes, as Cedar entities.
pub(super) fn action_entities(request: &str, mcp: Option<&McpIdentity>) -> Entities {
    let uid = |id: &str| json!({"type": "Agentum::Action", "id": id});
    let edges = ancestor_edges(request, mcp);
    let mut ids: Vec<String> = vec![request.to_string()];
    for (c, p) in &edges {
        for id in [c, p] {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    let records: Vec<Value> = ids
        .iter()
        .map(|id| {
            let parents: Vec<Value> = edges
                .iter()
                .filter(|(c, _)| c == id)
                .map(|(_, p)| uid(p))
                .collect();
            json!({"uid": uid(id), "attrs": {}, "parents": parents})
        })
        .collect();
    Entities::from_json_value(Value::Array(records), None).expect("entities")
}

pub(super) fn decide(
    policy: &str,
    request: &str,
    mcp: Option<&McpIdentity>,
    context: Value,
) -> Decision {
    let set = PolicySet::from_str(policy).expect("the policy parses");
    let req = Request::new(
        EntityUid::from_str(r#"Agentum::Agent::"A""#).expect("uid"),
        action(request),
        EntityUid::from_str(r#"Agentum::Resource::"*""#).expect("uid"),
        Context::from_json_value(context, None).expect("context"),
        None,
    )
    .expect("request");
    Authorizer::new()
        .is_authorized(&req, &set, &action_entities(request, mcp))
        .decision()
}

#[test]
fn edges_and_contexts_work_in_cedar() {
    let meta = CallMeta::default();
    let ctx = |family: Family| Ctx::new(Plane::Endpoint, family, &meta);

    // "Every kubectl verb" through the per-program group node.
    let policy = r#"permit (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
                    when { ["get", "describe"].contains(context.verb) };"#;
    let mut c = ctx(Family::Program);
    c.bin = "kubectl".to_string();
    c.verb = "get".to_string();
    let get = c.finish().value;
    assert_eq!(
        decide(policy, "tool:bash:kubectl:get", None, get.clone()),
        Decision::Allow
    );
    assert_eq!(
        decide(policy, "tool:bash:helm:get", None, get.clone()),
        Decision::Deny
    );
    assert_eq!(
        decide(policy, "tool:bash:@ssm:kubectl:get", None, get.clone()),
        Decision::Deny
    );
    // The `program` umbrella covers every shell tool; the old `tool`
    // umbrella still does not cover a program.
    let program = r#"permit (principal, action in Agentum::Action::"program", resource) when { context.bin == "kubectl" };"#;
    assert_eq!(
        decide(program, "tool:zsh:kubectl:delete", None, get.clone()),
        Decision::Allow
    );
    let tool = r#"permit (principal, action in Agentum::Action::"tool", resource);"#;
    assert_eq!(
        decide(tool, "tool:bash:kubectl:get", None, get.clone()),
        Decision::Deny
    );
    assert_eq!(
        decide(tool, "tool:Read", None, ctx(Family::Tool).finish().value),
        Decision::Allow
    );
    assert_eq!(
        decide(program, "tool:bash:@unanalyzable", None, get),
        Decision::Deny
    );

    // One MCP rule for every wire form; an unregistered server never matches it.
    let mcp = r#"permit (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
                 when { context.mcp.registered };"#;
    let github = McpIdentity::registered("github", "create_issue");
    let fake = McpIdentity::unregistered("github", "create_issue");
    let mut c = ctx(Family::McpTool);
    c.mcp.server = github.server.clone();
    c.mcp.tool = github.tool.clone();
    c.mcp.registered = true;
    let registered = c.finish().value;
    for request in [
        "tool:mcp__github__create_issue",
        "tool:create_issue",
        "mcp.tool.call",
        "tool:create_issue_mcp_github",
    ] {
        assert_eq!(
            decide(mcp, request, Some(&github), registered.clone()),
            Decision::Allow,
            "{request}"
        );
        assert_eq!(
            decide(mcp, request, Some(&fake), registered.clone()),
            Decision::Deny,
            "{request}"
        );
    }
    assert_eq!(
        decide(
            mcp,
            "tool:mcp__github__create_issue",
            None,
            registered.clone()
        ),
        Decision::Deny
    );
    // A forbid on the MCP root covers a wire name even without an identity.
    let forbid = r#"permit (principal, action, resource);
                    forbid (principal, action in Agentum::Action::"tool:mcp:*", resource) unless { context.mcp.registered };"#;
    let unregistered = ctx(Family::McpTool).finish().value;
    assert_eq!(
        decide(
            forbid,
            "tool:mcp__github__create_issue",
            None,
            unregistered.clone()
        ),
        Decision::Deny
    );
    assert_eq!(
        decide(forbid, "tool:Read", None, unregistered),
        Decision::Allow
    );
    assert_eq!(
        decide(
            forbid,
            "tool:mcp__github__create_issue",
            Some(&github),
            registered
        ),
        Decision::Allow
    );

    // `http.get` is a member of `http:get` and `http`.
    let http = r#"permit (principal, action in [Agentum::Action::"http:get"], resource);"#;
    let v = ctx(Family::Http).finish().value;
    assert_eq!(decide(http, "http.get", None, v.clone()), Decision::Allow);
    assert_eq!(decide(http, "http.post", None, v), Decision::Deny);
}

#[test]
fn meta_describes_the_model() {
    let m = meta();
    assert_eq!(m["version"], 3);
    assert_eq!(m["namespace"], "Agentum");
    let fields = m["fields"].as_array().expect("fields");
    let get = |path: &str| {
        fields
            .iter()
            .find(|f| f["path"] == path)
            .unwrap_or_else(|| panic!("no {path}"))
    };
    let ns = get("kube.namespace");
    assert_eq!(ns["type"], "String");
    assert_eq!(ns["families"], json!(["program"]));
    assert_eq!(ns["since"], 2);
    assert_eq!(ns["caps"], json!({"max_bytes": 512}));
    assert!(ns["doc"].as_str().is_some_and(|d| d.contains("namespace")));
    assert_eq!(get("remote.profile")["since"], 3);
    assert_eq!(get("files.read")["type"], "Set<String>");
    assert_eq!(get("files.read")["caps"]["max_elements"], 64);
    assert_eq!(get("arguments")["type"], "Record<arguments>");
    assert_eq!(get("user")["required"], false);
    assert_eq!(get("command")["caps"], json!({"max_bytes": 4096}));
    // Every fact has a description.
    for f in fields {
        assert!(
            f["doc"].as_str().is_some_and(|d| !d.is_empty()),
            "{}",
            f["path"]
        );
    }
    assert_eq!(
        m["families"].as_array().map(Vec::len),
        Some(Family::ALL.len())
    );
    assert_eq!(
        m["operators"]["Set<String>"],
        json!([
            "contains",
            "contains_any",
            "contains_all",
            "subset_of",
            "is_empty",
            "not_empty"
        ])
    );
    assert!(m["programs"]
        .as_array()
        .is_some_and(|p| p.iter().any(|x| x["bins"] == json!(["journalctl"]))));
    assert!(m["descriptors"]["builtin_ids"]
        .as_array()
        .is_some_and(|ids| ids.contains(&json!("builtin:claude-code/Bash"))));
    assert!(m["per_action"]["flag_values"]
        .as_array()
        .is_some_and(|f| f.contains(&json!("--unit"))));

    // The typed lookups the declarative compiler uses.
    assert_eq!(lookup_fact("kube.namespace"), Some(Ty::Str { max: 512 }));
    assert_eq!(lookup_fact("depth"), Some(Ty::Long));
    assert_eq!(lookup_fact("files.read"), Some(Ty::SetStr { max: 64 }));
    assert!(matches!(
        lookup_fact("arguments.repo"),
        Some(Ty::PerAction(_))
    ));
    assert!(matches!(
        lookup_fact("flag_values.--unit"),
        Some(Ty::PerAction(_))
    ));
    assert!(matches!(
        lookup_fact("opts.git.dir"),
        Some(Ty::PerAction(_))
    ));
    assert!(matches!(lookup_fact("kube"), Some(Ty::Record(_))));
    for missing in ["kube.namspace", "nope", "kube.namespace.x", "bin.x", ""] {
        assert_eq!(lookup_fact(missing), None, "{missing}");
    }
    assert_eq!(operators_for(&Ty::Bool), &["is_true", "is_false"]);
    assert!(operators_for(&Ty::Str { max: 512 }).contains(&"like"));
    assert!(!operators_for(&Ty::Long).contains(&"like"));
}

#[test]
fn strict_mode_notes_for_rule_authors() {
    // Two things the R23 examples do that strict validation refuses.
    // 1. An empty set literal has no element type: write `.isEmpty()`.
    let empty_literal = r#"forbid (principal, action in Agentum::Action::"tool", resource)
                           when { context.arguments_meta.dropped != [] };"#;
    assert!(!validate(empty_literal).is_empty());
    let is_empty = r#"forbid (principal, action in Agentum::Action::"tool", resource)
                      when { !context.arguments_meta.dropped.isEmpty() };"#;
    assert!(validate(is_empty).is_empty(), "{:?}", validate(is_empty));
    // 2. A group node no declared request is a member of applies to
    //    nothing in the BASE schema: the validator must declare a
    //    representative member for `tool:mcp:*` (as it does for every
    //    group a policy names) before it type-checks such a rule.
    let mcp_root = r#"forbid (principal, action in Agentum::Action::"tool:mcp:*", resource)
                      unless { context.mcp.registered };"#;
    assert!(!validate(mcp_root).is_empty());
}
