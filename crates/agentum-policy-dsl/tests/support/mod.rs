//! Test support (R23): check compiled Cedar the way the engines will.
//!
//! Shared by the integration tests (`mod support;`) and by the unit tests
//! of the crate (`lib.rs` includes this file under `#[cfg(test)]`), so one
//! harness judges every compiler output.
//!
//! Three things an engine does with a policy are mirrored here with
//! `cedar-policy` and `agentum-policy-model` alone:
//!
//! 1. **Canonical scopes** ([`normalized`]): `action == <canonical id>`
//!    becomes `action in [<canonical id>]`, because a canonical id is never
//!    the action of a request (R23 §1.3).
//! 2. **Schema validation** ([`schema_errors`]): the generated base schema
//!    (`agentum.cedarschema`) plus a declaration for every action a policy
//!    names, with the membership edges of the action vocabulary, validated
//!    in strict mode (R23 §6.2 steps 2 to 5).
//! 3. **A decision** ([`decide`]): the action entities come from
//!    `ancestor_edges`, the context from the model's own context builder.
//!
//! `agentum-authz-core::schema::validate` (R23 WP-B) is the production
//! form of (1) and (2); it did not exist when this lane was written.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use agentum_policy_model::action::{
    ancestor_edges, id_kind, is_canonical_only, parse_canonical_mcp, IdKind, McpIdentity,
    GROUP_SEGMENT, MCP_PREFIX, MCP_ROOT, REPRESENTATIVE_SEGMENT,
};
use agentum_policy_model::schema_gen::{CEDARSCHEMA, GROUP_ACTIONS};
use cedar_policy::{
    ActionConstraint, Authorizer, Context, Decision, Entities, EntityUid, Policy, PolicySet,
    Request, Schema, ValidationMode, Validator,
};
use serde_json::{json, Value};

const ACTION_TYPE: &str = "Agentum::Action";

/// What a validation knows beyond the base schema.
#[derive(Debug, Clone, Copy, Default)]
pub struct Overlay<'a> {
    /// Declared tool arguments: name and Cedar type (`("amount", "Long")`).
    /// Every one is optional, as in a schema built from a tool descriptor.
    pub arguments: &'a [(&'a str, &'a str)],
}

/// Parse `src` and rewrite `action == <canonical id>` to
/// `action in [<canonical id>]`, as the engines do at load.
pub fn normalized(src: &str) -> PolicySet {
    let set = PolicySet::from_str(src).unwrap_or_else(|e| panic!("Cedar parses: {e}\n{src}"));
    let mut out = PolicySet::new();
    for policy in set.policies() {
        let rewritten = match policy.action_constraint() {
            ActionConstraint::Eq(uid) if is_canonical_only(uid.id().unescaped()) => {
                let mut est = policy.to_json().expect("policy to JSON");
                est["action"] = json!({
                    "op": "in",
                    "entities": [{ "type": ACTION_TYPE, "id": uid.id().unescaped() }],
                });
                Policy::from_json(Some(policy.id().clone()), est).expect("policy from JSON")
            }
            _ => policy.clone(),
        };
        out.add(rewritten).expect("policy ids are unique");
    }
    out
}

/// Every action id the scopes of `set` name.
fn scope_action_ids(set: &PolicySet) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for policy in set.policies() {
        let uids = match policy.action_constraint() {
            ActionConstraint::Any => Vec::new(),
            ActionConstraint::Eq(uid) => vec![uid],
            ActionConstraint::In(uids) => uids,
        };
        for uid in uids {
            assert_eq!(
                uid.type_name().to_string(),
                ACTION_TYPE,
                "an action outside the Agentum namespace can never match"
            );
            ids.insert(uid.id().unescaped().to_string());
        }
    }
    ids
}

#[derive(Debug, Default)]
struct Decl {
    parents: BTreeSet<String>,
    applies: bool,
}

/// Declare the request `request` and every ancestor the vocabulary gives
/// it.
fn declare(decls: &mut BTreeMap<String, Decl>, request: &str, mcp: Option<&McpIdentity>) {
    decls.entry(request.to_string()).or_default().applies = true;
    for (child, parent) in ancestor_edges(request, mcp) {
        decls
            .entry(child)
            .or_default()
            .parents
            .insert(parent.clone());
        decls.entry(parent).or_default();
    }
}

/// The wire request a plane sends for the MCP tool `id`, as Claude Code
/// names it.
fn mcp_wire_action(id: &McpIdentity) -> String {
    format!(
        "tool:mcp__{}__{}",
        id.server.trim_start_matches('~'),
        id.tool
    )
}

/// Action declarations for the ids `set` names: each request id with
/// `appliesTo`, each group or canonical id as a group with one
/// representative member, each with its `in [...]` edges.
fn action_declarations(set: &PolicySet) -> String {
    let mut decls: BTreeMap<String, Decl> = BTreeMap::new();
    for id in scope_action_ids(set) {
        match id_kind(&id) {
            IdKind::Request => declare(&mut decls, &id, None),
            IdKind::Canonical => {
                let identity = parse_canonical_mcp(&id)
                    .unwrap_or_else(|| panic!("the compiler emits no canonical id but MCP: {id}"));
                declare(&mut decls, &mcp_wire_action(&identity), Some(&identity));
                declare(&mut decls, "mcp.tool.call", Some(&identity));
            }
            IdKind::Group if id == MCP_ROOT => {
                let identity = McpIdentity::registered("srv", "any");
                declare(&mut decls, &mcp_wire_action(&identity), Some(&identity));
            }
            IdKind::Group if id.starts_with(MCP_PREFIX) => {
                let server = id
                    .strip_prefix(MCP_PREFIX)
                    .and_then(|rest| rest.strip_suffix(":*"))
                    .unwrap_or_else(|| panic!("an MCP server group: {id}"));
                let identity = McpIdentity {
                    server: server.to_string(),
                    tool: "any".to_string(),
                };
                declare(&mut decls, &mcp_wire_action(&identity), Some(&identity));
            }
            // An umbrella: the base schema has its representative member.
            IdKind::Group if GROUP_ACTIONS.contains(&id.as_str()) => {}
            IdKind::Group => {
                let stem = id
                    .strip_suffix(GROUP_SEGMENT)
                    .unwrap_or_else(|| panic!("a program group ends in `*`: {id}"));
                declare(&mut decls, &format!("{stem}{REPRESENTATIVE_SEGMENT}"), None);
            }
            IdKind::Malformed => panic!("a compiled policy names a malformed action id: {id}"),
        }
    }
    let quoted = |s: &str| Value::String(s.to_string()).to_string();
    let mut out = String::new();
    for (id, decl) in &decls {
        if GROUP_ACTIONS.contains(&id.as_str()) {
            continue;
        }
        out.push_str(&format!("  action {}", quoted(id)));
        if !decl.parents.is_empty() {
            let parents: Vec<String> = decl.parents.iter().map(|p| quoted(p)).collect();
            out.push_str(&format!(" in [{}]", parents.join(", ")));
        }
        if decl.applies {
            out.push_str(
                " appliesTo { principal: [Agent], resource: [Resource], context: Context }",
            );
        }
        out.push_str(";\n");
    }
    out
}

/// The dotted path of `expr` below `context` (`context.user.attributes` →
/// `["user", "attributes"]`), when it is one.
fn context_path(expr: &Value) -> Option<Vec<String>> {
    if expr.get("Var").and_then(Value::as_str) == Some("context") {
        return Some(Vec::new());
    }
    let access = expr.get(".")?;
    let mut path = context_path(access.get("left")?)?;
    path.push(access.get("attr")?.as_str()?.to_string());
    Some(path)
}

/// The attributes a policy tests with `context.user.attributes has "<k>"`.
fn user_attributes(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(map) => {
            if let Some(has) = map.get("has") {
                let path = has.get("left").and_then(context_path);
                if path.as_deref() == Some(&["user".to_string(), "attributes".to_string()]) {
                    if let Some(attr) = has.get("attr").and_then(Value::as_str) {
                        out.insert(attr.to_string());
                    }
                }
            }
            for v in map.values() {
                user_attributes(v, out);
            }
        }
        Value::Array(items) => {
            for v in items {
                user_attributes(v, out);
            }
        }
        _ => {}
    }
}

fn record_type(attrs: &[(String, String)]) -> String {
    let body: Vec<String> = attrs
        .iter()
        .map(|(name, ty)| format!("{}?: {ty}", Value::String(name.clone())))
        .collect();
    format!("{{ {} }}", body.join(", "))
}

fn replace_type(schema: &mut String, name: &str, attrs: &[(String, String)]) {
    let base = format!("type {name} = {{}};");
    assert!(schema.contains(&base), "the base schema declares `{base}`");
    *schema = schema.replacen(&base, &format!("type {name} = {};", record_type(attrs)), 1);
}

/// The schema `set` is validated against: the generated base, the actions
/// the policies name, the arguments of `overlay` and the user attributes
/// the policies test.
pub fn schema_for(set: &PolicySet, overlay: &Overlay<'_>) -> Schema {
    let mut text = CEDARSCHEMA.to_string();
    let arguments: Vec<(String, String)> = overlay
        .arguments
        .iter()
        .map(|(n, t)| ((*n).to_string(), (*t).to_string()))
        .collect();
    replace_type(&mut text, "Arguments", &arguments);
    let mut attrs = BTreeSet::new();
    for policy in set.policies() {
        user_attributes(&policy.to_json().expect("policy to JSON"), &mut attrs);
    }
    let attrs: Vec<(String, String)> = attrs
        .into_iter()
        .map(|a| (a, "String".to_string()))
        .collect();
    replace_type(&mut text, "UserAttributes", &attrs);
    let end = text.rfind('}').expect("the namespace closes");
    text.insert_str(end, &action_declarations(set));
    match Schema::from_cedarschema_str(&text) {
        Ok((schema, _warnings)) => schema,
        Err(e) => panic!("the effective schema parses: {e}\n{text}"),
    }
}

/// Strict-mode validation errors of `src` (after [`normalized`]) against
/// [`schema_for`]. Empty source has none.
pub fn schema_errors(src: &str, overlay: &Overlay<'_>) -> Vec<String> {
    if src.trim().is_empty() {
        return Vec::new();
    }
    let set = normalized(src);
    let schema = schema_for(&set, overlay);
    Validator::new(schema)
        .validate(&set, ValidationMode::Strict)
        .validation_errors()
        .map(|e| format!("{}: {e}", e.policy_id()))
        .collect()
}

/// Panic unless `src` has zero schema errors.
pub fn assert_schema_valid(src: &str) {
    let errors = schema_errors(src, &Overlay::default());
    assert!(
        errors.is_empty(),
        "compiled Cedar has schema errors: {errors:#?}\n{src}"
    );
}

/// One request against compiled Cedar.
#[derive(Debug, Clone)]
pub struct Ask<'a> {
    /// Agent id of the principal.
    pub agent: &'a str,
    /// The agent's effective capabilities.
    pub capabilities: &'a [&'a str],
    /// The request action (always a wire id, never a canonical one).
    pub action: &'a str,
    /// The MCP identity the plane resolved, for the canonical chain.
    pub mcp: Option<McpIdentity>,
    /// Resource id.
    pub resource: &'a str,
    /// The request context.
    pub context: Value,
}

impl<'a> Ask<'a> {
    /// A request of agent `A` (no capabilities) on resource `*`.
    pub fn new(action: &'a str, context: Value) -> Self {
        Self {
            agent: "A",
            capabilities: &[],
            action,
            mcp: None,
            resource: "*",
            context,
        }
    }
}

fn entities(ask: &Ask<'_>) -> Entities {
    let uid = |id: &str| json!({ "type": ACTION_TYPE, "id": id });
    let edges = ancestor_edges(ask.action, ask.mcp.as_ref());
    let mut ids: Vec<String> = vec![ask.action.to_string()];
    for (child, parent) in &edges {
        for id in [child, parent] {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    let mut records: Vec<Value> = ids
        .iter()
        .map(|id| {
            let parents: Vec<Value> = edges
                .iter()
                .filter(|(child, _)| child == id)
                .map(|(_, parent)| uid(parent))
                .collect();
            json!({ "uid": uid(id), "attrs": {}, "parents": parents })
        })
        .collect();
    records.push(json!({
        "uid": { "type": "Agentum::Agent", "id": ask.agent },
        "attrs": {
            "capabilities": ask.capabilities,
            "declared_tools": [],
            "status": "active",
        },
        "parents": [],
    }));
    Entities::from_json_value(Value::Array(records), None).expect("entities")
}

/// Decide `ask` under `src`. Returns the decision and the number of
/// policies that errored during evaluation (a guarded rule never errors).
pub fn decide(src: &str, ask: &Ask<'_>) -> (Decision, usize) {
    let set = normalized(src);
    let uid = |ty: &str, id: &str| {
        EntityUid::from_str(&format!("Agentum::{ty}::{}", Value::String(id.to_string())))
            .expect("entity uid")
    };
    let request = Request::new(
        uid("Agent", ask.agent),
        uid("Action", ask.action),
        uid("Resource", ask.resource),
        Context::from_json_value(ask.context.clone(), None).expect("context"),
        None,
    )
    .expect("request");
    let response = Authorizer::new().is_authorized(&request, &set, &entities(ask));
    (response.decision(), response.diagnostics().errors().count())
}

/// Is `ask` allowed under `src`, with no policy erroring?
pub fn allowed(src: &str, ask: &Ask<'_>) -> bool {
    let (decision, errors) = decide(src, ask);
    assert_eq!(errors, 0, "a compiled rule errored for {ask:?}\n{src}");
    decision == Decision::Allow
}
