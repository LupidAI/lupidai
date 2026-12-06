//! The Cedar schema, generated from the fact model (R23 §6.1).
//!
//! [`cedarschema`] and [`meta_json`] walk [`CONTEXT_FIELDS`] (and through
//! it every [`Facet::FIELDS`](crate::facet::Facet::FIELDS)),
//! [`PROGRAM_SPECS`] and the action vocabulary. Their output is checked
//! in:
//!
//! - `schema/agentum.cedarschema`: namespace `Agentum`; the entity types
//!   `Agent` and `Resource`; one common type per record and `Context`; the
//!   group actions; one representative request action per family
//!   (`~tool`, `~program`, … — `~` cannot occur in a real id), each a
//!   member of its umbrella. The schema validator adds the actions a
//!   policy names and replaces the three per-action records (`arguments`,
//!   `flag_values`, `opts`) for each of them, and `UserAttributes` (the
//!   type of `context.user.attributes`) with the attributes the policy
//!   names, each an optional `String`.
//! - `schema/agentum.schema.meta.json`: the same model for the console:
//!   every fact with its path, type, families, version, description and
//!   caps; the family table; the operators per type; the program option
//!   tables; the built-in descriptor ids.
//!
//! # Drift gate
//!
//! `cargo test -p agentum-policy-model schema_gate` fails when a
//! checked-in file differs from the generator. Refresh them with
//!
//! ```text
//! UPDATE_SCHEMA=1 cargo test -p agentum-policy-model schema_gate
//! ```
//!
//! (`make schema`; `make schema-check` runs the gate).

use std::fmt::Write as _;
use std::sync::OnceLock;

use serde_json::{json, Map, Value};

use crate::action::{
    Family, FILE_OPS, MCP_ROOT, NET_OPS, UMBRELLA_FILE, UMBRELLA_HTTP, UMBRELLA_MCP, UMBRELLA_NET,
    UMBRELLA_PROGRAM, UMBRELLA_PROMPT, UMBRELLA_TOOL,
};
use crate::context::{
    Plane, CONTEXT_FIELDS, CONTEXT_VERSION, MODEL_FLOOR_CODES, RESERVED_NAMES, RESERVED_PLANES,
    TRUNCATABLE,
};
use crate::descriptor::{DescriptorSet, Role, MAX_ARGS, MAX_ARG_DEPTH, MAX_DESCRIPTORS, MAX_ROLES};
use crate::facet::{Field, PerActionKind, Ty, MAX_FLAG_VALUES, MAX_KEY};
use crate::program::{all_opts_keys, all_value_flag_names, FlagSpec, Repeat, PROGRAM_SPECS};

/// Version of the schema (the context version it describes).
pub const SCHEMA_VERSION: u32 = 3;
/// Cedar namespace of every entity type and action.
pub const NAMESPACE: &str = "Agentum";
/// The checked-in Cedar schema.
pub const CEDARSCHEMA: &str = include_str!("../schema/agentum.cedarschema");
/// The checked-in schema meta (JSON).
pub const META_JSON: &str = include_str!("../schema/agentum.schema.meta.json");

/// Group actions the base schema declares (no `appliesTo`).
pub const GROUP_ACTIONS: &[&str] = &[
    UMBRELLA_TOOL,
    UMBRELLA_MCP,
    UMBRELLA_PROMPT,
    UMBRELLA_PROGRAM,
    UMBRELLA_HTTP,
    UMBRELLA_FILE,
    UMBRELLA_NET,
    MCP_ROOT,
];

/// The families the base schema declares a representative request action
/// for.
pub const REPRESENTED_FAMILIES: &[Family] = &[
    Family::Tool,
    Family::Program,
    Family::Unanalyzable,
    Family::McpWire,
    Family::Http,
    Family::Llm,
    Family::Ws,
    Family::Custom,
];

/// SHA-256 (hex) of the checked-in Cedar schema.
pub fn schema_sha256() -> &'static str {
    static SHA: OnceLock<String> = OnceLock::new();
    SHA.get_or_init(|| crate::hash::sha256_hex(CEDARSCHEMA.as_bytes()))
}

/// `arguments_meta` → `ArgumentsMeta`.
pub fn type_name(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut upper = true;
    for c in key.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn quoted(name: &str) -> String {
    Value::String(name.to_string()).to_string()
}

fn per_action_type(kind: PerActionKind) -> &'static str {
    match kind {
        PerActionKind::Arguments => "Arguments",
        PerActionKind::FlagValues => "FlagValues",
        PerActionKind::Opts => "Opts",
        PerActionKind::UserAttributes => "UserAttributes",
    }
}

/// Cedar type of a field. A record that is a direct member of the context
/// is a named common type; a record nested deeper is written inline.
fn cedar_type(field: &Field, top_level: bool) -> String {
    match &field.ty {
        Ty::Str { .. } => "String".to_string(),
        Ty::Bool => "Bool".to_string(),
        Ty::Long => "Long".to_string(),
        Ty::SetStr { .. } => "Set<String>".to_string(),
        Ty::SetLong { .. } => "Set<Long>".to_string(),
        Ty::Record(_) if top_level => type_name(field.name),
        Ty::Record(fields) => record_body(fields, false, ""),
        Ty::PerAction(kind) => per_action_type(*kind).to_string(),
    }
}

fn record_body(fields: &[Field], top_level: bool, indent: &str) -> String {
    if fields.is_empty() {
        return "{}".to_string();
    }
    let mut out = String::from("{\n");
    for f in fields {
        let opt = if f.required { "" } else { "?" };
        let _ = writeln!(
            out,
            "{indent}    {}{opt}: {},",
            quoted(f.name),
            cedar_type(f, top_level)
        );
    }
    let _ = write!(out, "{indent}  }}");
    out
}

fn one_line(doc: &str) -> String {
    doc.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The Cedar schema (human-readable syntax) generated from the model.
pub fn cedarschema() -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// GENERATED by agentum-policy-model (schema_gen.rs). Do not edit.\n\
         // Refresh: UPDATE_SCHEMA=1 cargo test -p agentum-policy-model schema_gate\n\
         // Schema version {SCHEMA_VERSION}: context v{CONTEXT_VERSION}.\n\
         namespace {NAMESPACE} {{"
    );

    // Records of the context, in context order.
    for f in CONTEXT_FIELDS {
        if let Ty::Record(fields) = &f.ty {
            let _ = writeln!(out, "  // context.{}: {}", f.name, one_line(f.doc));
            let _ = writeln!(
                out,
                "  type {} = {};\n",
                type_name(f.name),
                record_body(fields, false, "")
            );
        }
    }

    // The per-action records as the base schema types them.
    let _ = writeln!(
        out,
        "  // context.arguments: typed per action from the tool's descriptor; the base type is\n  \
         // empty, so an argument the validator has no type for must be guarded with `has`."
    );
    let _ = writeln!(out, "  type Arguments = {{}};\n");
    let _ = writeln!(
        out,
        "  // context.flag_values: typed per action from the program's option table; the base\n  \
         // type is the union of every table (each option optional)."
    );
    let _ = writeln!(out, "  type FlagValues = {{");
    for name in all_value_flag_names() {
        let _ = writeln!(out, "    {}?: Set<String>,", quoted(name));
    }
    let _ = writeln!(out, "  }};\n");
    let _ = writeln!(
        out,
        "  // context.opts: every key a program model writes (each optional)."
    );
    let _ = writeln!(out, "  type Opts = {{");
    for key in all_opts_keys() {
        let _ = writeln!(out, "    {}?: String,", quoted(key));
    }
    let _ = writeln!(out, "  }};\n");
    let _ = writeln!(
        out,
        "  // context.user.attributes: whatever the identity provider sent, every value a string.\n  \
         // The base type is empty; the validator declares the attributes a policy names."
    );
    let _ = writeln!(out, "  type UserAttributes = {{}};\n");

    let _ = writeln!(
        out,
        "  // The request context: every key is present on every request, except `user`."
    );
    let _ = writeln!(
        out,
        "  type Context = {};\n",
        record_body(CONTEXT_FIELDS, true, "")
    );

    let _ = writeln!(
        out,
        "  type McpServer = {{\n    \"name\": String,\n    \"url\": String,\n    \
         \"description\"?: String,\n    \"auth_type\"?: String,\n    \
         \"auth_header_name\"?: String,\n    \"status\"?: String,\n  }};\n"
    );
    let _ = writeln!(
        out,
        "  entity Agent = {{\n    \"capabilities\": Set<String>,\n    \
         \"declared_tools\": Set<String>,\n    \"status\": String,\n    \
         \"customer_id\"?: String,\n    \"governance_posture\"?: String,\n  }};\n"
    );
    let _ = writeln!(
        out,
        "  entity Resource = {{\n    \"mcp_server\"?: McpServer,\n  }};\n"
    );

    let _ = writeln!(
        out,
        "  // Group actions: never the action of a request, only ancestors."
    );
    for group in GROUP_ACTIONS {
        let _ = writeln!(out, "  action {};", quoted(group));
    }
    let _ = writeln!(
        out,
        "\n  // One representative request action per family. `~` cannot occur in a real id."
    );
    for family in REPRESENTED_FAMILIES {
        let member = match family.umbrella() {
            Some(u) => format!(" in [{}]", quoted(u)),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "  action {}{member} appliesTo {{\n    principal: [Agent],\n    \
             resource: [Resource],\n    context: Context,\n  }};",
            quoted(family.representative_action())
        );
    }
    let _ = writeln!(out, "}}");
    out
}

/// Type name of a fact as the meta and the console show it.
pub fn ty_label(ty: &Ty) -> &'static str {
    match ty {
        Ty::Str { .. } => "String",
        Ty::Bool => "Bool",
        Ty::Long => "Long",
        Ty::SetStr { .. } => "Set<String>",
        Ty::SetLong { .. } => "Set<Long>",
        Ty::Record(_) => "Record",
        Ty::PerAction(PerActionKind::Arguments) => "Record<arguments>",
        Ty::PerAction(PerActionKind::FlagValues) => "Record<flag_values>",
        Ty::PerAction(PerActionKind::Opts) => "Record<opts>",
        Ty::PerAction(PerActionKind::UserAttributes) => "Record<user_attributes>",
    }
}

/// The operators (declarative `FactOp` names, R23 §9) that fit a type.
pub fn operators_for(ty: &Ty) -> &'static [&'static str] {
    match ty {
        Ty::Str { .. } => &["eq", "ne", "in", "not_in", "like", "not_like"],
        Ty::Bool => &["is_true", "is_false"],
        Ty::Long => &["eq", "ne", "gt", "ge", "lt", "le", "in", "not_in"],
        Ty::SetStr { .. } | Ty::SetLong { .. } => &[
            "contains",
            "contains_any",
            "contains_all",
            "subset_of",
            "is_empty",
            "not_empty",
        ],
        Ty::Record(_) | Ty::PerAction(_) => &["present", "absent"],
    }
}

/// The type of the fact at a dotted path (`kube.namespace`,
/// `files.read`, `depth`). A path below a per-action record
/// (`arguments.repo`, `flag_values.--unit`, `opts.git.dir`,
/// `user.attributes.role`) answers with that record's [`Ty::PerAction`]: the element type depends on the
/// action. `None` = no such fact.
pub fn lookup_fact(path: &str) -> Option<Ty> {
    let (head, rest) = match path.split_once('.') {
        Some((h, r)) => (h, Some(r)),
        None => (path, None),
    };
    let field = CONTEXT_FIELDS.iter().find(|f| f.name == head)?;
    match (&field.ty, rest) {
        (ty, None) => Some(*ty),
        (Ty::PerAction(_), Some(r)) if !r.is_empty() => Some(field.ty),
        (Ty::Record(fields), Some(r)) => {
            let (name, deeper) = match r.split_once('.') {
                Some((n, d)) => (n, Some(d)),
                None => (r, None),
            };
            let inner = fields.iter().find(|f| f.name == name)?;
            match (deeper, &inner.ty) {
                (None, _) => Some(inner.ty),
                (Some(d), Ty::PerAction(_)) if !d.is_empty() => Some(inner.ty),
                (Some(_), _) => None,
            }
        }
        _ => None,
    }
}

fn caps(ty: &Ty) -> Value {
    match ty {
        Ty::Str { max } => json!({ "max_bytes": max }),
        Ty::SetStr { max } | Ty::SetLong { max } => {
            json!({ "max_elements": max, "max_element_bytes": crate::facet::MAX_STRING })
        }
        Ty::PerAction(PerActionKind::FlagValues) => {
            json!({ "max_keys": crate::facet::MAX_SET, "max_values": MAX_FLAG_VALUES, "max_key_bytes": MAX_KEY })
        }
        Ty::PerAction(PerActionKind::UserAttributes) => json!({
            "max_keys": crate::facet::MAX_SET,
            "max_key_bytes": MAX_KEY,
            "max_value_bytes": crate::facet::MAX_URL,
        }),
        Ty::PerAction(PerActionKind::Opts) => {
            json!({ "max_keys": crate::facet::MAX_SET, "max_key_bytes": MAX_KEY })
        }
        Ty::PerAction(PerActionKind::Arguments) => json!({
            "max_depth": crate::args::MAX_DEPTH,
            "max_keys": crate::args::MAX_KEYS,
            "max_key_bytes": MAX_KEY,
        }),
        _ => json!({}),
    }
}

fn field_meta(path: &str, f: &Field, out: &mut Vec<Value>) {
    let families: Vec<&str> = f.families.iter().map(|x| x.as_str()).collect();
    out.push(json!({
        "path": path,
        "type": ty_label(&f.ty),
        "required": f.required,
        "since": f.since,
        "families": families,
        "doc": one_line(f.doc),
        "caps": caps(&f.ty),
        "operators": operators_for(&f.ty),
    }));
    if let Ty::Record(fields) = &f.ty {
        for inner in *fields {
            field_meta(&format!("{path}.{}", inner.name), inner, out);
        }
    }
}

/// The schema meta for the console and the declarative compiler.
pub fn meta() -> Value {
    let mut fields: Vec<Value> = Vec::new();
    for f in CONTEXT_FIELDS {
        field_meta(f.name, f, &mut fields);
    }
    let families: Vec<Value> = Family::ALL
        .iter()
        .map(|fam| {
            json!({
                "name": fam.as_str(),
                "context_family": fam.context_name(),
                "umbrella": fam.umbrella(),
                "representative_action": fam.representative_action(),
                "active": Family::ACTIVE.contains(fam),
            })
        })
        .collect();
    let flag_meta = |fl: &FlagSpec| {
        // Only what differs from a plain option is written.
        let mut m = Map::new();
        m.insert("names".to_string(), json!(fl.names));
        m.insert("value".to_string(), json!(fl.takes_value));
        if fl.secret {
            m.insert("secret".to_string(), json!(true));
        }
        if fl.header {
            m.insert("header".to_string(), json!(true));
        }
        if fl.repeat == Repeat::All {
            m.insert("repeat".to_string(), json!("all"));
        }
        Value::Object(m)
    };
    let programs: Vec<Value> = PROGRAM_SPECS
        .iter()
        .map(|p| {
            let flags: Vec<Value> = p.flags.iter().map(flag_meta).collect();
            let mut m = Map::new();
            m.insert("bins".to_string(), json!(p.bins));
            m.insert("flags".to_string(), Value::Array(flags));
            m.insert("opts".to_string(), json!(p.opts));
            if !p.verb_flags.is_empty() {
                let verbs: Vec<Value> = p
                    .verb_flags
                    .iter()
                    .map(|vf| {
                        let flags: Vec<Value> = vf.flags.iter().map(flag_meta).collect();
                        json!({ "verbs": vf.verbs, "flags": flags })
                    })
                    .collect();
                m.insert("verb_flags".to_string(), Value::Array(verbs));
            }
            Value::Object(m)
        })
        .collect();
    let builtin_ids: Vec<&str> = DescriptorSet::builtin()
        .iter()
        .map(|d| d.id.as_str())
        .collect();
    let roles: Vec<&str> = Role::ALL.iter().map(|r| r.as_str()).collect();
    let planes: Vec<&str> = Plane::ALL.iter().map(|p| p.as_str()).collect();
    let mut operators = Map::new();
    for ty in [
        Ty::Str { max: 0 },
        Ty::Bool,
        Ty::Long,
        Ty::SetStr { max: 0 },
        Ty::SetLong { max: 0 },
        Ty::Record(&[]),
    ] {
        operators.insert(ty_label(&ty).to_string(), json!(operators_for(&ty)));
    }
    json!({
        "version": SCHEMA_VERSION,
        "context_version": CONTEXT_VERSION,
        "namespace": NAMESPACE,
        "entity_types": { "principal": "Agent", "resource": "Resource" },
        "group_actions": GROUP_ACTIONS,
        "families": families,
        "planes": planes,
        "reserved_planes": RESERVED_PLANES,
        "reserved_context_keys": RESERVED_NAMES,
        "truncated_values": TRUNCATABLE,
        "model_floor_codes": MODEL_FLOOR_CODES,
        "cedar_escape_keys": crate::facet::CEDAR_ESCAPE_KEYS,
        "reserved_actions": { "file": FILE_OPS, "net": NET_OPS },
        "operators": Value::Object(operators),
        "fields": fields,
        "per_action": {
            "arguments": "typed by the tool's descriptor; every argument is optional",
            "flag_values": all_value_flag_names(),
            "opts": all_opts_keys(),
            "user_attributes": "declared by the validator from the attributes a policy names; every value is a string",
        },
        "programs": programs,
        "descriptors": {
            "builtin_ids": builtin_ids,
            "roles": roles,
            "arg_types": ["string", "long", "bool", "set_string", "set_long", "record"],
            "limits": {
                "max_descriptors": MAX_DESCRIPTORS,
                "max_args": MAX_ARGS,
                "max_roles": MAX_ROLES,
                "max_arg_depth": MAX_ARG_DEPTH,
            },
        },
    })
}

/// Longest array or object the meta file writes on one line.
const META_LINE: usize = 110;

fn write_pretty(v: &Value, indent: usize, out: &mut String) {
    let compact = String::from_utf8(crate::hash::canonical_bytes(v)).unwrap_or_default();
    let pad = " ".repeat(indent + 2);
    let close = " ".repeat(indent);
    match v {
        Value::Object(map) if !map.is_empty() && compact.len() > META_LINE => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push_str("{\n");
            for (i, k) in keys.iter().enumerate() {
                let _ = write!(out, "{pad}{}: ", quoted(k));
                if let Some(x) = map.get(k.as_str()) {
                    write_pretty(x, indent + 2, out);
                }
                out.push_str(if i + 1 < keys.len() { ",\n" } else { "\n" });
            }
            let _ = write!(out, "{close}}}");
        }
        Value::Array(items) if !items.is_empty() && compact.len() > META_LINE => {
            out.push_str("[\n");
            for (i, x) in items.iter().enumerate() {
                out.push_str(&pad);
                write_pretty(x, indent + 2, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            let _ = write!(out, "{close}]");
        }
        _ => out.push_str(&compact),
    }
}

/// [`meta`] as JSON with a trailing newline (the checked-in file): keys
/// sorted, and every array or object that fits on one line written on
/// one line.
pub fn meta_json() -> String {
    let mut out = String::new();
    write_pretty(&meta(), 0, &mut out);
    out.push('\n');
    out
}
