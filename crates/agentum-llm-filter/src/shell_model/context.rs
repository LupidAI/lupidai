//! Cedar request context of a tool call (R01 §3.3, R23 §2): ALWAYS the
//! complete shape (every key present on every request — a `forbid` whose
//! condition errors on a missing attribute would deny), strings capped at
//! 512 bytes, sets at 64 elements (+ a `…truncated` marker).
//!
//! Since R23 the shape is context v3 of `agentum-policy-model`: this
//! module fills the typed facets ([`Ctx`]) from the analyzer's facts and
//! the model crate writes them (`to_value()`), so the schema, the caps and
//! the context cannot drift apart. Every v2 key keeps its name, type and
//! value; v3 adds keys (`family`, `plane`, `flag_values`, `masked_flags`,
//! `descriptor`, `arguments*`, `http`, `truncated`, the legacy flat keys,
//! and `remote.profile` / `remote.region` / `remote.container`).

use agentum_policy_model::action::{classify, Family};
use agentum_policy_model::context::{CallMeta, Ctx, Plane};
use agentum_policy_model::facet;
use agentum_policy_model::facets::{Aws, Code, Db, Files, Kube, Net, Remote as RemoteFacet};
use serde_json::{Map, Value};

use crate::shell_v2::{Execution, Remote};

use super::ExecFacts;

/// Maximum string length (bytes) in a context.
pub const MAX_STRING: usize = facet::MAX_STRING as usize;
/// Maximum set size in a context (a marker element is appended beyond).
pub const MAX_SET: usize = facet::MAX_SET as usize;
/// Marker appended to a truncated set.
pub const TRUNCATED: &str = facet::TRUNCATED;
/// `segment` cap.
pub const MAX_SEGMENT: usize = facet::MAX_SEGMENT as usize;
/// `command` cap.
pub const MAX_COMMAND: usize = facet::MAX_TEXT as usize;
/// `files.joined` / `files.write_joined` cap (bytes; the facts layer already
/// cuts at a path boundary with a `…truncated` line).
pub const MAX_JOINED: usize = facet::MAX_JOINED as usize;
/// Audit projection cap per sub-action (bytes of JSON).
pub const MAX_AUDIT_ITEM: usize = 4096;

/// Tool-call level inputs shared by every request of one call.
#[derive(Debug, Clone, Copy)]
pub struct ContextInput<'a> {
    /// Tool name (`bash`).
    pub tool: &'a str,
    /// Whole command string (capped at 4 KiB in the context).
    pub command: &'a str,
}

/// A capped Cedar set.
pub fn set<I, S>(items: I) -> Value
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    facet::set_value(items)
}

fn strings<'a, I: IntoIterator<Item = &'a String>>(items: I) -> Vec<String> {
    items.into_iter().cloned().collect()
}

/// `context.remote` of a remote execution context.
pub(crate) fn remote_facet(r: &Remote) -> RemoteFacet {
    RemoteFacet {
        via: r.via.clone(),
        targets: r.targets.clone(),
        document: r.document.clone(),
        user: r.user.clone(),
        interactive: r.interactive,
        parameters: r.parameters.clone(),
        profile: r.profile.clone(),
        region: r.region.clone(),
        container: r.container.clone(),
    }
}

/// `context.files`.
pub(crate) fn files_facet(f: &super::FileFacts) -> Files {
    Files {
        read: strings(&f.read),
        write: strings(&f.write),
        delete: strings(&f.delete),
        exec: strings(&f.exec),
        touched: strings(&f.touched),
        ancestors: strings(&f.ancestors),
        basenames: strings(&f.basenames),
        exts: strings(&f.exts),
        recursive_roots: strings(&f.recursive_roots),
        sensitive: strings(&f.sensitive),
        dynamic: f.dynamic,
        dynamic_roots: strings(&f.dynamic_roots),
        write_count: i64::try_from(f.write_count).unwrap_or(i64::MAX),
        write_ancestors: strings(&f.write_ancestors),
        joined: f.joined.clone(),
        write_joined: f.write_joined.clone(),
    }
}

/// `context.net`.
pub(crate) fn net_facet(n: &super::NetFacts) -> Net {
    Net {
        hosts: strings(&n.hosts),
        schemes: strings(&n.schemes),
        methods: strings(&n.methods),
        ports: strings(&n.ports),
        paths: strings(&n.paths),
        headers: strings(&n.headers),
        sends_data: n.sends_data,
        uploads: n.uploads,
        insecure: n.insecure,
        redirected: n.redirected,
        dynamic_host: n.dynamic_host,
        auth: n.auth,
        config_file: n.config_file,
        query_data: n.query_data,
        sends_file: n.sends_file,
        read_query: n.read_query,
        api: n.api.clone(),
        dynamic_path: n.dynamic_path,
    }
}

/// `context.db`.
pub(crate) fn db_facet(d: &super::db::DbFacts) -> Db {
    Db {
        engine: d.engine.clone(),
        ops: strings(&d.ops),
        classes: strings(&d.classes),
        databases: strings(&d.databases),
        collections: strings(&d.collections),
        hosts: strings(&d.hosts),
        statements: strings(&d.statements),
        functions: strings(&d.functions),
        interactive: d.interactive,
    }
}

/// Fill the program facts of one execution into `ctx` (everything the
/// analyzer and the program models know: `bin`, `verb`, `flags`,
/// `flag_values`, `args`, the `remote` / `files` / `net` / `kube` / `aws`
/// / `db` / `code` records, `opts`, `floor`, `segment`).
pub(crate) fn fill_exec(ctx: &mut Ctx, exec: &Execution, f: &ExecFacts) {
    ctx.kind = "exec".to_string();
    ctx.bin = exec.bin.clone();
    ctx.verb = f.verb.clone().unwrap_or_default();
    ctx.subverb = f.subverb.clone();
    ctx.origin = exec.origin.as_str().to_string();
    ctx.depth = i64::from(exec.depth);
    ctx.cwd = exec.cwd_state.clone();
    ctx.via = exec.via.clone();
    ctx.remote = remote_facet(&f.remote);
    ctx.flags = strings(&f.flags);
    ctx.args = f.args.clone();
    ctx.dynamic_args = f.dynamic_args;
    ctx.env = exec.env.iter().map(|(k, _)| k.clone()).collect();
    ctx.stdin = exec.stdin.as_str().to_string();
    ctx.files = files_facet(&f.files);
    ctx.net = net_facet(&f.net);
    let k = &f.kube;
    ctx.kube = Kube {
        context: k.context.clone(),
        namespace: k.namespace.clone(),
        all_namespaces: k.all_namespaces,
        resources: strings(&k.resources),
        names: strings(&k.names),
        subverb: k.subverb.clone(),
        output: k.output.clone(),
        credential_override: k.credential_override,
        file_input: k.file_input,
        raw: k.raw,
        writes_local: k.writes_local,
        kubeconfig: k.kubeconfig.clone(),
    };
    let a = &f.aws;
    ctx.aws = Aws {
        service: a.service.clone(),
        operation: a.operation.clone(),
        profile: a.profile.clone(),
        region: a.region.clone(),
        endpoint_override: a.endpoint_override,
        read_only: a.read_only,
        input_file: a.input_file,
        secret_access: a.secret_access,
    };
    ctx.db = db_facet(&f.db);
    let c = &f.code;
    ctx.code = Code {
        lang: c.lang.clone(),
        inline: c.inline,
        script: c.script.clone(),
        module: c.module.clone(),
        features: strings(&c.features),
    };
    ctx.opts = f.opts.clone();
    ctx.flag_values = f.flag_values.clone();
    ctx.masked_flags = strings(&f.masked_flags);
    ctx.floor = f.floor.iter().map(|c| (*c).to_string()).collect();
    ctx.segment = exec.segment.clone();
}

/// The context of a request of `family` built without a descriptor set or
/// an MCP directory (the pre-R23 entry points): endpoint plane, no session
/// facts, and the R21 `mcp` record read from the tool name.
fn legacy_ctx(input: &ContextInput<'_>, family: Family) -> Ctx {
    let mut ctx = Ctx::new(Plane::Endpoint, family, &CallMeta::default());
    ctx.tool = input.tool.to_string();
    ctx.command = input.command.to_string();
    ctx.mcp = crate::mcp::McpFacts::from_tool_name(input.tool).facet();
    ctx
}

/// The family of the base `tool:<tool>` request.
fn base_family(tool: &str) -> Family {
    match classify(&agentum_policy_model::action::tool_action(tool)).family {
        Family::McpTool => Family::McpTool,
        _ => Family::Tool,
    }
}

/// Context of the base `tool:<tool>` request.
pub fn base_context(input: &ContextInput<'_>) -> Value {
    legacy_ctx(input, base_family(input.tool)).finish().value
}

/// Context of the `tool:<tool>:@unanalyzable` request.
pub fn unanalyzable_context(input: &ContextInput<'_>, reasons: &[&str]) -> Value {
    let mut ctx = legacy_ctx(input, Family::Unanalyzable);
    ctx.reasons = reasons.iter().map(|r| (*r).to_string()).collect();
    ctx.finish().value
}

/// Facets for a non-shell tool (`files` / `net` only), merged into a base
/// context.
pub fn base_context_with(
    input: &ContextInput<'_>,
    files: &super::FileFacts,
    net: &super::NetFacts,
) -> Value {
    let mut ctx = legacy_ctx(input, base_family(input.tool));
    ctx.files = files_facet(files);
    ctx.net = net_facet(net);
    ctx.finish().value
}

/// Context of one execution request.
pub fn exec_context(input: &ContextInput<'_>, exec: &Execution, f: &ExecFacts) -> Value {
    let mut ctx = legacy_ctx(input, Family::Program);
    fill_exec(&mut ctx, exec, f);
    ctx.finish().value
}

/// Replace every string in `v` that repeats the command text by the mask.
fn mask_command_text(v: &mut Value, command: &[&str]) {
    match v {
        Value::String(s) if command.contains(&s.as_str()) => {
            *s = super::generic::REDACTED.to_string();
        }
        Value::Array(items) => {
            for item in items {
                mask_command_text(item, command);
            }
        }
        Value::Object(m) => {
            for item in m.values_mut() {
                mask_command_text(item, command);
            }
        }
        _ => {}
    }
}

fn json_len(v: &Value) -> usize {
    serde_json::to_string(v).map_or(0, |t| t.len())
}

/// The audit projection of a context: capped at 4 KiB of JSON (large
/// facets are dropped first, flagged with `"truncated": true`). Callers
/// MUST still pass it through the credential masker / DLP before it leaves
/// the process (R01 §1.4).
///
/// Never in the projection: the source text. `segment`, `command` and
/// `arguments_text` are left out, and an argument that repeats the command
/// (the `command` of a shell tool) is replaced by `<redacted>`: the
/// command reaches the audit trail only as the DLP-redacted segment.
///
/// The context key `truncated` (R23: the names of the keys the builder
/// cut) is kept only when it is not empty. Consumers read the presence of
/// a `truncated` key as "these facts are incomplete", which is what both
/// that set and the projection's own `"truncated": true` mean.
pub fn audit_projection(ctx: &Value) -> Value {
    audit_projection_masking(ctx, &[])
}

/// [`audit_projection`] that also masks, in `arguments`, every string
/// equal to one of `source_texts` (or to its 512-byte cut): the texts of
/// every `shell_command` / `shell_argv` argument of the call, including
/// the ones that were not accepted as THE command (two command arguments,
/// a command that is not a string). The command text never reaches the
/// audit trail, whether or not it was analysed.
pub(crate) fn audit_projection_masking(ctx: &Value, source_texts: &[String]) -> Value {
    let mut v = ctx.clone();
    if let Some(m) = v.as_object_mut() {
        let command = m
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        m.remove("segment");
        m.remove("command");
        m.remove("arguments_text");
        // `arguments` holds strings cut at 512 bytes.
        let mut masked: Vec<String> = Vec::new();
        for text in std::iter::once(&command).chain(source_texts) {
            if text.is_empty() {
                continue;
            }
            masked.push(text.clone());
            masked.push(facet::cap_str(text, MAX_STRING));
        }
        if !masked.is_empty() {
            let refs: Vec<&str> = masked.iter().map(String::as_str).collect();
            if let Some(arguments) = m.get_mut("arguments") {
                mask_command_text(arguments, &refs);
            }
        }
        let nothing_cut = m
            .get("truncated")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty);
        if nothing_cut {
            m.remove("truncated");
        }
    }
    if json_len(&v) <= MAX_AUDIT_ITEM {
        return v;
    }
    if let Some(m) = v.as_object_mut() {
        for key in ["args", "flags", "opts", "flag_values", "arguments"] {
            m.remove(key);
        }
        if let Some(files) = m.get_mut("files").and_then(Value::as_object_mut) {
            files.remove("ancestors");
            files.remove("touched");
            files.remove("basenames");
            files.remove("joined");
            files.remove("write_joined");
            files.remove("write_ancestors");
        }
        m.insert("truncated".to_string(), Value::Bool(true));
    }
    if json_len(&v) <= MAX_AUDIT_ITEM {
        return v;
    }
    // Last resort: identity + floor + reasons only.
    let keep = [
        "v", "tool", "kind", "bin", "verb", "subverb", "origin", "depth", "via", "floor", "reasons",
    ];
    let mut out = Map::new();
    if let Some(m) = v.as_object() {
        for k in keep {
            if let Some(x) = m.get(k) {
                out.insert(k.to_string(), x.clone());
            }
        }
    }
    out.insert("truncated".to_string(), Value::Bool(true));
    Value::Object(out)
}
