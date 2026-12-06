//! Describe one tool call as Cedar requests (R23 §2.3, §4.3).
//!
//! **Code describes, policy decides.** [`tool_call`] turns a tool name and
//! its JSON arguments into the requests a policy is asked about, each with
//! the complete context v3 of `agentum-policy-model`. It allows and denies
//! nothing.
//!
//! What a call means comes from DATA, not from names in code: the tool's
//! descriptor ([`DescriptorSet`]) says which argument is a shell command, a
//! path the tool writes, a URL, SQL; the MCP directory ([`McpDirectory`])
//! says which registered server a call is really about.
//!
//! # The requests of one call
//!
//! In evaluation order (unchanged from `shell_requests`):
//!
//! 1. the base request `tool:<name>` (`context.kind = "base"`), with the
//!    `files` / `net` / `db` facts the descriptor's roles give;
//! 2. `tool:<name>:@unanalyzable` when the command of a shell tool cannot
//!    be described soundly, with the reason codes in `context.reasons`;
//! 3. one request per distinct program the command runs,
//!    `tool:<name>:[@via:…]<bin>[:<verb>…]`, in source order, at most
//!    [`MAX_EXEC_REQUESTS`].
//!
//! Every request of a call carries the same `tool`, `mcp`, `descriptor`,
//! `arguments`, `arguments_meta`, `arguments_text` and `arguments_hash`,
//! so a rule on the arguments holds on whichever request it is scoped to.
//!
//! # Descriptor roles → facts
//!
//! | Role | Fact |
//! |---|---|
//! | `shell_command` | the command is analyzed: program requests, `context.command` |
//! | `shell_argv` | not analyzed before R26: `@unanalyzable` with `invalid_arguments` |
//! | `cwd` | `context.cwd` of the base request and of every local program that runs before a `cd` |
//! | `env` (a record) | `context.env` (names), and the env of every local program (so a dangerous variable raises the floor) |
//! | `path_read` / `path_write` / `path_delete` / `path_exec` | `files.read` / `write` / `delete` / `exec` and everything derived from them |
//! | `path_search_root` | `files.recursive_roots` |
//! | `url`, `host`, `port`, `http_method` | `net.*` (the method only when the call names a URL or a host) |
//! | `sql` | `db.*`, classified as the engine's client would run it |
//! | `remote_target` | `remote.targets` |
//! | `secret` | masked by the arguments projection |
//!
//! A tool whose descriptor has a `remote` block runs its command somewhere
//! else: every program request is `tool:<name>:@<via>:<bin>…` with
//! `context.remote` filled, the same facts an `aws ssm send-command` script
//! gets.
//!
//! A tool WITHOUT a descriptor is an unknown tool: `descriptor.known` is
//! false, the arguments are projected untyped, and the string arguments
//! named like a path (`file_path`, `path`, …) are `files.touched`, as
//! before R23.
//!
//! # Secrets
//!
//! `DescribedRequest::context` is in-memory only: it carries the raw
//! command (`command`, `segment`, and the command argument inside
//! `arguments`). `DescribedRequest::facts.facts` is the audit projection:
//! it has none of them, and must still pass the credential masker before
//! it leaves the process.

use agentum_policy_model::action::{canonical_mcp, tool_action, Family};
use agentum_policy_model::args::{project_json, ProjectedCall};
use agentum_policy_model::context::{BuiltContext, CallMeta, Ctx, Plane};
use agentum_policy_model::descriptor::{
    pointer_values, DescriptorKind, DescriptorSet, Role, RoleHit, RoleValue, ToolDescriptor,
    LEGACY_PATH_KEYS, REMOTE_VIAS,
};
use agentum_policy_model::facets::Mcp;
use agentum_policy_model::mask::{PrefixSecretDetector, SecretDetector};
use agentum_policy_model::mcp::{McpDirectory, McpResolved};
use serde_json::Value;

use crate::shell_model::context::{
    audit_projection_masking, db_facet, files_facet, fill_exec, net_facet,
};
use crate::shell_model::{action_segments, exec_facts, ExecFacts, FileFacts};
use crate::shell_parse::{ShellRequestKind, SubActionFacts, MAX_EXEC_REQUESTS};
use crate::shell_v2::{analyze, analyze_remote, codes, Analysis, Remote, Word};

/// Everything a tool call asks of the policy.
#[derive(Debug, Clone, PartialEq)]
pub struct Described {
    /// The requests, in evaluation order: base, `@unanalyzable`, programs
    /// in source order. The call may go ahead only if every request is
    /// allowed.
    pub requests: Vec<DescribedRequest>,
    /// Why the command of a shell tool is not soundly described
    /// (`context.reasons` of the `@unanalyzable` request); empty otherwise.
    pub reasons: Vec<String>,
    /// The command of a shell tool, UNREDACTED; `None` when the call has
    /// none (not a shell tool, or the arguments do not name one command).
    pub raw_command: Option<String>,
}

/// One Cedar request of a tool call.
#[derive(Debug, Clone, PartialEq)]
pub struct DescribedRequest {
    /// The request action (`tool:<name>`, `tool:<name>:<bin>:<verb>`, …).
    pub action: String,
    /// The canonical MCP id of the base request of an MCP call
    /// (`tool:mcp:<server>:<tool>`): an ancestor of `action`, never the
    /// request action itself.
    pub canonical: Option<String>,
    /// Request kind.
    pub kind: ShellRequestKind,
    /// The context. In-memory only: it carries the raw command and must
    /// never be logged as it is. Mix `context.digest` into every
    /// decision-cache key.
    pub context: BuiltContext,
    /// The facts for the audit trail (see the module docs).
    pub facts: SubActionFacts,
    /// The `tool:<name>:<bin>[:<verb>]` form used for the catalog
    /// hard-floor lookup of a program request (remote `@via` segments and
    /// aws operations stripped); the action for the base request; empty for
    /// `@unanalyzable`.
    pub local_equivalent: String,
}

/// Describe one tool call (see the module docs). `meta` carries what the
/// plane knows about the session and the transport; its `mcp` hint is what
/// the plane saw of the MCP side of the call, resolved through `dir`.
/// Argument values are masked by name, by descriptor and by the default
/// token detector ([`PrefixSecretDetector`]).
pub fn tool_call(
    ds: &DescriptorSet,
    dir: &McpDirectory,
    plane: Plane,
    tool_name: &str,
    arguments_json: &str,
    meta: &CallMeta<'_>,
) -> Described {
    tool_call_with(
        ds,
        dir,
        plane,
        tool_name,
        arguments_json,
        meta,
        &PrefixSecretDetector,
    )
}

/// [`tool_call`] with the plane's own detector for credential VALUES in
/// the arguments (the endpoint passes its DLP credential detector).
pub fn tool_call_with(
    ds: &DescriptorSet,
    dir: &McpDirectory,
    plane: Plane,
    tool_name: &str,
    arguments_json: &str,
    meta: &CallMeta<'_>,
    det: &dyn SecretDetector,
) -> Described {
    let resolved = dir.resolve(tool_name, meta.mcp.as_ref());
    let descriptor = ds.resolve(tool_name, resolved.as_ref().map(|r| &r.identity));
    let (projected, raw) = project_json(arguments_json, descriptor, det);
    let call = Call {
        plane,
        meta,
        tool: tool_name,
        mcp: McpRecord::Resolved(resolved),
        descriptor,
        projected,
        raw,
    };
    call.describe(Treat::ByDescriptor)
}

/// The pre-R23 `shell_requests`: `tool_name` IS a shell tool (the caller
/// decided), built-in descriptors, endpoint plane, no session facts, and
/// the R21 `mcp` record read from the tool name. A name without a shell
/// descriptor gets the `command` / `cmd` reading the old code gave every
/// name.
pub(crate) fn legacy_shell_call(tool_name: &str, arguments_json: &str) -> Described {
    let builtin = DescriptorSet::builtin()
        .resolve(tool_name, None)
        .filter(|d| d.kind == DescriptorKind::Shell);
    let synthetic;
    let descriptor = match builtin {
        Some(d) => d,
        None => {
            synthetic = ToolDescriptor::env_shell(tool_name);
            &synthetic
        }
    };
    legacy_call(tool_name, arguments_json, Some(descriptor)).describe(Treat::Shell)
}

/// The pre-R23 `tool_call_context`: one base request, never a command
/// analysis, built-in descriptors, endpoint plane, the R21 `mcp` record.
pub(crate) fn legacy_tool_context(tool_name: &str, arguments_json: &str) -> Value {
    let descriptor = DescriptorSet::builtin().resolve(tool_name, None);
    let described = legacy_call(tool_name, arguments_json, descriptor).describe(Treat::Tool);
    match described.requests.into_iter().next() {
        Some(base) => base.context.value,
        None => Value::Null,
    }
}

fn legacy_call<'a>(
    tool_name: &'a str,
    arguments_json: &str,
    descriptor: Option<&'a ToolDescriptor>,
) -> Call<'a> {
    static EMPTY_META: std::sync::OnceLock<CallMeta<'static>> = std::sync::OnceLock::new();
    let (projected, raw) = project_json(arguments_json, descriptor, &PrefixSecretDetector);
    Call {
        plane: Plane::Endpoint,
        meta: EMPTY_META.get_or_init(CallMeta::default),
        tool: tool_name,
        mcp: McpRecord::Legacy(crate::mcp::McpFacts::from_tool_name(tool_name).facet()),
        descriptor,
        projected,
        raw,
    }
}

/// Where `context.mcp` comes from.
enum McpRecord {
    /// Resolved through the MCP directory (R23).
    Resolved(Option<McpResolved>),
    /// The R21 record read from the tool name (the pre-R23 entry points).
    Legacy(Mcp),
}

/// How to read the call.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Treat {
    /// As the descriptor says.
    ByDescriptor,
    /// As a shell tool (a missing command is `invalid_arguments`).
    Shell,
    /// As a plain tool: no command analysis.
    Tool,
}

/// One tool call being described.
struct Call<'a> {
    plane: Plane,
    meta: &'a CallMeta<'a>,
    tool: &'a str,
    mcp: McpRecord,
    descriptor: Option<&'a ToolDescriptor>,
    projected: ProjectedCall,
    raw: Option<Value>,
}

/// What the roles of a descriptor say about one call.
#[derive(Default)]
struct RoleFacts {
    /// `shell_command` hits (pointer, value).
    commands: Vec<Option<String>>,
    /// A `shell_argv` role found an argument.
    argv: bool,
    /// Every string inside a `shell_command` / `shell_argv` argument,
    /// accepted as the command or not: masked in the audit projection.
    source_texts: Vec<String>,
    cwd: Option<String>,
    env: Vec<(String, String)>,
    files: FileFacts,
    /// A role's paths cannot be listed (a patch).
    dynamic_paths: usize,
    net: ExecFacts,
    methods: Vec<String>,
    sql: Vec<(String, String)>,
    targets: Vec<String>,
}

/// The texts of a hit: a string, the strings of an array, a constant.
fn texts(hit: &RoleHit<'_>) -> Vec<String> {
    match hit.value {
        RoleValue::Const(s) => vec![s.to_string()],
        RoleValue::Arg(Value::String(s)) => vec![s.clone()],
        RoleValue::Arg(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        RoleValue::Arg(_) => Vec::new(),
    }
}

/// Every string in a hit, at any depth.
fn string_leaves(hit: &RoleHit<'_>, out: &mut Vec<String>) {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(items) => items.iter().for_each(|x| walk(x, out)),
            Value::Object(m) => m.values().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    match hit.value {
        RoleValue::Const(s) => out.push(s.to_string()),
        RoleValue::Arg(v) => walk(v, out),
    }
}

fn role_facts(descriptor: &ToolDescriptor, raw: &Value) -> RoleFacts {
    let mut out = RoleFacts::default();
    for hit in descriptor.role_values(raw) {
        match hit.role {
            Role::ShellCommand => {
                out.commands.push(hit.as_str().map(str::to_string));
                string_leaves(&hit, &mut out.source_texts);
            }
            Role::ShellArgv => {
                out.argv = true;
                string_leaves(&hit, &mut out.source_texts);
            }
            Role::Cwd => {
                if let Some(dir) = hit.as_str() {
                    out.cwd = Some(dir.to_string());
                }
            }
            Role::Env => {
                if let RoleValue::Arg(Value::Object(vars)) = hit.value {
                    for (name, value) in vars {
                        let value = value.as_str().unwrap_or("");
                        out.env.push((name.clone(), value.to_string()));
                    }
                }
            }
            Role::PathRead | Role::PathWrite | Role::PathDelete | Role::PathExec => {
                if hit.dynamic && hit.has_text() {
                    out.dynamic_paths += 1;
                    continue;
                }
                let set = match hit.role {
                    Role::PathRead => &mut out.files.read,
                    Role::PathWrite => &mut out.files.write,
                    Role::PathDelete => &mut out.files.delete,
                    _ => &mut out.files.exec,
                };
                set.extend(texts(&hit));
            }
            Role::PathSearchRoot => out.files.recursive_roots.extend(texts(&hit)),
            Role::Url => {
                for url in texts(&hit) {
                    crate::shell_model::http_add_url(&Word::lit(&url), &mut out.net);
                }
            }
            Role::Host => {
                for host in texts(&hit) {
                    out.net.net.hosts.insert(host.to_ascii_lowercase());
                }
            }
            Role::Port => out.net.net.ports.extend(hit.strings()),
            Role::HttpMethod => out
                .methods
                .extend(texts(&hit).iter().map(|m| m.to_ascii_uppercase())),
            Role::Sql => {
                let engine = hit.engine.unwrap_or("").to_string();
                for code in texts(&hit) {
                    out.sql.push((engine.clone(), code));
                }
            }
            Role::RemoteTarget => out.targets.extend(hit.strings()),
            Role::Prompt | Role::Secret => {}
        }
    }
    // A method is a fact about a request: without a URL or a host the
    // call makes none (pre-R23: `WebFetch` without a `url` has no method).
    let n = &out.net.net;
    if n.hosts.is_empty() && n.schemes.is_empty() && !n.dynamic_host {
        out.methods.clear();
    }
    out
}

/// The `tool:<tool>:<bin>[:<verb>]` form used for the catalog hard-floor
/// lookup (remote `@via` segments and aws operations stripped).
fn local_equivalent(base: &str, segs: &[String]) -> String {
    let rest: Vec<&str> = segs
        .iter()
        .map(String::as_str)
        .filter(|s| !s.starts_with('@'))
        .take(2)
        .collect();
    format!("{base}:{}", rest.join(":"))
}

fn push_code(reasons: &mut Vec<&'static str>, code: &'static str) {
    if !reasons.contains(&code) {
        reasons.push(code);
    }
}

impl Call<'_> {
    /// The context every request of the call starts from.
    fn ctx(&self, family: Family, command: &str) -> Ctx {
        let mut ctx = Ctx::new(self.plane, family, self.meta);
        ctx.tool = self.tool.to_string();
        ctx.command = command.to_string();
        match &self.mcp {
            McpRecord::Resolved(Some(resolved)) => ctx.set_mcp(resolved),
            McpRecord::Resolved(None) => {}
            McpRecord::Legacy(record) => ctx.mcp = record.clone(),
        }
        ctx.set_descriptor(self.descriptor);
        ctx.set_arguments(self.projected.clone());
        ctx
    }

    fn base_family(&self) -> Family {
        let is_mcp = match &self.mcp {
            McpRecord::Resolved(resolved) => resolved.is_some(),
            McpRecord::Legacy(record) => !record.server.is_empty() || !record.tool.is_empty(),
        };
        if is_mcp {
            Family::McpTool
        } else {
            Family::Tool
        }
    }

    fn canonical(&self) -> Option<String> {
        match &self.mcp {
            McpRecord::Resolved(Some(resolved)) => Some(canonical_mcp(&resolved.identity)),
            _ => None,
        }
    }

    fn describe(&self, treat: Treat) -> Described {
        let object = self.raw.as_ref().filter(|v| v.is_object());
        let roles = match (self.descriptor, object) {
            (Some(descriptor), Some(raw)) => role_facts(descriptor, raw),
            _ => RoleFacts::default(),
        };
        let is_shell_kind = self
            .descriptor
            .is_some_and(|d| d.kind == DescriptorKind::Shell);
        let analyzes = match treat {
            Treat::Tool => false,
            Treat::Shell => true,
            // A shell tool always names a command; any other tool only
            // when a role found one.
            Treat::ByDescriptor => is_shell_kind || roles.argv || !roles.commands.is_empty(),
        };
        // The one command of the call: exactly one `shell_command`
        // argument, a string, and no argv form.
        let command: Option<String> = match roles.commands.as_slice() {
            [Some(command)] if analyzes && !roles.argv => Some(command.clone()),
            _ => None,
        };
        let command_text = command.as_deref().unwrap_or("");
        let base_action = tool_action(self.tool);

        // 1. The base request.
        let mut base = self.ctx(self.base_family(), command_text);
        let mut files = roles.files.clone();
        let mut words: Vec<Word> = Vec::new();
        if !analyzes {
            // Pre-R23: the string arguments named like a path are touched
            // paths of every non-shell tool, known or not.
            if let Some(Value::Object(o)) = object {
                for key in LEGACY_PATH_KEYS {
                    if let Some(path) = o.get(*key).and_then(Value::as_str) {
                        words.push(Word::lit(path));
                    }
                }
            }
        }
        crate::shell_model::classify_paths(&mut files, &words);
        if roles.dynamic_paths > 0 {
            files.dynamic = true;
            files.dynamic_roots.insert(String::new());
            files.write_count += roles.dynamic_paths;
        }
        base.files = files_facet(&files);
        let mut net = roles.net.net.clone();
        net.methods.extend(roles.methods.iter().cloned());
        base.net = net_facet(&net);
        if let Some(db) = sql_facts(&roles.sql) {
            base.db = db_facet(&db);
        }
        if let Some(cwd) = &roles.cwd {
            base.cwd = cwd.clone();
        }
        base.env = roles.env.iter().map(|(name, _)| name.clone()).collect();
        if !analyzes && !roles.targets.is_empty() {
            base.remote.targets = roles.targets.clone();
        }
        let mut requests = vec![self.request(
            base_action.clone(),
            self.canonical(),
            ShellRequestKind::Base,
            base,
            SubActionFacts::default(),
            base_action.clone(),
            &roles.source_texts,
        )];
        if !analyzes {
            return Described {
                requests,
                reasons: Vec::new(),
                raw_command: None,
            };
        }

        // 2. The programs the command runs.
        let mut reasons: Vec<&'static str> = Vec::new();
        let mut execs: Vec<DescribedRequest> = Vec::new();
        let mut seen: Vec<(String, String)> = Vec::new();
        let analysis = match (&command, self.remote_of(object, &roles)) {
            (None, _) | (_, Err(())) => {
                push_code(&mut reasons, codes::INVALID_ARGUMENTS);
                None
            }
            (Some(command), Ok(Some(remote))) => Some(analyze_remote(command, remote)),
            (Some(command), Ok(None)) => Some(analyze(command)),
        };
        if let Some(analysis) = &analysis {
            for u in &analysis.unanalyzable {
                push_code(&mut reasons, u.code);
            }
            self.programs(
                analysis,
                &roles,
                command_text,
                &base_action,
                &mut reasons,
                &mut seen,
                &mut execs,
            );
        }
        if !reasons.is_empty() {
            let mut ctx = self.ctx(Family::Unanalyzable, command_text);
            ctx.reasons = reasons.iter().map(|r| (*r).to_string()).collect();
            requests.push(self.request(
                format!("{base_action}:@unanalyzable"),
                None,
                ShellRequestKind::Unanalyzable,
                ctx,
                SubActionFacts::default(),
                String::new(),
                &roles.source_texts,
            ));
        }
        requests.extend(execs);
        Described {
            requests,
            reasons: reasons.into_iter().map(str::to_string).collect(),
            raw_command: command,
        }
    }

    /// The program requests of `analysis`, in source order.
    #[allow(clippy::too_many_arguments)]
    fn programs(
        &self,
        analysis: &Analysis,
        roles: &RoleFacts,
        command: &str,
        base_action: &str,
        reasons: &mut Vec<&'static str>,
        seen: &mut Vec<(String, String)>,
        out: &mut Vec<DescribedRequest>,
    ) {
        let tool_env: Vec<(String, Word)> = roles
            .env
            .iter()
            .map(|(name, value)| (name.clone(), Word::lit(value)))
            .collect();
        for exec in &analysis.executions {
            // The tool's own environment is the environment of every
            // program that runs on this machine (a prefix assignment of
            // the command itself comes later and wins).
            let local = exec.remote.is_none();
            let with_env;
            let exec = if local && !tool_env.is_empty() {
                let mut e = exec.clone();
                let mut env = tool_env.clone();
                env.append(&mut e.env);
                e.env = env;
                with_env = e;
                &with_env
            } else {
                exec
            };
            let facts = exec_facts(exec, analysis);
            for u in &facts.unanalyzable {
                push_code(reasons, u.code);
            }
            let Some(segs) = action_segments(exec, &facts) else {
                push_code(reasons, codes::INVALID_COMMAND_NAME);
                continue;
            };
            let action = format!("{base_action}:{}", segs.join(":"));
            let mut ctx = self.ctx(Family::Program, command);
            fill_exec(&mut ctx, exec, &facts);
            if let (true, Some(cwd)) = (local && ctx.cwd.is_empty(), &roles.cwd) {
                ctx.cwd = cwd.clone();
            }
            let built = ctx.finish();
            let mut key_ctx = built.value.clone();
            if let Some(m) = key_ctx.as_object_mut() {
                m.remove("segment");
            }
            let key = (action.clone(), key_ctx.to_string());
            if seen.contains(&key) {
                continue;
            }
            if out.len() >= MAX_EXEC_REQUESTS {
                push_code(reasons, codes::TOO_MANY_COMMANDS);
                break;
            }
            seen.push(key);
            let sub = SubActionFacts {
                kind: ShellRequestKind::Exec,
                origin: exec.origin.as_str().to_string(),
                via: exec.via.clone(),
                remote_via: exec
                    .remote
                    .as_ref()
                    .map(|r| r.via.clone())
                    .unwrap_or_default(),
                facts: audit_projection_masking(&built.value, &roles.source_texts),
                segment: exec.segment.clone(),
            };
            out.push(DescribedRequest {
                action,
                canonical: None,
                kind: ShellRequestKind::Exec,
                context: built,
                facts: sub,
                local_equivalent: local_equivalent(base_action, &segs),
            });
        }
    }

    /// Where the command runs, when the descriptor has a `remote` block.
    /// `Err` = a block that names no known channel (fail closed).
    fn remote_of(&self, object: Option<&Value>, roles: &RoleFacts) -> Result<Option<Remote>, ()> {
        let Some(spec) = self.descriptor.and_then(|d| d.remote.as_ref()) else {
            return Ok(None);
        };
        if !REMOTE_VIAS.contains(&spec.via.as_str()) {
            return Err(());
        }
        let strings_at = |pointer: &str| -> Vec<String> {
            let Some(raw) = object else {
                return Vec::new();
            };
            pointer_values(raw, pointer)
                .into_iter()
                .flat_map(|(_, v)| match v {
                    Value::String(s) => vec![s.clone()],
                    Value::Array(a) => a
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                })
                .collect()
        };
        let mut targets = roles.targets.clone();
        if !spec.targets_arg.is_empty() {
            let named = strings_at(&spec.targets_arg);
            if named.is_empty() {
                // The descriptor says where the targets are and the call
                // does not show them: they are not known.
                targets.push("*".to_string());
            }
            targets.extend(named);
        }
        if targets.is_empty() {
            // The command runs somewhere the call does not name (the
            // tool's default instance): an allow-list of targets must not
            // be satisfied by the empty set.
            targets.push("*".to_string());
        }
        let user = if spec.user_arg.is_empty() {
            String::new()
        } else {
            strings_at(&spec.user_arg)
                .into_iter()
                .next()
                .unwrap_or_default()
        };
        Ok(Some(Remote {
            via: spec.via.clone(),
            targets,
            document: spec.document.clone(),
            user,
            ..Remote::default()
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
        &self,
        action: String,
        canonical: Option<String>,
        kind: ShellRequestKind,
        ctx: Ctx,
        mut facts: SubActionFacts,
        local_equivalent: String,
        source_texts: &[String],
    ) -> DescribedRequest {
        let context = ctx.finish();
        facts.kind = kind;
        facts.facts = audit_projection_masking(&context.value, source_texts);
        DescribedRequest {
            action,
            canonical,
            kind,
            context,
            facts,
            local_equivalent,
        }
    }
}

/// The `db` facts of the `sql` roles of a call: every statement
/// classified as its engine's client would run it, merged.
fn sql_facts(sql: &[(String, String)]) -> Option<crate::shell_model::db::DbFacts> {
    let mut merged: Option<crate::shell_model::db::DbFacts> = None;
    for (engine, code) in sql {
        let facts = crate::shell_model::db::classify_code(engine, code);
        merged = Some(match merged {
            None => facts,
            Some(mut all) => {
                if all.engine != facts.engine {
                    // One record, one engine: two engines in one call are
                    // not a known engine.
                    all.engine = String::new();
                    all.classes.insert("unknown".to_string());
                }
                all.ops.extend(facts.ops);
                all.classes.extend(facts.classes);
                all.databases.extend(facts.databases);
                all.collections.extend(facts.collections);
                all.hosts.extend(facts.hosts);
                all.statements.extend(facts.statements);
                all.functions.extend(facts.functions);
                all.interactive |= facts.interactive;
                all
            }
        });
    }
    merged
}
