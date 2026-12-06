//! Tool descriptors (R23 §4): data that says what a tool's arguments
//! mean. A descriptor classifies; it never decides.
//!
//! A descriptor names a tool (by exact name, or by MCP server and tool),
//! gives its arguments a type, and gives some arguments a ROLE: this one
//! is a shell command, that one a path the tool writes, a URL, SQL, a
//! secret. The describers turn roles into the same facts a shell command
//! gets (`files`, `net`, `db`, program requests), so one Cedar rule covers
//! a tool whatever it is called.
//!
//! This is also the wire format of the bundle field `tool_descriptors` and
//! of the descriptor API.
//!
//! ```json
//! {
//!   "id": "builtin:claude-code/Bash",
//!   "version": 1,
//!   "source": "builtin",
//!   "match": { "names": ["Bash", "bash"] },
//!   "kind": "shell",
//!   "args": { "command": { "type": "string", "required": true } },
//!   "roles": [ { "arg": "/command", "role": "shell_command" } ],
//!   "roles_confirmed": true
//! }
//! ```
//!
//! # Roles
//!
//! `roles[].arg` is an RFC 6901 JSON Pointer into the arguments; one `*`
//! segment walks an array (`/edits/*/file_path`). A role can be
//! conditional on a sibling string argument (`when`), can carry a constant
//! (`value`) instead of pointing at an argument, and can name a `default`
//! used when no role of the same kind found a value.
//!
//! Roles only produce facts when `roles_confirmed` is true. Roles guessed
//! from an MCP `inputSchema` ([`from_json_schema`]) are stored unconfirmed
//! and contribute the argument types only, until an operator confirms
//! them.
//!
//! # Limits
//!
//! At most [`MAX_DESCRIPTORS`] descriptors and [`MAX_SET_BYTES`] bytes per
//! agent, [`MAX_ARGS`] arguments and [`MAX_ROLES`] roles per descriptor,
//! records to depth [`MAX_ARG_DEPTH`]. Over a limit is an error at save,
//! never a truncated bundle.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action::{McpIdentity, RESERVED_TOOL_NAME_MCP, UNREGISTERED_PREFIX};
use crate::mask::looks_secret_arg;

/// Most descriptors one agent's bundle may carry.
pub const MAX_DESCRIPTORS: usize = 512;
/// Most bytes (JSON) of one agent's descriptors.
pub const MAX_SET_BYTES: usize = 256 * 1024;
/// Most arguments of one descriptor (per record level).
pub const MAX_ARGS: usize = 64;
/// Most roles of one descriptor.
pub const MAX_ROLES: usize = 32;
/// Deepest record nesting of declared arguments (the arguments object is
/// level 1).
pub const MAX_ARG_DEPTH: usize = 4;
/// Longest tool name, server name or argument name (bytes).
pub const MAX_NAME: usize = 128;

/// The built-in descriptors, as shipped in this crate.
pub const BUILTIN_JSON: &str = include_str!("../builtin/descriptors.json");

/// Where a descriptor comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DescriptorSource {
    /// Shipped in this crate.
    Builtin,
    /// Generated from an MCP server's `tools/list`.
    McpImport,
    /// Written by an operator.
    #[default]
    Operator,
    /// Synthesised from the deprecated `AGENTUM_SHELL_TOOLS` variable.
    Env,
}

impl DescriptorSource {
    /// Snake-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DescriptorSource::Builtin => "builtin",
            DescriptorSource::McpImport => "mcp_import",
            DescriptorSource::Operator => "operator",
            DescriptorSource::Env => "env",
        }
    }
}

/// What kind of tool a descriptor describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DescriptorKind {
    /// The tool runs a shell command: its calls get per-command requests.
    Shell,
    /// An ordinary tool.
    Tool,
    /// An MCP tool.
    Mcp,
}

impl DescriptorKind {
    /// Snake-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DescriptorKind::Shell => "shell",
            DescriptorKind::Tool => "tool",
            DescriptorKind::Mcp => "mcp",
        }
    }
}

/// Declared type of an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgType {
    /// String.
    String,
    /// 64-bit integer.
    Long,
    /// Boolean.
    Bool,
    /// Set of strings.
    SetString,
    /// Set of integers.
    SetLong,
    /// Record with `properties`.
    Record,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One declared argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgSpec {
    /// Type.
    #[serde(rename = "type")]
    pub ty: ArgType,
    /// Informational: every argument is optional in the Cedar type.
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// `true`: always masked. `false`: never masked because of its NAME
    /// (the value detector still applies). Absent: masked when the name
    /// looks like a credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<bool>,
    /// Attributes of a `record`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, ArgSpec>,
    /// Allowed values, for the console's value picker (not enforced).
    #[serde(default, rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
}

impl ArgSpec {
    /// An argument of type `ty` with nothing else set.
    pub fn of(ty: ArgType) -> Self {
        Self {
            ty,
            required: false,
            secret: None,
            properties: BTreeMap::new(),
            enum_values: Vec::new(),
        }
    }
}

/// What an argument means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// A shell command line (string).
    ShellCommand,
    /// A command as an argv array. Not analysed before R26: the call is
    /// unanalyzable (fail closed).
    ShellArgv,
    /// Working directory of the command.
    Cwd,
    /// Environment variables (a record).
    Env,
    /// A path the tool reads.
    PathRead,
    /// A path the tool writes.
    PathWrite,
    /// A path the tool deletes.
    PathDelete,
    /// A path the tool executes.
    PathExec,
    /// A directory the tool walks recursively.
    PathSearchRoot,
    /// A URL the tool requests.
    Url,
    /// A host the tool connects to.
    Host,
    /// A port the tool connects to.
    Port,
    /// The HTTP method of the request.
    HttpMethod,
    /// A remote target (instance id, host, pod).
    RemoteTarget,
    /// SQL (with `engine`).
    Sql,
    /// A prompt for a model.
    Prompt,
    /// A credential: always masked.
    Secret,
}

impl Role {
    /// Every role.
    pub const ALL: &'static [Role] = &[
        Role::ShellCommand,
        Role::ShellArgv,
        Role::Cwd,
        Role::Env,
        Role::PathRead,
        Role::PathWrite,
        Role::PathDelete,
        Role::PathExec,
        Role::PathSearchRoot,
        Role::Url,
        Role::Host,
        Role::Port,
        Role::HttpMethod,
        Role::RemoteTarget,
        Role::Sql,
        Role::Prompt,
        Role::Secret,
    ];

    /// Snake-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::ShellCommand => "shell_command",
            Role::ShellArgv => "shell_argv",
            Role::Cwd => "cwd",
            Role::Env => "env",
            Role::PathRead => "path_read",
            Role::PathWrite => "path_write",
            Role::PathDelete => "path_delete",
            Role::PathExec => "path_exec",
            Role::PathSearchRoot => "path_search_root",
            Role::Url => "url",
            Role::Host => "host",
            Role::Port => "port",
            Role::HttpMethod => "http_method",
            Role::RemoteTarget => "remote_target",
            Role::Sql => "sql",
            Role::Prompt => "prompt",
            Role::Secret => "secret",
        }
    }
}

/// SQL engines a `sql` role may name.
pub const SQL_ENGINES: &[&str] = &["postgres", "mysql", "sqlite", "mongo", "redis"];
/// Remote channels a `remote` block may name.
pub const REMOTE_VIAS: &[&str] = &["ssm", "ssh", "kexec", "container"];

/// Condition on a sibling string argument.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoleWhen {
    /// Pointer to the sibling argument.
    pub arg: String,
    /// The role applies when the argument is a string with one of these
    /// values.
    #[serde(default, rename = "in", skip_serializing_if = "Vec::is_empty")]
    pub is_in: Vec<String>,
    /// The role applies UNLESS the argument is a string with one of these
    /// values (a missing or non-string argument does not exclude it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_in: Vec<String>,
}

/// One role of a descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    /// RFC 6901 pointer to the argument (one `*` segment walks an array).
    /// Empty when the role carries a constant `value`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arg: String,
    /// The role.
    pub role: Role,
    /// Optional condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<RoleWhen>,
    /// SQL engine of a `sql` role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// A constant value instead of an argument (`http_method` = `GET`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The value used when no role of the same kind found a string (or
    /// an array of strings) (`path_search_root` = `rel:.`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// The paths are inside the value and cannot be listed (a patch): the
    /// call's file facts are marked dynamic.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic: bool,
}

impl RoleSpec {
    /// A plain role on one argument.
    pub fn on(arg: &str, role: Role) -> Self {
        Self {
            arg: arg.to_string(),
            role,
            when: None,
            engine: None,
            value: None,
            default: None,
            dynamic: false,
        }
    }
}

/// A shell tool whose command runs somewhere else.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RemoteSpec {
    /// `ssm`, `ssh`, `kexec` or `container`.
    pub via: String,
    /// Pointer to the targets (a string or an array of strings).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub targets_arg: String,
    /// Pointer to the remote user.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_arg: String,
    /// SSM document name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub document: String,
}

/// Match on an MCP server and tool.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct McpMatch {
    /// Registered server name.
    pub server: String,
    /// Tool name on that server.
    pub tool: String,
}

/// Which tool a descriptor describes: exact names, or one MCP tool.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DescriptorMatch {
    /// Exact, case-sensitive tool names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// One MCP tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpMatch>,
}

fn one() -> u32 {
    1
}

/// A tool descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    /// Unique id (`builtin:claude-code/Bash`, `mcp:github/create_issue`).
    pub id: String,
    /// Version of this descriptor.
    #[serde(default = "one")]
    pub version: u32,
    /// Where it comes from.
    #[serde(default)]
    pub source: DescriptorSource,
    /// Which tool it describes.
    #[serde(rename = "match")]
    pub matcher: DescriptorMatch,
    /// Kind of tool.
    pub kind: DescriptorKind,
    /// Declared arguments.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, ArgSpec>,
    /// Roles of the arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleSpec>,
    /// The roles were written or confirmed by a person. Unconfirmed roles
    /// produce no facts.
    #[serde(default)]
    pub roles_confirmed: bool,
    /// The command of a shell tool runs remotely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteSpec>,
}

/// One finding of [`ToolDescriptor::validate`], addressed by a JSON
/// Pointer into the descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorError {
    /// Where (`/roles/0/arg`).
    pub pointer: String,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.pointer, self.message)
    }
}

impl std::error::Error for DescriptorError {}

fn err(out: &mut Vec<DescriptorError>, pointer: impl Into<String>, message: impl Into<String>) {
    out.push(DescriptorError {
        pointer: pointer.into(),
        message: message.into(),
    });
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_arg_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && !s.chars().any(char::is_control)
}

/// Escape one key for a JSON Pointer (RFC 6901).
pub fn pointer_escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn pointer_unescape(seg: &str) -> String {
    seg.replace("~1", "/").replace("~0", "~")
}

/// The segments of a JSON Pointer. `None` when it is not one (it must be
/// empty or start with `/`).
pub fn pointer_segments(pointer: &str) -> Option<Vec<String>> {
    if pointer.is_empty() {
        return Some(Vec::new());
    }
    let rest = pointer.strip_prefix('/')?;
    Some(rest.split('/').map(pointer_unescape).collect())
}

fn walk_pointer<'a>(v: &'a Value, segs: &[String], at: String, out: &mut Vec<(String, &'a Value)>) {
    let Some((seg, rest)) = segs.split_first() else {
        if !v.is_null() {
            out.push((at, v));
        }
        return;
    };
    match v {
        Value::Object(m) => {
            if let Some(x) = m.get(seg.as_str()) {
                walk_pointer(x, rest, format!("{at}/{}", pointer_escape(seg)), out);
            }
        }
        Value::Array(a) => {
            if seg == "*" {
                for (i, x) in a.iter().enumerate() {
                    walk_pointer(x, rest, format!("{at}/{i}"), out);
                }
            } else if let Some(x) = seg.parse::<usize>().ok().and_then(|i| a.get(i)) {
                walk_pointer(x, rest, format!("{at}/{seg}"), out);
            }
        }
        _ => {}
    }
}

/// Every value `pointer` addresses in `raw`, with its concrete pointer. A
/// `*` segment walks an array. `null` values are not returned.
pub fn pointer_values<'a>(raw: &'a Value, pointer: &str) -> Vec<(String, &'a Value)> {
    let mut out = Vec::new();
    if let Some(segs) = pointer_segments(pointer) {
        walk_pointer(raw, &segs, String::new(), &mut out);
    }
    out
}

/// The value a role found.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RoleValue<'a> {
    /// An argument of the call.
    Arg(&'a Value),
    /// A constant or default of the descriptor.
    Const(&'a str),
}

/// One role applied to one call.
#[derive(Debug, Clone, PartialEq)]
pub struct RoleHit<'a> {
    /// The role.
    pub role: Role,
    /// Concrete pointer of the argument; empty for a constant.
    pub pointer: String,
    /// The value.
    pub value: RoleValue<'a>,
    /// SQL engine of a `sql` role.
    pub engine: Option<&'a str>,
    /// The role's paths cannot be listed.
    pub dynamic: bool,
}

impl RoleHit<'_> {
    /// The value as one string, when it is one.
    pub fn as_str(&self) -> Option<&str> {
        match self.value {
            RoleValue::Arg(v) => v.as_str(),
            RoleValue::Const(s) => Some(s),
        }
    }

    /// Does the hit carry text: a constant, a string, or an array with a
    /// string in it?
    pub fn has_text(&self) -> bool {
        match self.value {
            RoleValue::Const(_) => true,
            RoleValue::Arg(Value::String(_)) => true,
            RoleValue::Arg(Value::Array(a)) => a.iter().any(Value::is_string),
            RoleValue::Arg(_) => false,
        }
    }

    /// The value as strings: a string, or the strings of an array.
    /// Numbers are rendered (a port). Anything else gives nothing.
    pub fn strings(&self) -> Vec<String> {
        let scalar = |v: &Value| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        };
        match self.value {
            RoleValue::Const(s) => vec![s.to_string()],
            RoleValue::Arg(Value::Array(a)) => a.iter().filter_map(scalar).collect(),
            RoleValue::Arg(v) => scalar(v).into_iter().collect(),
        }
    }
}

impl RoleWhen {
    /// Does the condition hold for `raw`?
    pub fn holds(&self, raw: &Value) -> bool {
        let found = pointer_values(raw, &self.arg);
        let value = found.first().and_then(|(_, v)| v.as_str());
        if !self.is_in.is_empty() && !value.is_some_and(|s| self.is_in.iter().any(|x| x == s)) {
            return false;
        }
        if !self.not_in.is_empty() && value.is_some_and(|s| self.not_in.iter().any(|x| x == s)) {
            return false;
        }
        true
    }
}

fn arg_depth(args: &BTreeMap<String, ArgSpec>) -> usize {
    1 + args
        .values()
        .map(|a| {
            if a.properties.is_empty() {
                0
            } else {
                arg_depth(&a.properties)
            }
        })
        .max()
        .unwrap_or(0)
}

fn validate_args(
    args: &BTreeMap<String, ArgSpec>,
    at: &str,
    level: usize,
    out: &mut Vec<DescriptorError>,
) {
    if args.len() > MAX_ARGS {
        err(out, at, format!("more than {MAX_ARGS} arguments"));
    }
    for (k, a) in args {
        let p = format!("{at}/{}", pointer_escape(k));
        if !valid_arg_key(k) {
            err(
                out,
                &p,
                "argument name is empty, too long or has a control character",
            );
        }
        if a.ty != ArgType::Record && !a.properties.is_empty() {
            err(
                out,
                format!("{p}/properties"),
                "only a record has properties",
            );
        }
        if a.ty == ArgType::Record {
            if level >= MAX_ARG_DEPTH {
                err(out, &p, format!("records nest deeper than {MAX_ARG_DEPTH}"));
            } else {
                validate_args(&a.properties, &format!("{p}/properties"), level + 1, out);
            }
        }
    }
}

fn validate_pointer(pointer: &str, at: &str, out: &mut Vec<DescriptorError>) {
    match pointer_segments(pointer) {
        None => err(out, at, "not a JSON Pointer (it must start with `/`)"),
        Some(segs) => {
            if segs.is_empty() {
                err(out, at, "the pointer names no argument");
            }
            if segs.iter().filter(|s| s.as_str() == "*").count() > 1 {
                err(out, at, "at most one `*` segment is allowed");
            }
            if segs.len() > MAX_ARG_DEPTH + 2 {
                err(out, at, "the pointer is too deep");
            }
        }
    }
}

impl ToolDescriptor {
    /// A synthetic shell descriptor for a tool listed in the deprecated
    /// `AGENTUM_SHELL_TOOLS` variable: the command is the `command` or
    /// `cmd` argument, as before R23.
    pub fn env_shell(name: &str) -> Self {
        let mut args = BTreeMap::new();
        args.insert("command".to_string(), ArgSpec::of(ArgType::String));
        args.insert("cmd".to_string(), ArgSpec::of(ArgType::String));
        Self {
            id: format!("env:{name}"),
            version: 1,
            source: DescriptorSource::Env,
            matcher: DescriptorMatch {
                names: vec![name.to_string()],
                mcp: None,
            },
            kind: DescriptorKind::Shell,
            args,
            roles: vec![
                RoleSpec::on("/command", Role::ShellCommand),
                RoleSpec::on("/cmd", Role::ShellCommand),
            ],
            roles_confirmed: true,
            remote: None,
        }
    }

    /// Check one descriptor. Empty = valid.
    pub fn validate(&self) -> Vec<DescriptorError> {
        let mut out = Vec::new();
        if self.id.is_empty() || self.id.len() > 256 || self.id.chars().any(char::is_control) {
            err(
                &mut out,
                "/id",
                "id is empty, too long or has a control character",
            );
        }
        let m = &self.matcher;
        match (&m.mcp, m.names.is_empty()) {
            (None, true) => err(&mut out, "/match", "give `names` or `mcp`"),
            (Some(_), false) => err(&mut out, "/match", "give `names` or `mcp`, not both"),
            _ => {}
        }
        for (i, n) in m.names.iter().enumerate() {
            let p = format!("/match/names/{i}");
            if !valid_name(n) {
                err(
                    &mut out,
                    &p,
                    "tool names are `[A-Za-z0-9._-]`, at most 128 bytes",
                );
            }
            if self.kind == DescriptorKind::Shell && n == RESERVED_TOOL_NAME_MCP {
                err(
                    &mut out,
                    &p,
                    "`mcp` is reserved: a shell tool may not have this name",
                );
            }
            if m.names.iter().take(i).any(|x| x == n) {
                err(&mut out, &p, "the name is listed twice");
            }
        }
        if let Some(mcp) = &m.mcp {
            if !valid_name(&mcp.server) {
                err(
                    &mut out,
                    "/match/mcp/server",
                    "server names are `[A-Za-z0-9._-]`, at most 128 bytes",
                );
            }
            if mcp.server.starts_with(UNREGISTERED_PREFIX) {
                err(
                    &mut out,
                    "/match/mcp/server",
                    "a server name may not start with `~`",
                );
            }
            if mcp.tool.is_empty()
                || mcp.tool.len() > MAX_NAME
                || mcp.tool.chars().any(char::is_control)
            {
                err(
                    &mut out,
                    "/match/mcp/tool",
                    "tool name is empty, too long or has a control character",
                );
            }
        }
        if arg_depth(&self.args) > MAX_ARG_DEPTH {
            err(
                &mut out,
                "/args",
                format!("records nest deeper than {MAX_ARG_DEPTH}"),
            );
        }
        validate_args(&self.args, "/args", 1, &mut out);
        if self.roles.len() > MAX_ROLES {
            err(&mut out, "/roles", format!("more than {MAX_ROLES} roles"));
        }
        for (i, r) in self.roles.iter().enumerate() {
            let p = format!("/roles/{i}");
            match (&r.value, r.arg.is_empty()) {
                (Some(_), false) => err(&mut out, &p, "give `arg` or `value`, not both"),
                (None, true) => err(&mut out, format!("{p}/arg"), "give `arg` or `value`"),
                (None, false) => validate_pointer(&r.arg, &format!("{p}/arg"), &mut out),
                (Some(_), true) => {}
            }
            if let Some(w) = &r.when {
                validate_pointer(&w.arg, &format!("{p}/when/arg"), &mut out);
                if w.is_in.is_empty() && w.not_in.is_empty() {
                    err(&mut out, format!("{p}/when"), "give `in` or `not_in`");
                }
            }
            match (&r.engine, r.role) {
                (Some(e), Role::Sql) if !SQL_ENGINES.contains(&e.as_str()) => {
                    err(&mut out, format!("{p}/engine"), "unknown SQL engine");
                }
                (Some(_), role) if role != Role::Sql => {
                    err(
                        &mut out,
                        format!("{p}/engine"),
                        "only a `sql` role has an engine",
                    );
                }
                _ => {}
            }
        }
        if let Some(remote) = &self.remote {
            if self.kind != DescriptorKind::Shell {
                err(
                    &mut out,
                    "/remote",
                    "only a `shell` descriptor has a remote block",
                );
            }
            if !REMOTE_VIAS.contains(&remote.via.as_str()) {
                err(
                    &mut out,
                    "/remote/via",
                    "via is ssm, ssh, kexec or container",
                );
            }
            for (key, ptr) in [
                ("targets_arg", &remote.targets_arg),
                ("user_arg", &remote.user_arg),
            ] {
                if !ptr.is_empty() {
                    validate_pointer(ptr, &format!("/remote/{key}"), &mut out);
                }
            }
        }
        out
    }

    /// Pointers of the arguments a `secret` role marks.
    pub fn secret_pointers(&self) -> Vec<&str> {
        self.roles
            .iter()
            .filter(|r| r.role == Role::Secret && !r.arg.is_empty())
            .map(|r| r.arg.as_str())
            .collect()
    }

    /// The roles of this descriptor that apply to one call, in descriptor
    /// order, with the values they found in the RAW arguments. Empty when
    /// the roles are not confirmed.
    ///
    /// Two `shell_command` hits mean the call names its command twice
    /// (`command` and `cmd`): the caller must treat that as ambiguous.
    pub fn role_values<'a>(&'a self, raw: &'a Value) -> Vec<RoleHit<'a>> {
        let mut hits: Vec<RoleHit<'a>> = Vec::new();
        if !self.roles_confirmed {
            return hits;
        }
        for r in &self.roles {
            if r.when.as_ref().is_some_and(|w| !w.holds(raw)) {
                continue;
            }
            if let Some(v) = &r.value {
                hits.push(RoleHit {
                    role: r.role,
                    pointer: String::new(),
                    value: RoleValue::Const(v),
                    engine: r.engine.as_deref(),
                    dynamic: r.dynamic,
                });
                continue;
            }
            for (pointer, v) in pointer_values(raw, &r.arg) {
                hits.push(RoleHit {
                    role: r.role,
                    pointer,
                    value: RoleValue::Arg(v),
                    engine: r.engine.as_deref(),
                    dynamic: r.dynamic,
                });
            }
        }
        for r in &self.roles {
            let Some(default) = &r.default else { continue };
            if r.when.as_ref().is_some_and(|w| !w.holds(raw)) {
                continue;
            }
            // A hit only counts when it carries a usable value: a path
            // argument that is a number does not stand in for the default.
            if !hits.iter().any(|h| h.role == r.role && h.has_text()) {
                hits.push(RoleHit {
                    role: r.role,
                    pointer: String::new(),
                    value: RoleValue::Const(default),
                    engine: r.engine.as_deref(),
                    dynamic: r.dynamic,
                });
            }
        }
        hits
    }

    /// The type each declared argument has in Cedar. An argument that is
    /// always masked is a String whatever it was declared as, so a
    /// schema-valid policy never meets a value of another type.
    pub fn cedar_args(&self) -> BTreeMap<String, CedarArgType> {
        cedar_args_of(&self.args, "", &self.secret_pointers())
    }
}

/// Is the argument `key` (declared as `spec`, at `pointer`) masked
/// whatever its value is? The rule the projection and the schema share.
pub fn masked_by_declaration(
    key: &str,
    spec: Option<&ArgSpec>,
    pointer: &str,
    secret_pointers: &[&str],
) -> bool {
    match spec.and_then(|s| s.secret) {
        Some(true) => true,
        _ if secret_pointers.contains(&pointer) => true,
        Some(false) => false,
        None => looks_secret_arg(key),
    }
}

/// Cedar type of a declared argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CedarArgType {
    /// String.
    String,
    /// Long.
    Long,
    /// Bool.
    Bool,
    /// Set<String>.
    SetString,
    /// Set<Long>.
    SetLong,
    /// Record with these (all optional) attributes.
    Record(BTreeMap<String, CedarArgType>),
}

fn cedar_args_of(
    args: &BTreeMap<String, ArgSpec>,
    at: &str,
    secret_pointers: &[&str],
) -> BTreeMap<String, CedarArgType> {
    let mut out = BTreeMap::new();
    for (k, a) in args {
        let pointer = format!("{at}/{}", pointer_escape(k));
        let ty = if masked_by_declaration(k, Some(a), &pointer, secret_pointers) {
            CedarArgType::String
        } else {
            match a.ty {
                ArgType::String => CedarArgType::String,
                ArgType::Long => CedarArgType::Long,
                ArgType::Bool => CedarArgType::Bool,
                ArgType::SetString => CedarArgType::SetString,
                ArgType::SetLong => CedarArgType::SetLong,
                ArgType::Record => {
                    CedarArgType::Record(cedar_args_of(&a.properties, &pointer, secret_pointers))
                }
            }
        };
        out.insert(k.clone(), ty);
    }
    out
}

/// Check a whole set (the descriptors of one agent): each descriptor, the
/// limits, and that no two descriptors match the same tool.
pub fn validate_set(descriptors: &[ToolDescriptor]) -> Vec<DescriptorError> {
    let mut out = Vec::new();
    if descriptors.len() > MAX_DESCRIPTORS {
        err(
            &mut out,
            "",
            format!("more than {MAX_DESCRIPTORS} descriptors"),
        );
    }
    let bytes = serde_json::to_vec(descriptors).map_or(usize::MAX, |b| b.len());
    if bytes > MAX_SET_BYTES {
        err(
            &mut out,
            "",
            format!("descriptors are larger than {MAX_SET_BYTES} bytes"),
        );
    }
    let mut names: HashMap<&str, usize> = HashMap::new();
    let mut mcps: HashMap<(String, &str), usize> = HashMap::new();
    for (i, d) in descriptors.iter().enumerate() {
        for e in d.validate() {
            err(&mut out, format!("/{i}{}", e.pointer), e.message);
        }
        for n in &d.matcher.names {
            if let Some(first) = names.insert(n.as_str(), i) {
                if first != i {
                    err(
                        &mut out,
                        format!("/{i}/match/names"),
                        format!("`{n}` is already matched by descriptor {first}"),
                    );
                }
            }
        }
        if let Some(m) = &d.matcher.mcp {
            let key = (m.server.to_ascii_lowercase(), m.tool.as_str());
            if let Some(first) = mcps.insert(key, i) {
                err(
                    &mut out,
                    format!("/{i}/match/mcp"),
                    format!("already matched by descriptor {first}"),
                );
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct BuiltinFile {
    descriptors: Vec<ToolDescriptor>,
}

/// Parse the built-in descriptors shipped in this crate.
pub fn builtin_descriptors() -> Result<Vec<ToolDescriptor>, serde_json::Error> {
    serde_json::from_str::<BuiltinFile>(BUILTIN_JSON).map(|f| f.descriptors)
}

/// The descriptors in force for one agent: built-ins plus the bundle's.
#[derive(Debug, Clone, Default)]
pub struct DescriptorSet {
    items: Vec<ToolDescriptor>,
    by_name: HashMap<String, usize>,
    by_mcp: HashMap<(String, String), usize>,
}

impl DescriptorSet {
    fn from_items(items: Vec<ToolDescriptor>) -> Self {
        let mut set = Self {
            items: Vec::with_capacity(items.len()),
            by_name: HashMap::new(),
            by_mcp: HashMap::new(),
        };
        for d in items {
            set.insert(d);
        }
        set
    }

    /// Add a descriptor. It replaces whatever matched the same names or
    /// the same MCP tool before.
    fn insert(&mut self, d: ToolDescriptor) {
        let idx = self.items.len();
        for n in &d.matcher.names {
            self.by_name.insert(n.clone(), idx);
        }
        if let Some(m) = &d.matcher.mcp {
            self.by_mcp
                .insert((m.server.to_ascii_lowercase(), m.tool.clone()), idx);
        }
        self.items.push(d);
    }

    /// A set with no descriptors at all (not even the built-ins).
    pub fn empty() -> Self {
        Self::default()
    }

    /// The built-in set, parsed once. If the shipped file did not parse
    /// (a test guards that it does) the set is empty: every tool is then
    /// an unknown tool with an untyped projection.
    pub fn builtin() -> &'static Self {
        static BUILTIN: OnceLock<DescriptorSet> = OnceLock::new();
        BUILTIN.get_or_init(|| Self::from_items(builtin_descriptors().unwrap_or_default()))
    }

    /// Built-ins plus `extra` (the bundle's descriptors). An extra
    /// descriptor wins over a built-in that matches the same tool.
    pub fn with_overrides(extra: &[ToolDescriptor]) -> Self {
        let mut set = Self::builtin().clone();
        for d in extra {
            set.insert(d.clone());
        }
        set
    }

    /// [`Self::with_overrides`], plus a synthetic shell descriptor
    /// ([`ToolDescriptor::env_shell`]) for every name in `env_shell_tools`
    /// (the deprecated `AGENTUM_SHELL_TOOLS` list) that no descriptor
    /// matches. A name that is not a valid tool name (`[A-Za-z0-9._-]`),
    /// or is the reserved `mcp`, is ignored.
    pub fn with_overrides_and_env(extra: &[ToolDescriptor], env_shell_tools: &[String]) -> Self {
        let mut set = Self::with_overrides(extra);
        for name in env_shell_tools {
            // The same name rule a stored descriptor is held to: a name
            // with a `:` or the reserved `mcp` would make program ids
            // that collide with other ids.
            let allowed = valid_name(name) && name != RESERVED_TOOL_NAME_MCP;
            if allowed && !set.by_name.contains_key(name) {
                set.insert(ToolDescriptor::env_shell(name));
            }
        }
        set
    }

    /// The descriptor of a call. An MCP match on the resolved
    /// `(server, tool)` wins over an exact name match. `None` = an unknown
    /// tool.
    pub fn resolve(&self, tool_name: &str, mcp: Option<&McpIdentity>) -> Option<&ToolDescriptor> {
        if let Some(id) = mcp {
            if id.is_registered() {
                let key = (id.server.to_ascii_lowercase(), id.tool.clone());
                if let Some(d) = self.by_mcp.get(&key).and_then(|i| self.items.get(*i)) {
                    return Some(d);
                }
            }
        }
        self.by_name.get(tool_name).and_then(|i| self.items.get(*i))
    }

    /// Does a descriptor of kind `shell` match this exact tool name?
    pub fn is_shell(&self, tool_name: &str) -> bool {
        self.resolve(tool_name, None)
            .is_some_and(|d| d.kind == DescriptorKind::Shell)
    }

    /// Every tool name a `shell` descriptor matches, sorted.
    pub fn shell_tool_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .by_name
            .iter()
            .filter(|(_, i)| {
                self.items
                    .get(**i)
                    .is_some_and(|d| d.kind == DescriptorKind::Shell)
            })
            .map(|(n, _)| n.as_str())
            .collect();
        names.sort_unstable();
        names
    }

    /// Every descriptor that is still reachable (not replaced), in
    /// insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &ToolDescriptor> {
        let live: std::collections::BTreeSet<usize> = self
            .by_name
            .values()
            .chain(self.by_mcp.values())
            .copied()
            .collect();
        self.items
            .iter()
            .enumerate()
            .filter(move |(i, _)| live.contains(i))
            .map(|(_, d)| d)
    }

    /// Number of reachable descriptors.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// No descriptor at all.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty() && self.by_mcp.is_empty()
    }
}

/// Argument names whose string value the pre-R23 describer recorded as a
/// touched path for EVERY non-shell tool, known or not
/// (`tool_call_context`). A describer keeps doing that next to the roles,
/// so a tool without a descriptor keeps its `files.touched` facts.
pub const LEGACY_PATH_KEYS: &[&str] = &["file_path", "path", "notebook_path", "filePath"];

/// Property names from which a role is SUGGESTED on import. Suggestions
/// are stored unconfirmed and produce no facts until an operator confirms
/// them.
pub const SUGGESTED_ROLES: &[(&[&str], Role)] = &[
    (&["path", "file", "file_path", "filename"], Role::PathRead),
    (&["url", "uri"], Role::Url),
    (&["command", "cmd", "script"], Role::ShellCommand),
    (&["query", "sql"], Role::Sql),
];

fn schema_type(schema: &Value) -> Option<&str> {
    match schema.get("type") {
        Some(Value::String(s)) => Some(s.as_str()),
        // `["string", "null"]`: one real type, optionally nullable.
        Some(Value::Array(a)) => {
            let mut real = a.iter().filter_map(Value::as_str).filter(|t| *t != "null");
            match (real.next(), real.next()) {
                (Some(t), None) => Some(t),
                _ => None,
            }
        }
        _ => None,
    }
}

fn arg_from_schema(schema: &Value, level: usize) -> Option<ArgSpec> {
    let mut spec = match schema_type(schema)? {
        "string" | "number" => ArgSpec::of(ArgType::String),
        "integer" => ArgSpec::of(ArgType::Long),
        "boolean" => ArgSpec::of(ArgType::Bool),
        "array" => match schema.get("items").and_then(schema_type)? {
            "integer" => ArgSpec::of(ArgType::SetLong),
            "string" | "number" | "boolean" => ArgSpec::of(ArgType::SetString),
            _ => return None,
        },
        "object" => {
            if level >= MAX_ARG_DEPTH {
                return None;
            }
            let mut spec = ArgSpec::of(ArgType::Record);
            spec.properties = properties_from_schema(schema, level + 1);
            spec
        }
        _ => return None,
    };
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        spec.enum_values = values
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    Some(spec)
}

fn properties_from_schema(schema: &Value, level: usize) -> BTreeMap<String, ArgSpec> {
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut out = BTreeMap::new();
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return out;
    };
    for (name, prop) in props {
        if !valid_arg_key(name) {
            continue;
        }
        if let Some(mut spec) = arg_from_schema(prop, level) {
            spec.required = required.contains(&name.as_str());
            out.insert(name.clone(), spec);
        }
    }
    out
}

/// Build a descriptor from one MCP tool's JSON Schema (`inputSchema`).
///
/// | JSON Schema | Descriptor |
/// |---|---|
/// | `string` | `string` |
/// | `integer` | `long` |
/// | `number` | `string` (Cedar has no float; the value is rendered) |
/// | `boolean` | `bool` |
/// | `array` of a scalar | `set_long` for integers, else `set_string` |
/// | `object` | `record`, to depth [`MAX_ARG_DEPTH`] |
/// | `enum` | kept for the console's value picker |
/// | anything else (`anyOf`, untyped, deeper objects) | not declared |
///
/// Roles are suggested from property names ([`SUGGESTED_ROLES`]) and the
/// descriptor is returned with `roles_confirmed = false`.
pub fn from_json_schema(server: &str, tool: &str, input_schema: &Value) -> ToolDescriptor {
    let args = properties_from_schema(input_schema, 1);
    let mut roles = Vec::new();
    for (name, spec) in &args {
        if spec.ty != ArgType::String {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if let Some((_, role)) = SUGGESTED_ROLES
            .iter()
            .find(|(names, _)| names.contains(&lower.as_str()))
        {
            roles.push(RoleSpec::on(&format!("/{}", pointer_escape(name)), *role));
        }
    }
    roles.truncate(MAX_ROLES);
    ToolDescriptor {
        id: format!("mcp:{}/{tool}", server.to_ascii_lowercase()),
        version: 1,
        source: DescriptorSource::McpImport,
        matcher: DescriptorMatch {
            names: Vec::new(),
            mcp: Some(McpMatch {
                server: server.to_ascii_lowercase(),
                tool: tool.to_string(),
            }),
        },
        kind: DescriptorKind::Mcp,
        args,
        roles,
        roles_confirmed: false,
        remote: None,
    }
}

/// Build descriptors from an MCP `tools/list` result: either the result
/// object (`{"tools": [...]}`) or the array of tools itself. Entries
/// without a name are skipped.
pub fn import_mcp_tools(server: &str, tools_list: &Value) -> Vec<ToolDescriptor> {
    let tools = match tools_list {
        Value::Array(a) => a.as_slice(),
        Value::Object(m) => m
            .get("tools")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice),
        _ => &[],
    };
    let empty = Value::Object(serde_json::Map::new());
    tools
        .iter()
        .filter_map(|t| {
            let name = t.get("name").and_then(Value::as_str)?;
            if name.is_empty() {
                return None;
            }
            let schema = t
                .get("inputSchema")
                .or_else(|| t.get("input_schema"))
                .unwrap_or(&empty);
            Some(from_json_schema(server, name, schema))
        })
        .collect()
}
