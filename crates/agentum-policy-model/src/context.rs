//! Context v3 (R23 §2.2, §2.3): the one complete request context every
//! plane sends to Cedar.
//!
//! **Every key is present on every request**, whatever the action family
//! and the plane (R23 D3), with an empty value where a fact does not
//! apply. A rule that reads `context.bin` or `context.files.read` can
//! therefore never hit a missing attribute, on any plane. That matters
//! because a `forbid` whose condition errors denies (R21). The only
//! optional key is `user`; when it is there it has all four of its keys.
//!
//! JSON `null` and floats are never sent, and no record built from data
//! carries one of Cedar's JSON escape keys
//! ([`crate::facet::CEDAR_ESCAPE_KEYS`]).
//!
//! # What was cut
//!
//! `context.truncated` names every key [`Ctx::finish`] cut to its cap or
//! left parts out of ([`TRUNCATABLE`]). A rule that matches such a key by
//! pattern or by allow-list should forbid on it:
//!
//! ```cedar
//! forbid (principal, action, resource)
//! when { context.truncated.containsAny(["path", "flag_values", "arguments_text"]) };
//! ```
//!
//! String sets carry the `…truncated` marker instead, and a cut argument
//! is in `context.arguments_meta.truncated`.
//!
//! # How a plane builds a context
//!
//! ```
//! use agentum_policy_model::context::{self, CallMeta, HttpMeta, Plane};
//!
//! let meta = CallMeta {
//!     session_id: "s-1",
//!     trust_level: "high",
//!     session_active: true,
//!     http: Some(HttpMeta { method: "GET", host: "api.example.com", path: "/v1/x", scheme: "https", port: 443, ..HttpMeta::default() }),
//!     ..CallMeta::default()
//! };
//! let built = context::http(Plane::Gateway, &meta);
//! assert_eq!(built.value["v"], 3);
//! assert_eq!(built.value["http"]["host"], "api.example.com");
//! assert_eq!(built.value["path"], "/v1/x");      // the legacy flat key keeps its value
//! assert_eq!(built.value["bin"], "");            // present, empty: not a program run
//! ```
//!
//! [`BuiltContext::digest`] must be mixed into every decision-cache key:
//! two calls of one tool with different arguments have different contexts
//! and may get different decisions.
//!
//! # Keys a caller may not set
//!
//! [`from_untrusted`] is for planes that are handed a context (the PDP's
//! `/v1/authorize`, `/sdk/evaluate`). It keeps `arguments`, `session_id`,
//! `user_id`, `mcp_server_url`, `mcp_server_name`, `user` and keys that
//! are not reserved (identity dimensions, custom keys), and REBUILDS every
//! other reserved key. A caller can not claim an MCP identity, a
//! descriptor, a family or a program fact.
//!
//! # The digest and `segment`
//!
//! [`BuiltContext::digest`] leaves `segment` out (R23 §2.3): two programs
//! that differ only in their source text share a cached decision. A rule
//! that reads `context.segment` is therefore not cache-safe; write rules
//! on the facts, and keep `segment` for the audit trail.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::action::{classify, tool_name, unescape_tool_name, Family};
use crate::args::{project_call, ProjectedCall};
use crate::descriptor::{DescriptorSet, ToolDescriptor};
use crate::facet::{
    cap_str, is_cedar_escape_key, set_value, str_value, Facet, Field, PerActionKind, Ty,
    MAX_FLAG_VALUES, MAX_KEY, MAX_SEGMENT, MAX_SET, MAX_STRING, MAX_TEXT, MAX_URL, TRUNCATED,
};
use crate::facets::{
    ArgumentsMeta, Aws, Code, Db, DescriptorFacts, Files, Http, Kube, Mcp, Net, Remote,
};
use crate::hash::context_digest;
use crate::mask::PrefixSecretDetector;
pub use crate::mcp::{McpDirectory, McpHint, McpResolved};

/// Version of the context shape (`context.v`).
pub const CONTEXT_VERSION: i64 = 3;

/// The enforcement plane a request comes from (`context.plane`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Plane {
    /// The endpoint proxy (LLM responses and MCP requests of an agent on a
    /// laptop or VM).
    Endpoint,
    /// The cloud gateway.
    Gateway,
    /// The MCP gateway.
    McpGateway,
    /// The LLM reverse proxy of the PDP sidecar.
    LlmProxy,
    /// An SDK asking the PDP or central.
    Sdk,
}

impl Plane {
    /// Every plane.
    pub const ALL: &'static [Plane] = &[
        Plane::Endpoint,
        Plane::Gateway,
        Plane::McpGateway,
        Plane::LlmProxy,
        Plane::Sdk,
    ];

    /// Value of `context.plane`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Plane::Endpoint => "endpoint",
            Plane::Gateway => "gateway",
            Plane::McpGateway => "mcp_gateway",
            Plane::LlmProxy => "llm_proxy",
            Plane::Sdk => "sdk",
        }
    }
}

/// Values `context.plane` may take that no plane sends yet.
pub const RESERVED_PLANES: &[&str] = &["kernel"];

/// The HTTP request behind a call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HttpMeta<'a> {
    /// Method (any case; `context.http.method` is upper-case).
    pub method: &'a str,
    /// Host.
    pub host: &'a str,
    /// Path, no query. Also the legacy `context.path`. Sent whole (up to
    /// [`MAX_URL`] bytes), as the gateway sent it before R23.
    pub path: &'a str,
    /// `http` or `https`.
    pub scheme: &'a str,
    /// Port; 0 when unknown.
    pub port: u16,
    /// The upstream URL, for the legacy `context.upstream_url`.
    pub upstream_url: &'a str,
}

static NO_DIMS: BTreeMap<String, String> = BTreeMap::new();

/// What a plane knows about the session and the transport of a call.
#[derive(Debug, Clone, Copy)]
pub struct CallMeta<'a> {
    /// Session id.
    pub session_id: &'a str,
    /// User id.
    pub user_id: &'a str,
    /// Trust level, in its string form.
    pub trust_level: &'a str,
    /// The session is active.
    pub session_active: bool,
    /// The user record (`{id, email, trust, attributes}`), when the
    /// session is bound to a user.
    pub user: Option<&'a Value>,
    /// Identity dimensions of the agent. A dimension named like a
    /// reserved context key is ignored.
    pub dims: &'a BTreeMap<String, String>,
    /// The HTTP request, when there is one.
    pub http: Option<HttpMeta<'a>>,
    /// The MCP side of the call, when there is one.
    pub mcp: Option<McpHint<'a>>,
}

impl Default for CallMeta<'_> {
    fn default() -> Self {
        Self {
            session_id: "",
            user_id: "",
            trust_level: "",
            session_active: false,
            user: None,
            dims: &NO_DIMS,
            http: None,
            mcp: None,
        }
    }
}

const TOOL_CALLS: &[Family] = &[
    Family::Tool,
    Family::McpTool,
    Family::Program,
    Family::Unanalyzable,
];
const PROGRAM: &[Family] = &[Family::Program];
const UNANALYZABLE: &[Family] = &[Family::Unanalyzable];
const HTTP: &[Family] = &[Family::Http];
const MCP: &[Family] = &[Family::Tool, Family::McpTool, Family::McpWire];
const EVERY: &[Family] = &[];

/// The record of `context.user`. The key `user` is optional (a session
/// without a user binding has none); when it is there, all four of its
/// keys are, as the cloud gateway has always sent them. So the forms the
/// declarative compiler emits (`context has user && context.user.email
/// like …`) pass strict validation. `attributes` is whatever the identity
/// provider sent, every value a string: the base schema declares it as
/// the empty common type `UserAttributes` and the schema validator
/// declares the attributes a policy names
/// ([`PerActionKind::UserAttributes`]).
pub const USER_FIELDS: &[Field] = &[
    Field {
        name: "id",
        ty: Ty::Str { max: MAX_STRING },
        required: true,
        since: 2,
        families: EVERY,
        doc: "User id.",
    },
    Field {
        name: "email",
        ty: Ty::Str { max: MAX_STRING },
        required: true,
        since: 2,
        families: EVERY,
        doc: "User e-mail address.",
    },
    Field {
        name: "trust",
        ty: Ty::Str { max: MAX_STRING },
        required: true,
        since: 2,
        families: EVERY,
        doc: "Trust level of the user.",
    },
    Field {
        name: "attributes",
        ty: Ty::PerAction(PerActionKind::UserAttributes),
        required: true,
        since: 2,
        families: EVERY,
        doc:
            "Attributes from the identity provider; every value is a string. Guard each with `has`.",
    },
];

const fn f(
    name: &'static str,
    ty: Ty,
    since: u8,
    families: &'static [Family],
    doc: &'static str,
) -> Field {
    Field {
        name,
        ty,
        required: true,
        since,
        families,
        doc,
    }
}

const STR: Ty = Ty::Str { max: MAX_STRING };
const URL: Ty = Ty::Str { max: MAX_URL };
const SET: Ty = Ty::SetStr { max: MAX_SET };

/// `context.floor` code: the caller named a program id itself
/// ([`from_untrusted`]), so `bin`, `verb` and `remote.via` come from the
/// id and nothing else about the program was analysed.
pub const FLOOR_FACTS_NOT_ANALYZED: &str = "facts_not_analyzed";

/// The `context.floor` codes this crate raises, next to the analyzer's.
pub const MODEL_FLOOR_CODES: &[&str] = &[FLOOR_FACTS_NOT_ANALYZED];

/// The values `context.truncated` may hold: the keys [`Ctx::finish`] cuts
/// to a cap, or leaves parts out of, and reports.
///
/// | Value | Meaning |
/// |---|---|
/// | a top-level string key (`path`, `command`, `upstream_url`, `bin`, …) | the string was cut to its cap |
/// | `http.path` | `context.http.path` was cut |
/// | `arguments_text` | the text was cut at 4096 bytes (`arguments_meta.truncated` then has the root pointer `""` too) |
/// | `flag_values` | more than 64 options, more than 16 values of one option, or a value or name was cut |
/// | `opts` | more than 64 keys, or a value or key was cut |
/// | `user` | a value of the user record was cut, or a part that is not a string was left out |
pub const TRUNCATABLE: &[&str] = &[
    "tool",
    "kind",
    "bin",
    "verb",
    "subverb",
    "origin",
    "cwd",
    "stdin",
    "command",
    "arguments_text",
    "arguments_hash",
    "path",
    "session_id",
    "trust_level",
    "mcp_method",
    "upstream_url",
    "mcp_server_url",
    "mcp_server_name",
    "user_id",
    "http.path",
    "flag_values",
    "opts",
    "user",
];

/// Every top-level key of the context, in the order of R23 §2.2. The
/// schema generator, [`Ctx::finish`] and the conformance checker read this
/// list.
pub const CONTEXT_FIELDS: &[Field] = &[
    f("v", Ty::Long, 2, EVERY, "Version of the context shape (3)."),
    f(
        "family",
        STR,
        3,
        EVERY,
        "Action family: tool, program, unanalyzable, mcp_wire, http, llm, ws or custom.",
    ),
    f(
        "plane",
        STR,
        3,
        EVERY,
        "Where the request was seen: endpoint, gateway, mcp_gateway, llm_proxy or sdk.",
    ),
    f("tool", STR, 2, TOOL_CALLS, "Tool name."),
    f(
        "kind",
        STR,
        2,
        TOOL_CALLS,
        "base (the tool call itself), exec (one program of a shell command) or unanalyzable.",
    ),
    f("bin", STR, 2, PROGRAM, "Program (lower-case base name)."),
    f("verb", STR, 2, PROGRAM, "Sub-command."),
    f("subverb", STR, 2, PROGRAM, "Second sub-command word."),
    f(
        "origin",
        STR,
        2,
        PROGRAM,
        "Where in the command line the program runs: top, pipe, subst, …",
    ),
    f(
        "depth",
        Ty::Long,
        2,
        PROGRAM,
        "Nesting depth of the program in the command line.",
    ),
    f(
        "cwd",
        STR,
        2,
        PROGRAM,
        "Working directory the command line changed to, when known.",
    ),
    f(
        "via",
        SET,
        2,
        PROGRAM,
        "Wrappers and executors around the program (sudo, xargs, …).",
    ),
    f("flags", SET, 2, PROGRAM, "Option names as written."),
    f(
        "args",
        SET,
        2,
        PROGRAM,
        "Positional words (and option values a program without a flag table does not bind).",
    ),
    f(
        "dynamic_args",
        Ty::Bool,
        2,
        PROGRAM,
        "A word is only known at run time.",
    ),
    f(
        "env",
        SET,
        2,
        PROGRAM,
        "Names of environment variables set for the program.",
    ),
    f(
        "stdin",
        STR,
        2,
        PROGRAM,
        "Where standard input comes from: inherit, pipe, file, heredoc, …",
    ),
    f(
        "floor",
        SET,
        2,
        PROGRAM,
        "Built-in risk codes the analyzer raised.",
    ),
    f(
        "reasons",
        SET,
        2,
        UNANALYZABLE,
        "Why the command could not be analysed.",
    ),
    f(
        "segment",
        Ty::Str { max: MAX_SEGMENT },
        2,
        PROGRAM,
        "Source text of this program's part of the command line.",
    ),
    f(
        "command",
        Ty::Str { max: MAX_TEXT },
        2,
        TOOL_CALLS,
        "The whole command line of a shell tool call.",
    ),
    f(
        "remote",
        Ty::Record(Remote::FIELDS),
        2,
        Remote::FAMILIES,
        Remote::DOC,
    ),
    f(
        "files",
        Ty::Record(Files::FIELDS),
        2,
        Files::FAMILIES,
        Files::DOC,
    ),
    f("net", Ty::Record(Net::FIELDS), 2, Net::FAMILIES, Net::DOC),
    f(
        "kube",
        Ty::Record(Kube::FIELDS),
        2,
        Kube::FAMILIES,
        Kube::DOC,
    ),
    f("aws", Ty::Record(Aws::FIELDS), 2, Aws::FAMILIES, Aws::DOC),
    f("db", Ty::Record(Db::FIELDS), 2, Db::FAMILIES, Db::DOC),
    f(
        "code",
        Ty::Record(Code::FIELDS),
        2,
        Code::FAMILIES,
        Code::DOC,
    ),
    f(
        "opts",
        Ty::PerAction(PerActionKind::Opts),
        2,
        PROGRAM,
        "Scope options a program model recorded (git.dir, helm.namespace, …).",
    ),
    f(
        "flag_values",
        Ty::PerAction(PerActionKind::FlagValues),
        3,
        PROGRAM,
        "Option values by canonical option name.",
    ),
    f(
        "masked_flags",
        SET,
        3,
        PROGRAM,
        "Canonical names of options whose value was masked.",
    ),
    f(
        "truncated",
        SET,
        3,
        EVERY,
        "Context keys that were cut to their cap (path, flag_values, arguments_text, …). A rule that matches such a key by pattern or allow-list should forbid on it.",
    ),
    f("mcp", Ty::Record(Mcp::FIELDS), 2, Mcp::FAMILIES, Mcp::DOC),
    f(
        "descriptor",
        Ty::Record(DescriptorFacts::FIELDS),
        3,
        DescriptorFacts::FAMILIES,
        DescriptorFacts::DOC,
    ),
    f(
        "arguments",
        Ty::PerAction(PerActionKind::Arguments),
        3,
        EVERY,
        "The tool-call arguments, typed by the tool's descriptor.",
    ),
    f(
        "arguments_meta",
        Ty::Record(ArgumentsMeta::FIELDS),
        3,
        EVERY,
        ArgumentsMeta::DOC,
    ),
    f(
        "arguments_text",
        Ty::Str { max: MAX_TEXT },
        3,
        EVERY,
        "The masked arguments as canonical JSON, for `like`.",
    ),
    f(
        "arguments_hash",
        STR,
        3,
        EVERY,
        "SHA-256 of the raw arguments; empty when the call has none.",
    ),
    f(
        "http",
        Ty::Record(Http::FIELDS),
        3,
        Http::FAMILIES,
        Http::DOC,
    ),
    f("path", URL, 2, HTTP, "Request path (legacy flat key)."),
    f("session_id", STR, 2, EVERY, "Session id."),
    f("trust_level", STR, 2, EVERY, "Trust level of the session."),
    f(
        "session_active",
        Ty::Bool,
        2,
        EVERY,
        "The session is active.",
    ),
    f(
        "mcp_method",
        STR,
        2,
        MCP,
        "MCP wire method (legacy flat key).",
    ),
    f(
        "upstream_url",
        URL,
        2,
        &[Family::Http, Family::McpWire],
        "Upstream URL (legacy flat key).",
    ),
    f(
        "mcp_server_url",
        URL,
        2,
        MCP,
        "MCP server URL (legacy flat key).",
    ),
    f(
        "mcp_server_name",
        STR,
        2,
        MCP,
        "MCP server name as the caller gave it (legacy flat key).",
    ),
    f("user_id", STR, 2, EVERY, "User id (legacy flat key)."),
    Field {
        name: "user",
        ty: Ty::Record(USER_FIELDS),
        required: false,
        since: 2,
        families: EVERY,
        doc: "The user the session is bound to. Optional: guard with `context has user`.",
    },
];

/// Names other specs have claimed (R24–R28). Not sent yet, and never to
/// be used for anything else.
pub const RESERVED_NAMES: &[&str] = &[
    "pipeline",
    "flow",
    "file",
    "exec",
    "guard",
    "inventory",
    "llm",
    "request_data",
];

/// Is `key` a key the builders own (a declared context key or a reserved
/// name)? A caller-supplied value for such a key is never used, and an
/// identity dimension with such a name is ignored.
pub fn is_reserved_key(key: &str) -> bool {
    CONTEXT_FIELDS.iter().any(|field| field.name == key) || RESERVED_NAMES.contains(&key)
}

/// A finished context.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltContext {
    /// The context, ready for `Context::from_json_value`.
    pub value: Value,
    /// Stable 64-bit hash of `value` without `segment`
    /// ([`crate::hash::context_digest`]): independent of key order, of the
    /// platform and of the release. Mix it into every decision-cache key.
    pub digest: u64,
    /// `context.arguments_hash`: the hash a HITL grant is bound to; empty
    /// when the call has no arguments.
    pub arguments_hash: String,
}

/// The context of one request, before it is finished. Every field has
/// the default of its fact; a plane sets what it knows and calls
/// [`Ctx::finish`].
#[derive(Debug, Clone, PartialEq)]
pub struct Ctx {
    /// Plane.
    pub plane: Plane,
    /// Family.
    pub family: Family,
    /// `context.tool`.
    pub tool: String,
    /// `context.kind`.
    pub kind: String,
    /// `context.bin`.
    pub bin: String,
    /// `context.verb`.
    pub verb: String,
    /// `context.subverb`.
    pub subverb: String,
    /// `context.origin`.
    pub origin: String,
    /// `context.depth`.
    pub depth: i64,
    /// `context.cwd`.
    pub cwd: String,
    /// `context.via`.
    pub via: Vec<String>,
    /// `context.flags`.
    pub flags: Vec<String>,
    /// `context.args`.
    pub args: Vec<String>,
    /// `context.dynamic_args`.
    pub dynamic_args: bool,
    /// `context.env`.
    pub env: Vec<String>,
    /// `context.stdin`.
    pub stdin: String,
    /// `context.floor`.
    pub floor: Vec<String>,
    /// `context.reasons`.
    pub reasons: Vec<String>,
    /// `context.segment`.
    pub segment: String,
    /// `context.command`.
    pub command: String,
    /// `context.remote`.
    pub remote: Remote,
    /// `context.files`.
    pub files: Files,
    /// `context.net`.
    pub net: Net,
    /// `context.kube`.
    pub kube: Kube,
    /// `context.aws`.
    pub aws: Aws,
    /// `context.db`.
    pub db: Db,
    /// `context.code`.
    pub code: Code,
    /// `context.opts`.
    pub opts: BTreeMap<String, String>,
    /// `context.flag_values`: canonical option name → values.
    pub flag_values: BTreeMap<String, Vec<String>>,
    /// `context.masked_flags`.
    pub masked_flags: Vec<String>,
    /// `context.mcp`.
    pub mcp: Mcp,
    /// `context.descriptor`.
    pub descriptor: DescriptorFacts,
    /// `context.arguments` (a JSON object; see [`crate::args::project`]).
    pub arguments: Value,
    /// `context.arguments_meta`.
    pub arguments_meta: ArgumentsMeta,
    /// `context.arguments_text`.
    pub arguments_text: String,
    /// `context.arguments_hash`.
    pub arguments_hash: String,
    /// `context.http`.
    pub http: Http,
    /// `context.path`.
    pub path: String,
    /// `context.session_id`.
    pub session_id: String,
    /// `context.trust_level`.
    pub trust_level: String,
    /// `context.session_active`.
    pub session_active: bool,
    /// `context.mcp_method`.
    pub mcp_method: String,
    /// `context.upstream_url`.
    pub upstream_url: String,
    /// `context.mcp_server_url`.
    pub mcp_server_url: String,
    /// `context.mcp_server_name`.
    pub mcp_server_name: String,
    /// `context.user_id`.
    pub user_id: String,
    /// `context.user` (left out when `None` or not an object). Written
    /// as the four keys of [`USER_FIELDS`], whatever is set here.
    pub user: Option<Value>,
    /// Identity dimensions and custom keys, written at the top level.
    /// Keys the builders own are ignored.
    pub extra: BTreeMap<String, Value>,
}

/// Default `context.kind` of a family.
fn default_kind(family: Family) -> &'static str {
    match family {
        Family::Tool | Family::McpTool => "base",
        Family::Program => "exec",
        Family::Unanalyzable => "unanalyzable",
        _ => "",
    }
}

/// A value Cedar accepts as plain data: no `null`, no float, no JSON
/// escape key, bounded depth. `None` when nothing is left.
fn sanitize(v: &Value, depth: usize) -> Option<Value> {
    match v {
        Value::Null => None,
        Value::Number(n) if !n.is_i64() => Some(Value::String(n.to_string())),
        Value::Array(a) => {
            if depth == 0 {
                return None;
            }
            Some(Value::Array(
                a.iter().filter_map(|x| sanitize(x, depth - 1)).collect(),
            ))
        }
        Value::Object(m) => {
            if depth == 0 {
                return None;
            }
            let mut out = Map::new();
            for (k, x) in m {
                if is_cedar_escape_key(k) {
                    continue;
                }
                if let Some(s) = sanitize(x, depth - 1) {
                    out.insert(k.clone(), s);
                }
            }
            Some(Value::Object(out))
        }
        other => Some(other.clone()),
    }
}

const SANITIZE_DEPTH: usize = 8;

/// `context.user` in the shape of [`USER_FIELDS`]: `id`, `email` and
/// `trust` are strings (`""` when missing), `attributes` is a record of
/// strings (a number or a bool is rendered; anything else is left out).
/// The second value says whether something was cut or left out. `None`
/// when `v` is not an object.
fn normalize_user(v: &Value) -> Option<(Value, bool)> {
    let o = v.as_object()?;
    let mut lossy = o
        .keys()
        .any(|k| !USER_FIELDS.iter().any(|f| f.name == k.as_str()));
    let mut out = Map::new();
    for key in ["id", "email", "trust"] {
        let text = match o.get(key) {
            Some(Value::String(s)) => s.as_str(),
            Some(Value::Null) | None => "",
            Some(_) => {
                lossy = true;
                ""
            }
        };
        lossy |= text.len() > usize::from(MAX_STRING);
        out.insert(key.to_string(), str_value(text, MAX_STRING));
    }
    let mut attributes = Map::new();
    match o.get("attributes") {
        Some(Value::Object(a)) => {
            let mut keys: Vec<&String> = a.keys().collect();
            keys.sort();
            for k in keys {
                let rendered = match a.get(k) {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::Bool(b)) => b.to_string(),
                    Some(Value::Null) | None => continue,
                    Some(_) => {
                        lossy = true;
                        continue;
                    }
                };
                let key_ok = k.len() <= MAX_KEY
                    && !k.chars().any(char::is_control)
                    && !is_cedar_escape_key(k);
                if !key_ok || attributes.len() >= usize::from(MAX_SET) {
                    lossy = true;
                    continue;
                }
                lossy |= rendered.len() > usize::from(MAX_URL);
                attributes.insert(k.clone(), str_value(&rendered, MAX_URL));
            }
        }
        Some(Value::Null) | None => {}
        Some(_) => lossy = true,
    }
    out.insert("attributes".to_string(), Value::Object(attributes));
    Some((Value::Object(out), lossy))
}

/// Write a top-level string key, cut to `max` bytes; a cut is recorded.
fn put_str(
    m: &mut Map<String, Value>,
    cut: &mut Vec<&'static str>,
    key: &'static str,
    value: &str,
    max: u16,
) {
    if value.len() > usize::from(max) {
        cut.push(key);
    }
    m.insert(key.to_string(), str_value(value, max));
}

impl Ctx {
    /// The default context of a request: every fact at its default, plus
    /// what `meta` says about the session and the transport.
    pub fn new(plane: Plane, family: Family, meta: &CallMeta<'_>) -> Self {
        let mut ctx = Self {
            plane,
            family,
            tool: String::new(),
            kind: default_kind(family).to_string(),
            bin: String::new(),
            verb: String::new(),
            subverb: String::new(),
            origin: "top".to_string(),
            depth: 0,
            cwd: String::new(),
            via: Vec::new(),
            flags: Vec::new(),
            args: Vec::new(),
            dynamic_args: false,
            env: Vec::new(),
            stdin: "inherit".to_string(),
            floor: Vec::new(),
            reasons: Vec::new(),
            segment: String::new(),
            command: String::new(),
            remote: Remote::default(),
            files: Files::default(),
            net: Net::default(),
            kube: Kube::default(),
            aws: Aws::default(),
            db: Db::default(),
            code: Code::default(),
            opts: BTreeMap::new(),
            flag_values: BTreeMap::new(),
            masked_flags: Vec::new(),
            mcp: Mcp::default(),
            descriptor: DescriptorFacts::default(),
            arguments: Value::Object(Map::new()),
            arguments_meta: ArgumentsMeta::default(),
            arguments_text: String::new(),
            arguments_hash: String::new(),
            http: Http::default(),
            path: String::new(),
            session_id: meta.session_id.to_string(),
            trust_level: meta.trust_level.to_string(),
            session_active: meta.session_active,
            mcp_method: String::new(),
            upstream_url: String::new(),
            mcp_server_url: String::new(),
            mcp_server_name: String::new(),
            user_id: meta.user_id.to_string(),
            user: meta.user.filter(|u| u.is_object()).cloned(),
            extra: BTreeMap::new(),
        };
        for (k, v) in meta.dims {
            ctx.extra.insert(k.clone(), Value::String(v.clone()));
        }
        if let Some(h) = &meta.http {
            ctx.http = Http {
                method: h.method.to_ascii_uppercase(),
                host: h.host.to_string(),
                path: h.path.to_string(),
                scheme: h.scheme.to_string(),
                port: i64::from(h.port),
            };
            ctx.path = h.path.to_string();
            ctx.upstream_url = h.upstream_url.to_string();
        }
        if let Some(m) = &meta.mcp {
            ctx.mcp.transport = m.transport.to_string();
            ctx.mcp.host = m.host.to_string();
            ctx.mcp.path = m.path.to_string();
            ctx.mcp.client_name = m.server_name.to_string();
            ctx.mcp_method = m.method.to_string();
            ctx.mcp_server_url = m.server_url.to_string();
            ctx.mcp_server_name = m.server_name.to_string();
            if ctx.upstream_url.is_empty() {
                ctx.upstream_url = m.server_url.to_string();
            }
        }
        ctx
    }

    /// Record the resolved MCP identity (`mcp.server`, `mcp.tool`,
    /// `mcp.server_id`, `mcp.client_name`, `mcp.registered`).
    pub fn set_mcp(&mut self, resolved: &McpResolved) {
        self.mcp.server = resolved.identity.server.clone();
        self.mcp.tool = resolved.identity.tool.clone();
        self.mcp.server_id = resolved.server_id.clone();
        self.mcp.client_name = resolved.client_name.clone();
        self.mcp.registered = resolved.registered;
    }

    /// Record which descriptor described the call (`None` = an unknown
    /// tool: `descriptor.known = false`, `descriptor.kind = "tool"`).
    pub fn set_descriptor(&mut self, descriptor: Option<&ToolDescriptor>) {
        self.descriptor = match descriptor {
            Some(d) => DescriptorFacts {
                id: d.id.clone(),
                kind: d.kind.as_str().to_string(),
                known: true,
                source: d.source.as_str().to_string(),
            },
            None => DescriptorFacts {
                id: String::new(),
                kind: "tool".to_string(),
                known: false,
                source: String::new(),
            },
        };
    }

    /// Record the projected arguments and their hash.
    pub fn set_arguments(&mut self, call: ProjectedCall) {
        self.arguments = call.projection.arguments;
        self.arguments_meta = call.projection.meta;
        self.arguments_text = call.projection.text;
        self.arguments_hash = call.hash;
    }

    /// Finish the context: caps applied, every key of
    /// [`CONTEXT_FIELDS`] written, `truncated` filled with what was cut
    /// ([`TRUNCATABLE`]), the digest computed.
    pub fn finish(self) -> BuiltContext {
        let mut m = Map::new();
        let mut cut: Vec<&'static str> = Vec::new();
        // Identity dimensions and custom keys first: a declared key
        // written below always wins.
        for (k, v) in &self.extra {
            if is_reserved_key(k) || is_cedar_escape_key(k) {
                continue;
            }
            if let Some(clean) = sanitize(v, SANITIZE_DEPTH) {
                m.insert(k.clone(), clean);
            }
        }
        m.insert("v".to_string(), Value::from(CONTEXT_VERSION));
        m.insert(
            "family".to_string(),
            str_value(self.family.context_name(), MAX_STRING),
        );
        m.insert(
            "plane".to_string(),
            str_value(self.plane.as_str(), MAX_STRING),
        );
        put_str(&mut m, &mut cut, "tool", &self.tool, MAX_STRING);
        put_str(&mut m, &mut cut, "kind", &self.kind, MAX_STRING);
        put_str(&mut m, &mut cut, "bin", &self.bin, MAX_STRING);
        put_str(&mut m, &mut cut, "verb", &self.verb, MAX_STRING);
        put_str(&mut m, &mut cut, "subverb", &self.subverb, MAX_STRING);
        put_str(&mut m, &mut cut, "origin", &self.origin, MAX_STRING);
        m.insert("depth".to_string(), Value::from(self.depth));
        put_str(&mut m, &mut cut, "cwd", &self.cwd, MAX_STRING);
        m.insert("via".to_string(), set_value(&self.via));
        m.insert("flags".to_string(), set_value(&self.flags));
        m.insert("args".to_string(), set_value(&self.args));
        m.insert("dynamic_args".to_string(), Value::Bool(self.dynamic_args));
        m.insert("env".to_string(), set_value(&self.env));
        put_str(&mut m, &mut cut, "stdin", &self.stdin, MAX_STRING);
        m.insert("floor".to_string(), set_value(&self.floor));
        m.insert("reasons".to_string(), set_value(&self.reasons));
        put_str(&mut m, &mut cut, "command", &self.command, MAX_TEXT);
        m.insert("remote".to_string(), self.remote.to_value());
        m.insert("files".to_string(), self.files.to_value());
        m.insert("net".to_string(), self.net.to_value());
        m.insert("kube".to_string(), self.kube.to_value());
        m.insert("aws".to_string(), self.aws.to_value());
        m.insert("db".to_string(), self.db.to_value());
        m.insert("code".to_string(), self.code.to_value());

        let (opts, opts_cut) = self.opts_value();
        if opts_cut {
            cut.push("opts");
        }
        m.insert("opts".to_string(), opts);
        let (flag_values, flags_cut) = self.flag_values_value();
        if flags_cut {
            cut.push("flag_values");
        }
        m.insert("flag_values".to_string(), flag_values);
        m.insert("masked_flags".to_string(), set_value(&self.masked_flags));
        m.insert("mcp".to_string(), self.mcp.to_value());
        m.insert("descriptor".to_string(), self.descriptor.to_value());
        m.insert(
            "arguments".to_string(),
            match &self.arguments {
                Value::Object(_) => sanitize(&self.arguments, SANITIZE_DEPTH)
                    .unwrap_or_else(|| Value::Object(Map::new())),
                _ => Value::Object(Map::new()),
            },
        );
        // The text is cut here or was cut by the projection (which left
        // the root pointer): either way both facts say so.
        let mut arguments_meta = self.arguments_meta;
        let text_cut = self.arguments_text.len() > usize::from(MAX_TEXT)
            || arguments_meta.truncated.iter().any(String::is_empty);
        if text_cut {
            cut.push("arguments_text");
            if !arguments_meta.truncated.iter().any(String::is_empty) {
                arguments_meta.truncated.insert(0, String::new());
            }
        }
        m.insert("arguments_meta".to_string(), arguments_meta.to_value());
        m.insert(
            "arguments_text".to_string(),
            str_value(&self.arguments_text, MAX_TEXT),
        );
        let hash = &self.arguments_hash;
        put_str(&mut m, &mut cut, "arguments_hash", hash, MAX_STRING);
        if self.http.path.len() > usize::from(MAX_URL) {
            cut.push("http.path");
        }
        m.insert("http".to_string(), self.http.to_value());
        put_str(&mut m, &mut cut, "path", &self.path, MAX_URL);
        put_str(&mut m, &mut cut, "session_id", &self.session_id, MAX_STRING);
        let trust = &self.trust_level;
        put_str(&mut m, &mut cut, "trust_level", trust, MAX_STRING);
        m.insert(
            "session_active".to_string(),
            Value::Bool(self.session_active),
        );
        put_str(&mut m, &mut cut, "mcp_method", &self.mcp_method, MAX_STRING);
        let upstream = &self.upstream_url;
        put_str(&mut m, &mut cut, "upstream_url", upstream, MAX_URL);
        let server_url = &self.mcp_server_url;
        put_str(&mut m, &mut cut, "mcp_server_url", server_url, MAX_URL);
        let server_name = &self.mcp_server_name;
        put_str(&mut m, &mut cut, "mcp_server_name", server_name, MAX_STRING);
        put_str(&mut m, &mut cut, "user_id", &self.user_id, MAX_STRING);
        if let Some((user, lossy)) = self.user.as_ref().and_then(normalize_user) {
            if lossy {
                cut.push("user");
            }
            m.insert("user".to_string(), user);
        }
        m.insert("truncated".to_string(), set_value(cut));
        m.insert("segment".to_string(), str_value(&self.segment, MAX_SEGMENT));
        let digest = context_digest(&m);
        BuiltContext {
            value: Value::Object(m),
            digest,
            arguments_hash: self.arguments_hash,
        }
    }

    /// `context.opts`, and whether a key or a value was cut or left out.
    fn opts_value(&self) -> (Value, bool) {
        let mut cut = self.opts.len() > usize::from(MAX_SET);
        let mut opts = Map::new();
        for (k, v) in self.opts.iter().take(usize::from(MAX_SET)) {
            cut |= k.len() > MAX_KEY || v.len() > usize::from(MAX_STRING);
            opts.insert(cap_str(k, MAX_KEY), str_value(v, MAX_STRING));
        }
        (Value::Object(opts), cut)
    }

    /// `context.flag_values`, and whether anything was cut or left out.
    ///
    /// At most [`MAX_SET`] options: the ones the program's table declares
    /// are kept before unknown `--k=v` ones, each group in name order. At
    /// most [`MAX_FLAG_VALUES`] distinct values per option; a set with
    /// more ends in the [`TRUNCATED`] marker, so an allow-list
    /// (`containsAll`) fails on it.
    fn flag_values_value(&self) -> (Value, bool) {
        let limit = usize::from(MAX_SET);
        let mut cut = self.flag_values.len() > limit;
        let mut names: Vec<&String> = self.flag_values.keys().collect();
        if cut {
            let spec = crate::program::spec_for(&self.bin);
            let declared = |name: &str| spec.is_some_and(|s| s.has_value_flag(name));
            // Stable: declared first, name order kept within each group.
            names.sort_by_key(|name| !declared(name.as_str()));
            names.truncate(limit);
            names.sort();
        }
        let mut out = Map::new();
        for name in names {
            let Some(values) = self.flag_values.get(name) else {
                continue;
            };
            let mut kept: Vec<String> = Vec::new();
            let mut over = false;
            for v in values {
                cut |= v.len() > usize::from(MAX_STRING);
                let v = cap_str(v, usize::from(MAX_STRING));
                if kept.contains(&v) {
                    continue;
                }
                if kept.len() >= MAX_FLAG_VALUES {
                    over = true;
                    break;
                }
                kept.push(v);
            }
            if over {
                kept.push(TRUNCATED.to_string());
            }
            cut |= over || name.len() > MAX_KEY;
            out.insert(
                cap_str(name, MAX_KEY),
                Value::Array(kept.into_iter().map(Value::String).collect()),
            );
        }
        (Value::Object(out), cut)
    }
}

/// Context of an `http.<method>` request.
pub fn http(plane: Plane, meta: &CallMeta<'_>) -> BuiltContext {
    Ctx::new(plane, Family::Http, meta).finish()
}

/// Context of an MCP wire method (`mcp.tools.list`, `mcp.resource.read`,
/// …). The MCP facts are what the hint says; a plane that resolved the
/// server uses [`Ctx::new`] and [`Ctx::set_mcp`] instead.
pub fn mcp_wire(plane: Plane, meta: &CallMeta<'_>) -> BuiltContext {
    Ctx::new(plane, Family::McpWire, meta).finish()
}

/// Context of an LLM request (`llm:chat.completion`). `model` is accepted
/// for R27, which fills the reserved `context.llm` record; nothing is
/// written for it yet.
pub fn llm(plane: Plane, meta: &CallMeta<'_>, model: &str) -> BuiltContext {
    let _reserved_for_r27 = model;
    Ctx::new(plane, Family::Llm, meta).finish()
}

/// Context of a `ws.connect` request.
pub fn ws(plane: Plane, meta: &CallMeta<'_>) -> BuiltContext {
    Ctx::new(plane, Family::Ws, meta).finish()
}

/// Rebuild a context a caller handed in (see the module docs).
///
/// Kept from the caller: `arguments` (projected, typed by the tool's
/// descriptor, masked; the hash is over the raw value), `session_id`,
/// `user_id`, `mcp_server_url`, `mcp_server_name`, `user`, and every key
/// that is not reserved. Everything else is rebuilt: the MCP identity
/// comes from `dir` (a server the directory does not know is
/// `~<name>`; `mcp_server_name` and `mcp_server_url` are claims, and
/// claims that disagree are no registration), the descriptor from `ds`,
/// the family from `action`.
///
/// A caller may name a program id itself (`tool:bash:kubectl:delete`).
/// No command was analysed then, so `bin`, `verb` and `remote.via` are
/// read from the id (a rule on `context.bin` applies to the request) and
/// `floor` carries [`FLOOR_FACTS_NOT_ANALYZED`].
pub fn from_untrusted(
    plane: Plane,
    action: &str,
    caller: Value,
    ds: &DescriptorSet,
    dir: &McpDirectory,
) -> BuiltContext {
    let info = classify(action);
    let obj = match caller {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let text = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or("");
    let hint = McpHint {
        server_name: text("mcp_server_name"),
        server_url: text("mcp_server_url"),
        ..McpHint::default()
    };
    let has_hint = !hint.server_name.is_empty() || !hint.server_url.is_empty();
    let meta = CallMeta {
        session_id: text("session_id"),
        user_id: text("user_id"),
        user: obj.get("user"),
        mcp: has_hint.then_some(hint),
        ..CallMeta::default()
    };
    let mut ctx = Ctx::new(plane, info.family, &meta);
    let tool = tool_name(action)
        .map(unescape_tool_name)
        .or_else(|| info.shell.clone())
        .unwrap_or_default();
    let tool = tool.as_str();
    ctx.tool = tool.to_string();
    if info.family == Family::Program {
        ctx.bin = info.bin.clone().unwrap_or_default();
        // `aws:ssm:send-command`: the verb is the first segment.
        let verb = info.verb.as_deref().unwrap_or("");
        ctx.verb = verb.split(':').next().unwrap_or("").to_string();
        ctx.remote.via = info.vias.join(":");
        ctx.floor.push(FLOOR_FACTS_NOT_ANALYZED.to_string());
    }
    let is_tool_call = matches!(info.family, Family::Tool | Family::McpTool);
    let resolved = if is_tool_call || (info.family == Family::McpWire && has_hint) {
        dir.resolve(
            if is_tool_call { tool } else { "" },
            has_hint.then_some(&hint),
        )
    } else {
        None
    };
    if let Some(r) = &resolved {
        ctx.set_mcp(r);
    }
    let descriptor = if is_tool_call {
        ds.resolve(tool, resolved.as_ref().map(|r| &r.identity))
    } else {
        None
    };
    if is_tool_call {
        ctx.set_descriptor(descriptor);
    }
    ctx.set_arguments(project_call(
        obj.get("arguments"),
        descriptor,
        &PrefixSecretDetector,
    ));
    for (k, v) in &obj {
        if !is_reserved_key(k) {
            ctx.extra.insert(k.clone(), v.clone());
        }
    }
    ctx.finish()
}
