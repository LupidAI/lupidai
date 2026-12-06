//! MCP (Model Context Protocol): JSON-RPC request parsing, MCP tool-name
//! recognition and the `mcp` record of the endpoint Cedar context.
//!
//! The endpoint shield-proxy sees MCP in two places:
//!
//! - **On the wire**: MCP over an HTTP/S transport (the agent connects to an
//!   MCP server through the `HTTPS_PROXY`). [`parse_mcp_tools_call`]
//!   recognises the JSON-RPC 2.0 `tools/call` request so the proxy can
//!   evaluate it before forwarding it upstream, and [`mcp_request_context`]
//!   builds its Cedar context.
//! - **In an LLM response**: a tool call whose name is an MCP wire name
//!   (`mcp__<server>__<tool>`, `<id>____<tool>____mcp`, `<tool>_mcp_<server>`,
//!   see [`split_mcp_tool_name`]). The transport the agent will use for it
//!   (stdio or HTTP) is not visible there.
//!
//! MCP over **stdio** (a local pipe between the agent process and a
//! co-located MCP server) never crosses a TLS proxy, so this module does not
//! parse it; it is only known here through the tool names above.
//!
//! Request shape (JSON-RPC 2.0):
//! ```json
//! {"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file","arguments":{}},"id":1}
//! ```
//!
//! # The `mcp` context record (R21)
//!
//! EVERY endpoint tool-call context carries
//! `context.mcp = {server, tool, transport, host, path}`, all strings, empty
//! when the request is not an MCP call, so a policy can read `context.mcp.*`
//! on any request without an evaluation error (see
//! `shell_model::context`). The fields:
//!
//! | Field | LLM tool call with an MCP name | MCP `tools/call` request |
//! |---|---|---|
//! | `server` | the server part of the name | the tracked server name if the caller has one, else `host` + `path` (`host` alone for `/`) |
//! | `tool` | the tool part of the name | JSON-RPC `params.name` |
//! | `transport` | `""` (not visible) | `"http"` |
//! | `host` | `""` | lower-cased TLS server name |
//! | `path` | `""` | normalised request path, no query |
//!
//! # What policy sees of an MCP `tools/call` request
//!
//! [`mcp_gate_requests`] turns one `tools/call` into the Cedar requests the
//! endpoint evaluates; the call is forwarded only if every one is allowed:
//!
//! - the requests an LLM tool call of the same name and arguments gets (for
//!   a shell tool: the base request, `@unanalyzable` and one request per
//!   execution; otherwise the one `tool:<name>` request), each with the
//!   `mcp` record of the request;
//! - when the request does not say soundly which server and path it is for
//!   ([`describe_http_request`]): one `tool:<name>:@unanalyzable` request
//!   whose `context.reasons` holds the codes below and whose `mcp` record
//!   leaves the doubtful facts empty
//!   ([`McpRequestDescription::unanalyzable_record`]). Like the shell form
//!   it has no parent action, so a permit must name it or be unscoped, and
//!   a permit that asks for a known host, path or server does not match it;
//! - when the request names another authority than the TLS server name: the
//!   first group again with that authority as `mcp.host`, so a rule about
//!   either server applies.
//!
//! | `context.reasons` code | Meaning |
//! |---|---|
//! | [`MCP_AUTHORITY_MISMATCH`] | an authority the forwarded request carries (absolute-form target, HTTP/2 `:authority`, a `Host` line the proxy does not rewrite) is not the TLS server name, or HTTP/2 named none |
//! | [`MCP_TARGET_UNRECOGNIZED`] | the request target is neither origin-form (`/path`) nor `http(s)://` absolute-form |
//! | [`MCP_PATH_AMBIGUOUS`] | the path has a spelling servers resolve differently: an encoded or literal separator (`%2F`, `%5C`, `\`), a `;` parameter (or `%3B`), `%25`, a control or encoded control byte, a malformed `%` escape, an empty segment before the last, or a segment that still starts with `..` |
//!
//! # Writing rules on `mcp.host`, `mcp.path` and `mcp.server`
//!
//! The record is what the endpoint saw, not what the server will do with
//! it. Two spellings this module does NOT merge are treated as one resource
//! by many servers: letter case (`/MCP`) and a trailing slash (`/mcp/`). So
//! a `forbid` on an exact path or server can be side-stepped by a server
//! that is lenient about them. Write these rules as allow-lists: `permit`
//! with `==` on the exact host, path or server the agent may use, and let
//! everything else fall to the default deny. A policy that permits
//! everything and only forbids named servers should also forbid
//! `context.kind == "unanalyzable"` requests that carry an `mcp_*` reason,
//! or the spellings in the table above reach a lenient server unmatched.
//! The port is not part of the record.

use serde_json::Value;

use crate::evaluator::{MCP_LLM_PLANE_SEP, MCP_LLM_PLANE_SUFFIX};
use crate::shell_model::context::{unanalyzable_context, ContextInput};
use crate::shell_parse::{shell_requests, ShellRequest, ShellRequestKind, ShellToolConfig};

/// Claude Code MCP tool-name prefix: `mcp__<server>__<tool>`.
pub use agentum_policy_model::action::MCP_CLAUDE_CODE_PREFIX;
/// Separator between server and tool in a Claude Code MCP tool name.
pub use agentum_policy_model::action::MCP_CLAUDE_CODE_SEP;
/// `mcp.transport` of an MCP request seen on an HTTP/S connection.
pub const MCP_TRANSPORT_HTTP: &str = "http";

/// `context.reasons` code: the request names an authority that is not the
/// TLS server name (or, on HTTP/2, names none).
pub const MCP_AUTHORITY_MISMATCH: &str = "mcp_authority_mismatch";
/// `context.reasons` code: the request target is neither origin-form nor
/// `http(s)://` absolute-form.
pub const MCP_TARGET_UNRECOGNIZED: &str = "mcp_target_unrecognized";
/// `context.reasons` code: the request path has a spelling servers resolve
/// differently (see the module docs).
pub const MCP_PATH_AMBIGUOUS: &str = "mcp_path_ambiguous";

/// Most `tools/call` requests one JSON-RPC batch may carry and still be
/// evaluated ([`parse_mcp_body`]); a larger batch is not described.
pub const MAX_BATCH_TOOL_CALLS: usize = 128;

/// A parsed MCP `tools/call` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolCall {
    /// The name of the tool being invoked (`params.name`). Guaranteed
    /// non-empty by [`parse_mcp_tools_call`].
    pub name: String,
    /// The raw `params.arguments` value (object, or `Null` when absent).
    pub arguments: Value,
}

/// Parse a request body as an MCP `tools/call` JSON-RPC request.
///
/// Returns `Some(McpToolCall)` only when **all** of the following hold:
/// - the body parses as JSON,
/// - `jsonrpc == "2.0"`,
/// - `method == "tools/call"`,
/// - `params.name` is a non-empty string.
///
/// Returns `None` otherwise — i.e. for any other method (`tools/list`,
/// `initialize`, …), malformed/non-JSON bodies, or a missing/empty tool
/// name. Unknown fields are ignored (forward-compatible / tolerant).
pub fn parse_mcp_tools_call(body: &[u8]) -> Option<McpToolCall> {
    let v: Value = serde_json::from_slice(body).ok()?;
    tools_call_of(&v)
}

/// The `tools/call` request in one JSON-RPC message, by the rules of
/// [`parse_mcp_tools_call`].
fn tools_call_of(v: &Value) -> Option<McpToolCall> {
    if v.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    if v.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }

    let params = v.get("params")?;
    let name = params.get("name").and_then(Value::as_str)?;
    if name.is_empty() {
        return None;
    }

    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);

    Some(McpToolCall {
        name: name.to_string(),
        arguments,
    })
}

/// One `tools/call` of a request body, with the JSON-RPC `id` its response
/// must echo (`Null` when the message has none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpBodyCall {
    /// The call.
    pub call: McpToolCall,
    /// Its JSON-RPC `id`.
    pub id: Value,
}

/// Every `tools/call` of one HTTP request body ([`parse_mcp_body`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpBody {
    /// The calls, in body order. Never empty.
    pub calls: Vec<McpBodyCall>,
    /// `Some` when the body is a JSON-RPC batch (a JSON array): the `id` of
    /// every element that has one, in body order (the messages a batch
    /// response answers).
    pub batch_ids: Option<Vec<Value>>,
    /// The batch holds more than [`MAX_BATCH_TOOL_CALLS`] calls; `calls`
    /// has only the first [`MAX_BATCH_TOOL_CALLS`]. The caller must not
    /// forward such a body.
    pub too_many: bool,
}

/// Parse a request body as MCP JSON-RPC and return its `tools/call`
/// requests: the one of a single message, or every one of a batch array
/// (MCP 2025-03-26 allows batches; each element is judged by the rules of
/// [`parse_mcp_tools_call`], elements that are not objects are skipped).
///
/// `None` when the body is not JSON or holds no `tools/call`.
pub fn parse_mcp_body(body: &[u8]) -> Option<McpBody> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let id_of = |m: &Value| m.get("id").cloned().unwrap_or(Value::Null);
    let Value::Array(messages) = &v else {
        let call = tools_call_of(&v)?;
        return Some(McpBody {
            calls: vec![McpBodyCall {
                call,
                id: id_of(&v),
            }],
            batch_ids: None,
            too_many: false,
        });
    };
    let mut calls = Vec::new();
    let mut too_many = false;
    for m in messages {
        let Some(call) = tools_call_of(m) else {
            continue;
        };
        if calls.len() >= MAX_BATCH_TOOL_CALLS {
            too_many = true;
            break;
        }
        calls.push(McpBodyCall { call, id: id_of(m) });
    }
    if calls.is_empty() {
        return None;
    }
    let batch_ids = messages
        .iter()
        .filter_map(|m| m.as_object().and_then(|o| o.get("id")).cloned())
        .collect();
    Some(McpBody {
        calls,
        batch_ids: Some(batch_ids),
        too_many,
    })
}

/// Split an MCP wire name of an LLM tool call into `(server, tool)`.
///
/// Three live shapes, tried in this order (the first that matches with a
/// non-empty server and tool wins):
///
/// 1. Claude Code: `mcp__<server>__<tool>`. The server is the text up to the
///    first `__` after the prefix and the tool is everything after it (Claude
///    Code splits the same way, so a tool part may itself contain `__`).
/// 2. LLM plane (LobeChat): `<id>____<tool>____mcp`.
/// 3. SDK: `<tool>_mcp_<server>`.
///
/// Shapes 2 and 3 are exactly the ones [`crate::is_mcp_marker`] accepts (same
/// delimiter constants), so every name that predicate calls MCP gets a
/// record here. This is a pure string split: the server part is the name the
/// agent's framework gave the server, not a verified identity.
///
/// `None` for an ordinary tool name.
pub fn split_mcp_tool_name(name: &str) -> Option<(&str, &str)> {
    // R23: one parser for the three forms, in the policy model
    // (`agentum_policy_model::action::parse_mcp_wire_name`). It returns
    // owned parts; they are handed back as slices of `name`.
    let (server, tool) = agentum_policy_model::action::parse_mcp_wire_name(name)?;
    let tail = |part: &str| {
        name.len()
            .checked_sub(part.len())
            .and_then(|at| name.get(at..))
    };
    let head = |part: &str| name.get(..part.len());
    let claude_code = name
        .strip_prefix(MCP_CLAUDE_CODE_PREFIX)
        .and_then(|rest| rest.get(..server.len()))
        .zip(tail(&tool))
        .filter(|(s, t)| {
            *s == server
                && *t == tool
                && name.len()
                    == MCP_CLAUDE_CODE_PREFIX.len()
                        + server.len()
                        + MCP_CLAUDE_CODE_SEP.len()
                        + tool.len()
        });
    if claude_code.is_some() {
        return claude_code;
    }
    let llm_plane = head(&server)
        .zip(
            name.get(server.len() + MCP_LLM_PLANE_SEP.len()..)
                .and_then(|rest| rest.get(..tool.len())),
        )
        .filter(|(s, t)| {
            *s == server
                && *t == tool
                && name.ends_with(MCP_LLM_PLANE_SUFFIX)
                && name.len()
                    == server.len()
                        + MCP_LLM_PLANE_SEP.len()
                        + tool.len()
                        + MCP_LLM_PLANE_SUFFIX.len()
        });
    if llm_plane.is_some() {
        return llm_plane;
    }
    // SDK: `<tool>_mcp_<server>`.
    tail(&server)
        .zip(head(&tool))
        .filter(|(s, t)| *s == server && *t == tool)
}

/// The `mcp` record of an endpoint Cedar context (see the module docs).
/// [`McpFacts::default`] (every field empty) is the record of a request that
/// is not an MCP call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpFacts {
    /// Server identity (see the module table).
    pub server: String,
    /// Tool name on that server.
    pub tool: String,
    /// `"http"` for a request seen on the wire, `""` otherwise.
    pub transport: String,
    /// Lower-cased TLS server name of the MCP server, `""` when unknown.
    pub host: String,
    /// Normalised request path (no query), `""` when unknown.
    pub path: String,
}

impl McpFacts {
    /// The record of an LLM tool call named `tool_name`: server and tool from
    /// [`split_mcp_tool_name`], or the empty record for an ordinary tool.
    pub fn from_tool_name(tool_name: &str) -> Self {
        match split_mcp_tool_name(tool_name) {
            Some((server, tool)) => Self {
                server: server.to_string(),
                tool: tool.to_string(),
                ..Self::default()
            },
            None => Self::default(),
        }
    }

    /// The record of an MCP `tools/call` request for `tool`, sent to TLS
    /// server name `host` with HTTP request target `request_target` (path
    /// and optional query, as in the request line / `:path`).
    ///
    /// `server_name` is a server name the caller tracked for this
    /// connection, if it has one; without it (or when it is empty) the
    /// server is `host` + `path` (`host` alone when the path is `/`).
    pub fn http_request(
        server_name: Option<&str>,
        tool: &str,
        host: &str,
        request_target: &str,
    ) -> Self {
        let host = normalize_host(host);
        let path = normalize_request_path(request_target);
        let server = match server_name.filter(|n| !n.is_empty()) {
            Some(name) => name.to_string(),
            None if path == "/" => host.clone(),
            None => format!("{host}{path}"),
        };
        Self {
            server,
            tool: tool.to_string(),
            transport: MCP_TRANSPORT_HTTP.to_string(),
            host,
            path,
        }
    }

    /// Whether this is the record of an MCP call.
    pub fn is_mcp(&self) -> bool {
        !self.server.is_empty() || !self.tool.is_empty()
    }

    /// This record as the typed `context.mcp` facet of context v3: the five
    /// R21 facts as they are, and the R23 facts (`server_id`,
    /// `client_name`, `registered`) at their defaults — this record comes
    /// from what was seen, not from the MCP directory.
    /// [`crate::describe::tool_call`] resolves the directory.
    pub fn facet(&self) -> agentum_policy_model::facets::Mcp {
        agentum_policy_model::facets::Mcp {
            server: self.server.clone(),
            tool: self.tool.clone(),
            transport: self.transport.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            ..agentum_policy_model::facets::Mcp::default()
        }
    }

    /// The Cedar `context.mcp` record: every key of the facet, each string
    /// capped at 512 bytes.
    pub fn context_value(&self) -> Value {
        use agentum_policy_model::facet::Facet;
        self.facet().to_value()
    }
}

/// Complete-shape Cedar context of the base `tool:<name>` request of an MCP
/// `tools/call` seen on the wire: [`crate::tool_call_context`] of its name
/// and arguments (so `files` / `net` rules written for the tools that
/// function knows apply here too), with the `mcp` record of the request
/// ([`McpFacts::http_request`]).
///
/// This is ONE request. A shell tool (`bash`, …) needs the per-command
/// requests as well, and a request that is not soundly described needs its
/// `@unanalyzable` request: the gate evaluates [`mcp_gate_requests`], which
/// uses this only for a non-shell tool.
pub fn mcp_request_context(
    call: &McpToolCall,
    host: &str,
    request_target: &str,
    server_name: Option<&str>,
) -> Value {
    let facts = McpFacts::http_request(server_name, &call.name, host, request_target);
    let mut ctx = crate::shell_parse::tool_call_context(&call.name, &arguments_json(call));
    set_mcp_record(&mut ctx, &facts);
    ctx
}

/// `params.arguments` as the JSON text the tool-call describers take
/// (empty when absent).
fn arguments_json(call: &McpToolCall) -> String {
    match &call.arguments {
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn set_mcp_record(context: &mut Value, facts: &McpFacts) {
    if let Some(m) = context.as_object_mut() {
        m.insert("mcp".to_string(), facts.context_value());
    }
}

/// An MCP request as it arrived on an HTTP/S connection the endpoint
/// terminated.
#[derive(Debug, Clone, Copy)]
pub struct McpHttpRequest<'a> {
    /// TLS server name of the connection (where the request is sent).
    pub host: &'a str,
    /// Request target: the request-line target on HTTP/1.1, `:path` on
    /// HTTP/2.
    pub target: &'a str,
    /// Every other authority the FORWARDED request carries: HTTP/2
    /// `:authority` and `host` fields; on HTTP/1.1 any `Host` line the
    /// proxy does not rewrite to the TLS server name. (The authority of an
    /// absolute-form `target` is read from the target.)
    pub authorities: &'a [&'a str],
    /// The transport requires the request to name an authority (HTTP/2).
    pub authority_required: bool,
}

/// What an [`McpHttpRequest`] says about where a `tools/call` goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRequestDescription {
    /// The record for the TLS server name: `context.mcp` of the request.
    pub record: McpFacts,
    /// The same record for every OTHER host the request names as its
    /// authority (a server may route on it instead of the TLS server name).
    pub also_named: Vec<McpFacts>,
    /// Why the record is not a sound description, as `context.reasons`
    /// codes ([`MCP_AUTHORITY_MISMATCH`], [`MCP_TARGET_UNRECOGNIZED`],
    /// [`MCP_PATH_AMBIGUOUS`]). Empty when it is sound.
    pub reasons: Vec<&'static str>,
}

impl McpRequestDescription {
    /// `context.mcp` of the `@unanalyzable` request: the record with every
    /// fact the reasons put in doubt left EMPTY (`host` after an authority
    /// mismatch, `path` for an ambiguous path, both for an unrecognized
    /// target, and `server` in each case). A permit written for a known
    /// host, path or server therefore never covers a request that only may
    /// be for it; a permit for `@unanalyzable` can still be scoped by the
    /// facts that are certain (`tool`, and `host` or `path` when sound).
    pub fn unanalyzable_record(&self) -> McpFacts {
        let has = |code: &str| self.reasons.contains(&code);
        let mut record = self.record.clone();
        if has(MCP_AUTHORITY_MISMATCH) || has(MCP_TARGET_UNRECOGNIZED) {
            record.host = String::new();
        }
        if has(MCP_PATH_AMBIGUOUS) || has(MCP_TARGET_UNRECOGNIZED) {
            record.path = String::new();
        }
        if !self.reasons.is_empty() {
            record.server = String::new();
        }
        record
    }
}

/// Describe where the `tools/call` for `tool` in `request` goes. Pure: it
/// decides nothing, it reports the record(s) and the reasons the record may
/// not be what the server acts on. `server_name` as in
/// [`McpFacts::http_request`].
pub fn describe_http_request(
    request: &McpHttpRequest<'_>,
    tool: &str,
    server_name: Option<&str>,
) -> McpRequestDescription {
    let record = McpFacts::http_request(server_name, tool, request.host, request.target);
    let mut reasons: Vec<&'static str> = Vec::new();
    let mut add = |code: &'static str| {
        if !reasons.contains(&code) {
            reasons.push(code);
        }
    };
    let mut also_named: Vec<McpFacts> = Vec::new();
    let mut check_authority =
        |authority: &str, add: &mut dyn FnMut(&'static str)| match authority_host(authority) {
            Some(host) if host == record.host => {}
            Some(host) => {
                add(MCP_AUTHORITY_MISMATCH);
                if !also_named.iter().any(|f| f.host == host) {
                    also_named.push(McpFacts::http_request(None, tool, &host, request.target));
                }
            }
            None => add(MCP_AUTHORITY_MISMATCH),
        };
    let raw_path = match split_target(request.target) {
        TargetForm::Origin(path) => path,
        TargetForm::Absolute { authority, path } => {
            check_authority(authority, &mut add);
            path
        }
        TargetForm::Other(text) => {
            add(MCP_TARGET_UNRECOGNIZED);
            text
        }
    };
    for authority in request.authorities {
        check_authority(authority, &mut add);
    }
    if request.authority_required && request.authorities.is_empty() {
        add(MCP_AUTHORITY_MISMATCH);
    }
    if path_is_ambiguous(raw_path) {
        add(MCP_PATH_AMBIGUOUS);
    }
    McpRequestDescription {
        record,
        also_named,
        reasons,
    }
}

/// Every Cedar request of one MCP `tools/call` seen on the wire, in
/// evaluation order; the call may be forwarded only if EVERY request is
/// allowed (see the module docs). With `d` =
/// [`describe_http_request`]`(request, call.name, server_name)`:
///
/// 1. for `d.record`: the requests an LLM tool call of the same name and
///    arguments gets. A shell tool (`cfg`) gives [`shell_requests`] (base,
///    `@unanalyzable`, one per execution); any other tool gives the one
///    `tool:<name>` request of [`mcp_request_context`]. Each carries the
///    record as `context.mcp`;
/// 2. when `d.reasons` is not empty: one `tool:<name>:@unanalyzable`
///    request with those codes in `context.reasons` and
///    [`McpRequestDescription::unanalyzable_record`] as `context.mcp`;
/// 3. group 1 again for every record in `d.also_named`.
///
/// The contexts are in-memory only (a shell request carries the raw
/// command) and must never be logged as they are.
pub fn mcp_gate_requests(
    cfg: &ShellToolConfig,
    call: &McpToolCall,
    request: &McpHttpRequest<'_>,
    server_name: Option<&str>,
) -> Vec<ShellRequest> {
    let description = describe_http_request(request, &call.name, server_name);
    requests_of(cfg, call, &description)
}

fn requests_of(
    cfg: &ShellToolConfig,
    call: &McpToolCall,
    description: &McpRequestDescription,
) -> Vec<ShellRequest> {
    let arguments = arguments_json(call);
    let for_record = |facts: &McpFacts, out: &mut Vec<ShellRequest>| {
        if cfg.is_shell_tool(&call.name) {
            let (entries, _, _) = shell_requests(&call.name, &arguments);
            for (mut request, _, _) in entries {
                set_mcp_record(&mut request.context, facts);
                out.push(request);
            }
        } else {
            let mut context = crate::shell_parse::tool_call_context(&call.name, &arguments);
            set_mcp_record(&mut context, facts);
            out.push(ShellRequest {
                action: format!("tool:{}", call.name),
                context,
                kind: ShellRequestKind::Base,
            });
        }
    };
    let mut out = Vec::new();
    for_record(&description.record, &mut out);
    if !description.reasons.is_empty() {
        let input = ContextInput {
            tool: &call.name,
            command: "",
        };
        let mut context = unanalyzable_context(&input, &description.reasons);
        set_mcp_record(&mut context, &description.unanalyzable_record());
        out.push(ShellRequest {
            action: format!("tool:{}:@unanalyzable", call.name),
            context,
            kind: ShellRequestKind::Unanalyzable,
        });
    }
    for facts in &description.also_named {
        for_record(facts, &mut out);
    }
    out
}

/// Lower-case a TLS server name and drop one trailing root dot.
fn normalize_host(host: &str) -> String {
    let host = host.trim();
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// The path of an HTTP request target in the syntax-normalised form of
/// RFC 3986 §6.2.2, so equivalent spellings give one `mcp.path`:
///
/// - the query and fragment are dropped, and so is the scheme and authority
///   of an absolute-form target;
/// - `%XX` escapes of unreserved characters (letters, digits, `-._~`) are
///   decoded, the hex digits of every other escape are upper-cased;
/// - `.` and `..` segments are removed (after decoding, so `%2e%2e` counts);
/// - an empty path is `/`.
///
/// Nothing a server may or may not treat as equal is touched: letter case,
/// repeated or trailing slashes, `%2F`, `;` parameters and backslashes stay
/// as sent.
fn normalize_request_path(request_target: &str) -> String {
    let raw = match split_target(request_target) {
        TargetForm::Origin(path) | TargetForm::Other(path) => path,
        TargetForm::Absolute { path, .. } => path,
    };
    let path = remove_dot_segments(&decode_unreserved(raw));
    if path.is_empty() {
        "/".to_string()
    } else {
        path
    }
}

/// The form of an HTTP request target, query and fragment dropped.
enum TargetForm<'a> {
    /// Origin-form: the path (starts with `/`).
    Origin(&'a str),
    /// `http://` or `https://` absolute-form: its authority and its path
    /// (`""` when it has none).
    Absolute { authority: &'a str, path: &'a str },
    /// Anything else (empty, `*`, another scheme, authority-form): the text.
    Other(&'a str),
}

fn split_target(request_target: &str) -> TargetForm<'_> {
    let target = request_target.trim();
    let end = target.find(['?', '#']).unwrap_or(target.len());
    let no_query = target.get(..end).unwrap_or("");
    if no_query.starts_with('/') {
        return TargetForm::Origin(no_query);
    }
    let after_scheme = ["http://", "https://"].iter().find_map(|scheme| {
        let head = no_query.get(..scheme.len())?;
        if !head.eq_ignore_ascii_case(scheme) {
            return None;
        }
        no_query.get(scheme.len()..)
    });
    match after_scheme {
        Some(rest) => {
            let slash = rest.find('/').unwrap_or(rest.len());
            TargetForm::Absolute {
                authority: rest.get(..slash).unwrap_or(""),
                path: rest.get(slash..).unwrap_or(""),
            }
        }
        None => TargetForm::Other(no_query),
    }
}

/// The host of an HTTP authority (`host` or `host:port`, IPv6 in brackets),
/// normalised like the TLS server name. `None` when the text is anything
/// else (empty, userinfo, a port that is not a number, stray characters):
/// such an authority never equals a server name.
///
/// The port is not compared: the endpoint may sit behind an upstream proxy
/// and so cannot know the server's port, and the `mcp` record has none.
fn authority_host(authority: &str) -> Option<String> {
    let valid_port = |port: &str| {
        !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    };
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (inside, after) = rest.split_once(']')?;
            let port = match after {
                "" => None,
                other => Some(other.strip_prefix(':')?),
            };
            (inside, port)
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    if port.is_some_and(|p| !valid_port(p)) {
        return None;
    }
    let bracketed = authority.starts_with('[');
    let host_byte_ok = |b: u8| {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || (bracketed && b == b':')
    };
    if host.is_empty() || !host.bytes().all(host_byte_ok) {
        return None;
    }
    Some(normalize_host(host))
}

/// Whether servers may resolve `raw_path` (a request path as sent, no
/// query) to something else than [`normalize_request_path`] gives: see
/// [`MCP_PATH_AMBIGUOUS`] in the module docs. A trailing slash and letter
/// case are NOT reported (legitimate clients send both).
fn path_is_ambiguous(raw_path: &str) -> bool {
    let structural = |b: u8| matches!(b, b'/' | b'\\' | b';' | b'%') || b < 0x20 || b == 0x7f;
    let bytes = raw_path.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let escaped = match (bytes.get(i + 1), bytes.get(i + 2)) {
                (Some(&h), Some(&l)) => hex_value(h).zip(hex_value(l)).map(|(h, l)| h * 16 + l),
                _ => None,
            };
            match escaped {
                Some(v) if !structural(v) => i += 3,
                // An escaped separator / parameter / percent / control
                // byte, or a `%` that is not an escape.
                _ => return true,
            }
            continue;
        }
        if matches!(b, b'\\' | b';') || b < 0x20 || b == 0x7f {
            return true;
        }
        i += 1;
    }
    let decoded = decode_unreserved(raw_path);
    let segments = |path: &str| -> Vec<String> {
        path.strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .map(str::to_string)
            .collect()
    };
    // An empty segment anywhere but at the end (`//mcp`, `/a//b`): servers
    // that merge slashes see another path.
    let sent = segments(&decoded);
    let before_last = sent.len().saturating_sub(1);
    if sent.iter().take(before_last).any(String::is_empty) {
        return true;
    }
    // After dot-segment removal nothing may still start with `..`.
    segments(&remove_dot_segments(&decoded))
        .iter()
        .any(|segment| segment.starts_with(".."))
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode `%XX` escapes of unreserved characters and upper-case the hex of
/// the others. A `%` not followed by two hex digits is kept as it is.
fn decode_unreserved(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let escape = if b == b'%' {
            match (bytes.get(i + 1), bytes.get(i + 2)) {
                (Some(&h), Some(&l)) => hex_value(h)
                    .zip(hex_value(l))
                    .map(|(hv, lv)| (hv * 16 + lv, h, l)),
                _ => None,
            }
        } else {
            None
        };
        match escape {
            Some((v, _, _)) if v.is_ascii_alphanumeric() || b"-._~".contains(&v) => {
                out.push(v);
                i += 3;
            }
            Some((_, h, l)) => {
                out.extend_from_slice(&[b'%', h.to_ascii_uppercase(), l.to_ascii_uppercase()]);
                i += 3;
            }
            None => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// RFC 3986 §5.2.4 on a path: drop `.` segments, let `..` remove the segment
/// before it (never above the root). A path that ends in a dot segment ends
/// in `/`.
fn remove_dot_segments(path: &str) -> String {
    let absolute = path.starts_with('/');
    let body = if absolute {
        path.get(1..).unwrap_or("")
    } else {
        path
    };
    let mut out: Vec<&str> = Vec::new();
    let mut segments = body.split('/').peekable();
    let mut ends_in_dir = false;
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." => ends_in_dir = last,
            ".." => {
                out.pop();
                ends_in_dir = last;
            }
            other => out.push(other),
        }
    }
    let mut joined = out.join("/");
    if ends_in_dir && !joined.is_empty() {
        joined.push('/');
    }
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell_model::context::MAX_STRING;
    use serde_json::json;

    #[test]
    fn valid_tools_call_returns_some() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/etc/passwd"}},
            "id": 1
        })
        .to_string();
        let call = parse_mcp_tools_call(body.as_bytes()).expect("should parse");
        assert_eq!(call.name, "read_file");
        assert_eq!(call.arguments, json!({"path": "/etc/passwd"}));
    }

    #[test]
    fn tools_call_without_arguments_defaults_to_null() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "list_dir"},
            "id": 7
        })
        .to_string();
        let call = parse_mcp_tools_call(body.as_bytes()).expect("should parse");
        assert_eq!(call.name, "list_dir");
        assert_eq!(call.arguments, Value::Null);
    }

    #[test]
    fn tools_call_ignores_unknown_fields() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "get_weather", "arguments": {}, "_meta": {"trace": "x"}},
            "extra_top_level": true,
            "id": "abc"
        })
        .to_string();
        let call = parse_mcp_tools_call(body.as_bytes()).expect("should parse");
        assert_eq!(call.name, "get_weather");
    }

    #[test]
    fn tools_list_returns_none() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/list",
            "params": {},
            "id": 2
        })
        .to_string();
        assert!(parse_mcp_tools_call(body.as_bytes()).is_none());
    }

    #[test]
    fn non_json_returns_none() {
        assert!(parse_mcp_tools_call(b"not json at all").is_none());
        assert!(parse_mcp_tools_call(b"").is_none());
    }

    #[test]
    fn missing_params_name_returns_none() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"arguments": {}},
            "id": 3
        })
        .to_string();
        assert!(parse_mcp_tools_call(body.as_bytes()).is_none());
    }

    #[test]
    fn empty_params_name_returns_none() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": ""},
            "id": 4
        })
        .to_string();
        assert!(parse_mcp_tools_call(body.as_bytes()).is_none());
    }

    #[test]
    fn missing_params_returns_none() {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "id": 5
        })
        .to_string();
        assert!(parse_mcp_tools_call(body.as_bytes()).is_none());
    }

    #[test]
    fn wrong_jsonrpc_version_returns_none() {
        let body = json!({
            "jsonrpc": "1.0",
            "method": "tools/call",
            "params": {"name": "read_file"},
            "id": 6
        })
        .to_string();
        assert!(parse_mcp_tools_call(body.as_bytes()).is_none());
    }

    // ── R21: MCP tool names and the `mcp` context record ────────────────

    #[test]
    fn claude_code_names_split_into_server_and_tool() {
        assert_eq!(
            split_mcp_tool_name("mcp__github__create_issue"),
            Some(("github", "create_issue"))
        );
        // Plugin / connector server names contain single underscores.
        assert_eq!(
            split_mcp_tool_name("mcp__plugin_context7_context7__resolve-library-id"),
            Some(("plugin_context7_context7", "resolve-library-id"))
        );
        assert_eq!(
            split_mcp_tool_name("mcp__claude_ai_Google_Drive__copy_file"),
            Some(("claude_ai_Google_Drive", "copy_file"))
        );
        // The server ends at the FIRST `__`; the rest is the tool.
        assert_eq!(
            split_mcp_tool_name("mcp__srv__ns__tool"),
            Some(("srv", "ns__tool"))
        );
        // Not a tool call name: no tool, no server, or no prefix match.
        for name in [
            "mcp__github",
            "mcp__github__",
            "mcp____tool",
            "mcp__",
            "mcp_github_create",
            "Mcp__github__x",
            "xmcp__github__x",
            "",
        ] {
            assert_eq!(split_mcp_tool_name(name), None, "{name:?}");
        }
    }

    #[test]
    fn existing_wire_forms_split_like_the_marker_predicate() {
        assert_eq!(
            split_mcp_tool_name("agentum-fs____read_file____mcp"),
            Some(("agentum-fs", "read_file"))
        );
        assert_eq!(
            split_mcp_tool_name("read_file_mcp_secure-fs"),
            Some(("secure-fs", "read_file"))
        );
        // Every name `is_mcp_marker` accepts gets a record, and nothing
        // outside the three forms does.
        for name in [
            "agentum-fs____read_file____mcp",
            "a____b____mcp",
            "read_mcp_fs",
            "x_mcp_y_mcp_z",
            "____mcp",
            "agentum-fs________mcp",
            "_mcp_",
            "tool_mcp_",
            "_mcp_server",
            "Read",
            "bash",
            "web_search",
            "srv____tool",
        ] {
            assert_eq!(
                split_mcp_tool_name(name).is_some(),
                crate::is_mcp_marker(name),
                "{name:?}"
            );
        }
        // The Claude Code form is checked first.
        assert_eq!(
            split_mcp_tool_name("mcp__github__search_mcp_code"),
            Some(("github", "search_mcp_code"))
        );
    }

    #[test]
    fn facts_from_tool_name() {
        let f = McpFacts::from_tool_name("mcp__github__create_issue");
        assert!(f.is_mcp());
        assert_eq!(
            f.context_value(),
            json!({"server": "github", "tool": "create_issue", "transport": "", "host": "", "path": "",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false})
        );
        let none = McpFacts::from_tool_name("Read");
        assert_eq!(none, McpFacts::default());
        assert!(!none.is_mcp());
        assert_eq!(
            none.context_value(),
            json!({"server": "", "tool": "", "transport": "", "host": "", "path": "",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false})
        );
    }

    #[test]
    fn http_request_facts_identify_the_server() {
        let f = McpFacts::http_request(None, "search", "MCP.Example.com.", "/v1/mcp?session=1");
        assert_eq!(
            f.context_value(),
            json!({
                "server": "mcp.example.com/v1/mcp", "tool": "search", "transport": "http",
                "host": "mcp.example.com", "path": "/v1/mcp",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false
            })
        );
        // Root path: the host alone.
        for target in ["/", "", "/?x=1", "https://mcp.example.com", "/."] {
            let f = McpFacts::http_request(None, "t", "mcp.example.com", target);
            assert_eq!(f.server, "mcp.example.com", "{target:?}");
            assert_eq!(f.path, "/", "{target:?}");
        }
        // A tracked server name wins; an empty one does not.
        let f = McpFacts::http_request(Some("github"), "t", "h.example", "/mcp");
        assert_eq!(f.server, "github");
        assert_eq!((f.host.as_str(), f.path.as_str()), ("h.example", "/mcp"));
        let f = McpFacts::http_request(Some(""), "t", "h.example", "/mcp");
        assert_eq!(f.server, "h.example/mcp");
    }

    #[test]
    fn request_paths_are_normalised() {
        for (target, want) in [
            ("/mcp", "/mcp"),
            ("/mcp?a=/x/../y#frag", "/mcp"),
            ("/mcp#frag?x", "/mcp"),
            ("/a/./b/../c", "/a/c"),
            ("/a/b/..", "/a/"),
            ("/a/b/.", "/a/b/"),
            ("/../../etc", "/etc"),
            ("/a/%2e%2E/b", "/b"),
            ("/a/%2e/b", "/a/b"),
            ("/%6dcp/%7Euser", "/mcp/~user"),
            // Reserved escapes stay encoded (upper-cased), never re-decoded.
            ("/a%2fb", "/a%2Fb"),
            ("/a%252e%252e/b", "/a%252e%252e/b"),
            ("/a%zz/%4", "/a%zz/%4"),
            // Left as sent: case, repeated / trailing slashes.
            ("/MCP//x/", "/MCP//x/"),
            ("https://h.example/p/q?x=1", "/p/q"),
            ("HTTP://h.example", "/"),
            ("http://h.example?x=/a/b", "/"),
            ("/caf\u{e9}/%C3%A9", "/caf\u{e9}/%C3%A9"),
        ] {
            assert_eq!(normalize_request_path(target), want, "{target:?}");
        }
    }

    #[test]
    fn request_context_is_the_tool_call_context_plus_the_request_record() {
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "/etc/ssh/sshd_config"}}
        })
        .to_string();
        let call = parse_mcp_tools_call(body.as_bytes()).expect("tools/call");
        let ctx = mcp_request_context(&call, "mcp.example.com", "/mcp", None);
        let llm = crate::tool_call_context("read", r#"{"path":"/etc/ssh/sshd_config"}"#);
        let keys = |v: &Value| -> Vec<String> {
            v.as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        };
        assert_eq!(keys(&ctx), keys(&llm));
        assert_eq!(ctx["files"], llm["files"], "same facets as the LLM call");
        assert_eq!(ctx["tool"], "read");
        assert_eq!(ctx["kind"], "base");
        assert_eq!(
            ctx["mcp"],
            json!({
                "server": "mcp.example.com/mcp", "tool": "read", "transport": "http",
                "host": "mcp.example.com", "path": "/mcp",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false
            })
        );
        // The LLM-side record of the same tool name is empty.
        assert_eq!(llm["mcp"], McpFacts::default().context_value());

        // No arguments / non-object arguments: default facets, no null.
        for args in [Value::Null, json!("text"), json!([1, 2])] {
            let call = McpToolCall {
                name: "read".to_string(),
                arguments: args,
            };
            let ctx = mcp_request_context(&call, "h.example", "/", None);
            assert_eq!(ctx["files"]["read"], json!([]));
            assert!(!ctx.to_string().contains("null"), "{ctx}");
        }
    }

    // ── R21 review: batches, sound description, shell tools ─────────────

    #[test]
    fn batch_bodies_yield_every_tools_call() {
        let body = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": "a", "method": "tools/call",
             "params": {"name": "read_file", "arguments": {"path": "/x"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            "not an object",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bash"}}
        ])
        .to_string();
        // The single-message parser does not see into a batch.
        assert!(parse_mcp_tools_call(body.as_bytes()).is_none());
        let parsed = parse_mcp_body(body.as_bytes()).expect("batch with tools/call");
        let names: Vec<&str> = parsed.calls.iter().map(|c| c.call.name.as_str()).collect();
        assert_eq!(names, ["read_file", "bash"]);
        assert_eq!(parsed.calls[0].id, json!("a"));
        assert_eq!(parsed.calls[0].call.arguments, json!({"path": "/x"}));
        assert_eq!(parsed.calls[1].id, json!(3));
        assert_eq!(parsed.batch_ids, Some(vec![json!(1), json!("a"), json!(3)]));
        assert!(!parsed.too_many);

        // A single message: one call, not a batch.
        let single = br#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"t"}}"#;
        let parsed = parse_mcp_body(single).expect("single");
        assert_eq!(parsed.calls.len(), 1);
        assert_eq!(parsed.calls[0].id, json!(9));
        assert_eq!(parsed.batch_ids, None);

        // Nothing to gate.
        for body in [
            "[]",
            r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            "[1, [2]]",
            "not json",
        ] {
            assert!(parse_mcp_body(body.as_bytes()).is_none(), "{body}");
        }

        // More calls than can be evaluated: flagged, never silently cut.
        let call =
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}});
        let big = Value::Array(vec![call; MAX_BATCH_TOOL_CALLS + 1]).to_string();
        let parsed = parse_mcp_body(big.as_bytes()).expect("batch");
        assert!(parsed.too_many);
        assert_eq!(parsed.calls.len(), MAX_BATCH_TOOL_CALLS);
        let ok = Value::Array(vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}});
            MAX_BATCH_TOOL_CALLS
        ])
        .to_string();
        assert!(!parse_mcp_body(ok.as_bytes()).expect("batch").too_many);
    }

    fn describe(
        host: &str,
        target: &str,
        authorities: &[&str],
        authority_required: bool,
    ) -> McpRequestDescription {
        describe_http_request(
            &McpHttpRequest {
                host,
                target,
                authorities,
                authority_required,
            },
            "t",
            None,
        )
    }

    /// The gate's requests for `call` sent to `host` with `target`
    /// (HTTP/1.1, no other authority).
    fn gate_requests(call: &McpToolCall, host: &str, target: &str) -> Vec<ShellRequest> {
        mcp_gate_requests(
            &ShellToolConfig::from_csv(None),
            call,
            &McpHttpRequest {
                host,
                target,
                authorities: &[],
                authority_required: false,
            },
            None,
        )
    }

    #[test]
    fn a_request_for_the_tls_server_is_soundly_described() {
        for (target, authorities) in [
            ("/mcp", &[][..]),
            ("/mcp?x=1", &["safe.example.com"][..]),
            (
                "/mcp",
                &["SAFE.example.com.:443", "safe.example.com:8443"][..],
            ),
            ("https://safe.example.com/mcp", &[][..]),
            ("HTTPS://Safe.Example.com:443/mcp/", &[][..]),
            ("http://safe.example.com", &[][..]),
            ("/v1/mcp/", &[][..]),
            ("/MCP/~user/a.b-c_d", &[][..]),
            ("/dev/../prod/%6dcp", &[][..]),
            ("/caf%C3%A9/a%20b/x@y:z,=+", &[][..]),
        ] {
            let d = describe("safe.example.com", target, authorities, false);
            assert_eq!(d.reasons, Vec::<&str>::new(), "{target} {authorities:?}");
            assert!(d.also_named.is_empty(), "{target}");
            assert_eq!(d.record.host, "safe.example.com");
        }
        // HTTP/2: the authority is required and present.
        let d = describe("safe.example.com", "/mcp", &["safe.example.com"], true);
        assert!(d.reasons.is_empty());
    }

    #[test]
    fn another_authority_than_the_tls_server_is_a_mismatch() {
        // Absolute-form target naming another host (HTTP/1.1).
        let d = describe(
            "safe.example.com",
            "https://admin.example.com/x",
            &[],
            false,
        );
        assert_eq!(d.reasons, [MCP_AUTHORITY_MISMATCH]);
        // The record still says where the request is sent ...
        assert_eq!(d.record.host, "safe.example.com");
        assert_eq!(d.record.server, "safe.example.com/x");
        // ... and the other server it names is described too.
        assert_eq!(d.also_named.len(), 1);
        assert_eq!(d.also_named[0].host, "admin.example.com");
        assert_eq!(d.also_named[0].server, "admin.example.com/x");
        assert_eq!(d.also_named[0].tool, "t");
        assert_eq!(d.also_named[0].transport, MCP_TRANSPORT_HTTP);

        // HTTP/2 `:authority` / `host`, or a second HTTP/1.1 `Host` line.
        let d = describe(
            "safe.example.com",
            "/safe/x",
            &[
                "safe.example.com",
                "Admin.Example.com:443",
                "admin.example.com",
            ],
            true,
        );
        assert_eq!(d.reasons, [MCP_AUTHORITY_MISMATCH]);
        assert_eq!(d.also_named.len(), 1, "one record per other host");
        assert_eq!(d.also_named[0].server, "admin.example.com/safe/x");

        // HTTP/2 without any authority.
        let d = describe("safe.example.com", "/mcp", &[], true);
        assert_eq!(d.reasons, [MCP_AUTHORITY_MISMATCH]);
        assert!(d.also_named.is_empty());

        // Authorities that are not `host[:port]` never match.
        for authority in [
            "",
            "safe.example.com@admin.example.com",
            "user@safe.example.com",
            "safe.example.com:",
            "safe.example.com:http",
            "safe.example.com:99999",
            "safe.example.com:443:443",
            "safe.example.com /x",
            "[::1",
            "[::1]x",
        ] {
            let d = describe("safe.example.com", "/mcp", &[authority], false);
            assert_eq!(d.reasons, [MCP_AUTHORITY_MISMATCH], "{authority:?}");
            assert!(d.also_named.is_empty(), "{authority:?}");
            let target = format!("https://{authority}/mcp");
            let d = describe("safe.example.com", &target, &[], false);
            assert!(d.reasons.contains(&MCP_AUTHORITY_MISMATCH), "{target:?}");
        }
        // IPv6 literals compare without their brackets.
        let d = describe("::1", "https://[::1]:8443/mcp", &["[::1]"], true);
        assert!(d.reasons.is_empty(), "{:?}", d.reasons);
    }

    #[test]
    fn a_target_that_is_not_a_path_or_an_http_url_is_unrecognized() {
        for target in [
            "ws://x/mcp",
            "",
            "*",
            "x.example.com:443",
            "mcp",
            "ftp://h/p",
        ] {
            let d = describe("safe.example.com", target, &[], false);
            assert!(
                d.reasons.contains(&MCP_TARGET_UNRECOGNIZED),
                "{target:?}: {:?}",
                d.reasons
            );
        }
    }

    #[test]
    fn path_spellings_servers_resolve_differently_are_ambiguous() {
        for target in [
            // Encoded or literal separators, path parameters.
            "/safe/..%2Fadmin",
            "/safe/..%2fadmin",
            "/safe/..;/admin",
            "/safe/..\\admin",
            "/safe/%2e%2e%5Cadmin",
            "/mcp;x",
            "/mcp;jsessionid=1",
            "/mcp%3Bx",
            "/mcp%2F",
            "/a%5cb",
            // Empty segments before the last.
            "//mcp",
            "/a//b",
            "/mcp//",
            "/a//../b",
            // Double encoding, control bytes, malformed escapes.
            "/a%252e%252e/b",
            "/mcp%00",
            "/mcp%0d%0aX",
            "/mcp%7F",
            "/mcp\u{1}",
            "/a%zz",
            "/a%4",
            "/a%",
            // Segments that still start with `..`.
            "/safe/.../admin",
            "/safe/..x",
            "/safe/%2e%2e%20/admin",
            // The same through an absolute-form target.
            "https://safe.example.com/safe/..%2Fadmin",
            "https://safe.example.com//mcp",
        ] {
            let d = describe("safe.example.com", target, &[], false);
            assert_eq!(d.reasons, [MCP_PATH_AMBIGUOUS], "{target:?}");
        }
        // Not reported: resolvable dot segments, a trailing slash, case,
        // a query that contains any of the above.
        for target in [
            "/safe/../admin",
            "/safe/%2e%2e/admin",
            "/mcp/",
            "/MCP",
            "/",
            "/mcp?next=//x/..%2F;y\\z%00",
            "/.well-known/mcp",
            "/a.b/c..d",
        ] {
            let d = describe("safe.example.com", target, &[], false);
            assert!(d.reasons.is_empty(), "{target:?}: {:?}", d.reasons);
        }
    }

    fn tools_call(name: &str, arguments: Value) -> McpToolCall {
        McpToolCall {
            name: name.to_string(),
            arguments,
        }
    }

    #[test]
    fn a_shell_tool_gets_the_requests_of_the_llm_tool_call() {
        let call = tools_call("bash", json!({"command": "cat /etc/shadow; eval $X"}));
        let gate = gate_requests(&call, "mcp.example.com", "/mcp");
        let (llm, _, _) = shell_requests("bash", r#"{"command":"cat /etc/shadow; eval $X"}"#);
        let llm: Vec<ShellRequest> = llm.into_iter().map(|(r, _, _)| r).collect();
        let actions =
            |v: &[ShellRequest]| -> Vec<String> { v.iter().map(|r| r.action.clone()).collect() };
        assert_eq!(actions(&gate), actions(&llm));
        assert!(actions(&gate).contains(&"tool:bash:cat".to_string()));
        assert!(actions(&gate).contains(&"tool:bash:@unanalyzable".to_string()));
        let record = json!({
            "server": "mcp.example.com/mcp", "tool": "bash", "transport": "http",
            "host": "mcp.example.com", "path": "/mcp",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false
        });
        for (g, l) in gate.iter().zip(&llm) {
            // Same facts as the LLM call, plus the request's record.
            assert_eq!(g.context["mcp"], record, "{}", g.action);
            assert_eq!(g.kind, l.kind);
            let mut without = g.context.clone();
            without["mcp"] = l.context["mcp"].clone();
            assert_eq!(without, l.context, "{}", g.action);
        }
        let cat = gate
            .iter()
            .find(|r| r.action == "tool:bash:cat")
            .expect("cat");
        assert_eq!(cat.context["files"]["read"], json!(["/etc/shadow"]));

        // No arguments: the shell analyzer's own @unanalyzable, as for an
        // LLM call without a command.
        let gate = gate_requests(&tools_call("bash", Value::Null), "mcp.example.com", "/mcp");
        assert_eq!(actions(&gate), ["tool:bash", "tool:bash:@unanalyzable"]);
        assert_eq!(gate[1].context["reasons"], json!(["invalid_arguments"]));

        // A tool that is not a shell tool: the one base request.
        let read = tools_call("read", json!({"path": "/etc/x"}));
        let gate = gate_requests(&read, "mcp.example.com", "/mcp");
        assert_eq!(actions(&gate), ["tool:read"]);
        assert_eq!(gate[0].context["mcp"]["tool"], "read");
        assert_eq!(gate[0].context["files"]["read"], json!(["/etc/x"]));
        assert_eq!(
            gate[0].context,
            mcp_request_context(&read, "mcp.example.com", "/mcp", None)
        );
    }

    #[test]
    fn an_unsound_request_adds_the_unanalyzable_request_and_the_named_servers() {
        let unsound = "https://admin.example.com/safe/..;/admin";
        let call = tools_call("search", json!({"q": "x"}));
        let gate = gate_requests(&call, "safe.example.com", unsound);
        let actions: Vec<&str> = gate.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(
            actions,
            ["tool:search", "tool:search:@unanalyzable", "tool:search"]
        );
        assert_eq!(gate[0].context["mcp"]["host"], "safe.example.com");
        assert_eq!(gate[0].context["mcp"]["tool"], "search");
        assert_eq!(gate[0].context["reasons"], json!([]));
        // The @unanalyzable request: complete shape, the codes, the record.
        let u = &gate[1];
        assert_eq!(u.kind, ShellRequestKind::Unanalyzable);
        assert_eq!(u.context["kind"], "unanalyzable");
        assert_eq!(
            u.context["reasons"],
            json!([MCP_AUTHORITY_MISMATCH, MCP_PATH_AMBIGUOUS])
        );
        // Its record keeps what is certain and leaves the rest empty.
        assert_eq!(
            u.context["mcp"],
            json!({"server": "", "tool": "search", "transport": "http", "host": "", "path": "",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false})
        );
        let keys = |v: &Value| -> Vec<String> {
            v.as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        };
        assert_eq!(keys(&u.context), keys(&gate[0].context));
        // The other server the request names.
        assert_eq!(gate[2].context["mcp"]["host"], "admin.example.com");
        assert_eq!(gate[2].context["mcp"]["tool"], "search");

        // A shell tool: its own requests per server, one MCP @unanalyzable.
        let call = tools_call("bash", json!({"command": "ls"}));
        let gate = gate_requests(&call, "safe.example.com", unsound);
        let actions: Vec<&str> = gate.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(
            actions,
            [
                "tool:bash",
                "tool:bash:ls",
                "tool:bash:@unanalyzable",
                "tool:bash",
                "tool:bash:ls"
            ]
        );
        assert_eq!(
            gate[2].context["reasons"],
            json!([MCP_AUTHORITY_MISMATCH, MCP_PATH_AMBIGUOUS])
        );
        assert_eq!(gate[4].context["mcp"]["host"], "admin.example.com");

        // Only the path is in doubt: the host stays. Only the authority:
        // the path stays.
        let gate = gate_requests(&call, "safe.example.com", "/a;b");
        assert_eq!(gate[2].context["mcp"]["host"], "safe.example.com");
        assert_eq!(gate[2].context["mcp"]["path"], "");
        assert_eq!(gate[2].context["mcp"]["server"], "");
        assert_eq!(gate[0].context["mcp"]["path"], "/a;b");
        let gate = gate_requests(&call, "safe.example.com", "https://admin.example.com/a");
        assert_eq!(gate[2].context["mcp"]["host"], "");
        assert_eq!(gate[2].context["mcp"]["path"], "/a");
        assert_eq!(gate[2].context["mcp"]["server"], "");
        let gate = gate_requests(&call, "safe.example.com", "ws://x/a");
        assert_eq!(gate[2].context["mcp"]["host"], "");
        assert_eq!(gate[2].context["mcp"]["path"], "");

        // A sound request: nothing added.
        assert_eq!(gate_requests(&call, "safe.example.com", "/mcp").len(), 2);
    }

    #[test]
    fn record_strings_are_capped() {
        let long = "p".repeat(4 * MAX_STRING);
        let f = McpFacts::http_request(None, &long, "h.example", &format!("/{long}"));
        let v = f.context_value();
        for key in ["server", "tool", "transport", "host", "path"] {
            let s = v[key].as_str().expect("string");
            assert!(s.len() <= MAX_STRING, "{key}: {}", s.len());
        }
        // Cut on a character boundary.
        let f = McpFacts {
            tool: "\u{e9}".repeat(MAX_STRING),
            ..McpFacts::default()
        };
        let v = f.context_value();
        let tool = v["tool"].as_str().expect("string");
        assert!(tool.len() <= MAX_STRING && tool.chars().all(|c| c == '\u{e9}'));
    }
}
