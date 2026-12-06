//! The action vocabulary (R23 §1): which ids exist, which family an id
//! belongs to, and which ids it is a member of.
//!
//! Cedar has no prefix hierarchy: `action in Action::"tool"` holds for a
//! request only when the request's action entity lists `tool` among its
//! ancestors. [`ancestor_edges`] is the one place that decides those
//! ancestors, for every plane.
//!
//! # Three kinds of id
//!
//! | Kind ([`IdKind`]) | Examples | Sent as a request? |
//! |---|---|---|
//! | request | `tool:Read`, `tool:bash:kubectl:get`, `mcp.tool.call`, `http.get` | yes |
//! | canonical | `tool:mcp:github:create_issue`, `http:get` | no: an ancestor that names one thing on every plane |
//! | group | `tool`, `program`, `tool:bash:*`, `tool:bash:kubectl:*`, `tool:mcp:github:*` | no: an ancestor that names many things |
//!
//! The wire action stays the request action (R23 D2). A request for
//! `tool:mcp__github__create_issue` or `mcp.tool.call` is a MEMBER of
//! `tool:mcp:github:create_issue`; nothing ever asks Cedar about the
//! canonical id itself.
//!
//! # Chains
//!
//! | Request action | Ancestors, nearest first |
//! |---|---|
//! | `tool:bash:kubectl:get` | `tool:bash:kubectl:*`, `tool:bash:*`, `program` |
//! | `tool:bash:ls` | `tool:bash:ls:*`, `tool:bash:*`, `program` |
//! | `tool:bash:aws:ssm:send-command` | `tool:bash:aws:ssm`, `tool:bash:aws:*`, `tool:bash:*`, `program` |
//! | `tool:bash:@ssm:systemctl:status` | `tool:bash:@ssm:systemctl:*`, `tool:bash:@ssm:*`, `tool:bash:*`, `program` |
//! | `tool:bash:@unanalyzable` | none |
//! | `tool:mcp__github__create_issue` (server registered as `github`) | `tool`; and `tool:mcp:github:create_issue`, `tool:mcp:github:*`, `tool:mcp:*` |
//! | `mcp.tool.call` for the same tool | `mcp`; and the same canonical chain |
//! | `http.get` | `http:get`, `http` |
//! | `tool:Read` | `tool` |
//! | `llm:chat.completion` | `prompt` |
//! | `ws.connect`, `invoke` | none |
//!
//! Program requests never reach `tool`, and `tool:mcp:*` is under neither
//! `tool` nor `mcp`: a permit on an old umbrella never starts covering
//! something it did not cover before R23.
//!
//! # MCP servers a client only names
//!
//! The server segment of a canonical MCP id is the REGISTERED server name.
//! A server known only by the name its client gave it gets the segment
//! `~<client name>` ([`UNREGISTERED_PREFIX`]), so a permit on
//! `tool:mcp:github:*` is never satisfied by a client that merely calls
//! its server "github". When a caller passes no identity for an action
//! whose tool name is an MCP wire name, [`ancestor_edges`] still adds the
//! `~<client name>` chain: a `forbid` on `tool:mcp:*` applies to every
//! request that looks like an MCP call.
//!
//! # Tool names are data
//!
//! An MCP server chooses its tool names, so a name may hold a `:`, a `*`
//! or the text `@unanalyzable`. Two rules keep such a name from passing
//! for something else:
//!
//! - **Form the request action with [`tool_action`]**, never with
//!   `format!("tool:{name}")`. It writes a `:` of the name as `%3A`, so a
//!   tool named `bash:kubectl:get` or `mcp:github:create_issue` can not
//!   produce the id of a program run or a canonical id.
//! - [`ancestor_edges`] does not rely on that. When the MCP identity of
//!   the request says the id IS the call of that tool, the id gets the
//!   canonical MCP chain and nothing else, however it parses: no
//!   `tool:<a>:*`, no `program`.
//!
//! An engine should also refuse a REQUEST whose id is canonical or a group
//! ([`id_kind`]): those are never sent by a plane, and `action in [X]`
//! holds for the request `X` itself.

use serde::{Deserialize, Serialize};

/// Umbrella of plain tool calls (`tool:<name>`).
pub const UMBRELLA_TOOL: &str = "tool";
/// Umbrella of MCP wire methods (`mcp.<method>`).
pub const UMBRELLA_MCP: &str = "mcp";
/// Umbrella of LLM requests (`llm:<op>`).
pub const UMBRELLA_PROMPT: &str = "prompt";
/// Umbrella of every program run, from any shell tool (and, from R26, from
/// the kernel).
pub const UMBRELLA_PROGRAM: &str = "program";
/// Umbrella of HTTP requests.
pub const UMBRELLA_HTTP: &str = "http";
/// Umbrella of file operations (reserved, R26).
pub const UMBRELLA_FILE: &str = "file";
/// Umbrella of network operations (reserved, R26/R27).
pub const UMBRELLA_NET: &str = "net";
/// The one request id of the flow family (reserved, R28).
pub const ACTION_FLOW: &str = "flow";
/// Top of every canonical MCP chain. Deliberately under neither `tool` nor
/// `mcp`.
pub const MCP_ROOT: &str = "tool:mcp:*";
/// Prefix of canonical MCP ids (`tool:mcp:<server>:<tool>`).
pub const MCP_PREFIX: &str = "tool:mcp:";
/// The tool name reserved for the canonical MCP ids: no shell tool may be
/// named `mcp`.
pub const RESERVED_TOOL_NAME_MCP: &str = "mcp";
/// First character of the server segment of an MCP server that is not
/// registered. Registration rejects names that start with it.
pub const UNREGISTERED_PREFIX: char = '~';
/// Segment of the "could not analyse this command" request
/// (`tool:<shell>:@unanalyzable`). An id that carries it has no ancestors.
pub const UNANALYZABLE_SEGMENT: &str = "@unanalyzable";
/// The segment that marks a group node (`tool:bash:*`).
pub const GROUP_SEGMENT: &str = "*";
/// The segment of a representative member the schema validator declares
/// under a group (`tool:bash:kubectl:~`). It cannot occur in a real id.
pub const REPRESENTATIVE_SEGMENT: &str = "~";

/// Claude Code MCP tool-name prefix: `mcp__<server>__<tool>`.
pub const MCP_CLAUDE_CODE_PREFIX: &str = "mcp__";
/// Separator between server and tool in a Claude Code MCP tool name.
pub const MCP_CLAUDE_CODE_SEP: &str = "__";
/// LLM-plane MCP tool-name suffix: `<id>____<tool>____mcp`.
pub const MCP_LLM_PLANE_SUFFIX: &str = "____mcp";
/// LLM-plane MCP tool-name separator.
pub const MCP_LLM_PLANE_SEP: &str = "____";
/// SDK MCP tool-name infix: `<tool>_mcp_<server>`.
pub const MCP_SDK_INFIX: &str = "_mcp_";

/// File operations of the reserved `file:` family.
pub const FILE_OPS: &[&str] = &["read", "write", "create", "delete", "exec"];
/// Network operations of the reserved `net:` family.
pub const NET_OPS: &[&str] = &["connect", "send"];

/// Action family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// A plain tool call: `tool:<name>`.
    Tool,
    /// A program run: `tool:<shell>:<bin>[:<verb>]`, `exec:<bin>[:<verb>]`.
    Program,
    /// A command that could not be analysed: `tool:<shell>:@unanalyzable`.
    Unanalyzable,
    /// An MCP tool: a canonical id (`tool:mcp:<server>:<tool>`), one of its
    /// group nodes, or a tool name in an MCP wire form.
    McpTool,
    /// An MCP wire method: `mcp.<method>`.
    McpWire,
    /// An HTTP request: `http.<method>`.
    Http,
    /// An LLM request: `llm:<op>`.
    Llm,
    /// A WebSocket connect: `ws.connect`.
    Ws,
    /// A file operation (reserved, R26).
    File,
    /// A network operation (reserved, R26/R27).
    Net,
    /// A data flow (reserved, R28).
    Flow,
    /// Anything else (`invoke`, SDK-defined ids).
    Custom,
}

impl Family {
    /// Every family, in declaration order.
    pub const ALL: &'static [Family] = &[
        Family::Tool,
        Family::Program,
        Family::Unanalyzable,
        Family::McpTool,
        Family::McpWire,
        Family::Http,
        Family::Llm,
        Family::Ws,
        Family::File,
        Family::Net,
        Family::Flow,
        Family::Custom,
    ];

    /// The families a request context is built for today (the reserved
    /// ones are declared but no plane sends them yet).
    pub const ACTIVE: &'static [Family] = &[
        Family::Tool,
        Family::Program,
        Family::Unanalyzable,
        Family::McpTool,
        Family::McpWire,
        Family::Http,
        Family::Llm,
        Family::Ws,
        Family::Custom,
    ];

    /// Snake-case name of the family.
    pub const fn as_str(self) -> &'static str {
        match self {
            Family::Tool => "tool",
            Family::Program => "program",
            Family::Unanalyzable => "unanalyzable",
            Family::McpTool => "mcp_tool",
            Family::McpWire => "mcp_wire",
            Family::Http => "http",
            Family::Llm => "llm",
            Family::Ws => "ws",
            Family::File => "file",
            Family::Net => "net",
            Family::Flow => "flow",
            Family::Custom => "custom",
        }
    }

    /// The value of `context.family` for a request of this family. An MCP
    /// tool call is sent as a tool call (`tool:<wire name>`), so it reads
    /// `"tool"`; whether a call is an MCP call is `context.mcp.tool != ""`.
    pub const fn context_name(self) -> &'static str {
        match self {
            Family::McpTool => "tool",
            other => other.as_str(),
        }
    }

    /// The representative request action the generated schema declares for
    /// this family (`~tool`, `~program`, …). `~` cannot occur in a real id.
    pub const fn representative_action(self) -> &'static str {
        match self {
            Family::Tool | Family::McpTool => "~tool",
            Family::Program => "~program",
            Family::Unanalyzable => "~unanalyzable",
            Family::McpWire => "~mcp_wire",
            Family::Http => "~http",
            Family::Llm => "~llm",
            Family::Ws => "~ws",
            Family::File => "~file",
            Family::Net => "~net",
            Family::Flow => "~flow",
            Family::Custom => "~custom",
        }
    }

    /// The umbrella a request of this family is under, if it has one.
    pub const fn umbrella(self) -> Option<&'static str> {
        match self {
            Family::Tool => Some(UMBRELLA_TOOL),
            Family::Program => Some(UMBRELLA_PROGRAM),
            Family::McpWire => Some(UMBRELLA_MCP),
            Family::Http => Some(UMBRELLA_HTTP),
            Family::Llm => Some(UMBRELLA_PROMPT),
            Family::File => Some(UMBRELLA_FILE),
            Family::Net => Some(UMBRELLA_NET),
            Family::McpTool | Family::Unanalyzable | Family::Ws | Family::Flow | Family::Custom => {
                None
            }
        }
    }
}

/// Which MCP server and tool a request is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct McpIdentity {
    /// Registered server name (lower-case), or `~<client name>` for a
    /// server that is not registered.
    pub server: String,
    /// Tool name on that server.
    pub tool: String,
}

impl McpIdentity {
    /// Identity of a tool on a registered server.
    pub fn registered(server: &str, tool: &str) -> Self {
        Self {
            server: server.to_ascii_lowercase(),
            tool: tool.to_string(),
        }
    }

    /// Identity of a tool on a server known only by the name its client
    /// uses.
    pub fn unregistered(client_name: &str, tool: &str) -> Self {
        Self {
            server: format!("{UNREGISTERED_PREFIX}{}", client_name.to_ascii_lowercase()),
            tool: tool.to_string(),
        }
    }

    /// Is the server a registered one?
    pub fn is_registered(&self) -> bool {
        !self.server.is_empty() && !self.server.starts_with(UNREGISTERED_PREFIX)
    }
}

/// What an action id says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionInfo {
    /// Family of the id. An id that does not fit the grammar is
    /// [`Family::Custom`]; [`id_kind`] tells the two apart.
    pub family: Family,
    /// Shell tool of a program id (`bash` in `tool:bash:kubectl:get`).
    /// `None` for `exec:` ids and for every other family.
    pub shell: Option<String>,
    /// Remote channels, outermost first, without the `@` (`["ssm","ssh"]`).
    pub vias: Vec<String>,
    /// Program (`kubectl`).
    pub bin: Option<String>,
    /// Sub-command; the segments after the program joined with `:`
    /// (`get`, `ssm:send-command`).
    pub verb: Option<String>,
    /// The id is a group node (an umbrella or a `…:*` id).
    pub is_group: bool,
}

/// Kind of an action id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdKind {
    /// An id a plane sends as the request action.
    Request,
    /// An id that names one thing on every plane and is only ever an
    /// ancestor (`tool:mcp:<server>:<tool>`, `http:<method>`).
    Canonical,
    /// An umbrella or `…:*` node.
    Group,
    /// The id starts like a known family but does not fit its grammar
    /// (`tool::x`, `tool:bash:kubectl:*:x`, `tool:mcp:a`, `tool:mcp:a:b:c`).
    /// It has no ancestors and no policy scope should name it.
    Malformed,
}

/// The parsed shape of an id. One parser feeds [`classify`], [`id_kind`]
/// and [`ancestor_edges`], so they cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shape<'a> {
    Umbrella(Family),
    Tool {
        name: &'a str,
        mcp_wire: bool,
    },
    ToolDot,
    Program {
        /// `tool:<shell>` or `exec`.
        root: String,
        shell: Option<&'a str>,
        vias: Vec<&'a str>,
        /// Segments after the vias. Empty only for a bare via id
        /// (`tool:bash:@ssm`).
        rest: Vec<&'a str>,
        group: bool,
    },
    Unanalyzable {
        shell: &'a str,
    },
    McpCanonical {
        server: &'a str,
        tool: &'a str,
    },
    McpServerGroup {
        server: &'a str,
    },
    McpRoot,
    McpWire,
    HttpWire {
        method: &'a str,
    },
    HttpCanonical,
    LlmOp,
    LlmModel {
        provider: &'a str,
    },
    LlmProviderGroup,
    Ws,
    FileOp,
    NetOp,
    Flow,
    Custom,
    Malformed,
}

fn parse_program<'a>(root: String, shell: Option<&'a str>, tail: &[&'a str]) -> Shape<'a> {
    if tail.iter().any(|s| s.is_empty()) {
        return Shape::Malformed;
    }
    let via_len = tail.iter().take_while(|s| s.starts_with('@')).count();
    let (vias, rest) = tail.split_at(via_len);
    if vias.iter().any(|v| v.len() < 2) {
        return Shape::Malformed;
    }
    let stars = rest.iter().filter(|s| **s == GROUP_SEGMENT).count();
    let group = match (stars, rest) {
        (0, _) => false,
        // `…:*` and `…:<bin>:*`.
        (1, [GROUP_SEGMENT]) => true,
        (1, [bin, GROUP_SEGMENT]) if !bin.starts_with('@') => true,
        _ => return Shape::Malformed,
    };
    if rest.iter().any(|s| s.starts_with('@')) {
        // A via after the program, or `@x` where a program is expected.
        return Shape::Malformed;
    }
    Shape::Program {
        root,
        shell,
        vias: vias.to_vec(),
        rest: rest.to_vec(),
        group,
    }
}

fn parse(id: &str) -> Shape<'_> {
    match id {
        UMBRELLA_TOOL => return Shape::Umbrella(Family::Tool),
        UMBRELLA_MCP => return Shape::Umbrella(Family::McpWire),
        UMBRELLA_PROMPT => return Shape::Umbrella(Family::Llm),
        UMBRELLA_PROGRAM => return Shape::Umbrella(Family::Program),
        UMBRELLA_HTTP => return Shape::Umbrella(Family::Http),
        UMBRELLA_FILE => return Shape::Umbrella(Family::File),
        UMBRELLA_NET => return Shape::Umbrella(Family::Net),
        ACTION_FLOW => return Shape::Flow,
        "" => return Shape::Malformed,
        _ => {}
    }
    if let Some(rest) = id.strip_prefix("tool:") {
        let segs: Vec<&str> = rest.split(':').collect();
        let (first, tail) = match segs.split_first() {
            Some((f, t)) => (*f, t),
            None => return Shape::Malformed,
        };
        if first.is_empty() || first == GROUP_SEGMENT {
            return Shape::Malformed;
        }
        if tail.is_empty() {
            return Shape::Tool {
                name: first,
                mcp_wire: parse_mcp_wire_name(first).is_some(),
            };
        }
        if first == RESERVED_TOOL_NAME_MCP {
            return match tail {
                [GROUP_SEGMENT] => Shape::McpRoot,
                [server, GROUP_SEGMENT] if !server.is_empty() && *server != GROUP_SEGMENT => {
                    Shape::McpServerGroup { server }
                }
                [server, tool]
                    if !server.is_empty()
                        && !tool.is_empty()
                        && *server != GROUP_SEGMENT
                        && *tool != GROUP_SEGMENT =>
                {
                    Shape::McpCanonical { server, tool }
                }
                _ => Shape::Malformed,
            };
        }
        if tail.contains(&UNANALYZABLE_SEGMENT) {
            return Shape::Unanalyzable { shell: first };
        }
        return parse_program(format!("tool:{first}"), Some(first), tail);
    }
    if let Some(rest) = id.strip_prefix("exec:") {
        let segs: Vec<&str> = rest.split(':').collect();
        if segs.contains(&UNANALYZABLE_SEGMENT) {
            return Shape::Malformed;
        }
        return match parse_program("exec".to_string(), None, &segs) {
            // `exec:@ssm` names no program.
            Shape::Program { rest, .. } if rest.is_empty() => Shape::Malformed,
            other => other,
        };
    }
    if let Some(method) = id.strip_prefix("http.") {
        return if method.is_empty() || method.contains(':') {
            Shape::Malformed
        } else {
            Shape::HttpWire { method }
        };
    }
    if let Some(method) = id.strip_prefix("http:") {
        return if method.is_empty() || method.contains(':') || method == GROUP_SEGMENT {
            Shape::Malformed
        } else {
            Shape::HttpCanonical
        };
    }
    if let Some(rest) = id.strip_prefix("llm:") {
        let segs: Vec<&str> = rest.split(':').collect();
        return match segs.as_slice() {
            [op] if !op.is_empty() => Shape::LlmOp,
            [provider, GROUP_SEGMENT] if !provider.is_empty() => Shape::LlmProviderGroup,
            [provider, model] if !provider.is_empty() && !model.is_empty() => {
                Shape::LlmModel { provider }
            }
            _ => Shape::Malformed,
        };
    }
    for prefix in ["llm.", "prompt:", "prompt."] {
        if let Some(rest) = id.strip_prefix(prefix) {
            return if rest.is_empty() {
                Shape::Malformed
            } else {
                Shape::LlmOp
            };
        }
    }
    for prefix in ["mcp.", "mcp:"] {
        if let Some(rest) = id.strip_prefix(prefix) {
            return if rest.is_empty() {
                Shape::Malformed
            } else {
                Shape::McpWire
            };
        }
    }
    if let Some(rest) = id.strip_prefix("tool.") {
        return if rest.is_empty() {
            Shape::Malformed
        } else {
            Shape::ToolDot
        };
    }
    if let Some(rest) = id.strip_prefix("ws.") {
        return if rest.is_empty() {
            Shape::Malformed
        } else {
            Shape::Ws
        };
    }
    if let Some(op) = id.strip_prefix("file:") {
        return if FILE_OPS.contains(&op) {
            Shape::FileOp
        } else {
            Shape::Malformed
        };
    }
    if let Some(op) = id.strip_prefix("net:") {
        return if NET_OPS.contains(&op) {
            Shape::NetOp
        } else {
            Shape::Malformed
        };
    }
    Shape::Custom
}

/// Classify an action id. Total: any string gets an answer, and an id
/// that does not fit the grammar is [`Family::Custom`] (see [`id_kind`]).
pub fn classify(action_id: &str) -> ActionInfo {
    let plain = |family: Family, is_group: bool| ActionInfo {
        family,
        shell: None,
        vias: Vec::new(),
        bin: None,
        verb: None,
        is_group,
    };
    match parse(action_id) {
        Shape::Umbrella(family) => plain(family, true),
        Shape::Tool { mcp_wire: true, .. } => plain(Family::McpTool, false),
        Shape::Tool { .. } | Shape::ToolDot => plain(Family::Tool, false),
        Shape::Program {
            shell,
            vias,
            rest,
            group,
            ..
        } => {
            let named: Vec<&str> = rest
                .iter()
                .copied()
                .filter(|s| *s != GROUP_SEGMENT)
                .collect();
            let verb = match named.get(1..) {
                Some(v) if !v.is_empty() => Some(v.join(":")),
                _ => None,
            };
            ActionInfo {
                family: Family::Program,
                shell: shell.map(str::to_string),
                vias: vias
                    .iter()
                    .map(|v| v.trim_start_matches('@').to_string())
                    .collect(),
                bin: named.first().map(|b| (*b).to_string()),
                verb,
                is_group: group,
            }
        }
        Shape::Unanalyzable { shell } => ActionInfo {
            family: Family::Unanalyzable,
            shell: Some(shell.to_string()),
            vias: Vec::new(),
            bin: None,
            verb: None,
            is_group: false,
        },
        Shape::McpCanonical { .. } => plain(Family::McpTool, false),
        Shape::McpServerGroup { .. } | Shape::McpRoot => plain(Family::McpTool, true),
        Shape::McpWire => plain(Family::McpWire, false),
        Shape::HttpWire { .. } | Shape::HttpCanonical => plain(Family::Http, false),
        Shape::LlmOp | Shape::LlmModel { .. } => plain(Family::Llm, false),
        Shape::LlmProviderGroup => plain(Family::Llm, true),
        Shape::Ws => plain(Family::Ws, false),
        Shape::FileOp => plain(Family::File, false),
        Shape::NetOp => plain(Family::Net, false),
        Shape::Flow => plain(Family::Flow, false),
        Shape::Custom | Shape::Malformed => plain(Family::Custom, false),
    }
}

/// Kind of an action id (request, canonical, group, malformed). A
/// [`Family::Custom`] id is a request.
pub fn id_kind(action_id: &str) -> IdKind {
    match parse(action_id) {
        Shape::Malformed => IdKind::Malformed,
        Shape::Umbrella(_) | Shape::McpServerGroup { .. } | Shape::McpRoot => IdKind::Group,
        Shape::LlmProviderGroup => IdKind::Group,
        Shape::Program { group: true, .. } => IdKind::Group,
        Shape::McpCanonical { .. } | Shape::HttpCanonical => IdKind::Canonical,
        _ => IdKind::Request,
    }
}

/// Is `action_id` an id that is never the request action but names one
/// thing (`tool:mcp:<server>:<tool>`, `http:<method>`)? A policy scope
/// `action == <such an id>` is rewritten to `action in [<it>]` at load.
pub fn is_canonical_only(action_id: &str) -> bool {
    id_kind(action_id) == IdKind::Canonical
}

/// The request action of a call of the tool `name`: `tool:<name>`, with a
/// `:` of the name written `%3A`. A name without a `:` (every name in the
/// grammar) is unchanged, so every existing id keeps its spelling; a name
/// with one can no longer be read as a program id or a canonical id.
pub fn tool_action(name: &str) -> String {
    format!("tool:{}", name.replace(':', TOOL_NAME_COLON))
}

/// The tool name [`tool_action`] wrote into an id segment.
pub fn unescape_tool_name(segment: &str) -> String {
    segment.replace(TOOL_NAME_COLON, ":")
}

/// How [`tool_action`] writes a `:` of a tool name.
pub const TOOL_NAME_COLON: &str = "%3A";

/// The tool name segment of a plain tool id (`Read` of `tool:Read`), as
/// written in the id ([`unescape_tool_name`] gives the name).
pub fn tool_name(action_id: &str) -> Option<&str> {
    match parse(action_id) {
        Shape::Tool { name, .. } => Some(name),
        _ => None,
    }
}

/// The identity a canonical MCP id names (`tool:mcp:github:create_issue`).
/// `None` for every other id, the group nodes included.
pub fn parse_canonical_mcp(action_id: &str) -> Option<McpIdentity> {
    match parse(action_id) {
        Shape::McpCanonical { server, tool } => Some(McpIdentity {
            server: unescape_segment(server),
            tool: unescape_segment(tool),
        }),
        _ => None,
    }
}

/// Split an MCP wire tool name into `(client server name, tool)`.
///
/// Three shapes, tried in this order:
///
/// 1. Claude Code: `mcp__<server>__<tool>` (the tool part may itself
///    contain `__`).
/// 2. LLM plane (LobeChat): `<id>____<tool>____mcp`.
/// 3. SDK: `<tool>_mcp_<server>`.
///
/// A pure string split: the server part is the name the agent's framework
/// gave the server, not a verified identity. `None` for an ordinary tool
/// name or when either part is empty.
pub fn parse_mcp_wire_name(tool_name: &str) -> Option<(String, String)> {
    let non_empty = |server: &str, tool: &str| !server.is_empty() && !tool.is_empty();
    if let Some((server, tool)) = tool_name
        .strip_prefix(MCP_CLAUDE_CODE_PREFIX)
        .and_then(|rest| rest.split_once(MCP_CLAUDE_CODE_SEP))
    {
        if non_empty(server, tool) {
            return Some((server.to_string(), tool.to_string()));
        }
    }
    if let Some((id, tool)) = tool_name
        .strip_suffix(MCP_LLM_PLANE_SUFFIX)
        .and_then(|stripped| stripped.split_once(MCP_LLM_PLANE_SEP))
    {
        if non_empty(id, tool) {
            return Some((id.to_string(), tool.to_string()));
        }
    }
    if let Some((tool, server)) = tool_name.split_once(MCP_SDK_INFIX) {
        if non_empty(server, tool) {
            return Some((server.to_string(), tool.to_string()));
        }
    }
    None
}

fn is_plain_segment_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// One segment of a canonical MCP id. Characters outside
/// `[A-Za-z0-9._-]` are written as `%XX` per UTF-8 byte, so the mapping is
/// one-to-one (two different names never share a segment) and a name can
/// never add a `:` or `*` to the id.
pub fn escape_segment(s: &str) -> String {
    if s.chars().all(is_plain_segment_char) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if is_plain_segment_char(c) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push('%');
                out.push(char::from(HEX_UPPER[usize::from(b >> 4)]));
                out.push(char::from(HEX_UPPER[usize::from(b & 0x0f)]));
            }
        }
    }
    out
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Inverse of [`escape_segment`]. A `%` that does not start an escape
/// written by it is kept as it is.
pub fn unescape_segment(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let pair = match (bytes.get(i), bytes.get(i + 1), bytes.get(i + 2)) {
            (Some(b'%'), Some(h), Some(l)) => hex_val(*h).zip(hex_val(*l)),
            _ => None,
        };
        match pair {
            Some((h, l)) => {
                out.push((h << 4) | l);
                i += 3;
            }
            None => {
                if let Some(b) = bytes.get(i) {
                    out.push(*b);
                }
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// The server segment of a canonical id: the unregistered marker is kept,
/// everything after it is escaped.
fn server_segment(server: &str) -> String {
    match server.strip_prefix(UNREGISTERED_PREFIX) {
        Some(rest) => format!("{UNREGISTERED_PREFIX}{}", escape_segment(rest)),
        None => escape_segment(server),
    }
}

/// The canonical id of an MCP tool: `tool:mcp:<server>:<tool>`.
pub fn canonical_mcp(id: &McpIdentity) -> String {
    format!(
        "{MCP_PREFIX}{}:{}",
        server_segment(&id.server),
        escape_segment(&id.tool)
    )
}

/// The group node of every tool of one MCP server: `tool:mcp:<server>:*`.
pub fn canonical_mcp_server_group(server: &str) -> String {
    format!("{MCP_PREFIX}{}:{GROUP_SEGMENT}", server_segment(server))
}

/// The canonical id of an HTTP method: `http:<method>` (lower-case).
pub fn canonical_http(method: &str) -> String {
    format!("http:{}", method.to_ascii_lowercase())
}

fn push_chain(edges: &mut Vec<(String, String)>, start: &str, chain: &[String]) {
    let mut child = start.to_string();
    for parent in chain {
        edges.push((child, parent.clone()));
        child = parent.clone();
    }
}

fn mcp_chain(edges: &mut Vec<(String, String)>, from: &str, id: &McpIdentity) {
    if id.server.is_empty() || id.tool.is_empty() {
        return;
    }
    push_chain(
        edges,
        from,
        &[
            canonical_mcp(id),
            canonical_mcp_server_group(&id.server),
            MCP_ROOT.to_string(),
        ],
    );
}

/// Is `action_id` the call of the MCP tool `id` itself: `tool:<name>`
/// where the whole rest of the id is the tool's name (or an MCP wire form
/// of it), whatever characters that name has?
fn is_call_of(action_id: &str, id: &McpIdentity) -> bool {
    let Some(rest) = action_id.strip_prefix("tool:") else {
        return false;
    };
    let names = |name: &str| {
        name == id.tool || parse_mcp_wire_name(name).is_some_and(|(_, tool)| tool == id.tool)
    };
    names(rest) || (rest.contains(TOOL_NAME_COLON) && names(&unescape_tool_name(rest)))
}

/// The membership edges `(child, parent)` of `action_id`, nearest first.
///
/// Total and deterministic. `mcp` is the MCP identity of the request (from
/// `context.mcp.{server,tool}`; an identity with an empty server or tool
/// is no identity), used for ids that do not carry it: a tool id or an
/// `mcp.<method>` id. Without it, a tool id whose name is an MCP wire name
/// is placed under the unregistered server `~<client name>`.
///
/// The graph is a DAG: an MCP tool call has two chains (its umbrella and
/// the canonical chain). Malformed ids, `@unanalyzable` ids and custom ids
/// have no edges.
///
/// A tool name is data and may not parse as a plain name (`ns:tool`,
/// `x:@unanalyzable`). When the identity says the id is the call of that
/// very tool, the id gets the canonical chain ONLY: it is not a program
/// run, so it never reaches `tool:<a>:*` or `program`, and it is not left
/// without ancestors. A program that an MCP shell tool runs
/// (`tool:ssm_run:@ssm:ls`, identity tool `ssm_run`) is not such a call
/// and keeps the program chain alone; the base request of the same call
/// (`tool:ssm_run`) carries the canonical chain.
pub fn ancestor_edges(action_id: &str, mcp: Option<&McpIdentity>) -> Vec<(String, String)> {
    let mut edges: Vec<(String, String)> = Vec::new();
    let mcp = mcp.filter(|id| !id.server.is_empty() && !id.tool.is_empty());
    let shape = parse(action_id);
    if let Some(id) = mcp {
        let reads_as_a_call = matches!(shape, Shape::Tool { .. } | Shape::McpWire);
        if !reads_as_a_call && is_call_of(action_id, id) {
            mcp_chain(&mut edges, action_id, id);
            return edges;
        }
    }
    match shape {
        Shape::Tool { name, .. } => {
            edges.push((action_id.to_string(), UMBRELLA_TOOL.to_string()));
            match mcp {
                Some(id) => mcp_chain(&mut edges, action_id, id),
                None => {
                    if let Some((client, tool)) = parse_mcp_wire_name(name) {
                        let id = McpIdentity::unregistered(&client, &unescape_tool_name(&tool));
                        mcp_chain(&mut edges, action_id, &id);
                    }
                }
            }
        }
        Shape::ToolDot => edges.push((action_id.to_string(), UMBRELLA_TOOL.to_string())),
        Shape::Program {
            root,
            vias,
            rest,
            group,
            ..
        } => {
            let via_prefix = |depth: usize| -> String {
                vias.iter().take(depth).map(|v| format!(":{v}")).collect()
            };
            let full = via_prefix(vias.len());
            let mut chain: Vec<String> = Vec::new();
            let star_only = rest.as_slice() == [GROUP_SEGMENT];
            if !group {
                // aws operation `aws:<svc>:<op>` sits under its service node.
                if let [bin, svc, _op] = rest.as_slice() {
                    if *bin == "aws" {
                        chain.push(format!("{root}{full}:aws:{svc}"));
                    }
                }
                if let Some(bin) = rest.first() {
                    chain.push(format!("{root}{full}:{bin}:{GROUP_SEGMENT}"));
                }
            }
            // Via wildcards, innermost first. A `…:*` node is not its own
            // ancestor.
            let start_depth = if star_only {
                vias.len().saturating_sub(1)
            } else {
                vias.len()
            };
            for depth in (1..=start_depth).rev() {
                chain.push(format!("{root}{}:{GROUP_SEGMENT}", via_prefix(depth)));
            }
            if !(star_only && vias.is_empty()) {
                chain.push(format!("{root}:{GROUP_SEGMENT}"));
            }
            chain.push(UMBRELLA_PROGRAM.to_string());
            push_chain(&mut edges, action_id, &chain);
        }
        Shape::McpCanonical { server, .. } => push_chain(
            &mut edges,
            action_id,
            &[
                format!("{MCP_PREFIX}{server}:{GROUP_SEGMENT}"),
                MCP_ROOT.to_string(),
            ],
        ),
        Shape::McpServerGroup { .. } => {
            edges.push((action_id.to_string(), MCP_ROOT.to_string()));
        }
        Shape::McpWire => {
            edges.push((action_id.to_string(), UMBRELLA_MCP.to_string()));
            if let Some(id) = mcp {
                mcp_chain(&mut edges, action_id, id);
            }
        }
        Shape::HttpWire { method } => push_chain(
            &mut edges,
            action_id,
            &[canonical_http(method), UMBRELLA_HTTP.to_string()],
        ),
        Shape::HttpCanonical => edges.push((action_id.to_string(), UMBRELLA_HTTP.to_string())),
        Shape::LlmOp | Shape::LlmProviderGroup => {
            edges.push((action_id.to_string(), UMBRELLA_PROMPT.to_string()));
        }
        Shape::LlmModel { provider } => push_chain(
            &mut edges,
            action_id,
            &[
                format!("llm:{provider}:{GROUP_SEGMENT}"),
                UMBRELLA_PROMPT.to_string(),
            ],
        ),
        Shape::FileOp => edges.push((action_id.to_string(), UMBRELLA_FILE.to_string())),
        Shape::NetOp => edges.push((action_id.to_string(), UMBRELLA_NET.to_string())),
        Shape::Umbrella(_)
        | Shape::Unanalyzable { .. }
        | Shape::McpRoot
        | Shape::Ws
        | Shape::Flow
        | Shape::Custom
        | Shape::Malformed => {}
    }
    edges
}

/// Every ancestor of `action_id` (each once, nearest first).
pub fn ancestors(action_id: &str, mcp: Option<&McpIdentity>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, parent) in ancestor_edges(action_id, mcp) {
        if !out.contains(&parent) {
            out.push(parent);
        }
    }
    out
}

/// Why an action id is not one a policy should name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionIdError {
    /// The id does not fit the grammar of the family its prefix names.
    Malformed,
    /// A segment has a character outside its family's character set.
    BadCharacter {
        /// The offending segment.
        segment: String,
    },
}

impl std::fmt::Display for ActionIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionIdError::Malformed => write!(f, "the action id does not fit the grammar"),
            ActionIdError::BadCharacter { segment } => {
                write!(f, "segment `{segment}` has a character that is not allowed")
            }
        }
    }
}

impl std::error::Error for ActionIdError {}

/// `[a-z0-9._+-]+`: programs and sub-commands.
pub fn valid_program_segment(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '+')
        })
}

/// `[A-Za-z0-9._-]+`: tool, server and MCP tool names.
pub fn valid_name_segment(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_plain_segment_char)
}

/// Does `s` have an upper-case letter outside a `%XX` escape?
fn has_upper_case(s: &str) -> bool {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            chars.next();
            chars.next();
        } else if c.is_ascii_uppercase() {
            return true;
        }
    }
    false
}

/// Strict check of an id a policy names: the grammar of [`classify`] plus
/// the character sets of R23 §1.1. Engines never call this on a request
/// (a request id is whatever the plane saw); the schema validator calls it
/// on the ids in a policy's action scope.
///
/// The server segment of a canonical MCP id and the method of
/// `http:<method>` are lower-case in every edge [`ancestor_edges`] writes,
/// so an id with an upper-case letter there (`tool:mcp:GitHub:*`,
/// `http:GET`) could never match a request: it is refused.
pub fn validate_action_id(action_id: &str) -> Result<IdKind, ActionIdError> {
    let bad = |segment: &str| ActionIdError::BadCharacter {
        segment: segment.to_string(),
    };
    let kind = id_kind(action_id);
    match parse(action_id) {
        Shape::Malformed => return Err(ActionIdError::Malformed),
        Shape::Tool { name, .. } => {
            // `%` for the `:` that [`tool_action`] escapes.
            if name.is_empty() || !name.chars().all(|c| is_plain_segment_char(c) || c == '%') {
                return Err(bad(name));
            }
        }
        Shape::Unanalyzable { shell } => {
            if !valid_name_segment(shell) {
                return Err(bad(shell));
            }
            if action_id != format!("tool:{shell}:{UNANALYZABLE_SEGMENT}") {
                return Err(ActionIdError::Malformed);
            }
        }
        Shape::Program {
            shell, vias, rest, ..
        } => {
            if let Some(s) = shell {
                if !valid_name_segment(s) {
                    return Err(bad(s));
                }
            }
            for v in &vias {
                if !valid_program_segment(v.trim_start_matches('@')) {
                    return Err(bad(v));
                }
            }
            for s in &rest {
                let ok =
                    *s == GROUP_SEGMENT || *s == REPRESENTATIVE_SEGMENT || valid_program_segment(s);
                if !ok {
                    return Err(bad(s));
                }
            }
        }
        Shape::McpCanonical { server, tool } => {
            let name = server.strip_prefix(UNREGISTERED_PREFIX).unwrap_or(server);
            let escaped_ok = |s: &str| s.chars().all(|c| is_plain_segment_char(c) || c == '%');
            if name.is_empty() || !escaped_ok(name) || has_upper_case(name) {
                return Err(bad(server));
            }
            if !escaped_ok(tool) && tool != REPRESENTATIVE_SEGMENT {
                return Err(bad(tool));
            }
        }
        Shape::McpServerGroup { server } => {
            let name = server.strip_prefix(UNREGISTERED_PREFIX).unwrap_or(server);
            let escaped_ok = name.chars().all(|c| is_plain_segment_char(c) || c == '%');
            if name.is_empty() || !escaped_ok || has_upper_case(name) {
                return Err(bad(server));
            }
        }
        Shape::HttpWire { method } if !method.chars().all(|c| c.is_ascii_lowercase()) => {
            return Err(bad(method));
        }
        Shape::HttpCanonical => {
            let method = action_id.strip_prefix("http:").unwrap_or("");
            if !method.chars().all(|c| c.is_ascii_lowercase()) {
                return Err(bad(method));
            }
        }
        _ => {}
    }
    Ok(kind)
}
