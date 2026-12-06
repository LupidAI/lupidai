//! Which MCP server a call is really about (R23 §1.1).
//!
//! The server segment of a canonical MCP id is the REGISTERED server name.
//! [`McpDirectory`] holds what central registered (the bundle's
//! `mcp_servers`, `mcp_aliases` and `tool_to_server`) and
//! [`McpDirectory::resolve`] turns what a plane saw into an
//! [`McpIdentity`]: the registered name, or `~<something>`, which no rule
//! about a registered server matches.
//!
//! # What counts, in this order
//!
//! 1. **The plane's own routing** ([`McpHint::server_id`]). Only a plane
//!    that itself sent the call to that registered server sets it (the
//!    MCP gateway, the LLM proxy). It is never taken from a caller.
//! 2. **What was seen on the wire** ([`McpHint::host`], [`McpHint::path`],
//!    [`McpHint::server_url`]). A call that went to the registered
//!    location of a server IS a call to that server, whatever the client
//!    calls it; a call that went anywhere else is NOT, whatever the
//!    client calls it. A name registered for another server contradicts
//!    the wire, and the call is unregistered.
//! 3. **Names** (the server part of an MCP wire tool name,
//!    [`McpHint::server_name`]), when nothing was seen on the wire, or
//!    for a server registered without a URL (a stdio server: the wire has
//!    nothing to contradict). Two names that do not agree on one
//!    registered server are no registration.
//! 4. **The plain-name tool map** (`tool_to_server`), only when there is
//!    neither a wire fact nor a name. A tool name is not a server name:
//!    many servers have a `search`.
//!
//! So a client that names its server "github" gets `~github`, or
//! `~evil.example/mcp` when the plane saw where the call went, unless
//! central registered that name and nothing seen contradicts it.
//!
//! # Locations
//!
//! Hosts compare without case; a port must match when both sides have one
//! (a URL without a port has the port of its scheme); paths compare
//! exactly but for a trailing `/`; the query is ignored. A server
//! registered at `https://host/a/mcp` is not the server at
//! `https://host/b/mcp`. A plane that saw the request passes the path it
//! saw (`/` for the root): a host without a path is compared by host
//! alone, and if several servers are registered on that host a name has
//! to say which.

use std::collections::BTreeMap;

use crate::action::{parse_mcp_wire_name, McpIdentity};

/// What a plane knows about the MCP side of a call, to be resolved
/// through the [`McpDirectory`] (see the module docs for what outranks
/// what); empty = unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct McpHint<'a> {
    /// `"http"` for a request seen on the wire, `""` when not visible.
    pub transport: &'a str,
    /// Host the request went to (`host` or `host:port`), as the plane
    /// saw it. Never a name a client supplied.
    pub host: &'a str,
    /// Request path, no query.
    pub path: &'a str,
    /// The name the client has for the server: a claim.
    pub server_name: &'a str,
    /// The URL the call goes to. On a plane that sees the request, the
    /// URL it saw; on the SDK plane, the URL the caller states. It is
    /// held against the registered URL either way.
    pub server_url: &'a str,
    /// The id of the registered server the plane ITSELF routed the call
    /// to. Leave it empty unless the plane did the routing: it outranks
    /// everything else.
    pub server_id: &'a str,
    /// The MCP wire method (`tools/call`), for `context.mcp_method`.
    pub method: &'a str,
    /// The tool name on the server, when the request names it separately
    /// from the action (an `mcp.tool.call` action).
    pub tool: &'a str,
}

/// One registered MCP server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpServerEntry {
    /// Registered name, lower-case.
    pub name: String,
    /// Server id.
    pub server_id: String,
    /// Registered URL.
    pub url: String,
}

/// The registered MCP servers of one agent's bundle.
#[derive(Debug, Clone, Default)]
pub struct McpDirectory {
    by_name: BTreeMap<String, McpServerEntry>,
    by_id: BTreeMap<String, String>,
    aliases: BTreeMap<String, String>,
    tool_to_server: BTreeMap<String, String>,
}

/// The result of [`McpDirectory::resolve`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpResolved {
    /// Server segment and tool: the identity the action graph uses.
    pub identity: McpIdentity,
    /// Id of the registered server; empty when not registered.
    pub server_id: String,
    /// The name the client gave the server (as written).
    pub client_name: String,
    /// The server is registered.
    pub registered: bool,
}

/// Where a server is: what a URL or a `Host` says, reduced to what is
/// compared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Location {
    /// Lower-case host, no port.
    host: String,
    /// Explicit port, or the port of the scheme.
    port: Option<u16>,
    /// Path without a trailing `/` (`""` for the root); `None` = unknown.
    path: Option<String>,
}

fn trim_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.trim_end_matches('/').to_string()
}

impl Location {
    /// `host` or `host:port` (an IPv6 literal in brackets), userinfo
    /// dropped.
    fn of_authority(authority: &str, default_port: Option<u16>) -> Option<Self> {
        let authority = authority.trim();
        let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let (host, port) = match authority.rsplit_once(':') {
            // `[::1]` has colons that are not a port separator.
            Some((h, p)) if !p.contains(']') => match p.parse::<u16>() {
                Ok(port) => (h, Some(port)),
                Err(_) => return None,
            },
            _ => (authority, default_port),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            host: host.to_ascii_lowercase(),
            port,
            path: None,
        })
    }

    fn of_url(url: &str) -> Option<Self> {
        let url = url.trim();
        let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
        let default_port = match scheme.to_ascii_lowercase().as_str() {
            "https" | "wss" => Some(443),
            "http" | "ws" => Some(80),
            _ => None,
        };
        let (authority, tail) = match rest.find(['/', '?', '#']) {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        let mut loc = Self::of_authority(authority, default_port)?;
        loc.path = Some(trim_path(tail));
        Some(loc)
    }

    /// Is a request seen at `seen` a request to the server registered at
    /// `self`?
    fn is_where(&self, seen: &Location) -> bool {
        let port_ok = match (self.port, seen.port) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        let path_ok = match (&self.path, &seen.path) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        self.host == seen.host && port_ok && path_ok
    }

    /// `host[:port]/path` as the plane or the caller wrote it, for the
    /// `~` segment of an unregistered server.
    fn label(authority: &str, path: &str) -> String {
        let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let path = trim_path(path);
        format!("{}{path}", authority.to_ascii_lowercase())
    }
}

/// What the hint says about where the call goes: every location fact it
/// carries (each must match a registered URL), and the label of the
/// place.
struct Seen {
    facts: Vec<Location>,
    label: String,
}

impl Seen {
    /// `None` = the hint has no location fact. A fact that can not be
    /// read (`host` empty after trimming, a port that is not a number)
    /// matches no registered server.
    fn of(hint: &McpHint<'_>) -> Option<Self> {
        let host = hint.host.trim();
        let url = hint.server_url.trim();
        if host.is_empty() && url.is_empty() {
            return None;
        }
        let mut facts = Vec::new();
        let mut unreadable = false;
        if !host.is_empty() {
            match Location::of_authority(host, None) {
                Some(mut loc) => {
                    if !hint.path.is_empty() {
                        loc.path = Some(trim_path(hint.path));
                    }
                    facts.push(loc);
                }
                None => unreadable = true,
            }
        }
        if !url.is_empty() {
            match Location::of_url(url) {
                Some(loc) => facts.push(loc),
                None => unreadable = true,
            }
        }
        if unreadable {
            facts.clear();
        }
        let label = if host.is_empty() {
            let rest = url.split_once("://").map_or(url, |(_, r)| r);
            let (authority, tail) = match rest.find(['/', '?', '#']) {
                Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
                None => (rest, ""),
            };
            Location::label(authority, tail)
        } else {
            Location::label(host, hint.path)
        };
        Some(Self { facts, label })
    }
}

impl McpDirectory {
    /// An empty directory: every server is unregistered.
    pub fn new() -> Self {
        Self::default()
    }

    /// A shared empty directory.
    pub fn empty() -> &'static Self {
        static EMPTY: std::sync::OnceLock<McpDirectory> = std::sync::OnceLock::new();
        EMPTY.get_or_init(McpDirectory::default)
    }

    /// Register a server. A name that is empty or starts with `~` is
    /// ignored (registration rejects such names).
    pub fn add_server(&mut self, name: &str, server_id: &str, url: &str) {
        let key = name.trim().to_ascii_lowercase();
        if key.is_empty() || key.starts_with(crate::action::UNREGISTERED_PREFIX) {
            return;
        }
        if !server_id.is_empty() {
            self.by_id.insert(server_id.to_string(), key.clone());
        }
        self.by_name.insert(
            key.clone(),
            McpServerEntry {
                name: key,
                server_id: server_id.to_string(),
                url: url.to_string(),
            },
        );
    }

    /// Add an alias (a name clients use) for a registered server, given by
    /// its id or its name.
    pub fn add_alias(&mut self, alias: &str, server_id_or_name: &str) {
        let key = alias.trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.aliases.insert(key, server_id_or_name.to_string());
        }
    }

    /// Say which registered server a plain tool name belongs to.
    pub fn add_tool(&mut self, tool: &str, server_name: &str) {
        if !tool.is_empty() {
            self.tool_to_server
                .insert(tool.to_string(), server_name.to_string());
        }
    }

    /// No server is registered.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// The registered servers, by name.
    pub fn servers(&self) -> impl Iterator<Item = &McpServerEntry> {
        self.by_name.values()
    }

    /// The registered server a reference names: a registered name
    /// (case-insensitive), a server id, or an alias of either.
    pub fn lookup(&self, reference: &str) -> Option<&McpServerEntry> {
        if reference.is_empty() {
            return None;
        }
        self.direct(reference).or_else(|| {
            self.aliases
                .get(&reference.trim().to_ascii_lowercase())
                .and_then(|target| self.direct(target.as_str()))
        })
    }

    fn direct(&self, reference: &str) -> Option<&McpServerEntry> {
        self.by_name
            .get(&reference.trim().to_ascii_lowercase())
            .or_else(|| {
                self.by_id
                    .get(reference)
                    .and_then(|name| self.by_name.get(name))
            })
    }

    /// The registered server at this URL (see the module docs for how
    /// locations compare). The first by name when several are registered
    /// there.
    pub fn lookup_url(&self, url: &str) -> Option<&McpServerEntry> {
        let seen = Location::of_url(url)?;
        self.at(std::slice::from_ref(&seen)).into_iter().next()
    }

    /// The servers registered where every one of `facts` points. Empty
    /// when `facts` is empty.
    fn at(&self, facts: &[Location]) -> Vec<&McpServerEntry> {
        if facts.is_empty() {
            return Vec::new();
        }
        self.by_name
            .values()
            .filter(|e| {
                Location::of_url(&e.url)
                    .is_some_and(|registered| facts.iter().all(|f| registered.is_where(f)))
            })
            .collect()
    }

    /// Resolve the MCP identity of a call (the module docs say what
    /// outranks what).
    ///
    /// `tool_name` is the tool name of the action (`tool:<tool_name>`), or
    /// empty for an `mcp.<method>` action whose tool is in the hint.
    /// `None` = the call is not an MCP call (an ordinary tool name, no
    /// hint, and the directory maps the name to no server).
    ///
    /// An unregistered server is `~<where the call went>` when the hint
    /// says where (`~evil.example/mcp`), else `~<client name>`: the
    /// server part of the wire name, else the hint's server name.
    pub fn resolve(&self, tool_name: &str, hint: Option<&McpHint<'_>>) -> Option<McpResolved> {
        let wire = parse_mcp_wire_name(tool_name);
        let hint_tool = hint.map_or("", |h| h.tool);
        let tool = match &wire {
            Some((_, t)) => t.clone(),
            None if !hint_tool.is_empty() => hint_tool.to_string(),
            None => tool_name.to_string(),
        };
        let wire_server = wire.as_ref().map_or("", |(s, _)| s.as_str());
        let hint_name = hint.map_or("", |h| h.server_name);
        let server_id = hint.map_or("", |h| h.server_id);
        let seen = hint.and_then(Seen::of);
        let client_name = if !wire_server.is_empty() {
            wire_server.to_string()
        } else if !hint_name.is_empty() {
            hint_name.to_string()
        } else {
            seen.as_ref().map_or(String::new(), |s| s.label.clone())
        };

        // The names the call carries, each resolved (or not).
        let names: Vec<Option<&McpServerEntry>> = [wire_server, hint_name]
            .into_iter()
            .filter(|n| !n.is_empty())
            .map(|n| self.lookup(n))
            .collect();
        // The one registered server every name agrees on.
        let named = match names.as_slice() {
            [Some(first), rest @ ..] if rest.iter().all(|n| n.is_some_and(|e| e == *first)) => {
                Some(*first)
            }
            _ => None,
        };

        let entry = if !server_id.is_empty() {
            self.lookup(server_id)
        } else if let Some(seen) = &seen {
            let here = self.at(&seen.facts);
            let contradicted = names.iter().flatten().any(|n| !here.iter().any(|e| e == n));
            match here.as_slice() {
                // Nothing is registered there: only a server registered
                // without a URL can still be meant.
                [] => named.filter(|e| e.url.trim().is_empty()),
                // A name registered for another server contradicts the wire.
                _ if contradicted => None,
                [only] => Some(*only),
                // Several servers are registered there (a host seen
                // without a path): a name has to say which.
                _ => named,
            }
        } else if names.is_empty() {
            // The plain-name map: no wire fact and no name.
            self.tool_to_server
                .get(tool_name)
                .and_then(|server| self.lookup(server))
        } else {
            named
        };

        match entry {
            Some(e) => Some(McpResolved {
                identity: McpIdentity::registered(&e.name, &tool),
                server_id: e.server_id.clone(),
                client_name,
                registered: true,
            }),
            None if wire.is_some() || hint.is_some() => {
                let segment = match &seen {
                    Some(s) if !s.label.is_empty() => s.label.as_str(),
                    _ if !client_name.is_empty() => client_name.as_str(),
                    _ => server_id,
                };
                Some(McpResolved {
                    identity: McpIdentity::unregistered(segment, &tool),
                    server_id: String::new(),
                    client_name,
                    registered: false,
                })
            }
            None => None,
        }
    }
}
