//! Shared Cedar entity construction for the simulate and PDP planes.
//!
//! Both the central simulate path (`PolicyEngine::evaluate_inline` /
//! `run_cedar`) and the local PDP (`agentum_pdp::engine::build_entities_from_bundle`)
//! build the same principal/resource entity shape with the same attributes
//! (`capabilities`, `declared_tools`, `status`, `mcp_server`). Previously the
//! central path passed `Entities::empty()` to Cedar — any policy that
//! referenced `principal.capabilities.contains(...)`, `principal.declared_tools`,
//! `principal.status`, or `resource.mcp_server.*` evaluated those fields as
//! `undefined` on simulate and returned a different decision from the PDP.
//!
//! ## Capabilities attribute shape (ADR-0015 / S3-15)
//!
//! `capabilities` is emitted as a Cedar `Set<String>` — the set of capability
//! names whose bundle value is the boolean `true`. False/absent capabilities
//! are NOT members of the set. Policies use
//! `principal.capabilities.contains("web_search")` (or
//! `.containsAny([...])` for multi-cap checks). The legacy record form
//! (`principal.capabilities.web_search`) was removed in S3-15 with no
//! coexistence window.
//!
//! The shared [`build_entities`] function is the single source of truth so
//! the two planes can't drift. The PDP keeps a thin wrapper that reads the
//! fields off its `EnforcementBundle`; the central path threads in an
//! [`AgentCedarContext`] loaded from Postgres at the call site.
//!
//! ## Design notes
//!
//! - **Subset MCP view** ([`McpServerView`]) is deliberate so this crate does
//!   not need to depend on `agentum-policy-bundle` (whose `McpServerManifest`
//!   carries the full credential reference field — a deployment detail, not
//!   a policy input). The PDP wrapper projects its `McpServerManifest` into
//!   this view at the call boundary.
//! - **Schemaless Cedar entities** — we call
//!   `Entities::from_json_value(value, None)` which permits dynamically-typed
//!   attribute records. Matches the PDP behaviour byte-for-byte.
//! - **Fail-CLOSED** — every fallible step returns an `anyhow::Error`; the
//!   call site converts to a `Deny` decision. Never panic on a malformed
//!   entity payload.

use std::collections::{HashMap, HashSet};

use agentum_core::models::agent::GovernancePosture;
use agentum_policy_model::action::{
    ancestor_edges, ancestors, canonical_mcp, canonical_mcp_server_group, classify, id_kind,
    Family, IdKind, McpIdentity, MCP_PREFIX, MCP_ROOT, UMBRELLA_TOOL,
};
use cedar_policy::{Entities, EntityUid};
use serde::Serialize;
use serde_json::json;
use thiserror::Error;

/// Errors emitted by [`build_entities`]. Each variant maps cleanly to a
/// fail-CLOSED `Deny` at the call site — the caller wraps the error as the
/// `reason` field on an `AuthzDecision`. Never panics.
#[derive(Debug, Error)]
pub enum EntitiesBuildError {
    /// `EntityUid::to_json_value` failed, or the resulting JSON wasn't the
    /// `{ "__entity": { ... } }` envelope Cedar's documented round-trip
    /// produces. The latter would indicate a Cedar API contract break.
    #[error("entity uid → json: {0}")]
    EntityUidJson(String),
    /// `serde_json::to_value` failed to project the MCP server view into a
    /// Cedar attribute record. The view is a plain struct of strings, so
    /// this only fires on an out-of-memory or otherwise pathological serde
    /// failure.
    #[error("mcp_server serialize failed: {0}")]
    McpSerialize(String),
    /// `Entities::from_json_value` rejected the assembled entity array.
    /// Typically means a malformed entity attribute (e.g. a non-set
    /// `capabilities` value); fail-CLOSED at the simulate / authorize call
    /// site rather than letting Cedar see a partial entity set.
    #[error("Cedar entities parse failed: {0}")]
    EntitiesParse(String),
}

/// Subset of `agentum_policy_bundle::McpServerManifest` projected into a Cedar
/// entity attribute. Mirrors PDP's prior local `McpServerEntityView` and DROPS
/// `credential` — the credential reference (ARN / vault path / KV name) is
/// a deployment detail, not a policy input.
///
/// Borrowed fields so projection doesn't allocate per call. The PDP wrapper
/// at `agentum_pdp::engine::build_entities_from_bundle` builds one of these
/// off each `McpServerManifest` it owns; the central path materialises one
/// directly from the Postgres bundle row.
#[derive(Debug, Clone, Serialize)]
pub struct McpServerView<'a> {
    pub name: &'a str,
    pub url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_header_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'a str>,
}

/// Per-agent Cedar evaluation context loaded from Postgres.
///
/// Carries the same five fields the PDP's `EnforcementBundle` exposes to
/// Cedar (`capabilities`, `declared_tools`, `status`, `mcp_servers`,
/// `tool_to_server`). The central `PolicyEngine` loads it at the simulate
/// call site and threads it into `run_cedar` / `evaluate_inline` so the two
/// planes evaluate identically.
///
/// **Not** a storage DTO. `TenantPolicy` in `storage::types` carries policy
/// text + metadata only; this struct carries engine evaluation state.
#[derive(Debug, Clone, Default)]
pub struct AgentCedarContext {
    /// Capability flags consumed by `build_entities` and projected into a
    /// Cedar `Set<String>` attribute exposed via
    /// `principal.capabilities.contains("<name>")`. True-valued keys become
    /// set members; false/absent keys are NOT members. Per ADR-0015 / S3-15.
    pub capabilities: HashMap<String, serde_json::Value>,
    /// Tool names exposed via `principal.declared_tools`.
    pub declared_tools: HashSet<String>,
    /// Agent lifecycle status exposed via `principal.status`. Defaults
    /// to `"active"` (matches PDP's `default_active()`) so a missing
    /// `agents.status` row keeps backward compatibility without weakening
    /// fail-CLOSED behaviour at the engine boundary (the engine's early-deny
    /// on non-`"active"` still fires for explicit suspended/quarantined/etc.).
    pub status: String,
    /// MCP server manifests projected into the [`McpServerView`] subset, keyed
    /// by server name. The central call site builds this off the
    /// `agent_mcp_servers` table; the PDP wrapper projects from its
    /// `EnforcementBundle::mcp_servers`.
    pub mcp_servers: HashMap<String, OwnedMcpServerView>,
    /// Map from action UID (today: the MCP tool-name resource) → MCP server
    /// name. Populated from `tools` in `agent_mcp_servers`. Empty here means
    /// `resource.mcp_server` is undefined to Cedar.
    pub tool_to_server: HashMap<String, String>,
    /// Resolved identity-model primary-key value for this request, exposed to
    /// Cedar as `principal.customer_id` (R39 part B). `Some(value)` only when
    /// the agent's identity model has its `cedar` thread on, a non-null
    /// `primary_key`, and the request carried that dimension. `None` ⇒ the
    /// `customer_id` attribute is omitted from the principal entity and
    /// policies referencing `principal.customer_id` simply don't match.
    pub customer_id: Option<String>,
    /// Per-agent `governance_posture` (`observe` | `enforce`) exposed to Cedar
    /// as `principal.governance_posture` (GOVERNED-CAPABILITY-LIFECYCLE Phase 4
    /// W5). `None` ("inherit" / NULL) omits the attribute entirely — policies
    /// referencing `principal.governance_posture` simply don't match, preserving
    /// EXACT legacy behavior for every agent that hasn't adopted the lifecycle.
    /// Optional cross-plane observability only: the authoritative posture gates
    /// are the pre-Cedar declared-tools / MCP fences (`declared_tools.rs`), not
    /// a Cedar attribute. Folded into [`Self::fingerprint`] so a posture flip
    /// busts the decision cache.
    pub governance_posture: Option<GovernancePosture>,
}

impl AgentCedarContext {
    /// Sentinel "no enrichment available" context. Empty maps + status =
    /// `"active"` (mirrors PDP's `EnforcementBundle::default`). Used when an
    /// agent row is absent — the simulate path falls through to an
    /// evaluation that still works for policies that don't reference any of
    /// the entity attribute fields.
    pub fn empty() -> Self {
        Self {
            capabilities: HashMap::new(),
            declared_tools: HashSet::new(),
            status: "active".to_string(),
            mcp_servers: HashMap::new(),
            tool_to_server: HashMap::new(),
            customer_id: None,
            governance_posture: None,
        }
    }

    /// Stable in-process fingerprint over every field Cedar can observe.
    ///
    /// MUST be folded into `AuthzRequest.context_hash` by any caller of
    /// `PolicyEngine::evaluate_with_context_cached` (in `agentum-authz`)
    /// — the decision-cache key does not otherwise cover the entity
    /// attributes (see `.claude/rules/policies.md` §2: "adding a new context
    /// dimension means it must be in the cache key"). Two requests that
    /// differ ONLY in agent attributes would otherwise collide and serve
    /// each other's cached decision.
    ///
    /// Iterates SORTED projections (`BTreeSet` / `BTreeMap` collect) so
    /// `HashMap` iteration order can't destabilize the hash across calls.
    /// The capability projection mirrors `build_entities`
    /// (`entities.rs` :211-222): only `true`-valued capability names
    /// contribute, so flipping a capability off changes the fingerprint.
    pub fn fingerprint(&self) -> u64 {
        use std::collections::{BTreeMap, BTreeSet};
        use std::hash::{Hash, Hasher};

        let mut h = ahash::AHasher::default();

        // Sorted true-valued capability names (same projection rule as
        // build_entities). Sorting via BTreeSet keeps the hash stable
        // regardless of HashMap insertion order.
        let caps: BTreeSet<&str> = self
            .capabilities
            .iter()
            .filter_map(|(name, value)| {
                if value.as_bool() == Some(true) {
                    Some(name.as_str())
                } else {
                    None
                }
            })
            .collect();
        "caps:".hash(&mut h);
        for c in &caps {
            c.hash(&mut h);
        }

        let tools: BTreeSet<&str> = self.declared_tools.iter().map(String::as_str).collect();
        "tools:".hash(&mut h);
        for t in &tools {
            t.hash(&mut h);
        }

        "status:".hash(&mut h);
        self.status.hash(&mut h);

        // Sorted (tool, server) pairs.
        let t2s: BTreeMap<&str, &str> = self
            .tool_to_server
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        "tool_to_server:".hash(&mut h);
        for (k, v) in &t2s {
            k.hash(&mut h);
            v.hash(&mut h);
        }

        // Sorted (server.name, server.url) pairs. Name + url are the only
        // mcp_server attributes build_entities projects that affect a policy
        // decision via `resource.mcp_server.*` on this plane.
        let servers: BTreeMap<&str, &str> = self
            .mcp_servers
            .iter()
            .map(|(k, v)| (k.as_str(), v.url.as_str()))
            .collect();
        "mcp_servers:".hash(&mut h);
        for (name, url) in &servers {
            name.hash(&mut h);
            url.hash(&mut h);
        }

        "customer_id:".hash(&mut h);
        self.customer_id.hash(&mut h);

        // Posture participates so flipping observe↔enforce (or to/from inherit)
        // busts the decision cache — `principal.governance_posture` is a Cedar
        // attribute (W5), and the posture also drives the pre-Cedar fences.
        // Hash the canonical lowercase string (the enum is not `Hash`); `None`
        // (inherit) hashes a distinct sentinel so it can't collide with a
        // posture value.
        "governance_posture:".hash(&mut h);
        match self.governance_posture {
            Some(p) => p.to_string().hash(&mut h),
            None => "inherit".hash(&mut h),
        }

        h.finish()
    }
}

/// Project a registry `Agent` row into the Cedar evaluation context.
///
/// Mirrors `agentum-api routes/policies.rs::load_agent_cedar_context`
/// (capabilities :964-971, declared_tools :972, status :976) minus the
/// Postgres-backed MCP inventory and identity-model lookups — callers on the
/// gateway/MCP hot path fill `mcp_servers` / `tool_to_server` from data they
/// already hold, and carry no dimensions (`customer_id = None`). The static
/// `capabilities` source is the agent row, identical to the PDP bundle's
/// static `capabilities` field (`policies.rs:1200-1203`); per-scope effective
/// sets are PDP-plane-only (GR-05 scope note).
pub fn agent_cedar_context_from_agent(
    agent: &agentum_core::models::agent::Agent,
) -> AgentCedarContext {
    let capabilities = serde_json::to_value(&agent.capabilities)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .map(|m| m.into_iter().collect())
        .unwrap_or_default();
    AgentCedarContext {
        capabilities,
        declared_tools: agent.declared_tools.iter().cloned().collect(),
        status: agent.status.to_string(),
        mcp_servers: HashMap::new(),
        tool_to_server: HashMap::new(),
        customer_id: None,
        // W5: carry the agent's posture so it reaches Cedar as
        // `principal.governance_posture` and folds into the cache fingerprint.
        // `None` (NULL / inherit) omits the attribute — exact legacy.
        governance_posture: agent.governance_posture,
    }
}

/// Shared resolution of a pre-fetched registry lookup into a fail-CLOSED
/// `AgentCedarContext` for the central enforcers (gateway non-device path +
/// MCP). Keeps the registry I/O at the call site (the two crates do not share
/// a private module) while centralising the fail-closed classification so the
/// gateway and MCP planes can't drift.
///
/// Returns `Err((reason, status_code))` where the caller emits a deny audit
/// event with `deny_code = "deny_no_policy"` and returns its plane's Deny:
/// - `Ok(agent)` whose `tenant_id` matches the request tenant → context.
/// - `Ok(agent)` with a tenant mismatch → `("agent/tenant mismatch", 403)`.
/// - `Err(AgentumError::AgentNotFound(_))` →
///   `("agent not registered — failing closed (GR-05)", 403)`.
/// - `Err(_)` (infra) →
///   `("agent registry unavailable — failing closed", 503)`.
///
/// ADR-0008 device fail-open is NOT handled here — the gateway's
/// `resolve_agent_cedar_context` short-circuits `device:` principals to
/// `AgentCedarContext::empty()` before this is reached.
pub fn agent_cedar_context_from_lookup(
    lookup: Result<agentum_core::models::agent::Agent, agentum_core::AgentumError>,
    tenant_id: &str,
) -> Result<AgentCedarContext, (String, u16)> {
    match lookup {
        Ok(agent) => {
            if agent.tenant_id != tenant_id {
                return Err(("agent/tenant mismatch".to_string(), 403));
            }
            Ok(agent_cedar_context_from_agent(&agent))
        }
        Err(agentum_core::AgentumError::AgentNotFound(_)) => Err((
            "agent not registered — failing closed (GR-05)".to_string(),
            403,
        )),
        Err(_) => Err((
            "agent registry unavailable — failing closed".to_string(),
            503,
        )),
    }
}

/// Owned mirror of [`McpServerView`] used by [`AgentCedarContext`]. Avoids
/// the lifetime gymnastics of caching a borrowed view; the policy-relevant
/// field set is tiny (six string-ish fields) so allocation cost is
/// negligible against the Postgres round-trip the central call site already
/// pays to materialise the context.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OwnedMcpServerView {
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_header_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Build the Cedar `Entities` set for an authorization request.
///
/// Lifted from `agentum_pdp::engine::build_entities_from_bundle` so the
/// central and PDP planes share one implementation. Both call sites project
/// their domain types into `&str` / `&HashMap<...>` references and hand off
/// here.
///
/// Principal entity carries `capabilities` (`Set<String>` per ADR-0015 /
/// S3-15 — true-valued keys projected as set members), `declared_tools`
/// (set), and `status` (string). Resource entity carries `mcp_server`
/// (record) when `tool_to_server` resolves `action_resource` to a known
/// server in `mcp_servers`; otherwise the resource entity has no
/// `mcp_server` attribute and Cedar policies that reference
/// `resource.mcp_server.*` simply don't match (Cedar treats access to a
/// missing attribute as an evaluation error).
///
/// JSON entity construction goes through `Entities::from_json_value` which
/// is the documented public API in `cedar-policy 4.x`. Errors fail-CLOSED
/// at the call site (caller maps to a `Deny` decision).
/// Principal attribute names this builder owns. Identity dimensions
/// projected from the request context (`principal_dims`) must never
/// clobber one of these — the reserved attribute wins.
const RESERVED_PRINCIPAL_ATTRS: &[&str] = &[
    "capabilities",
    "declared_tools",
    "status",
    "customer_id",
    "governance_posture",
];

/// Umbrella action id every `tool:<Name>` action is a member of.
pub const ACTION_UMBRELLA_TOOL: &str = "tool";
/// Umbrella action id every `mcp.<method>` / `mcp:<x>` action is a member of.
pub const ACTION_UMBRELLA_MCP: &str = "mcp";
/// Umbrella action id every `llm:<x>` / `prompt:<x>` action is a member of.
pub const ACTION_UMBRELLA_PROMPT: &str = "prompt";

/// R23 §1.2: every ancestor of a program request (a shell sub-action
/// `tool:<tool>:<bin>[:<verb>]` or one of its group nodes), nearest first.
///
/// A wrapper over [`agentum_policy_model::action::ancestors`], the one
/// place that decides action membership for every plane. The chains (all
/// hold under Cedar's transitive `action in [...]`; `+` marks a node R23
/// added):
///
/// | action id | ancestors |
/// |---|---|
/// | `tool:t:<bin>[:<verb>]` | +`tool:t:<bin>:*`, `tool:t:*`, +`program` |
/// | `tool:t:aws:<svc>:<op>` | `tool:t:aws:<svc>`, +`tool:t:aws:*`, `tool:t:*`, +`program` |
/// | `tool:t:@ssm:<bin>[:<verb>]` | +`tool:t:@ssm:<bin>:*`, `tool:t:@ssm:*`, `tool:t:*`, +`program` |
/// | `tool:t:@ssm:@ssh:df` | +`tool:t:@ssm:@ssh:df:*`, `tool:t:@ssm:@ssh:*`, `tool:t:@ssm:*`, `tool:t:*`, +`program` |
/// | `tool:t:<bin>:*` | `tool:t:*`, +`program` |
/// | `tool:t:*` | +`program` |
/// | `tool:t:@unanalyzable` | none |
///
/// Every chain documented before R23 is a subsequence of the new one, and
/// the new nodes were named by no policy, so no existing decision changes.
/// Program requests still never reach `tool`.
///
/// Empty for every id that is not a program id: a plain tool
/// (`tool:Read`), an MCP id (`tool:mcp:…`), an id with an `@unanalyzable`
/// segment (fail-closed: never swept in by a wildcard) and a malformed id
/// (`tool::x`).
pub fn shell_sub_action_ancestors(action_id: &str) -> Vec<String> {
    if !action_id.starts_with("tool:") || classify(action_id).family != Family::Program {
        return Vec::new();
    }
    ancestors(action_id, None)
}

/// The nearest parent of a program request: the first element of
/// [`shell_sub_action_ancestors`] (`tool:bash:kubectl:*` for
/// `tool:bash:kubectl:get`; `tool:bash:*` for `tool:bash:kubectl:*`).
///
/// Sub-actions are NOT members of `Action::"tool"` (see
/// [`action_umbrella`]) nor of `Action::"tool:<tool>"`:
/// `action in [Action::"tool"]` alone must never authorize a shell command
/// (the endpoint default template opts the default shell tools in
/// explicitly via `tool:<tool>:*`).
///
/// `None` for everything [`shell_sub_action_ancestors`] is empty for.
pub fn shell_sub_action_umbrella(action_id: &str) -> Option<String> {
    shell_sub_action_ancestors(action_id).into_iter().next()
}

/// N8: map a concrete action id to the built-in umbrella it is a DIRECT
/// member of (`tool`, `mcp` or `prompt`).
///
/// The endpoint default policy (and operator policies modelled on it) permit
/// `action in [Action::"prompt", Action::"tool", Action::"mcp"]`, while every
/// evaluation path asks about a *child* id (`tool:Read`, `mcp.tool.call`,
/// `llm:chat.completion`). Cedar has no implicit prefix hierarchy, so without
/// the parent link the umbrella permit never matched and the fail-closed
/// engine denied every tool call on a fresh endpoint.
///
/// A wrapper over [`ancestor_edges`]. Returns `None` for program requests
/// (their top is `program`, never `tool`), for ids under the umbrellas R23
/// added (`http.get` → `http`), for ids with no umbrella (`ws.connect`,
/// `read`, `toolbox:X`, …) and for the bare umbrella ids themselves —
/// `action in [Action::"tool"]` is reflexively true for `Action::"tool"`
/// without an entity.
pub fn action_umbrella(action_id: &str) -> Option<&'static str> {
    request_edges(action_id, None)
        .into_iter()
        .filter(|(child, _)| child == action_id)
        .find_map(|(_, parent)| {
            [
                ACTION_UMBRELLA_TOOL,
                ACTION_UMBRELLA_MCP,
                ACTION_UMBRELLA_PROMPT,
            ]
            .into_iter()
            .find(|umbrella| *umbrella == parent)
        })
}

/// The membership edges of `action_id` as the action OF A REQUEST.
///
/// [`ancestor_edges`], except for an id of the canonical MCP vocabulary
/// (`tool:mcp:<server>:<tool>`, `tool:mcp:<server>:*`, `tool:mcp:*`). Such
/// an id names a registered server's tool and is never a request action
/// (R23 §1.1), so a request that carries one carries a tool NAME that looks
/// like it: the SDK route builds `tool:<name>` from a caller-chosen name,
/// and `mcp:github:create_issue` is a name anyone can choose. Placing that
/// request under `tool:mcp:github:*` from its id alone would let a client
/// claim a registered server by naming its tool after it (the `~` segment
/// exists to prevent exactly that). It is placed like any other tool
/// name: under `tool`, and under a canonical chain only when the request's
/// MCP identity (`context.mcp`, filled by the plane from its registry)
/// says which tool it is.
fn request_edges(action_id: &str, mcp: Option<&McpIdentity>) -> Vec<(String, String)> {
    let canonical_vocabulary = action_id.starts_with(MCP_PREFIX)
        && matches!(id_kind(action_id), IdKind::Canonical | IdKind::Group);
    if !canonical_vocabulary {
        return ancestor_edges(action_id, mcp);
    }
    let mut edges = vec![(action_id.to_string(), UMBRELLA_TOOL.to_string())];
    if let Some(identity) = mcp.filter(|i| !i.server.is_empty() && !i.tool.is_empty()) {
        let chain = [
            canonical_mcp(identity),
            canonical_mcp_server_group(&identity.server),
            MCP_ROOT.to_string(),
        ];
        // When the identity's chain passes through the id itself, the id
        // continues it from there (no edge may close a loop).
        let start = chain
            .iter()
            .position(|node| node == action_id)
            .map_or(0, |at| at + 1);
        let mut child = action_id.to_string();
        for parent in chain.into_iter().skip(start) {
            edges.push((child, parent.clone()));
            child = parent;
        }
    }
    edges
}

/// The MCP identity a request context carries: `context.mcp.{server,tool}`
/// (R23 §2.2), both non-empty. `server` is the REGISTERED server name, or
/// `~<client name>` for a server the client only names, so membership in
/// `tool:mcp:<server>:…` can not be claimed by naming a server.
///
/// The identity is read from the context (not passed beside it) so there
/// is one source for it. The central engine folds it into its
/// decision-cache key itself (`policy.rs::decision_key_for`), since the
/// callers' `context_hash` covers only the fields they choose.
fn mcp_identity_from_context(context: &serde_json::Value) -> Option<McpIdentity> {
    let mcp = context.get("mcp")?.as_object()?;
    let server = mcp.get("server")?.as_str()?;
    let tool = mcp.get("tool")?.as_str()?;
    if server.is_empty() || tool.is_empty() {
        return None;
    }
    Some(McpIdentity {
        server: server.to_string(),
        tool: tool.to_string(),
    })
}

/// [`action_hierarchy_entities_json_for`] for a request without a context:
/// the action has no MCP identity beyond what its own id says.
pub fn action_hierarchy_entities_json(
    action_uid: &EntityUid,
) -> Result<Vec<serde_json::Value>, EntitiesBuildError> {
    action_hierarchy_entities_json_for(action_uid, &serde_json::Value::Null)
}

/// JSON entity records (the `Entities::from_json_value` array form) that
/// place `action_uid` in the action graph of R23 §1.2: one record per node
/// of its edges (`request_edges`: [`ancestor_edges`], except that a
/// canonical MCP id sent as a request is an opaque tool name), each with
/// its direct parents. The graph is a DAG
/// (an MCP tool call is under its wire umbrella AND under its canonical
/// chain `tool:mcp:<server>:<tool>` → `tool:mcp:<server>:*` →
/// `tool:mcp:*`); Cedar computes the transitive closure when it loads the
/// entities.
///
/// `context` is the request context: `context.mcp.{server,tool}` names the
/// MCP tool a `tool:<wire name>` or `mcp.tool.call` request is about. Pass
/// `Value::Null` when there is none.
///
/// Empty when the action has no ancestors. Every node reuses the child's
/// entity type (`Agentum::Action` today) so namespaces never mix.
pub fn action_hierarchy_entities_json_for(
    action_uid: &EntityUid,
    context: &serde_json::Value,
) -> Result<Vec<serde_json::Value>, EntitiesBuildError> {
    let id = action_uid.id().unescaped();
    let identity = mcp_identity_from_context(context);
    let edges = request_edges(id, identity.as_ref());
    if edges.is_empty() {
        return Ok(Vec::new());
    }
    // Nodes in first-seen order (the request first), each with its direct
    // parents in edge order.
    let mut nodes: Vec<(String, Vec<String>)> = Vec::new();
    fn ensure(nodes: &mut Vec<(String, Vec<String>)>, node: &str) -> usize {
        match nodes.iter().position(|(n, _)| n == node) {
            Some(i) => i,
            None => {
                nodes.push((node.to_string(), Vec::new()));
                nodes.len() - 1
            }
        }
    }
    for (child, parent) in &edges {
        let at = ensure(&mut nodes, child);
        ensure(&mut nodes, parent);
        if let Some((_, parents)) = nodes.get_mut(at) {
            if !parents.contains(parent) {
                parents.push(parent.clone());
            }
        }
    }
    let node_json = |node: &str| {
        if node == id {
            entity_uid_to_json(action_uid)
        } else {
            entity_uid_to_json(&EntityUid::from_type_name_and_id(
                action_uid.type_name().clone(),
                cedar_policy::EntityId::new(node),
            ))
        }
    };
    let mut records = Vec::with_capacity(nodes.len());
    for (node, parents) in &nodes {
        let parents_json = parents
            .iter()
            .map(|p| node_json(p))
            .collect::<Result<Vec<_>, _>>()?;
        records.push(json!({ "uid": node_json(node)?, "attrs": {}, "parents": parents_json }));
    }
    Ok(records)
}

/// [`action_hierarchy_entities_for`] for a request without a context.
pub fn action_hierarchy_entities(action_uid: &EntityUid) -> Result<Entities, EntitiesBuildError> {
    action_hierarchy_entities_for(action_uid, &serde_json::Value::Null)
}

/// Standalone `Entities` carrying only the action graph for `action_uid`
/// (see [`action_hierarchy_entities_json_for`]). For evaluation paths that
/// have no `AgentCedarContext` (central `run_cedar` / `evaluate_inline`
/// with `agent_ctx == None`). `Entities::empty()` when the action has no
/// ancestors.
pub fn action_hierarchy_entities_for(
    action_uid: &EntityUid,
    context: &serde_json::Value,
) -> Result<Entities, EntitiesBuildError> {
    let records = action_hierarchy_entities_json_for(action_uid, context)?;
    if records.is_empty() {
        return Ok(Entities::empty());
    }
    Entities::from_json_value(serde_json::Value::Array(records), None)
        .map_err(|e| EntitiesBuildError::EntitiesParse(e.to_string()))
}

/// [`build_entities_for`] for a request without a context (no MCP identity
/// beyond what the action id says). Kept so callers that have not moved to
/// the context-aware form keep compiling; a caller that has the request
/// context MUST use [`build_entities_for`], or a rule on a canonical MCP id
/// (`tool:mcp:<server>:…`) does not see its requests.
#[allow(clippy::too_many_arguments)]
pub fn build_entities(
    principal_uid: &EntityUid,
    resource_uid: &EntityUid,
    action_uid: &EntityUid,
    action_resource: &str,
    capabilities: &HashMap<String, serde_json::Value>,
    declared_tools: &HashSet<String>,
    status: &str,
    mcp_servers: &HashMap<String, OwnedMcpServerView>,
    tool_to_server: &HashMap<String, String>,
    customer_id: Option<&str>,
    governance_posture: Option<&str>,
    principal_dims: &std::collections::BTreeMap<String, String>,
) -> Result<Entities, EntitiesBuildError> {
    build_entities_for(
        principal_uid,
        resource_uid,
        action_uid,
        action_resource,
        capabilities,
        declared_tools,
        status,
        mcp_servers,
        tool_to_server,
        customer_id,
        governance_posture,
        principal_dims,
        &serde_json::Value::Null,
    )
}

/// The Cedar entities of one request: the principal (capabilities,
/// declared tools, status, dimensions), the resource (its MCP server when
/// the tool resolves to one) and the action graph of R23 §1.2.
#[allow(clippy::too_many_arguments)]
pub fn build_entities_for(
    principal_uid: &EntityUid,
    resource_uid: &EntityUid,
    // N8: the request's action UID. When its id is `tool:<x>` / `mcp.<x>` /
    // `llm:<x>` the entity set also carries the action under its umbrella
    // (`Action::"tool"` / `"mcp"` / `"prompt"`) so `action in [umbrella]`
    // policies match. See [`action_umbrella`].
    action_uid: &EntityUid,
    action_resource: &str,
    capabilities: &HashMap<String, serde_json::Value>,
    declared_tools: &HashSet<String>,
    status: &str,
    mcp_servers: &HashMap<String, OwnedMcpServerView>,
    tool_to_server: &HashMap<String, String>,
    customer_id: Option<&str>,
    governance_posture: Option<&str>,
    // Seam #4: effective identity dimensions to ALSO project onto the
    // principal entity as string attributes, so a policy authored as
    // `principal.<dim>` resolves the same value the request injects into
    // `context.<dim>`. Both planes (central `run_cedar` /
    // `evaluate_inline` and the PDP `build_entities_from_bundle`) pass the
    // request's top-level string context entries here so `principal.<dim>`
    // and `context.<dim>` both match. Reserved principal attributes
    // (RESERVED_PRINCIPAL_ATTRS) are never overwritten. Empty map ⇒ no
    // extra attributes (exact legacy behaviour).
    principal_dims: &std::collections::BTreeMap<String, String>,
    // R23 §1.2: the request context. `context.mcp.{server,tool}` names the
    // MCP tool the request is about, which puts the action under its
    // canonical chain (`tool:mcp:<server>:<tool>` → …). A caching caller
    // must key its decisions on it (the central engine folds it into the
    // key itself).
    context: &serde_json::Value,
) -> Result<Entities, EntitiesBuildError> {
    // Principal — `capabilities` is a Cedar `Set<String>` projected from the
    // bundle's HashMap: only true-valued keys become set members (false /
    // non-boolean values are skipped). `declared_tools` is also a JSON array
    // Cedar represents as a set. Both are dynamically typed (schema = None at
    // the `Entities::from_json_value` call below). ADR-0015 / S3-15.
    let capabilities_value = serde_json::Value::Array(
        capabilities
            .iter()
            .filter_map(|(name, value)| {
                if value.as_bool() == Some(true) {
                    Some(serde_json::Value::String(name.clone()))
                } else {
                    None
                }
            })
            .collect(),
    );
    let declared_tools_value = serde_json::Value::Array(
        declared_tools
            .iter()
            .map(|t| serde_json::Value::String(t.clone()))
            .collect(),
    );
    let principal_uid_json = entity_uid_to_json(principal_uid)?;
    let mut principal_attrs = serde_json::Map::new();
    principal_attrs.insert("capabilities".to_string(), capabilities_value);
    principal_attrs.insert("declared_tools".to_string(), declared_tools_value);
    // Expose `agent.status` to Cedar so operators can write
    // `forbid(principal, ...) when { principal.status != "active" };`
    // in addition to the engine's defense-in-depth early-deny.
    principal_attrs.insert(
        "status".to_string(),
        serde_json::Value::String(status.to_string()),
    );
    // R39 part B: expose the resolved identity-model primary key as
    // `principal.customer_id` so operators can write per-customer Cedar
    // rules (`when { principal.customer_id == "acme" }`). Omitted entirely
    // when `None` — a missing attribute makes such rules not match (Cedar
    // treats access to an absent attribute as an evaluation error), which is
    // the correct fail-shut behaviour for an unscoped request.
    if let Some(cid) = customer_id {
        principal_attrs.insert(
            "customer_id".to_string(),
            serde_json::Value::String(cid.to_string()),
        );
    }
    // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W5: expose the agent's posture as
    // `principal.governance_posture` (string `"observe"` / `"enforce"`) so
    // operators MAY write posture-aware Cedar (cross-plane consistency).
    // Omitted entirely when `None` (inherit / NULL) — a missing attribute makes
    // such rules not match, which is the exact legacy behavior for every agent
    // that hasn't adopted the lifecycle. The authoritative posture enforcement
    // is the pre-Cedar fence, not this attribute.
    if let Some(posture) = governance_posture {
        principal_attrs.insert(
            "governance_posture".to_string(),
            serde_json::Value::String(posture.to_string()),
        );
    }
    // Seam #4: project the effective identity dimensions onto the principal
    // as string attributes so `principal.<dim>` resolves the same value the
    // request folds into `context.<dim>`. Reserved attributes (set above)
    // always win; a dimension named `status` / `capabilities` / etc. never
    // clobbers the engine-owned attribute. Any other collision (e.g. an
    // operator context key already promoted) also keeps the first value via
    // `entry().or_insert`.
    for (name, value) in principal_dims {
        if RESERVED_PRINCIPAL_ATTRS.contains(&name.as_str()) {
            continue;
        }
        principal_attrs
            .entry(name.clone())
            .or_insert_with(|| serde_json::Value::String(value.clone()));
    }
    let principal_json = json!({
        "uid": principal_uid_json,
        "attrs": serde_json::Value::Object(principal_attrs),
        "parents": [],
    });

    // Resource — only attach `mcp_server` when `tool_to_server` resolves the
    // current action UID to a known server. The action UID for MCP today is
    // the tool-name *resource* (action `mcp.tool.call`, resource = tool
    // name); see `crates/agentum-mcp/src/enforcer.rs::mcp_action_resource`.
    let resource_uid_json = entity_uid_to_json(resource_uid)?;
    let resource_json = match tool_to_server
        .get(action_resource)
        .and_then(|name| mcp_servers.get(name))
    {
        Some(server) => {
            let mcp_server_value = serde_json::to_value(server)
                .map_err(|e| EntitiesBuildError::McpSerialize(e.to_string()))?;
            json!({
                "uid": resource_uid_json,
                "attrs": { "mcp_server": mcp_server_value },
                "parents": [],
            })
        }
        None => json!({
            "uid": resource_uid_json,
            "attrs": {},
            "parents": [],
        }),
    };

    // N8: action hierarchy — child action under its umbrella (when any).
    let mut records = vec![principal_json, resource_json];
    records.extend(action_hierarchy_entities_json_for(action_uid, context)?);
    let entities_json = serde_json::Value::Array(records);
    Entities::from_json_value(entities_json, None)
        .map_err(|e| EntitiesBuildError::EntitiesParse(e.to_string()))
}

/// Extract the top-level string entries of a merged Cedar context object
/// into a `principal_dims` map suitable for [`build_entities`].
///
/// Both enforcement planes fold identity dimensions into the request
/// context as top-level string keys (central `run_cedar` merges
/// `AuthzRequest.dimensions`; the PDP's `merge_dimensions_into_context`
/// writes `AuthorizeRequest.dimensions`). Projecting those same string
/// entries onto the principal keeps `principal.<dim>` and `context.<dim>`
/// in lock-step on both planes. Non-string context values (numbers,
/// objects, arrays) are skipped — Cedar principal dimension attributes are
/// string-typed. A non-object context yields an empty map.
pub fn principal_dims_from_context(
    context: &serde_json::Value,
) -> std::collections::BTreeMap<String, String> {
    match context.as_object() {
        Some(obj) => obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect(),
        None => std::collections::BTreeMap::new(),
    }
}

/// Convert a Cedar `EntityUid` into the `{ "type": ..., "id": ... }` JSON
/// shape `Entities::from_json_value` expects. Uses Cedar's documented
/// `EntityUid::to_json_value` round-trip, which is stable public API in
/// `cedar-policy 4.x`.
fn entity_uid_to_json(uid: &EntityUid) -> Result<serde_json::Value, EntitiesBuildError> {
    let v = uid
        .to_json_value()
        .map_err(|e| EntitiesBuildError::EntityUidJson(e.to_string()))?;
    // `to_json_value` returns `{"__entity": {"type": ..., "id": ...}}`. The
    // entities-array form expects the inner object verbatim.
    if let serde_json::Value::Object(mut map) = v {
        if let Some(inner) = map.remove("__entity") {
            return Ok(inner);
        }
    }
    Err(EntitiesBuildError::EntityUidJson(
        "unexpected EntityUid JSON shape".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cedar_policy::{Authorizer, Context, EntityId, EntityTypeName, PolicySet, Request};
    use std::str::FromStr;

    fn make_uid(type_str: &str, id: &str) -> EntityUid {
        EntityUid::from_type_name_and_id(
            EntityTypeName::from_str(type_str).unwrap(),
            EntityId::new(id),
        )
    }

    fn empty_ctx() -> AgentCedarContext {
        AgentCedarContext::empty()
    }

    #[test]
    fn build_entities_populates_capabilities_so_cedar_policy_matches() {
        // Parity: a policy that gates on
        // `principal.capabilities.contains("web_search")` must evaluate to
        // Allow when the context carries `web_search: true`, and Deny when it
        // carries `false` or is absent — the same outcome the PDP produces
        // for the same input. Capabilities is a Cedar `Set<String>` per
        // ADR-0015 / S3-15.
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "web_search");

        let policy_src = r#"permit(principal, action, resource) when { principal.capabilities.contains("web_search") };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        // capabilities: { web_search: true } → Allow
        let mut ctx = empty_ctx();
        ctx.capabilities
            .insert("web_search".to_string(), serde_json::Value::Bool(true));
        let entities = build_entities(
            &principal,
            &resource,
            &make_uid("Agentum::Action", "invoke"),
            "web_search",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            ctx.customer_id.as_deref(),
            ctx.governance_posture.map(|p| p.to_string()).as_deref(),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let req = Request::new(
            principal.clone(),
            make_uid("Agentum::Action", "mcp.tool.call"),
            resource.clone(),
            Context::empty(),
            None,
        )
        .unwrap();
        let resp = authorizer.is_authorized(&req, &policy_set, &entities);
        assert_eq!(resp.decision(), cedar_policy::Decision::Allow);

        // capabilities: { web_search: false } → Deny
        let mut ctx = empty_ctx();
        ctx.capabilities
            .insert("web_search".to_string(), serde_json::Value::Bool(false));
        let entities = build_entities(
            &principal,
            &resource,
            &make_uid("Agentum::Action", "invoke"),
            "web_search",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            ctx.customer_id.as_deref(),
            ctx.governance_posture.map(|p| p.to_string()).as_deref(),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let req = Request::new(
            principal.clone(),
            make_uid("Agentum::Action", "mcp.tool.call"),
            resource.clone(),
            Context::empty(),
            None,
        )
        .unwrap();
        let resp = authorizer.is_authorized(&req, &policy_set, &entities);
        assert_eq!(resp.decision(), cedar_policy::Decision::Deny);
    }

    #[test]
    fn build_entities_exposes_status_for_status_policies() {
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_src =
            r#"permit(principal, action, resource) when { principal.status == "active" };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        for (status, want_allow) in [("active", true), ("suspended", false)] {
            let mut ctx = empty_ctx();
            ctx.status = status.to_string();
            let entities = build_entities(
                &principal,
                &resource,
                &make_uid("Agentum::Action", "invoke"),
                "*",
                &ctx.capabilities,
                &ctx.declared_tools,
                &ctx.status,
                &ctx.mcp_servers,
                &ctx.tool_to_server,
                ctx.customer_id.as_deref(),
                ctx.governance_posture.map(|p| p.to_string()).as_deref(),
                &std::collections::BTreeMap::new(),
            )
            .unwrap();
            let req = Request::new(
                principal.clone(),
                make_uid("Agentum::Action", "http.get"),
                resource.clone(),
                Context::empty(),
                None,
            )
            .unwrap();
            let resp = authorizer.is_authorized(&req, &policy_set, &entities);
            let got_allow = resp.decision() == cedar_policy::Decision::Allow;
            assert_eq!(
                got_allow, want_allow,
                "status={status:?} expected allow={want_allow}"
            );
        }
    }

    #[test]
    fn build_entities_attaches_mcp_server_only_when_tool_resolves() {
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "list_repos");

        let mut ctx = empty_ctx();
        ctx.mcp_servers.insert(
            "github".to_string(),
            OwnedMcpServerView {
                name: "github".to_string(),
                url: "https://mcp.example.com/github".to_string(),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
            },
        );
        ctx.tool_to_server
            .insert("list_repos".to_string(), "github".to_string());

        let policy_src =
            r#"permit(principal, action, resource) when { resource.mcp_server.name == "github" };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        // Tool maps to a known server — Allow.
        let entities = build_entities(
            &principal,
            &resource,
            &make_uid("Agentum::Action", "invoke"),
            "list_repos",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            ctx.customer_id.as_deref(),
            ctx.governance_posture.map(|p| p.to_string()).as_deref(),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let req = Request::new(
            principal.clone(),
            make_uid("Agentum::Action", "mcp.tool.call"),
            resource.clone(),
            Context::empty(),
            None,
        )
        .unwrap();
        let resp = authorizer.is_authorized(&req, &policy_set, &entities);
        assert_eq!(resp.decision(), cedar_policy::Decision::Allow);

        // Unknown tool — resource.mcp_server attribute absent → Deny (rule
        // evaluates to error, contributes nothing, default-deny stands).
        let resource_unknown = make_uid("Agentum::Resource", "delete_org");
        let entities = build_entities(
            &principal,
            &resource_unknown,
            &make_uid("Agentum::Action", "invoke"),
            "delete_org",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            ctx.customer_id.as_deref(),
            ctx.governance_posture.map(|p| p.to_string()).as_deref(),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let req = Request::new(
            principal.clone(),
            make_uid("Agentum::Action", "mcp.tool.call"),
            resource_unknown,
            Context::empty(),
            None,
        )
        .unwrap();
        let resp = authorizer.is_authorized(&req, &policy_set, &entities);
        assert_eq!(resp.decision(), cedar_policy::Decision::Deny);
    }

    #[test]
    fn empty_context_defaults_status_to_active() {
        let ctx = AgentCedarContext::empty();
        assert_eq!(ctx.status, "active");
        assert!(ctx.capabilities.is_empty());
        assert!(ctx.declared_tools.is_empty());
        assert!(ctx.mcp_servers.is_empty());
        assert!(ctx.tool_to_server.is_empty());
        assert!(ctx.customer_id.is_none());
    }

    #[test]
    fn fingerprint_is_deterministic_and_order_independent() {
        // Same logical context built with different HashMap insertion order
        // must hash identically.
        let mut a = AgentCedarContext::empty();
        a.capabilities
            .insert("web_search".into(), serde_json::Value::Bool(true));
        a.capabilities
            .insert("file_search".into(), serde_json::Value::Bool(true));
        a.declared_tools.insert("alpha".into());
        a.declared_tools.insert("beta".into());

        let mut b = AgentCedarContext::empty();
        b.capabilities
            .insert("file_search".into(), serde_json::Value::Bool(true));
        b.capabilities
            .insert("web_search".into(), serde_json::Value::Bool(true));
        b.declared_tools.insert("beta".into());
        b.declared_tools.insert("alpha".into());

        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn fingerprint_changes_on_meaningful_edits() {
        let base = {
            let mut c = AgentCedarContext::empty();
            c.capabilities
                .insert("web_search".into(), serde_json::Value::Bool(true));
            c
        };
        let base_fp = base.fingerprint();

        // Capability removed.
        let no_cap = AgentCedarContext::empty();
        assert_ne!(base_fp, no_cap.fingerprint());

        // Capability flipped to false (must NOT be a set member → like absent).
        let cap_false = {
            let mut c = AgentCedarContext::empty();
            c.capabilities
                .insert("web_search".into(), serde_json::Value::Bool(false));
            c
        };
        assert_eq!(no_cap.fingerprint(), cap_false.fingerprint());
        assert_ne!(base_fp, cap_false.fingerprint());

        // Status flipped.
        let status_changed = {
            let mut c = base.clone();
            c.status = "suspended".into();
            c
        };
        assert_ne!(base_fp, status_changed.fingerprint());

        // Declared tool added.
        let tool_added = {
            let mut c = base.clone();
            c.declared_tools.insert("calculator".into());
            c
        };
        assert_ne!(base_fp, tool_added.fingerprint());

        // W5: governance_posture participates in the cache fingerprint. Base
        // has `None` (inherit); flipping to Observe and to Enforce must each
        // produce a DISTINCT fingerprint (so a posture change busts the
        // decision cache and the three values can't collide).
        let observe = {
            let mut c = base.clone();
            c.governance_posture = Some(GovernancePosture::Observe);
            c
        };
        let enforce = {
            let mut c = base.clone();
            c.governance_posture = Some(GovernancePosture::Enforce);
            c
        };
        assert_ne!(base_fp, observe.fingerprint(), "None → Observe must differ");
        assert_ne!(base_fp, enforce.fingerprint(), "None → Enforce must differ");
        assert_ne!(
            observe.fingerprint(),
            enforce.fingerprint(),
            "Observe and Enforce fingerprints must differ"
        );
    }

    #[test]
    fn build_entities_exposes_governance_posture_for_policies() {
        // W5: a policy gating on `principal.governance_posture == "enforce"`
        // must Allow when the context carries `Some(Enforce)`, and Deny when
        // the posture is `None` (attribute absent → `when` errors → no permit
        // matches → default-deny). Cross-plane consistency only — the
        // authoritative gate is the pre-Cedar fence.
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_src = r#"permit(principal, action, resource) when { principal.governance_posture == "enforce" };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        for (posture, want_allow) in [
            (Some("enforce"), true),
            (Some("observe"), false),
            (None, false),
        ] {
            let ctx = empty_ctx();
            let entities = build_entities(
                &principal,
                &resource,
                &make_uid("Agentum::Action", "invoke"),
                "*",
                &ctx.capabilities,
                &ctx.declared_tools,
                &ctx.status,
                &ctx.mcp_servers,
                &ctx.tool_to_server,
                None,
                posture,
                &std::collections::BTreeMap::new(),
            )
            .unwrap();
            let req = Request::new(
                principal.clone(),
                make_uid("Agentum::Action", "http.get"),
                resource.clone(),
                Context::empty(),
                None,
            )
            .unwrap();
            let resp = authorizer.is_authorized(&req, &policy_set, &entities);
            let allowed = matches!(resp.decision(), cedar_policy::Decision::Allow);
            assert_eq!(
                allowed, want_allow,
                "posture={posture:?} expected allow={want_allow}",
            );
        }
    }

    #[test]
    fn from_lookup_classifies_fail_closed() {
        // Tenant mismatch and not-found both fail closed (403); infra → 503.
        let not_found: Result<agentum_core::models::agent::Agent, agentum_core::AgentumError> =
            Err(agentum_core::AgentumError::AgentNotFound("x".into()));
        let r = agent_cedar_context_from_lookup(not_found, "tenant-a");
        assert!(matches!(r, Err((_, 403))));

        let infra: Result<agentum_core::models::agent::Agent, agentum_core::AgentumError> =
            Err(agentum_core::AgentumError::Gateway("db down".into()));
        let r = agent_cedar_context_from_lookup(infra, "tenant-a");
        assert!(matches!(r, Err((_, 503))));
    }

    #[test]
    fn build_entities_exposes_customer_id_for_per_customer_policies() {
        // R39 part B: a policy gating on `principal.customer_id == "acme"`
        // must Allow when the context carries `customer_id = Some("acme")`,
        // Deny when it carries a different value, and Deny when it is `None`
        // (the attribute is then absent → the `when` clause errors → no
        // permit matches → default-deny stands).
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_src =
            r#"permit(principal, action, resource) when { principal.customer_id == "acme" };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        for (customer_id, want_allow) in
            [(Some("acme"), true), (Some("other"), false), (None, false)]
        {
            let ctx = empty_ctx();
            let entities = build_entities(
                &principal,
                &resource,
                &make_uid("Agentum::Action", "invoke"),
                "*",
                &ctx.capabilities,
                &ctx.declared_tools,
                &ctx.status,
                &ctx.mcp_servers,
                &ctx.tool_to_server,
                customer_id,
                None,
                &std::collections::BTreeMap::new(),
            )
            .unwrap();
            let req = Request::new(
                principal.clone(),
                make_uid("Agentum::Action", "http.get"),
                resource.clone(),
                Context::empty(),
                None,
            )
            .unwrap();
            let resp = authorizer.is_authorized(&req, &policy_set, &entities);
            let got_allow = resp.decision() == cedar_policy::Decision::Allow;
            assert_eq!(
                got_allow, want_allow,
                "customer_id={customer_id:?} expected allow={want_allow}"
            );
        }
    }

    #[test]
    fn build_entities_projects_dimensions_onto_principal() {
        // Seam #4: a policy authored against `principal.<dim>` must resolve
        // the same identity dimension the request injects into
        // `context.<dim>`. A `free` user is denied and an `enterprise` user
        // allowed by `permit(...) when { principal.user_tier == "enterprise" }`.
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_src =
            r#"permit(principal, action, resource) when { principal.user_tier == "enterprise" };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        for (tier, want_allow) in [("free", false), ("enterprise", true)] {
            let ctx = empty_ctx();
            let mut dims = std::collections::BTreeMap::new();
            dims.insert("user_tier".to_string(), tier.to_string());
            let entities = build_entities(
                &principal,
                &resource,
                &make_uid("Agentum::Action", "invoke"),
                "*",
                &ctx.capabilities,
                &ctx.declared_tools,
                &ctx.status,
                &ctx.mcp_servers,
                &ctx.tool_to_server,
                None,
                None,
                &dims,
            )
            .unwrap();
            let req = Request::new(
                principal.clone(),
                make_uid("Agentum::Action", "http.get"),
                resource.clone(),
                Context::empty(),
                None,
            )
            .unwrap();
            let resp = authorizer.is_authorized(&req, &policy_set, &entities);
            let got_allow = resp.decision() == cedar_policy::Decision::Allow;
            assert_eq!(
                got_allow, want_allow,
                "user_tier={tier:?} (principal-form) expected allow={want_allow}"
            );
        }
    }

    #[test]
    fn build_entities_dimension_never_clobbers_reserved_attr() {
        // A dimension named after a reserved principal attribute (e.g.
        // `status`) must NOT overwrite the engine-owned value. The agent is
        // `active`; a spoofed `status=suspended` dimension must not flip a
        // `principal.status == "active"` permit to deny.
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_src =
            r#"permit(principal, action, resource) when { principal.status == "active" };"#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();

        let ctx = empty_ctx(); // status defaults to "active"
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("status".to_string(), "suspended".to_string());
        let entities = build_entities(
            &principal,
            &resource,
            &make_uid("Agentum::Action", "invoke"),
            "*",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            None,
            None,
            &dims,
        )
        .unwrap();
        let req = Request::new(
            principal.clone(),
            make_uid("Agentum::Action", "http.get"),
            resource.clone(),
            Context::empty(),
            None,
        )
        .unwrap();
        let resp = authorizer.is_authorized(&req, &policy_set, &entities);
        assert_eq!(
            resp.decision(),
            cedar_policy::Decision::Allow,
            "reserved `status` attribute must win over a spoofed dimension"
        );
    }

    // ─── N8: action hierarchy ────────────────────────────────────────────────

    /// Prefix → umbrella table. `:` and `.` separators both count; the bare
    /// umbrella ids and unrelated ids map to nothing.
    #[test]
    fn action_umbrella_maps_known_prefixes_only() {
        for (id, want) in [
            ("tool:Read", Some(ACTION_UMBRELLA_TOOL)),
            ("tool:Bash", Some(ACTION_UMBRELLA_TOOL)),
            ("tool.read", Some(ACTION_UMBRELLA_TOOL)),
            ("mcp.tool.call", Some(ACTION_UMBRELLA_MCP)),
            ("mcp.tools.list", Some(ACTION_UMBRELLA_MCP)),
            ("mcp.resource.read", Some(ACTION_UMBRELLA_MCP)),
            ("mcp:list_files", Some(ACTION_UMBRELLA_MCP)),
            ("llm:chat.completion", Some(ACTION_UMBRELLA_PROMPT)),
            ("prompt:chat", Some(ACTION_UMBRELLA_PROMPT)),
            // Not children of any umbrella.
            ("tool", None),
            ("mcp", None),
            ("prompt", None),
            ("tool:", None),
            ("mcp.", None),
            ("toolbox:Read", None),
            ("mcpx.tool.call", None),
            ("http.get", None),
            ("ws.connect", None),
            ("read", None),
            ("process_exec", None),
            ("", None),
        ] {
            assert_eq!(action_umbrella(id), want, "action id {id:?}");
        }
    }

    /// `permit(action in [Action::"tool"])` matches `tool:Read` once the
    /// builder emits the hierarchy, and an explicit `forbid` on `tool:Bash`
    /// still wins (forbid-overrides-permit).
    #[test]
    fn build_entities_places_tool_child_under_tool_umbrella() {
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_src = r#"
            permit(principal, action in [Agentum::Action::"prompt", Agentum::Action::"tool", Agentum::Action::"mcp"], resource);
            forbid(principal, action == Agentum::Action::"tool:Bash", resource);
        "#;
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let authorizer = Authorizer::new();
        let ctx = empty_ctx();

        let decide = |action_id: &str| {
            let action = make_uid("Agentum::Action", action_id);
            let entities = build_entities(
                &principal,
                &resource,
                &action,
                "*",
                &ctx.capabilities,
                &ctx.declared_tools,
                &ctx.status,
                &ctx.mcp_servers,
                &ctx.tool_to_server,
                None,
                None,
                &std::collections::BTreeMap::new(),
            )
            .unwrap();
            let req = Request::new(
                principal.clone(),
                action,
                resource.clone(),
                Context::empty(),
                None,
            )
            .unwrap();
            authorizer
                .is_authorized(&req, &policy_set, &entities)
                .decision()
        };

        assert_eq!(decide("tool:Read"), cedar_policy::Decision::Allow);
        assert_eq!(decide("tool:Bash"), cedar_policy::Decision::Deny);
        assert_eq!(decide("mcp.tool.call"), cedar_policy::Decision::Allow);
        assert_eq!(decide("llm:chat.completion"), cedar_policy::Decision::Allow);
        // Unrelated ids are not umbrella children.
        assert_eq!(decide("http.get"), cedar_policy::Decision::Deny);
        assert_eq!(decide("toolbox:Read"), cedar_policy::Decision::Deny);
    }

    /// The hierarchy-only builder (used when no `AgentCedarContext` is
    /// available) yields the same umbrella membership, and an empty set for
    /// ids without an umbrella.
    #[test]
    fn action_hierarchy_entities_standalone_matches_umbrella_policy() {
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_set = PolicySet::from_str(
            r#"permit(principal, action in [Agentum::Action::"mcp"], resource);"#,
        )
        .unwrap();
        let authorizer = Authorizer::new();

        let mcp = make_uid("Agentum::Action", "mcp.tools.list");
        let entities = action_hierarchy_entities(&mcp).unwrap();
        let req = Request::new(
            principal.clone(),
            mcp,
            resource.clone(),
            Context::empty(),
            None,
        )
        .unwrap();
        assert_eq!(
            authorizer
                .is_authorized(&req, &policy_set, &entities)
                .decision(),
            cedar_policy::Decision::Allow
        );

        // R23 §1.2 gave `http.<method>` ancestors of its own (`http:get`,
        // `http`); it is still not under `mcp`.
        let http = make_uid("Agentum::Action", "http.get");
        let http_entities = action_hierarchy_entities(&http).unwrap();
        assert!(!http_entities.is_ancestor_of(&make_uid("Agentum::Action", "mcp"), &http));
        let http_req = Request::new(
            principal.clone(),
            http,
            resource.clone(),
            Context::empty(),
            None,
        )
        .unwrap();
        assert_eq!(
            authorizer
                .is_authorized(&http_req, &policy_set, &http_entities)
                .decision(),
            cedar_policy::Decision::Deny
        );

        // An action with no ancestors at all.
        let plain = make_uid("Agentum::Action", "ws.connect");
        assert!(action_hierarchy_entities_json(&plain).unwrap().is_empty());
        let entities = action_hierarchy_entities(&plain).unwrap();
        let req = Request::new(principal, plain, resource, Context::empty(), None).unwrap();
        assert_eq!(
            authorizer
                .is_authorized(&req, &policy_set, &entities)
                .decision(),
            cedar_policy::Decision::Deny
        );
    }

    // ─── Task 2b fix round 1: shell sub-actions leave the `tool` umbrella ────

    #[test]
    fn shell_sub_actions_are_not_tool_umbrella_children() {
        for id in [
            "tool:bash:curl",
            "tool:bash:kubectl:get",
            "tool:Bash:grep",
            "tool:bash:*",
            "tool::x",
        ] {
            assert_eq!(action_umbrella(id), None, "{id:?} must not join `tool`");
        }
        // Non-shell tool actions keep their membership.
        assert_eq!(action_umbrella("tool:bash"), Some(ACTION_UMBRELLA_TOOL));
        assert_eq!(action_umbrella("tool:Read"), Some(ACTION_UMBRELLA_TOOL));
    }

    #[test]
    fn shell_sub_action_umbrella_is_opt_in_star() {
        // R23 §1.2: the nearest parent of a command is now its
        // per-program group node; `tool:<tool>:*` is still above it, and
        // is itself under the new `program` umbrella.
        for (id, want) in [
            ("tool:bash:curl", Some("tool:bash:curl:*")),
            ("tool:bash:kubectl:get", Some("tool:bash:kubectl:*")),
            ("tool:Bash:grep", Some("tool:Bash:grep:*")),
            ("tool:bash", None),
            ("tool:bash:*", Some("program")),
            ("tool:bash:kubectl:*", Some("tool:bash:*")),
            ("tool::x", None),
            ("tool.read", None),
            ("tool:", None),
            ("mcp:a:b", None),
            ("", None),
        ] {
            assert_eq!(shell_sub_action_umbrella(id).as_deref(), want, "{id:?}");
        }
    }

    fn decide_with(policy_src: &str, action_id: &str) -> cedar_policy::Decision {
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let ctx = empty_ctx();
        let action = make_uid("Agentum::Action", action_id);
        let entities = build_entities(
            &principal,
            &resource,
            &action,
            "*",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            None,
            None,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let req = Request::new(principal, action, resource, Context::empty(), None).unwrap();
        Authorizer::new()
            .is_authorized(&req, &policy_set, &entities)
            .decision()
    }

    /// The `tool` umbrella (`action in [prompt, tool, mcp]`) plus a
    /// `tool:bash` permit must NOT permit any shell command. (The shipped
    /// endpoint default template additionally opts the default shell tools
    /// into `tool:<tool>:*` for back-compat; this pins the umbrella alone.)
    #[test]
    fn endpoint_default_template_does_not_permit_shell_commands() {
        let policy = r#"
            permit(principal, action in [Agentum::Action::"prompt", Agentum::Action::"tool", Agentum::Action::"mcp"], resource);
            permit(principal, action == Agentum::Action::"tool:bash", resource);
        "#;
        use cedar_policy::Decision::{Allow, Deny};
        assert_eq!(decide_with(policy, "tool:bash:curl"), Deny);
        assert_eq!(decide_with(policy, "tool:bash:kubectl:get"), Deny);
        assert_eq!(decide_with(policy, "tool:bash"), Allow);
        assert_eq!(decide_with(policy, "tool:Read"), Allow);
        assert_eq!(decide_with(policy, "tool:bash:*"), Deny);
    }

    /// `Action::"tool:bash:*"` is the deliberate allow-all-commands hatch, and
    /// an explicit `forbid` still beats it.
    #[test]
    fn tool_bash_star_escape_hatch_and_forbid_wins() {
        use cedar_policy::Decision::{Allow, Deny};
        let star = r#"permit(principal, action in [Agentum::Action::"tool:bash:*"], resource);"#;
        assert_eq!(decide_with(star, "tool:bash:curl"), Allow);
        assert_eq!(decide_with(star, "tool:bash:kubectl:delete"), Allow);
        assert_eq!(
            decide_with(star, "tool:Bash:curl"),
            Deny,
            "casing scopes the hatch"
        );
        assert_eq!(
            decide_with(star, "tool:bash"),
            Deny,
            "the hatch is not the tool action"
        );
        let with_forbid = r#"
            permit(principal, action in [Agentum::Action::"tool:bash:*"], resource);
            forbid(principal, action == Agentum::Action::"tool:bash:curl", resource);
        "#;
        assert_eq!(decide_with(with_forbid, "tool:bash:curl"), Deny);
        assert_eq!(decide_with(with_forbid, "tool:bash:grep"), Allow);
    }

    // ─── R01 §3.1: aws / remote action hierarchy ────────────────────────────

    /// The chains documented before R23, in order, without the nodes R23
    /// added. `existing` must be a subsequence of the new chain: no edge an
    /// existing policy relies on is gone.
    fn is_subsequence(existing: &[&str], chain: &[String]) -> bool {
        let mut rest = chain.iter();
        existing.iter().all(|want| rest.any(|got| got == want))
    }

    #[test]
    fn shell_sub_action_ancestors_chains() {
        let chain = |id: &str| shell_sub_action_ancestors(id);
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Local forms: R23 adds the per-program group node and `program`.
        assert_eq!(
            chain("tool:bash:cat"),
            v(&["tool:bash:cat:*", "tool:bash:*", "program"])
        );
        assert_eq!(
            chain("tool:bash:kubectl:get"),
            v(&["tool:bash:kubectl:*", "tool:bash:*", "program"])
        );
        assert_eq!(
            chain("tool:bash:aws:ssm"),
            v(&["tool:bash:aws:*", "tool:bash:*", "program"])
        );
        // aws op.
        assert_eq!(
            chain("tool:bash:aws:ssm:send-command"),
            v(&[
                "tool:bash:aws:ssm",
                "tool:bash:aws:*",
                "tool:bash:*",
                "program"
            ])
        );
        // Remote forms for every via.
        for via in ["@ssm", "@ssh", "@kexec", "@container"] {
            assert_eq!(
                chain(&format!("tool:bash:{via}:cat")),
                v(&[
                    &format!("tool:bash:{via}:cat:*"),
                    &format!("tool:bash:{via}:*"),
                    "tool:bash:*",
                    "program"
                ]),
                "{via}"
            );
            assert_eq!(
                chain(&format!("tool:bash:{via}:kubectl:get")),
                v(&[
                    &format!("tool:bash:{via}:kubectl:*"),
                    &format!("tool:bash:{via}:*"),
                    "tool:bash:*",
                    "program"
                ]),
                "{via}"
            );
            assert_eq!(
                chain(&format!("tool:bash:{via}:*")),
                v(&["tool:bash:*", "program"]),
                "{via}"
            );
        }
        // Nested remote.
        assert_eq!(
            chain("tool:bash:@ssm:@ssh:df"),
            v(&[
                "tool:bash:@ssm:@ssh:df:*",
                "tool:bash:@ssm:@ssh:*",
                "tool:bash:@ssm:*",
                "tool:bash:*",
                "program"
            ])
        );
        assert_eq!(
            chain("tool:bash:@ssm:@ssh:*"),
            v(&["tool:bash:@ssm:*", "tool:bash:*", "program"])
        );
        // Remote aws.
        assert_eq!(
            chain("tool:bash:@ssm:aws:ec2:describe-instances"),
            v(&[
                "tool:bash:@ssm:aws:ec2",
                "tool:bash:@ssm:aws:*",
                "tool:bash:@ssm:*",
                "tool:bash:*",
                "program"
            ])
        );
        // The new group nodes have parents of their own.
        assert_eq!(chain("tool:bash:*"), v(&["program"]));
        assert_eq!(chain("tool:bash:kubectl:*"), v(&["tool:bash:*", "program"]));
        // No parents.
        for id in [
            "tool:bash:@unanalyzable",
            "tool:bash:@ssm:@unanalyzable",
            "tool:bash",
            "tool::x",
            "mcp:a:b",
            // Not program ids: an MCP id and a malformed group.
            "tool:mcp:github:create_issue",
            "tool:bash:kubectl:*:x",
        ] {
            assert!(chain(id).is_empty(), "{id:?}");
        }
        assert_eq!(
            shell_sub_action_umbrella("tool:bash:@ssm:cat").as_deref(),
            Some("tool:bash:@ssm:cat:*")
        );
    }

    /// R23: every chain that was documented before R23 survives, in order,
    /// inside the new chain, and no chain reaches `tool`.
    #[test]
    fn pre_r23_chains_are_subsequences_of_the_new_chains() {
        for (id, existing) in [
            ("tool:t:ls", &["tool:t:*"][..]),
            ("tool:t:kubectl:get", &["tool:t:*"][..]),
            (
                "tool:t:aws:ssm:send-command",
                &["tool:t:aws:ssm", "tool:t:*"][..],
            ),
            ("tool:t:@ssm:ls", &["tool:t:@ssm:*", "tool:t:*"][..]),
            (
                "tool:t:@ssm:aws:ec2:describe-instances",
                &["tool:t:@ssm:aws:ec2", "tool:t:@ssm:*", "tool:t:*"][..],
            ),
            (
                "tool:t:@ssm:@ssh:df",
                &["tool:t:@ssm:@ssh:*", "tool:t:@ssm:*", "tool:t:*"][..],
            ),
            ("tool:t:@ssm:@ssh:*", &["tool:t:@ssm:*", "tool:t:*"][..]),
        ] {
            let chain = shell_sub_action_ancestors(id);
            assert!(is_subsequence(existing, &chain), "{id}: {chain:?}");
            assert!(!chain.iter().any(|a| a == "tool"), "{id}: {chain:?}");
        }
    }

    #[test]
    fn action_hierarchy_entities_carry_full_chain() {
        let uid = make_uid("Agentum::Action", "tool:bash:@ssm:@ssh:df");
        let records = action_hierarchy_entities_json(&uid).unwrap();
        // The request and its five ancestors (R23 added `…:df:*` and
        // `program` to the three R01 nodes).
        assert_eq!(records.len(), 6);
        let ents = action_hierarchy_entities(&uid).unwrap();
        // Cedar's transitive closure puts every ancestor above the action.
        for anc in [
            "tool:bash:@ssm:@ssh:df:*",
            "tool:bash:@ssm:@ssh:*",
            "tool:bash:@ssm:*",
            "tool:bash:*",
            "program",
        ] {
            assert!(
                ents.is_ancestor_of(&make_uid("Agentum::Action", anc), &uid),
                "{anc}"
            );
        }
        let none = make_uid("Agentum::Action", "tool:bash:@unanalyzable");
        assert!(action_hierarchy_entities_json(&none).unwrap().is_empty());
    }

    #[test]
    fn cedar_tool_star_covers_every_form_except_unanalyzable() {
        use cedar_policy::Decision::{Allow, Deny};
        let p = r#"permit(principal, action in [Agentum::Action::"tool:bash:*"], resource);"#;
        for id in [
            "tool:bash:cat",
            "tool:bash:kubectl:get",
            "tool:bash:aws:ec2:describe-instances",
            "tool:bash:aws:ssm:send-command",
            "tool:bash:@ssm:cat",
            "tool:bash:@ssm:@ssh:df",
            "tool:bash:@ssm:aws:ec2:describe-instances",
            "tool:bash:@ssh:ls",
            "tool:bash:@kexec:ls",
            "tool:bash:@container:ls",
            "tool:bash:@ssm:*",
            "tool:bash:@ssm:@ssh:*",
        ] {
            assert_eq!(decide_with(p, id), Allow, "{id}");
        }
        assert_eq!(decide_with(p, "tool:bash:@unanalyzable"), Deny);
        assert_eq!(decide_with(p, "tool:bash:@ssm:@unanalyzable"), Deny);
    }

    #[test]
    fn cedar_service_node_permit_is_scoped_to_that_service() {
        use cedar_policy::Decision::{Allow, Deny};
        let p = r#"permit(principal, action in [Agentum::Action::"tool:bash:aws:ssm"], resource);"#;
        assert_eq!(decide_with(p, "tool:bash:aws:ssm:send-command"), Allow);
        assert_eq!(decide_with(p, "tool:bash:aws:ec2:describe-instances"), Deny);
        assert_eq!(decide_with(p, "tool:bash:@ssm:aws:ssm:send-command"), Deny);
        let remote = r#"permit(principal, action in [Agentum::Action::"tool:bash:@ssm:aws:ec2"], resource);"#;
        assert_eq!(
            decide_with(remote, "tool:bash:@ssm:aws:ec2:describe-instances"),
            Allow
        );
        assert_eq!(
            decide_with(remote, "tool:bash:aws:ec2:describe-instances"),
            Deny
        );
    }

    #[test]
    fn cedar_via_star_covers_remote_not_local() {
        use cedar_policy::Decision::{Allow, Deny};
        let p = r#"permit(principal, action in [Agentum::Action::"tool:bash:@ssm:*"], resource);"#;
        assert_eq!(decide_with(p, "tool:bash:@ssm:cat"), Allow);
        assert_eq!(decide_with(p, "tool:bash:@ssm:@ssh:df"), Allow);
        assert_eq!(
            decide_with(p, "tool:bash:@ssm:aws:ec2:describe-instances"),
            Allow
        );
        assert_eq!(decide_with(p, "tool:bash:cat"), Deny);
        assert_eq!(decide_with(p, "tool:bash:@ssh:cat"), Deny);
        assert_eq!(decide_with(p, "tool:bash:@unanalyzable"), Deny);
        // Nested star is narrower than its parent star.
        let nested =
            r#"permit(principal, action in [Agentum::Action::"tool:bash:@ssm:@ssh:*"], resource);"#;
        assert_eq!(decide_with(nested, "tool:bash:@ssm:@ssh:df"), Allow);
        assert_eq!(decide_with(nested, "tool:bash:@ssm:df"), Deny);
    }

    #[test]
    fn cedar_via_star_forbid_beats_tool_star_permit() {
        use cedar_policy::Decision::{Allow, Deny};
        let p = r#"
            permit(principal, action in [Agentum::Action::"tool:bash:*"], resource);
            forbid(principal, action in [Agentum::Action::"tool:bash:@ssm:*"], resource);
        "#;
        assert_eq!(decide_with(p, "tool:bash:@ssm:cat"), Deny);
        assert_eq!(
            decide_with(p, "tool:bash:@ssm:aws:ec2:describe-instances"),
            Deny
        );
        assert_eq!(decide_with(p, "tool:bash:cat"), Allow);
        assert_eq!(decide_with(p, "tool:bash:@ssh:cat"), Allow);
    }

    #[test]
    fn cedar_exact_match_only_matches_itself() {
        use cedar_policy::Decision::{Allow, Deny};
        let p = r#"permit(principal, action == Agentum::Action::"tool:bash:@ssm:cat", resource);"#;
        assert_eq!(decide_with(p, "tool:bash:@ssm:cat"), Allow);
        assert_eq!(decide_with(p, "tool:bash:@ssm:ls"), Deny);
        assert_eq!(decide_with(p, "tool:bash:cat"), Deny);
        assert_eq!(decide_with(p, "tool:bash:@ssm:@ssh:cat"), Deny);
    }

    #[test]
    fn cedar_unanalyzable_needs_explicit_permit() {
        use cedar_policy::Decision::{Allow, Deny};
        let star = r#"permit(principal, action in [Agentum::Action::"tool:bash:*"], resource);"#;
        assert_eq!(decide_with(star, "tool:bash:@unanalyzable"), Deny);
        let explicit =
            r#"permit(principal, action == Agentum::Action::"tool:bash:@unanalyzable", resource);"#;
        assert_eq!(decide_with(explicit, "tool:bash:@unanalyzable"), Allow);
        assert_eq!(decide_with(explicit, "tool:bash:cat"), Deny);
        let via_in = r#"permit(principal, action in [Agentum::Action::"tool:bash:@unanalyzable"], resource);"#;
        assert_eq!(decide_with(via_in, "tool:bash:@unanalyzable"), Allow);
    }

    #[test]
    fn cedar_bare_bin_permit_never_covers_verb_or_remote() {
        use cedar_policy::Decision::{Allow, Deny};
        let p = r#"permit(principal, action == Agentum::Action::"tool:bash:kubectl", resource);"#;
        assert_eq!(decide_with(p, "tool:bash:kubectl"), Allow);
        assert_eq!(decide_with(p, "tool:bash:kubectl:get-secrets"), Deny);
        assert_eq!(decide_with(p, "tool:bash:@ssm:kubectl"), Deny);
    }

    // ── R23 §1.2: the action DAG ──────────────────────────────────────

    /// Decide `policy_src` for a request whose context is `context`
    /// (entities from [`build_entities_for`]; the Cedar context itself is
    /// empty, the policies here only test the action scope).
    fn decide_for(
        policy_src: &str,
        action_id: &str,
        context: &serde_json::Value,
    ) -> cedar_policy::Decision {
        let principal = make_uid("Agentum::Agent", "agent-1");
        let resource = make_uid("Agentum::Resource", "*");
        let policy_set = PolicySet::from_str(policy_src).unwrap();
        let ctx = empty_ctx();
        let action = make_uid("Agentum::Action", action_id);
        let entities = build_entities_for(
            &principal,
            &resource,
            &action,
            "*",
            &ctx.capabilities,
            &ctx.declared_tools,
            &ctx.status,
            &ctx.mcp_servers,
            &ctx.tool_to_server,
            None,
            None,
            &std::collections::BTreeMap::new(),
            context,
        )
        .unwrap();
        // The action-only builder must agree with the full one.
        let action_only = action_hierarchy_entities_for(&action, context).unwrap();
        let req = Request::new(principal, action, resource, Context::empty(), None).unwrap();
        let full = Authorizer::new()
            .is_authorized(&req, &policy_set, &entities)
            .decision();
        let bare = Authorizer::new()
            .is_authorized(&req, &policy_set, &action_only)
            .decision();
        assert_eq!(full, bare, "{action_id}: the two builders disagree");
        full
    }

    fn mcp_context(server: &str, tool: &str) -> serde_json::Value {
        serde_json::json!({ "mcp": { "server": server, "tool": tool } })
    }

    /// A wire request (`tool:mcp__github__create_issue`, the endpoint
    /// gate's `tool:create_issue`, `mcp.tool.call`) is a member of the
    /// canonical chain of the REGISTERED server its context names, and of
    /// nothing a client merely calls "github".
    #[test]
    fn mcp_wire_request_is_member_of_canonical() {
        use cedar_policy::Decision::{Allow, Deny};
        let group =
            r#"permit(principal, action in Agentum::Action::"tool:mcp:github:*", resource);"#;
        let exact = r#"permit(principal, action in [Agentum::Action::"tool:mcp:github:create_issue"], resource);"#;
        let root = r#"permit(principal, action in Agentum::Action::"tool:mcp:*", resource);"#;
        let registered = mcp_context("github", "create_issue");
        let unregistered = mcp_context("~github", "create_issue");
        for action in [
            "tool:mcp__github__create_issue",
            "tool:create_issue",
            "tool:create_issue_mcp_github",
            "mcp.tool.call",
        ] {
            assert_eq!(decide_for(group, action, &registered), Allow, "{action}");
            assert_eq!(decide_for(exact, action, &registered), Allow, "{action}");
            assert_eq!(decide_for(root, action, &registered), Allow, "{action}");
            // `~github`: the client's name for a server that is not
            // registered never satisfies a rule on the registered name.
            assert_eq!(decide_for(group, action, &unregistered), Deny, "{action}");
            assert_eq!(decide_for(exact, action, &unregistered), Deny, "{action}");
            // …but it is still an MCP call for a rule on every MCP tool.
            assert_eq!(decide_for(root, action, &unregistered), Allow, "{action}");
        }
        // Another tool of the same server is under the group, not the id.
        let other = mcp_context("github", "delete_repo");
        assert_eq!(decide_for(group, "mcp.tool.call", &other), Allow);
        assert_eq!(decide_for(exact, "mcp.tool.call", &other), Deny);
        // Another server.
        let gitlab = mcp_context("gitlab", "create_issue");
        assert_eq!(decide_for(group, "mcp.tool.call", &gitlab), Deny);
    }

    /// A canonical MCP id is never a request action (R23 §1.1). A request
    /// that carries one (the SDK route builds `tool:<name>` from the
    /// caller's tool name, and `mcp:github:create_issue` is a name anyone
    /// can choose) is a tool name like any other: it does not reach the
    /// registered server's chain from its id alone.
    #[test]
    fn canonical_id_sent_as_a_request_is_a_plain_tool_name() {
        use cedar_policy::Decision::{Allow, Deny};
        let group =
            r#"permit(principal, action in Agentum::Action::"tool:mcp:github:*", resource);"#;
        let root = r#"permit(principal, action in Agentum::Action::"tool:mcp:*", resource);"#;
        let tool = r#"permit(principal, action in Agentum::Action::"tool", resource);"#;
        let id = "tool:mcp:github:create_issue";
        for context in [serde_json::Value::Null, serde_json::json!({})] {
            assert_eq!(decide_for(group, id, &context), Deny);
            assert_eq!(decide_for(root, id, &context), Deny);
            assert_eq!(decide_for(tool, id, &context), Allow);
            // A group id sent as a request: not under the root either
            // (`in` on the id itself is reflexive in Cedar, whatever the
            // entities say).
            assert_eq!(decide_for(root, "tool:mcp:github:*", &context), Deny);
            assert_eq!(decide_for(tool, "tool:mcp:github:*", &context), Allow);
            assert_eq!(decide_for(tool, "tool:mcp:*", &context), Allow);
        }
        // A plane that resolved the call through its registry says so in
        // the context; that, not the name, places it.
        assert_eq!(
            decide_for(group, id, &mcp_context("github", "create_issue")),
            Allow
        );
        assert_eq!(
            decide_for(group, id, &mcp_context("gitlab", "create_issue")),
            Deny
        );
        assert_eq!(action_umbrella(id), Some("tool"));

        // The edges never close a loop, also when the identity's chain
        // passes through the id the request carries.
        for (action, server, tool_name) in [
            (id, "github", "create_issue"),
            ("tool:mcp:github:*", "github", "create_issue"),
            ("tool:mcp:*", "github", "create_issue"),
        ] {
            let uid = EntityUid::from_type_name_and_id(
                "Agentum::Action".parse().unwrap(),
                cedar_policy::EntityId::new(action),
            );
            let context = mcp_context(server, tool_name);
            assert!(
                action_hierarchy_entities_for(&uid, &context).is_ok(),
                "{action}"
            );
            let records = action_hierarchy_entities_json_for(&uid, &context).unwrap();
            let mut parents: HashMap<String, Vec<String>> = HashMap::new();
            for record in &records {
                let me = record["uid"]["id"].as_str().unwrap().to_string();
                let up = record["parents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p["id"].as_str().unwrap().to_string())
                    .collect();
                parents.insert(me, up);
            }
            // Walk up from the request: never back to it.
            let mut todo = parents.get(action).cloned().unwrap_or_default();
            let mut seen: HashSet<String> = HashSet::new();
            while let Some(node) = todo.pop() {
                assert_ne!(node, action, "{records:#?}");
                if seen.insert(node.clone()) {
                    todo.extend(parents.get(&node).cloned().unwrap_or_default());
                }
            }
        }
    }

    /// Without an identity in the context a wire name only places the call
    /// under `~<client name>`: a forbid on every MCP tool still applies, a
    /// permit on a registered server does not.
    #[test]
    fn mcp_wire_name_without_identity_is_unregistered() {
        use cedar_policy::Decision::{Allow, Deny};
        let group =
            r#"permit(principal, action in Agentum::Action::"tool:mcp:github:*", resource);"#;
        let root = r#"permit(principal, action in Agentum::Action::"tool:mcp:*", resource);"#;
        let tilde =
            r#"permit(principal, action in Agentum::Action::"tool:mcp:~github:*", resource);"#;
        let action = "tool:mcp__github__create_issue";
        for context in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({ "mcp": { "server": "", "tool": "" } }),
            serde_json::json!({ "mcp": "github" }),
            serde_json::json!({ "mcp": { "server": "github" } }),
        ] {
            assert_eq!(decide_for(group, action, &context), Deny, "{context}");
            assert_eq!(decide_for(root, action, &context), Allow, "{context}");
            assert_eq!(decide_for(tilde, action, &context), Allow, "{context}");
        }
        // The context-less builders are the same as a null context.
        assert_eq!(decide_with(group, action), Deny);
        assert_eq!(decide_with(root, action), Allow);
        // `mcp.tool.call` carries no name: without an identity it is under
        // `mcp` only.
        assert_eq!(decide_with(root, "mcp.tool.call"), Deny);
    }

    /// The canonical MCP chain is under neither `tool` nor `mcp`, and the
    /// wire umbrellas are unchanged: a permit on an old umbrella covers
    /// exactly what it covered before R23.
    #[test]
    fn mcp_canonical_chain_keeps_the_wire_umbrellas() {
        use cedar_policy::Decision::{Allow, Deny};
        let tool = r#"permit(principal, action in Agentum::Action::"tool", resource);"#;
        let mcp = r#"permit(principal, action in Agentum::Action::"mcp", resource);"#;
        let ctx = mcp_context("github", "create_issue");
        assert_eq!(
            decide_for(tool, "tool:mcp__github__create_issue", &ctx),
            Allow
        );
        assert_eq!(
            decide_for(mcp, "tool:mcp__github__create_issue", &ctx),
            Deny
        );
        assert_eq!(decide_for(mcp, "mcp.tool.call", &ctx), Allow);
        assert_eq!(decide_for(tool, "mcp.tool.call", &ctx), Deny);
        // A forbid on the canonical group beats the umbrella permit.
        let both = r#"
            permit(principal, action in Agentum::Action::"tool", resource);
            forbid(principal, action in Agentum::Action::"tool:mcp:github:*", resource);
        "#;
        assert_eq!(
            decide_for(both, "tool:mcp__github__create_issue", &ctx),
            Deny
        );
        assert_eq!(
            decide_for(both, "tool:Read", &serde_json::Value::Null),
            Allow
        );
    }

    /// A program run by an MCP shell tool keeps the program chain alone;
    /// the base request of the same call carries the canonical chain.
    #[test]
    fn program_of_an_mcp_shell_tool_is_not_under_the_canonical_chain() {
        use cedar_policy::Decision::{Allow, Deny};
        let canonical =
            r#"permit(principal, action in Agentum::Action::"tool:mcp:ops:*", resource);"#;
        let program = r#"permit(principal, action in Agentum::Action::"program", resource);"#;
        let ctx = mcp_context("ops", "ssm_run");
        assert_eq!(decide_for(canonical, "tool:ssm_run", &ctx), Allow);
        assert_eq!(decide_for(canonical, "tool:ssm_run:@ssm:ls", &ctx), Deny);
        assert_eq!(decide_for(program, "tool:ssm_run:@ssm:ls", &ctx), Allow);
        assert_eq!(decide_for(program, "tool:ssm_run", &ctx), Deny);
    }

    /// The per-program group nodes and the `program` umbrella (R23 §1.2).
    #[test]
    fn cedar_program_group_nodes() {
        use cedar_policy::Decision::{Allow, Deny};
        let kubectl =
            r#"permit(principal, action in Agentum::Action::"tool:bash:kubectl:*", resource);"#;
        assert_eq!(decide_with(kubectl, "tool:bash:kubectl:get"), Allow);
        assert_eq!(decide_with(kubectl, "tool:bash:kubectl"), Allow);
        assert_eq!(decide_with(kubectl, "tool:bash:kubectl:rollout"), Allow);
        assert_eq!(decide_with(kubectl, "tool:bash:helm:list"), Deny);
        // A remote kubectl is under the remote group node, not the local one.
        assert_eq!(decide_with(kubectl, "tool:bash:@ssm:kubectl:get"), Deny);
        assert_eq!(decide_with(kubectl, "tool:Bash:kubectl:get"), Deny);
        assert_eq!(decide_with(kubectl, "tool:bash:@unanalyzable"), Deny);

        let remote = r#"permit(principal, action in Agentum::Action::"tool:bash:@ssm:systemctl:*", resource);"#;
        assert_eq!(
            decide_with(remote, "tool:bash:@ssm:systemctl:status"),
            Allow
        );
        assert_eq!(decide_with(remote, "tool:bash:systemctl:status"), Deny);

        let aws = r#"permit(principal, action in Agentum::Action::"tool:bash:aws:*", resource);"#;
        assert_eq!(decide_with(aws, "tool:bash:aws:ssm:send-command"), Allow);
        assert_eq!(decide_with(aws, "tool:bash:aws:ssm"), Allow);
        assert_eq!(decide_with(aws, "tool:bash:aws"), Allow);
        assert_eq!(decide_with(aws, "tool:bash:kubectl:get"), Deny);

        let program = r#"permit(principal, action in Agentum::Action::"program", resource);"#;
        for id in [
            "tool:bash:ls",
            "tool:Bash:kubectl:get",
            "tool:bash:@ssm:@ssh:df",
            "tool:bash:aws:ssm:send-command",
        ] {
            assert_eq!(decide_with(program, id), Allow, "{id}");
        }
        for id in [
            "tool:bash",
            "tool:Read",
            "tool:bash:@unanalyzable",
            "mcp.tool.call",
        ] {
            assert_eq!(decide_with(program, id), Deny, "{id}");
        }
        // `tool` never covers a program request (unchanged).
        let tool = r#"permit(principal, action in Agentum::Action::"tool", resource);"#;
        assert_eq!(decide_with(tool, "tool:bash:kubectl:get"), Deny);
    }

    /// `http.<method>` is under the canonical `http:<method>` and the new
    /// `http` umbrella; nothing else joins them.
    #[test]
    fn cedar_http_canonical_and_umbrella() {
        use cedar_policy::Decision::{Allow, Deny};
        let get = r#"permit(principal, action in Agentum::Action::"http:get", resource);"#;
        let http = r#"permit(principal, action in Agentum::Action::"http", resource);"#;
        assert_eq!(decide_with(get, "http.get"), Allow);
        assert_eq!(decide_with(get, "http.post"), Deny);
        assert_eq!(decide_with(http, "http.post"), Allow);
        assert_eq!(decide_with(http, "tool:Read"), Deny);
        assert_eq!(decide_with(http, "ws.connect"), Deny);
    }
}
