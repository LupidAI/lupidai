//! Declarative rule → Cedar source compiler.
//!
//! The compiler is a pure string builder; it does not depend on `cedar-policy`.
//! Cedar parse errors (if any) surface when the emitted source is loaded by
//! `agentum-authz::PolicyEngine::load_inline`. DSL-level errors (invalid input,
//! unsafe characters) are returned as `CompileError`.

use std::collections::BTreeMap;

use agentum_policy_model::action::{
    canonical_mcp, canonical_mcp_server_group, classify, tool_action, valid_name_segment,
    valid_program_segment, validate_action_id, Family, IdKind, McpIdentity, MCP_ROOT,
    RESERVED_TOOL_NAME_MCP, UMBRELLA_PROGRAM, UMBRELLA_TOOL, UNREGISTERED_PREFIX,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::facts::{compile_fact_condition, FactCondition};
use crate::templates;

// ─── Input types ───────────────────────────────────────────────────────────

/// A declarative policy for a single agent, composed of ordered rules plus an
/// optional role-based shortcut section.
///
/// Rules are re-ordered on compile so every `forbid` appears before the first
/// `permit` — matching Cedar's evaluation convention (forbid-wins) and keeping
/// hand-reviewable output stable regardless of caller input order.
///
/// When `roles` is non-empty the compiler expands each role into the same
/// `DeclarativeRule` shape (injecting a `when_user` attribute check on the
/// configured role field) before emitting Cedar. Role-derived rules are
/// concatenated **after** the explicit `rules` vector, so an explicit rule and
/// a role-expanded rule never stomp each other — they both appear in the
/// output and forbid-over-permit precedence is preserved per-request.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeclarativePolicySpec {
    pub agent_id: String,
    #[serde(default)]
    pub rules: Vec<DeclarativeRule>,
    /// Role → definition map. Role names become the literal compared against
    /// `context.user.attributes[<user_role_field>]`. Empty or omitted map
    /// means "no role shortcuts" — legacy behaviour.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, RoleDefinition>,
    /// Attribute key on `context.user.attributes` that holds the caller's role
    /// string. Defaults to `"role"` when absent — matches the convention used
    /// by the existing attribute-equals tests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_role_field: Option<String>,
}

/// The five HTTP methods currently mapped by the gateway enforcer
/// (`crates/agentum-gateway/src/enforcer.rs::http_action_str`), plus the
/// `Any` wildcard variant which compiles to an `action in
/// [...]` scope listing every specific verb. Non-standard verbs (`OPTIONS`,
/// `HEAD`, `CONNECT`, custom) are out of scope for `Any` — developers who
/// need them can still hand-write Cedar via the back-compat surface
/// or use `DeclarativeRule::AllActions`.
///
/// Wire strings: `"GET"` / `"POST"` / `"PUT"` / `"DELETE"` / `"PATCH"` for
/// the specific verbs, `"*"` for `Any`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    #[serde(rename = "*")]
    Any,
}

impl HttpMethod {
    /// The specific Cedar action strings covered by this method pattern.
    /// `Any` returns all five; specific verbs return a single element.
    pub(crate) fn cedar_actions(self) -> &'static [&'static str] {
        match self {
            HttpMethod::Get => &["http.get"],
            HttpMethod::Post => &["http.post"],
            HttpMethod::Put => &["http.put"],
            HttpMethod::Delete => &["http.delete"],
            HttpMethod::Patch => &["http.patch"],
            HttpMethod::Any => &[
                "http.get",
                "http.post",
                "http.put",
                "http.delete",
                "http.patch",
            ],
        }
    }
}

/// Trust level a user-gating rule can require. Mirrors the wire strings emitted
/// by `agentum-identity::UserTrust::as_str` (`trusted` | `verified` | `service`).
///
/// Defined locally rather than imported from `agentum-identity` to keep this
/// crate dependency-light — `agentum-identity` pulls aes-gcm, jsonwebtoken,
/// reqwest, sqlx, etc., none of which a pure-string-building compiler needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserTrust {
    Trusted,
    Verified,
    Service,
}

impl UserTrust {
    fn as_str(self) -> &'static str {
        match self {
            UserTrust::Trusted => "trusted",
            UserTrust::Verified => "verified",
            UserTrust::Service => "service",
        }
    }
}

/// A single declarative authorization rule: an HTTP outbound, an MCP tool
/// call, a tool call, a program run, or "everything". Each rule compiles to
/// exactly one Cedar `permit`/`forbid` statement. Additional conditions (path
/// globs, MCP server, user attributes, fact conditions) become `when { … }`
/// clauses joined with `&&`; the `unless` fact conditions of a rule become one
/// `unless { … }` clause joined with `||`.
///
/// **Capability gate.** Every variant carries `capability_required`. When
/// set, the rule also requires `principal.capabilities.contains("<id>")`
/// (the agent's effective capabilities, a Cedar `Set<String>`). Absent,
/// `null` and blank all mean "no gate".
///
/// **HITL escalation.** Every variant also carries a
/// `require_approval: bool` + optional `approval_config`. When
/// `require_approval = true`, the rule MUST be a forbid (`permit = false`);
/// the compiler prepends `@advice("require_hitl[:approvals=N,timeout=S]")` to
/// the emitted Cedar, which SDK middleware consumes to automatically call
/// `session.requestApproval(...)` instead of returning 403. See
/// [`ApprovalConfig`] for the params wire format.
///
/// **Unknown keys are refused.** A rule that carries a key its kind does
/// not take is an error when the spec is read (`unknown field …`), never a
/// rule compiled without it: a condition or a scope that is dropped leaves
/// a broader rule than the one that was written (`unless` on an
/// `all_actions` permit, `verb` for `verbs` on a `program` permit). Fact
/// conditions (`when` / `unless`) belong to `tool`, `program` and
/// `mcp_tool`; `when_context` to `http`, `mcp_tool` and `all_actions`. The
/// same holds inside a [`FactCondition`] and an [`ApprovalConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeclarativeRule {
    Http {
        permit: bool,
        method: HttpMethod,
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_like: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_user: Option<UserCondition>,
        /// Gate on developer-extracted request-body fields
        /// (e.g. `amount > 10000`). See [`ContextCondition`] for the emission
        /// shape and Cedar semantics.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_context: Option<ContextCondition>,
        /// Escalate to HITL instead of plain deny. Only
        /// valid on forbid rules (`permit = false`); the compiler rejects
        /// `permit = true` + `require_approval = true` at validate time.
        #[serde(default, skip_serializing_if = "is_false")]
        require_approval: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_config: Option<ApprovalConfig>,
        /// The rule applies only to an agent that has this capability.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_required: Option<String>,
    },
    /// MCP `tools/call` rule.
    ///
    /// `server` is optional. When `Some("<name>")`, the
    /// compiled Cedar guards on `context.mcp_server_name == "<name>"`, which
    /// the MCP gateway populates from the registered server record. When
    /// `None`, the rule matches any server — useful for "any MCP server
    /// cannot call <tool>" forbid clauses.
    ///
    /// Wire contract: serialises with `#[serde(skip_serializing_if =
    /// "Option::is_none")]`, so SDK callers should omit the field (rather
    /// than send `null` or `""`) when they mean "any server". An explicit
    /// empty string `Some("")` is rejected as a validation error.
    ///
    /// **`canonical`** (R23). `false` (the default) is the output above: the
    /// MCP gateway's wire action `mcp.tool.call`, the tool as the resource.
    /// `true` scopes the rule to the canonical id of the tool, which every
    /// plane's request is a member of whatever its wire name:
    ///
    /// | `server` | `tool` | Action scope |
    /// |---|---|---|
    /// | `github` | `create_issue` | `action == Agentum::Action::"tool:mcp:github:create_issue"` |
    /// | `github` | `*` | `action in Agentum::Action::"tool:mcp:github:*"` |
    /// | absent | `*` | `action in Agentum::Action::"tool:mcp:*"` |
    /// | absent | `create_issue` | `action in Agentum::Action::"tool:mcp:*"` and `context.mcp.tool == "create_issue"` |
    ///
    /// The server is the REGISTERED server name (lower-cased here, as it is
    /// in every request); `~<name>` addresses a server known only by the
    /// name its client uses. The resource is unconstrained, because each
    /// plane names it differently. The engines rewrite `action == <canonical
    /// id>` to `action in [<it>]` when they load the policy.
    ///
    /// `*` is a wildcard only as the whole `tool`. "Any server" is said by
    /// leaving `server` out; `server: "*"`, a `*` inside a name
    /// (`delete_*`) and a name made only of `~` are refused, because they
    /// would be written as literal text that no request carries. A pattern
    /// over names is a fact condition: `{ "fact": "mcp.tool", "op": "like",
    /// "value": "delete_*" }`.
    ///
    /// **`when_context`** tests the tool call's arguments
    /// (`context.arguments`); see [`ContextCondition`].
    McpTool {
        permit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        tool: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_user: Option<UserCondition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_context: Option<ContextCondition>,
        /// Escalate to HITL. Forbid-only.
        #[serde(default, skip_serializing_if = "is_false")]
        require_approval: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_config: Option<ApprovalConfig>,
        /// Fact conditions that must all hold.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        when: Vec<FactCondition>,
        /// Fact conditions any one of which lifts the rule.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unless: Vec<FactCondition>,
        /// Scope the rule to the canonical MCP id (see above).
        #[serde(default, skip_serializing_if = "is_false")]
        canonical: bool,
        /// The rule applies only to an agent that has this capability.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_required: Option<String>,
    },
    /// "God-mode" rule: matches any action and any
    /// resource. Emitted for `action: '*'` in the top-level DSL and for
    /// `allow: '*'` role definitions. The scope head drops every constraint
    /// (`action,` + `resource is Agentum::Resource`) — Cedar treats the
    /// absent action constraint as "match any entity of type Action".
    AllActions {
        permit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_user: Option<UserCondition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_context: Option<ContextCondition>,
        /// Escalate to HITL. Forbid-only.
        #[serde(default, skip_serializing_if = "is_false")]
        require_approval: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_config: Option<ApprovalConfig>,
        /// The rule applies only to an agent that has this capability.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_required: Option<String>,
    },
    /// A tool call (R23): `tool:<name>` on every plane.
    ///
    /// `tool` is the tool's name as the agent calls it (`Write`,
    /// `mcp__github__create_issue`); the rule is scoped to `action ==
    /// Agentum::Action::"tool:<name>"`. `"*"` is every plain tool call:
    /// `action in Agentum::Action::"tool"`. A program a shell tool runs is
    /// not a tool call; use [`DeclarativeRule::Program`] for it.
    ///
    /// The tool's arguments are facts: `{ "fact": "arguments.file_path",
    /// "op": "like", "value": "/etc/*" }` compiles to `context.arguments
    /// has file_path && context.arguments.file_path like "/etc/*"`.
    Tool {
        permit: bool,
        tool: String,
        /// Fact conditions that must all hold.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        when: Vec<FactCondition>,
        /// Fact conditions any one of which lifts the rule.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unless: Vec<FactCondition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_user: Option<UserCondition>,
        /// Escalate to HITL. Forbid-only.
        #[serde(default, skip_serializing_if = "is_false")]
        require_approval: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_config: Option<ApprovalConfig>,
        /// The rule applies only to an agent that has this capability.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_required: Option<String>,
    },
    /// A program run (R23): one execution a shell tool call would make.
    ///
    /// | Field | Meaning |
    /// |---|---|
    /// | `shell` | The shell tool (`bash`). Absent: every shell tool. |
    /// | `bin` | The program (`kubectl`); `"*"`: any program. |
    /// | `verbs` | Sub-commands: the first word after the program (`get`). Only aws has two-part verbs: `ssm:send-command`, or `ssm` for the whole service. Empty: all. |
    /// | `via` | Remote channels, outermost first, without the `@` (`["ssm"]`, `["ssm", "ssh"]`). Empty: a local run. |
    ///
    /// With `shell` the scope is made of action ids, and bin, verbs and
    /// channel are part of them:
    /// `action in [Agentum::Action::"tool:bash:@ssm:systemctl:status"]`, or
    /// the group node `Agentum::Action::"tool:bash:kubectl:*"` when `verbs`
    /// is empty. For `bin: "*"` the scope is `tool:bash:*`
    /// (`tool:bash:@ssm:*` with a channel) and channel and verbs are facts,
    /// as below.
    ///
    /// Without `shell` the scope is the `program` umbrella and the rest is
    /// facts: `context.bin == "kubectl"` (left out for `"*"`),
    /// `context.remote.via == "ssm"` (`""` for a local run, nested channels
    /// joined with `:`) and `["get", "logs"].contains(context.verb)`. An aws
    /// `service:operation` verb needs `shell`: `context.verb` holds one
    /// segment.
    ///
    /// For every program but aws the action id ends at the first
    /// sub-command (`tool:bash:git:remote`), so a verb with a `:` is
    /// refused; the second word is the `subverb` fact (`{ "fact":
    /// "subverb", "op": "eq", "value": "add" }`).
    ///
    /// **`via` names exactly one channel chain, in every form.** A rule
    /// with an empty `via` covers local runs only; the same program run
    /// through `ssm` is another rule.
    ///
    /// **`bin: "*"` is every program that was analysed.** A command the
    /// analyser could not take apart is the request
    /// `tool:<shell>:@unanalyzable`, which is a member of no group: no
    /// `program` rule matches it, whatever its `bin`. Only an `all_actions`
    /// rule (or Cedar written by hand) does.
    ///
    /// The cloud planes evaluate program requests forbid-only (R23 §7): a
    /// `permit` here is what the endpoint needs, and a `forbid` holds on
    /// every plane.
    Program {
        permit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<String>,
        bin: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        verbs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        via: Vec<String>,
        /// Fact conditions that must all hold.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        when: Vec<FactCondition>,
        /// Fact conditions any one of which lifts the rule.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unless: Vec<FactCondition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when_user: Option<UserCondition>,
        /// Escalate to HITL. Forbid-only.
        #[serde(default, skip_serializing_if = "is_false")]
        require_approval: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_config: Option<ApprovalConfig>,
        /// The rule applies only to an agent that has this capability.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_required: Option<String>,
    },
}

/// Per-rule HITL configuration. Both fields are optional so
/// callers can say "approval required" without committing to specific numbers
/// (server applies its own defaults at request time — the
/// default-60s-timeout behaviour). Numeric bounds are validated by the server
/// when it actually creates the approval request; the DSL layer only
/// stringifies the values into the `@advice(...)` payload.
///
/// An unknown key is refused when the spec is read: a misspelt
/// `required_approvals` would otherwise fall back to the server default of
/// one approver.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    /// Distinct approvers required. Omitted → server
    /// default (1 = single-approver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_approvals: Option<u32>,
    /// Wait timeout in seconds before the server marks the request as
    /// `timed_out`. Omitted → server default (60s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

#[inline]
fn is_false(b: &bool) -> bool {
    !*b
}

// ─── Role section ────────────────────────────────────────

/// A single role's allow/deny lists. Both lists accept the wildcard string
/// `"*"` (expands to an `AllActions` rule) or a vector of pattern strings in
/// the `<action>:<target>` grammar documented on [`parse_role_pattern`].
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoleDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<RolePatternList>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<RolePatternList>,
}

/// Either the wildcard sentinel `"*"` (all actions / all resources) or a list
/// of per-rule pattern strings. Serialises to a JSON string or a JSON array
/// depending on the variant — a callers can pass either in the DSL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolePatternList {
    /// Wire: the JSON string `"*"`. Expands to one `AllActions` rule.
    All,
    /// Wire: a JSON array of pattern strings. Expands to one rule per
    /// pattern.
    Patterns(Vec<String>),
}

impl Serialize for RolePatternList {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        match self {
            RolePatternList::All => ser.serialize_str("*"),
            RolePatternList::Patterns(ps) => ps.serialize(ser),
        }
    }
}

impl<'de> Deserialize<'de> for RolePatternList {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Str(String),
            List(Vec<String>),
        }
        match Raw::deserialize(de)? {
            Raw::Str(s) if s == "*" => Ok(RolePatternList::All),
            Raw::Str(other) => Err(serde::de::Error::custom(format!(
                "role pattern list must be \"*\" or an array of patterns; got string {other:?}"
            ))),
            Raw::List(v) => Ok(RolePatternList::Patterns(v)),
        }
    }
}

/// A predicate evaluated against `context.user.*` at decision time. All
/// variants short-circuit with `context has user` so a session minted without
/// user binding deterministically fails the guard instead of raising a Cedar
/// "record has no attribute" error.
///
/// All variants use struct-shaped payloads rather than tuple-newtypes so they
/// round-trip cleanly through serde's internally-tagged format — tagged
/// newtype variants containing a primitive (e.g. `EmailLike(String)`) or a
/// unit-variant enum fail to serialize under `#[serde(tag = "…")]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UserCondition {
    /// Cedar `context.user.email like "<pattern>"`. Cedar `like` supports `*`
    /// as its sole wildcard (matches any run of characters including `/`).
    EmailLike { pattern: String },
    /// Cedar `context.user.attributes["<key>"] == "<value>"`, guarded by
    /// `context.user.attributes has "<key>"`.
    AttributeEquals { key: String, value: String },
    /// Cedar `context.user.trust == "<wire>"` (wire strings: `trusted` |
    /// `verified` | `service`).
    TrustEquals { trust: UserTrust },
}

/// A predicate evaluated against the request's fields at decision time.
///
/// Which record holds "the request's fields" depends on the rule:
///
/// - On an `http` or `all_actions` rule it is `context.request_data`:
///   developer-extracted request-body fields surfaced via the framework
///   middleware's `contextFromBody` callback.
/// - On an `mcp_tool` rule it is `context.arguments` (R23): for a tool call
///   the request's fields are the call's arguments, which every plane puts
///   there. Nothing fills `context.request_data` for a tool call, so before
///   R23 such a rule could never match.
///
/// All variants short-circuit with `context has <record> && context.<record>
/// has "<field>"` so a request that does not carry the field
/// deterministically fails the guard instead of raising a Cedar "record has
/// no attribute" error. The Cedar shown on the variants below is the
/// `request_data` form.
///
/// One exception, on `context.arguments` only: `field_not_equals` is the
/// complement of `field_equals`, `!(<guard> && context.arguments["<field>"]
/// == "<value>")`, so it holds when the argument is absent. The agent
/// decides which arguments a call has, and a fact condition on the same
/// argument (`arguments.<field>` with `ne`) gives the same answer. On
/// `context.request_data` the pre-R23 form is kept: false when the field is
/// absent.
///
/// The numeric variants use `i64` (not `f64`) because Cedar's only numeric
/// type is `Long` (signed 64-bit integer) — Cedar rejects fractional JSON
/// numbers at context construction. SDKs serialize `value` as a JSON integer.
///
/// Field names are validated the same way attribute keys are: no embedded
/// double-quote, backslash, or ASCII control characters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContextCondition {
    /// Cedar `context.request_data["<field>"] == "<value>"`.
    FieldEquals { field: String, value: String },
    /// Cedar `context.request_data["<field>"] != "<value>"`.
    FieldNotEquals { field: String, value: String },
    /// Cedar `context.request_data["<field>"] > <value>`. `value` is a
    /// signed 64-bit integer — Cedar has no float type.
    FieldGreaterThan { field: String, value: i64 },
    /// Cedar `context.request_data["<field>"] < <value>`. `value` is a
    /// signed 64-bit integer — Cedar has no float type.
    FieldLessThan { field: String, value: i64 },
}

// ─── Errors ─────────────────────────────────────────────────────────────────

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CompileError {
    #[error("agent_id is empty or whitespace-only")]
    EmptyAgentId,
    #[error("agent_id contains invalid characters (quote, backslash, or control char)")]
    InvalidAgentId,
    #[error("rule #{idx}: {msg}")]
    InvalidRule { idx: usize, msg: String },
    #[error("role {role:?}: {msg}")]
    InvalidRole { role: String, msg: String },
    #[error("user_role_field {field:?}: {msg}")]
    InvalidUserRoleField { field: String, msg: String },
}

// ─── Public entry point ─────────────────────────────────────────────────────

/// Compile a declarative spec into Cedar policy source.
///
/// Output layout: all `forbid` statements first, then a blank line, then all
/// `permit` statements. Within each group, source order is preserved so the
/// output diffs cleanly when callers tweak a single rule.
///
/// Role-section rules are expanded *after* the explicit
/// `spec.rules` list and then interleaved into the same forbid-first /
/// permit-second grouping, so the final output remains forbid-wins-ordered
/// regardless of which surface (explicit rule vs role section) a given policy
/// came from.
///
/// Returns `Ok("")` for a spec with no rules — a valid Cedar policy file (deny
/// by default).
pub fn compile(spec: &DeclarativePolicySpec) -> Result<String, CompileError> {
    let agent = spec.agent_id.trim();
    if agent.is_empty() {
        return Err(CompileError::EmptyAgentId);
    }
    if contains_unsafe_chars(agent) {
        return Err(CompileError::InvalidAgentId);
    }

    // Resolve the role-attribute key once up front so per-role expansion and
    // future compile passes share a single validated string.
    let role_field = resolve_user_role_field(spec.user_role_field.as_deref())?;

    // Assemble the full rule list: explicit rules first (source order),
    // followed by role-expanded rules (deterministic role-name order, since
    // the underlying map is a BTreeMap).
    let mut all_rules: Vec<DeclarativeRule> = spec.rules.clone();
    for (role_name, def) in spec.roles.iter() {
        let expanded = templates::expand_role(role_name, def, role_field)?;
        all_rules.extend(expanded);
    }

    let mut forbids: Vec<String> = Vec::new();
    let mut permits: Vec<String> = Vec::new();

    for (idx, rule) in all_rules.iter().enumerate() {
        let compiled = compile_rule(agent, rule, idx)?;
        if is_permit(rule) {
            permits.push(compiled);
        } else {
            forbids.push(compiled);
        }
    }

    let mut out = String::new();
    out.push_str(&forbids.join("\n\n"));
    if !forbids.is_empty() && !permits.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(&permits.join("\n\n"));
    Ok(out)
}

/// Default key on `context.user.attributes` consulted when no
/// `user_role_field` is supplied. Matches the attribute used by Rule 3 in the
/// round-trip reference fixture and by the attribute-equals doc examples.
pub(crate) const DEFAULT_USER_ROLE_FIELD: &str = "role";

/// Validate the caller-supplied `user_role_field` (or fall back to the
/// default) and return a `'static`-style string slice suitable for embedding
/// in Cedar output. Returns the validated borrow of whichever input was
/// chosen.
pub(crate) fn resolve_user_role_field(supplied: Option<&str>) -> Result<&str, CompileError> {
    let field = supplied.unwrap_or(DEFAULT_USER_ROLE_FIELD);
    let trimmed = field.trim();
    if trimmed.is_empty() {
        return Err(CompileError::InvalidUserRoleField {
            field: field.to_string(),
            msg: "empty or whitespace-only".to_string(),
        });
    }
    if contains_unsafe_chars(trimmed) {
        return Err(CompileError::InvalidUserRoleField {
            field: field.to_string(),
            msg: "contains invalid characters (quote, backslash, or control char)".to_string(),
        });
    }
    // The trimmed value (not the caller's original) is what lands in Cedar.
    // Return a slice with the trimmed bounds so downstream formatters can't
    // accidentally re-introduce whitespace.
    let start = field.find(trimmed).unwrap_or(0);
    Ok(&field[start..start + trimmed.len()])
}

// ─── Rule compilation ───────────────────────────────────────────────────────

fn is_permit(rule: &DeclarativeRule) -> bool {
    match rule {
        DeclarativeRule::Http { permit, .. }
        | DeclarativeRule::McpTool { permit, .. }
        | DeclarativeRule::AllActions { permit, .. }
        | DeclarativeRule::Tool { permit, .. }
        | DeclarativeRule::Program { permit, .. } => *permit,
    }
}

/// How the Cedar head should constrain the `action` slot.
///
/// `Specific("http.get")` emits `action == Agentum::Action::"http.get"`.
/// `InList([...])` emits `action in [Agentum::Action::"...", ...]` — used for
/// `HttpMethod::Any` which covers all five canonical verbs. `Any` omits the
/// action constraint entirely (bare `action`), which
/// Cedar treats as "match any Action entity" — used by
/// `DeclarativeRule::AllActions` so exotic verbs like `OPTIONS`, `HEAD`, and
/// application-defined MCP actions are all covered without enumeration.
/// `InGroup("tool:bash:kubectl:*")` emits `action in Agentum::Action::"…"`:
/// every request that is a member of that group node or umbrella (R23).
enum ActionHead {
    Specific(String),
    InList(Vec<String>),
    InGroup(String),
    Any,
}

/// How the Cedar head should constrain the `resource` slot.
///
/// `Specific("foo")` emits `resource == Agentum::Resource::"foo"` (the default
/// shape, matches exactly one entity). `Any` emits `resource is
/// Agentum::Resource` (matches any entity of that type) and
/// is chosen whenever the caller sends the wildcard sentinel `"*"` for
/// `host`/`tool`.
enum ResourceHead {
    Specific(String),
    Any,
}

/// The wildcard sentinel the DSL accepts in `host`/`tool` to mean "any
/// resource". Chosen as the character that `like` already treats as the
/// match-anything glyph so the two parts of the DSL stay consistent.
const RESOURCE_WILDCARD: &str = "*";

/// Render the `@advice("require_hitl[:approvals=N,timeout=S]")` annotation
/// line for a rule that carries HITL escalation. The
/// middleware parses this in `agentum_authz::HitlAdvice::from_advice`; keep
/// the wire format in lockstep with that parser.
fn format_hitl_advice(cfg: Option<&ApprovalConfig>) -> String {
    let params: Vec<String> = match cfg {
        Some(c) => [
            c.required_approvals.map(|n| format!("approvals={n}")),
            c.timeout_seconds.map(|s| format!("timeout={s}")),
        ]
        .into_iter()
        .flatten()
        .collect(),
        None => Vec::new(),
    };
    if params.is_empty() {
        r#"@advice("require_hitl")"#.to_string()
    } else {
        format!(r#"@advice("require_hitl:{}")"#, params.join(","))
    }
}

/// One rule, lowered: what the Cedar statement says, before it is written.
struct Lowered<'a> {
    permit: bool,
    require_approval: bool,
    approval_config: Option<&'a ApprovalConfig>,
    action: ActionHead,
    resource: ResourceHead,
    /// Clauses of `when { … }`, joined with `&&`.
    when: Vec<String>,
    /// Clauses of `unless { … }`, joined with `||`.
    unless: Vec<String>,
}

/// The context record a [`ContextCondition`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldRecord {
    /// `context.request_data`: an `http` or `all_actions` rule.
    RequestData,
    /// `context.arguments`: an `mcp_tool` rule (R23).
    Arguments,
}

impl FieldRecord {
    const fn as_str(self) -> &'static str {
        match self {
            FieldRecord::RequestData => "request_data",
            FieldRecord::Arguments => "arguments",
        }
    }
}

/// The conditions every kind of rule can carry, in the order they are
/// written after the rule's own scope conditions: user, request fields,
/// facts, capability.
struct Conditions<'a> {
    when_user: Option<&'a UserCondition>,
    /// The condition and the context record it reads.
    when_context: Option<(&'a ContextCondition, FieldRecord)>,
    when: &'a [FactCondition],
    unless: &'a [FactCondition],
    capability_required: Option<&'a str>,
}

impl Conditions<'_> {
    /// Append the `when` clauses to `clauses` and return the `unless`
    /// clauses.
    fn lower(&self, clauses: &mut Vec<String>, idx: usize) -> Result<Vec<String>, CompileError> {
        if let Some(uc) = self.when_user {
            clauses.push(compile_user_condition(uc, idx)?);
        }
        if let Some((cc, record)) = self.when_context {
            clauses.push(compile_context_condition(cc, record, idx)?);
        }
        for cond in self.when {
            clauses.push(compile_fact_condition(cond).map_err(|msg| invalid_rule(idx, &msg))?);
        }
        if let Some(clause) = compile_capability(self.capability_required, idx)? {
            clauses.push(clause);
        }
        self.unless
            .iter()
            .map(|cond| compile_fact_condition(cond).map_err(|msg| invalid_rule(idx, &msg)))
            .collect()
    }
}

/// `principal.capabilities.contains("<id>")`, or nothing for an absent or
/// blank id (the console sends `null` or `""` for "no gate").
fn compile_capability(cap: Option<&str>, idx: usize) -> Result<Option<String>, CompileError> {
    let Some(cap) = cap.map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if contains_unsafe_chars(cap) {
        return Err(invalid_rule(
            idx,
            "capability_required contains invalid characters",
        ));
    }
    Ok(Some(format!(
        "principal.capabilities.contains(\"{}\")",
        escape_cedar_string(cap)
    )))
}

/// The action scope of a `tool` rule.
fn lower_tool(tool: &str, idx: usize) -> Result<ActionHead, CompileError> {
    let name = tool.trim();
    if name.is_empty() {
        return Err(invalid_rule(
            idx,
            "tool rule: tool is empty — use \"*\" for every tool",
        ));
    }
    if name == RESOURCE_WILDCARD {
        return Ok(ActionHead::InGroup(UMBRELLA_TOOL.to_string()));
    }
    // The id the planes send for this tool (a `:` of the name is written
    // `%3A`, so the name can never read as a program run or a canonical id).
    let id = tool_action(name);
    let is_tool_call = matches!(classify(&id).family, Family::Tool | Family::McpTool);
    if contains_unsafe_chars(name)
        || validate_action_id(&id) != Ok(IdKind::Request)
        || !is_tool_call
    {
        return Err(invalid_rule(
            idx,
            &format!(
                "tool rule: tool {name:?} is not a tool name (letters, digits, `.`, `_`, `-`; \
                 \"*\" alone means every tool)"
            ),
        ));
    }
    Ok(ActionHead::Specific(id))
}

/// The one program whose action id has two sub-command segments
/// (`tool:<shell>:aws:<service>:<operation>`).
const AWS_BIN: &str = "aws";

/// The action scope of a `program` rule and the scope conditions that go
/// with it (see [`DeclarativeRule::Program`]).
fn lower_program(
    shell: Option<&str>,
    bin: &str,
    verbs: &[String],
    via: &[String],
    idx: usize,
) -> Result<(ActionHead, Vec<String>), CompileError> {
    let err = |msg: String| invalid_rule(idx, &msg);
    let bin = bin.trim();
    if bin.is_empty() {
        return Err(err(
            "program rule: bin is empty — use \"*\" for any program".to_string(),
        ));
    }
    let any_bin = bin == RESOURCE_WILDCARD;
    if !any_bin && !valid_program_segment(bin) {
        return Err(err(format!(
            "program rule: bin {bin:?} is not a program name (lower-case letters, digits, `.`, \
             `_`, `+`, `-`; \"*\" alone means any program)"
        )));
    }
    let via: Vec<&str> = via.iter().map(|v| v.trim()).collect();
    if let Some(bad) = via.iter().find(|v| !valid_program_segment(v)) {
        return Err(err(format!(
            "program rule: via {bad:?} is not a channel name (write `ssm`, `ssh`, `kexec`, \
             `container` — without the `@` of the action id)"
        )));
    }
    let verbs: Vec<&str> = verbs.iter().map(|v| v.trim()).collect();
    if let Some(bad) = verbs
        .iter()
        .find(|v| !v.split(':').all(valid_program_segment))
    {
        return Err(err(format!(
            "program rule: verb {bad:?} is not a sub-command name (lower-case letters, digits, \
             `.`, `_`, `+`, `-`; leave `verbs` empty for all)"
        )));
    }
    // Only the aws action id goes two sub-commands deep
    // (`tool:bash:aws:ssm:send-command`). For every other program the id
    // ends at the first one, so a two-part verb would make an id no
    // request has.
    if let Some(bad) = verbs.iter().find(|v| v.contains(':')) {
        if bin != AWS_BIN {
            return Err(err(format!(
                "program rule: verb {bad:?} has a `:` — only `aws` has two-part verbs \
                 (`ssm:send-command`). Give the first word as the verb and test the second \
                 with a `when` condition on the `subverb` fact"
            )));
        }
        if bad.split(':').count() != 2 {
            return Err(err(format!(
                "program rule: aws verb {bad:?} is not `service` or `service:operation`"
            )));
        }
    }
    // Where the verb is a fact, it is `context.verb`: one segment.
    let verb_fact = |clauses: &mut Vec<String>| -> Result<(), CompileError> {
        if verbs.is_empty() {
            return Ok(());
        }
        if let Some(bad) = verbs.iter().find(|v| v.contains(':')) {
            return Err(err(format!(
                "program rule: verb {bad:?} has a `:` — it needs `shell`, because without it \
                 the verb is compared with context.verb, which holds one segment"
            )));
        }
        let list: Vec<String> = verbs
            .iter()
            .map(|v| format!("\"{}\"", escape_cedar_string(v)))
            .collect();
        clauses.push(format!("[{}].contains(context.verb)", list.join(", ")));
        Ok(())
    };

    // Where the channel is a fact, it is `context.remote.via`: nested
    // channels joined with `:`, outermost first; `""` for a local run.
    let via_fact = format!(
        "context.remote.via == \"{}\"",
        escape_cedar_string(&via.join(":"))
    );

    let mut clauses: Vec<String> = Vec::new();
    let Some(shell) = shell else {
        // Every shell tool: the umbrella, and bin / channel / verb as facts.
        if !any_bin {
            clauses.push(format!("context.bin == \"{}\"", escape_cedar_string(bin)));
        }
        clauses.push(via_fact);
        verb_fact(&mut clauses)?;
        return Ok((ActionHead::InGroup(UMBRELLA_PROGRAM.to_string()), clauses));
    };

    let shell = shell.trim();
    if shell.is_empty() {
        return Err(err(
            "program rule: shell is present but empty — omit the field to match every shell tool"
                .to_string(),
        ));
    }
    if shell == RESERVED_TOOL_NAME_MCP {
        return Err(err(format!(
            "program rule: shell {shell:?} is reserved (`tool:mcp:…` ids name MCP tools, not \
             program runs)"
        )));
    }
    if !valid_name_segment(shell) {
        return Err(err(format!(
            "program rule: shell {shell:?} is not a tool name (letters, digits, `.`, `_`, `-`)"
        )));
    }
    let mut prefix = format!("tool:{shell}");
    for channel in &via {
        prefix.push_str(":@");
        prefix.push_str(channel);
    }
    let head = if any_bin {
        // `tool:bash:*` has the remote runs below it as members too
        // (`tool:bash:@ssm:ls`), and `tool:bash:@ssm:*` the nested ones.
        // The channel is pinned as a fact, so `via` names exactly one
        // channel chain in every form of the rule.
        clauses.push(via_fact);
        verb_fact(&mut clauses)?;
        ActionHead::InGroup(format!("{prefix}:*"))
    } else if verbs.is_empty() {
        ActionHead::InGroup(format!("{prefix}:{bin}:*"))
    } else {
        ActionHead::InList(
            verbs
                .iter()
                .map(|verb| format!("{prefix}:{bin}:{verb}"))
                .collect(),
        )
    };
    // The parts were checked one by one; the ids they make are checked as
    // a whole against the action vocabulary, so nothing that is not a
    // program id (or a group of them) is ever written.
    let (ids, kind): (&[String], IdKind) = match &head {
        ActionHead::InGroup(id) => (std::slice::from_ref(id), IdKind::Group),
        ActionHead::InList(ids) => (ids.as_slice(), IdKind::Request),
        ActionHead::Specific(_) | ActionHead::Any => (&[], IdKind::Request),
    };
    for id in ids {
        if validate_action_id(id) != Ok(kind) || classify(id).family != Family::Program {
            return Err(err(format!(
                "program rule: `{id}` is not the action id of a program run"
            )));
        }
    }
    Ok((head, clauses))
}

/// The action scope of a canonical `mcp_tool` rule and the scope condition
/// that goes with it (see [`DeclarativeRule::McpTool`]). `server` and `tool`
/// are trimmed and already checked for unsafe characters.
fn lower_canonical_mcp(
    server: Option<&str>,
    tool: &str,
    idx: usize,
) -> Result<(ActionHead, Vec<String>), CompileError> {
    let any_tool = tool == RESOURCE_WILDCARD;
    // A name is written into the id (or compared with `context.mcp.tool`)
    // as literal text. What reads as a pattern, or is only the markers of
    // the id grammar, would name something no request carries.
    let only_markers = |name: &str| name.chars().all(|c| c == '*' || c == UNREGISTERED_PREFIX);
    if server == Some(RESOURCE_WILDCARD) {
        return Err(invalid_rule(
            idx,
            "mcp rule: server \"*\" is not a wildcard — omit `server` to match any server",
        ));
    }
    for (what, name, fact) in [
        ("server", server, "mcp.server"),
        ("tool", (!any_tool).then_some(tool), "mcp.tool"),
    ] {
        let Some(name) = name else { continue };
        if only_markers(name) {
            return Err(invalid_rule(
                idx,
                &format!(
                    "mcp rule: {what} {name:?} is not a name (`*` alone, as the whole `tool`, \
                     means every tool; `~<name>` is a server known only by its client name)"
                ),
            ));
        }
        if name.contains('*') {
            return Err(invalid_rule(
                idx,
                &format!(
                    "mcp rule: {what} {name:?} has a `*` — `*` is a wildcard only as the whole \
                     `tool`; inside a name it would be matched as text. Use a `when` condition \
                     on `{fact}` with `like` for a pattern"
                ),
            ));
        }
    }
    let not_an_id = |id: &str| {
        invalid_rule(
            idx,
            &format!("mcp rule: `{id}` is not a canonical MCP action id — check the server name"),
        )
    };
    match server {
        Some(server) => {
            // The registered name is lower-case in every edge a request
            // carries.
            let server = server.to_ascii_lowercase();
            if any_tool {
                let id = canonical_mcp_server_group(&server);
                if validate_action_id(&id) != Ok(IdKind::Group) {
                    return Err(not_an_id(&id));
                }
                Ok((ActionHead::InGroup(id), Vec::new()))
            } else {
                let id = canonical_mcp(&McpIdentity {
                    server,
                    tool: tool.to_string(),
                });
                if validate_action_id(&id) != Ok(IdKind::Canonical) {
                    return Err(not_an_id(&id));
                }
                Ok((ActionHead::Specific(id), Vec::new()))
            }
        }
        None => {
            let mut clauses = Vec::new();
            if !any_tool {
                clauses.push(format!(
                    "context.mcp.tool == \"{}\"",
                    escape_cedar_string(tool)
                ));
            }
            Ok((ActionHead::InGroup(MCP_ROOT.to_string()), clauses))
        }
    }
}

fn lower_rule(rule: &DeclarativeRule, idx: usize) -> Result<Lowered<'_>, CompileError> {
    match rule {
        DeclarativeRule::Http {
            permit,
            method,
            host,
            path_like,
            when_user,
            when_context,
            require_approval,
            approval_config,
            capability_required,
        } => {
            let host_trim = host.trim();
            if host_trim.is_empty() {
                return Err(invalid_rule(idx, "http rule: host is empty"));
            }
            let resource = if host_trim == RESOURCE_WILDCARD {
                ResourceHead::Any
            } else {
                if contains_unsafe_chars(host_trim) {
                    return Err(invalid_rule(
                        idx,
                        "http rule: host contains invalid characters",
                    ));
                }
                ResourceHead::Specific(host_trim.to_ascii_lowercase())
            };

            let mut clauses: Vec<String> = Vec::new();
            if let Some(p) = path_like {
                if p.is_empty() {
                    return Err(invalid_rule(idx, "http rule: path_like is empty"));
                }
                if contains_unsafe_chars(p) {
                    return Err(invalid_rule(
                        idx,
                        "http rule: path_like contains invalid characters",
                    ));
                }
                clauses.push(format!("context.path like \"{}\"", escape_cedar_string(p)));
            }
            let unless = Conditions {
                when_user: when_user.as_ref(),
                when_context: when_context
                    .as_ref()
                    .map(|cc| (cc, FieldRecord::RequestData)),
                when: &[],
                unless: &[],
                capability_required: capability_required.as_deref(),
            }
            .lower(&mut clauses, idx)?;

            let actions = method.cedar_actions();
            let action = match actions {
                [one] => ActionHead::Specific((*one).to_string()),
                many => ActionHead::InList(many.iter().map(|a| (*a).to_string()).collect()),
            };
            Ok(Lowered {
                permit: *permit,
                require_approval: *require_approval,
                approval_config: approval_config.as_ref(),
                action,
                resource,
                when: clauses,
                unless,
            })
        }
        DeclarativeRule::McpTool {
            permit,
            server,
            tool,
            when_user,
            when_context,
            require_approval,
            approval_config,
            when,
            unless,
            canonical,
            capability_required,
        } => {
            let tool_trim = tool.trim();
            if tool_trim.is_empty() {
                return Err(invalid_rule(idx, "mcp rule: tool is empty"));
            }
            if tool_trim != RESOURCE_WILDCARD && contains_unsafe_chars(tool_trim) {
                return Err(invalid_rule(
                    idx,
                    "mcp rule: tool contains invalid characters",
                ));
            }
            let server_trim = match server.as_deref() {
                Some(s) => {
                    let server_trim = s.trim();
                    if server_trim.is_empty() {
                        return Err(invalid_rule(
                        idx,
                        "mcp rule: server is present but empty — omit the field to match any server",
                    ));
                    }
                    if contains_unsafe_chars(server_trim) {
                        return Err(invalid_rule(
                            idx,
                            "mcp rule: server contains invalid characters",
                        ));
                    }
                    Some(server_trim)
                }
                None => None,
            };

            let (action, resource, mut clauses) = if *canonical {
                let (action, clauses) = lower_canonical_mcp(server_trim, tool_trim, idx)?;
                // Each plane names the resource of an MCP call differently.
                (action, ResourceHead::Any, clauses)
            } else {
                let resource = if tool_trim == RESOURCE_WILDCARD {
                    ResourceHead::Any
                } else {
                    ResourceHead::Specific(tool_trim.to_string())
                };
                let mut clauses: Vec<String> = Vec::new();
                if let Some(server_trim) = server_trim {
                    clauses.push(format!(
                        "context.mcp_server_name == \"{}\"",
                        escape_cedar_string(server_trim)
                    ));
                }
                (
                    ActionHead::Specific("mcp.tool.call".to_string()),
                    resource,
                    clauses,
                )
            };
            let unless = Conditions {
                when_user: when_user.as_ref(),
                // For a tool call the request's fields are its arguments.
                when_context: when_context.as_ref().map(|cc| (cc, FieldRecord::Arguments)),
                when,
                unless,
                capability_required: capability_required.as_deref(),
            }
            .lower(&mut clauses, idx)?;
            Ok(Lowered {
                permit: *permit,
                require_approval: *require_approval,
                approval_config: approval_config.as_ref(),
                action,
                resource,
                when: clauses,
                unless,
            })
        }
        DeclarativeRule::AllActions {
            permit,
            when_user,
            when_context,
            require_approval,
            approval_config,
            capability_required,
        } => {
            let mut clauses: Vec<String> = Vec::new();
            let unless = Conditions {
                when_user: when_user.as_ref(),
                when_context: when_context
                    .as_ref()
                    .map(|cc| (cc, FieldRecord::RequestData)),
                when: &[],
                unless: &[],
                capability_required: capability_required.as_deref(),
            }
            .lower(&mut clauses, idx)?;
            Ok(Lowered {
                permit: *permit,
                require_approval: *require_approval,
                approval_config: approval_config.as_ref(),
                action: ActionHead::Any,
                resource: ResourceHead::Any,
                when: clauses,
                unless,
            })
        }
        DeclarativeRule::Tool {
            permit,
            tool,
            when,
            unless,
            when_user,
            require_approval,
            approval_config,
            capability_required,
        } => {
            let action = lower_tool(tool, idx)?;
            let mut clauses: Vec<String> = Vec::new();
            let unless = Conditions {
                when_user: when_user.as_ref(),
                when_context: None,
                when,
                unless,
                capability_required: capability_required.as_deref(),
            }
            .lower(&mut clauses, idx)?;
            Ok(Lowered {
                permit: *permit,
                require_approval: *require_approval,
                approval_config: approval_config.as_ref(),
                action,
                // Each plane names the resource of a tool call differently.
                resource: ResourceHead::Any,
                when: clauses,
                unless,
            })
        }
        DeclarativeRule::Program {
            permit,
            shell,
            bin,
            verbs,
            via,
            when,
            unless,
            when_user,
            require_approval,
            approval_config,
            capability_required,
        } => {
            let (action, mut clauses) = lower_program(shell.as_deref(), bin, verbs, via, idx)?;
            let unless = Conditions {
                when_user: when_user.as_ref(),
                when_context: None,
                when,
                unless,
                capability_required: capability_required.as_deref(),
            }
            .lower(&mut clauses, idx)?;
            Ok(Lowered {
                permit: *permit,
                require_approval: *require_approval,
                approval_config: approval_config.as_ref(),
                action,
                resource: ResourceHead::Any,
                when: clauses,
                unless,
            })
        }
    }
}

/// `Agentum::Action::"<id>"`. Every id written here was built from checked
/// parts; the escape keeps the literal well-formed whatever those checks
/// become.
fn action_uid(id: &str) -> String {
    format!("Agentum::Action::\"{}\"", escape_cedar_string(id))
}

fn compile_rule(
    agent_id: &str,
    rule: &DeclarativeRule,
    idx: usize,
) -> Result<String, CompileError> {
    let Lowered {
        permit,
        require_approval,
        approval_config,
        action: action_head,
        resource: resource_head,
        when: when_clauses,
        unless: unless_clauses,
    } = lower_rule(rule, idx)?;

    // Only forbid rules may carry HITL escalation; a permit with
    // `require_approval` has no semantic meaning (the action would be allowed
    // without approval anyway). Reject at compile time rather than emit Cedar
    // that silently does the wrong thing.
    if require_approval && permit {
        return Err(invalid_rule(
            idx,
            "require_approval is only valid on forbid rules (set permit = false)",
        ));
    }
    // approval_config without require_approval is nonsense — catch the caller
    // who forgot to flip the flag before we silently swallow their numbers.
    if !require_approval && approval_config.is_some() {
        return Err(invalid_rule(
            idx,
            "approval_config is set but require_approval is false — set require_approval = true or drop the config",
        ));
    }

    let verb = if permit { "permit" } else { "forbid" };
    let mut out = String::new();
    if require_approval {
        out.push_str(&format_hitl_advice(approval_config));
        out.push('\n');
    }
    out.push_str(verb);
    out.push_str("(\n");
    out.push_str(&format!(
        "  principal == Agentum::Agent::\"{}\",\n",
        escape_cedar_string(agent_id)
    ));
    match action_head {
        ActionHead::Specific(a) => {
            out.push_str(&format!("  action    == {},\n", action_uid(&a)));
        }
        ActionHead::InList(list) => {
            let rendered: Vec<String> = list.iter().map(|a| action_uid(a)).collect();
            out.push_str(&format!("  action    in [{}],\n", rendered.join(", ")));
        }
        // Every request that is a member of the group node / umbrella.
        ActionHead::InGroup(group) => {
            out.push_str(&format!("  action    in {},\n", action_uid(&group)));
        }
        // Bare `action` slot — Cedar reads this as "match any Action
        // entity". Used only by `AllActions` rules.
        ActionHead::Any => {
            out.push_str("  action,\n");
        }
    }
    match resource_head {
        ResourceHead::Specific(s) => out.push_str(&format!(
            "  resource  == Agentum::Resource::\"{}\"\n",
            escape_cedar_string(&s)
        )),
        // Typed-any: match any entity of type Agentum::Resource. Cedar 4.x
        // supports `<slot> is <EntityType>` in the scope. Since all resources
        // we authorize are of that single type, this is equivalent to "match
        // any resource" without leaving the door open to other entity types
        // (which a bare `resource` would also accept).
        ResourceHead::Any => out.push_str("  resource  is Agentum::Resource\n"),
    }
    out.push(')');
    if !when_clauses.is_empty() {
        out.push_str("\nwhen {\n  ");
        out.push_str(&when_clauses.join(" &&\n  "));
        out.push_str("\n}");
    }
    if !unless_clauses.is_empty() {
        // Any one condition lifts the rule. A condition that carries its
        // own `has` guards (`a has k && a.k == v`) is kept together.
        let several = unless_clauses.len() > 1;
        let rendered: Vec<String> = unless_clauses
            .into_iter()
            .map(|clause| {
                if several && clause.contains(" && ") {
                    format!("({clause})")
                } else {
                    clause
                }
            })
            .collect();
        out.push_str("\nunless {\n  ");
        out.push_str(&rendered.join(" ||\n  "));
        out.push_str("\n}");
    }
    out.push(';');
    Ok(out)
}

fn compile_user_condition(uc: &UserCondition, idx: usize) -> Result<String, CompileError> {
    match uc {
        UserCondition::EmailLike { pattern } => {
            if pattern.is_empty() {
                return Err(invalid_rule(idx, "when_user.email_like is empty"));
            }
            if contains_unsafe_chars(pattern) {
                return Err(invalid_rule(
                    idx,
                    "when_user.email_like contains invalid characters",
                ));
            }
            Ok(format!(
                "context has user && context.user.email like \"{}\"",
                escape_cedar_string(pattern)
            ))
        }
        UserCondition::AttributeEquals { key, value } => {
            let key_trim = key.trim();
            if key_trim.is_empty() {
                return Err(invalid_rule(idx, "when_user.attribute_equals.key is empty"));
            }
            if contains_unsafe_chars(key_trim) {
                return Err(invalid_rule(
                    idx,
                    "when_user.attribute_equals.key contains invalid characters",
                ));
            }
            if contains_unsafe_chars(value) {
                return Err(invalid_rule(
                    idx,
                    "when_user.attribute_equals.value contains invalid characters",
                ));
            }
            let k = escape_cedar_string(key_trim);
            Ok(format!(
                "context has user && context.user.attributes has \"{k}\" && context.user.attributes[\"{k}\"] == \"{v}\"",
                k = k,
                v = escape_cedar_string(value),
            ))
        }
        UserCondition::TrustEquals { trust } => Ok(format!(
            "context has user && context.user.trust == \"{}\"",
            trust.as_str()
        )),
    }
}

/// Compile a [`ContextCondition`] into a single Cedar clause suitable for
/// inclusion inside a `when { … }` block. `record` is the context record
/// that holds the request's fields: `request_data` for an HTTP or
/// all-actions rule, `arguments` for an MCP tool rule (R23).
///
/// Every variant is short-circuited by the two-part guard `context has
/// <record> && context.<record> has "<field>"` so that a request
/// missing the field deterministically evaluates to
/// `false` for this clause instead of raising a Cedar "record has no
/// attribute" error. This matches the pattern used by
/// [`UserCondition::AttributeEquals`].
///
/// `field_not_equals` on `arguments` is the complement of `field_equals`
/// (true when the argument is absent), as `ne` is for a fact condition on
/// the same argument; see [`ContextCondition`].
fn compile_context_condition(
    cc: &ContextCondition,
    record: FieldRecord,
    idx: usize,
) -> Result<String, CompileError> {
    let complement =
        record == FieldRecord::Arguments && matches!(cc, ContextCondition::FieldNotEquals { .. });
    let record = record.as_str();
    let (field, op, value_lit) = match cc {
        ContextCondition::FieldEquals { field, value } => {
            if contains_unsafe_chars(value) {
                return Err(invalid_rule(
                    idx,
                    "when_context.field_equals.value contains invalid characters",
                ));
            }
            (field, "==", format!("\"{}\"", escape_cedar_string(value)))
        }
        ContextCondition::FieldNotEquals { field, value } => {
            if contains_unsafe_chars(value) {
                return Err(invalid_rule(
                    idx,
                    "when_context.field_not_equals.value contains invalid characters",
                ));
            }
            (field, "!=", format!("\"{}\"", escape_cedar_string(value)))
        }
        ContextCondition::FieldGreaterThan { field, value } => (field, ">", value.to_string()),
        ContextCondition::FieldLessThan { field, value } => (field, "<", value.to_string()),
    };
    let field_trim = field.trim();
    if field_trim.is_empty() {
        return Err(invalid_rule(idx, "when_context.*.field is empty"));
    }
    if contains_unsafe_chars(field_trim) {
        return Err(invalid_rule(
            idx,
            "when_context.*.field contains invalid characters",
        ));
    }
    let f = escape_cedar_string(field_trim);
    let guard = format!("context has {record} && context.{record} has \"{f}\"");
    if complement {
        return Ok(format!(
            "!({guard} && context.{record}[\"{f}\"] == {value_lit})"
        ));
    }
    Ok(format!(
        "{guard} && context.{record}[\"{f}\"] {op} {value_lit}"
    ))
}

// ─── Helpers ────────────────────────────────────────────────────────────────

#[inline]
fn invalid_rule(idx: usize, msg: &str) -> CompileError {
    CompileError::InvalidRule {
        idx,
        msg: msg.to_string(),
    }
}

/// Reject values that would either break Cedar string literals or smuggle
/// control bytes into the policy source. We forbid the bare double-quote and
/// backslash (the two characters that need escaping in Cedar strings) as well
/// as any ASCII control character — the DSL should accept only printable
/// content.
pub(crate) fn contains_unsafe_chars(s: &str) -> bool {
    s.chars().any(|c| c == '"' || c == '\\' || c.is_control())
}

/// Escape a string for use inside a Cedar `"..."` literal. `contains_unsafe_chars`
/// is the first line of defence — this function is a belt-and-braces layer that
/// keeps the output well-formed even if the validator is ever relaxed.
pub(crate) fn escape_cedar_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out
}

// ─── Unit tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// R23: every policy these tests compile is also validated, in strict
    /// mode, against the generated Cedar schema
    /// (`compiled_output_validates_against_schema`). Shadows the glob import.
    fn compile(spec: &DeclarativePolicySpec) -> Result<String, CompileError> {
        let out = super::compile(spec);
        if let Ok(src) = &out {
            crate::test_support::assert_schema_valid(src);
        }
        out
    }

    fn sample_http(permit: bool, method: HttpMethod, host: &str) -> DeclarativeRule {
        DeclarativeRule::Http {
            permit,
            method,
            host: host.to_string(),
            path_like: None,
            when_user: None,
            when_context: None,
            require_approval: false,
            approval_config: None,
            capability_required: None,
        }
    }

    #[test]
    fn empty_rules_compiles_to_empty_string() {
        let spec = DeclarativePolicySpec {
            agent_id: "a".into(),
            rules: vec![],
            ..Default::default()
        };
        assert_eq!(compile(&spec).unwrap(), "");
    }

    #[test]
    fn empty_agent_id_rejected() {
        let spec = DeclarativePolicySpec {
            agent_id: "   ".into(),
            rules: vec![],
            ..Default::default()
        };
        assert_eq!(compile(&spec), Err(CompileError::EmptyAgentId));
    }

    #[test]
    fn agent_id_with_quote_rejected() {
        let spec = DeclarativePolicySpec {
            agent_id: "a\"b".into(),
            rules: vec![],
            ..Default::default()
        };
        assert_eq!(compile(&spec), Err(CompileError::InvalidAgentId));
    }

    #[test]
    fn forbids_emitted_before_permits() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![
                sample_http(true, HttpMethod::Get, "api.example.com"),
                sample_http(false, HttpMethod::Delete, "api.example.com"),
                sample_http(true, HttpMethod::Post, "api.example.com"),
            ],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        let forbid_pos = src.find("forbid(").unwrap();
        let permit_pos = src.find("permit(").unwrap();
        assert!(forbid_pos < permit_pos);
    }

    #[test]
    fn http_rule_uses_cedar_action_and_resource() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![sample_http(true, HttpMethod::Get, "API.Example.COM")],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("Agentum::Agent::\"agent-1\""));
        assert!(src.contains("Agentum::Action::\"http.get\""));
        // Host lowercased on compile, matching gateway behavior.
        assert!(src.contains("Agentum::Resource::\"api.example.com\""));
    }

    #[test]
    fn mcp_rule_emits_server_context_check() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: Some("jira".into()),
                tool: "create_issue".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("Agentum::Action::\"mcp.tool.call\""));
        assert!(src.contains("Agentum::Resource::\"create_issue\""));
        assert!(src.contains("context.mcp_server_name == \"jira\""));
    }

    /// `server: None` means "any server" — the compiler must
    /// omit the `context.mcp_server_name` clause entirely and, when no other
    /// guard applies, emit a bare rule with no `when {}` block.
    #[test]
    fn mcp_rule_without_server_omits_server_context_and_when_block() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: false,
                server: None,
                tool: "nuke_production".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("forbid("));
        assert!(src.contains("Agentum::Action::\"mcp.tool.call\""));
        assert!(src.contains("Agentum::Resource::\"nuke_production\""));
        assert!(
            !src.contains("mcp_server_name"),
            "server:None must not emit mcp_server_name clause, got:\n{src}"
        );
        assert!(
            !src.contains("when {"),
            "server:None with no when_user must not emit a when block, got:\n{src}"
        );
    }

    /// `server: None` + `when_user` still emits the user clause inside a
    /// `when {}` block — just without the server guard.
    #[test]
    fn mcp_rule_without_server_still_emits_when_user() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: None,
                tool: "send".into(),
                when_user: Some(UserCondition::TrustEquals {
                    trust: UserTrust::Service,
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            !src.contains("mcp_server_name"),
            "server:None must not emit mcp_server_name clause, got:\n{src}"
        );
        assert!(src.contains("context.user.trust == \"service\""));
    }

    /// `server: Some("")` is explicitly rejected — callers should omit the
    /// field to match any server. An empty string typically signals a client
    /// bug (passed through `serde_json::Value::String("")` rather than a
    /// missing field) and silently accepting it would mask that.
    #[test]
    fn mcp_rule_with_empty_server_rejected() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: Some("".into()),
                tool: "send".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        assert!(matches!(
            compile(&spec),
            Err(CompileError::InvalidRule { idx: 0, .. })
        ));
    }

    #[test]
    fn when_user_email_like_guarded_by_has_user() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Get,
            host: "api.example.com".into(),
            path_like: None,
            when_user: Some(UserCondition::EmailLike {
                pattern: "*@example.com".into(),
            }),
            when_context: None,
            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("context has user"));
        assert!(src.contains("context.user.email like \"*@example.com\""));
    }

    #[test]
    fn when_user_attribute_equals_uses_quoted_key() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Get,
            host: "api.example.com".into(),
            path_like: None,
            when_user: Some(UserCondition::AttributeEquals {
                key: "role".into(),
                value: "admin".into(),
            }),
            when_context: None,
            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("context.user.attributes has \"role\""));
        assert!(src.contains("context.user.attributes[\"role\"] == \"admin\""));
    }

    #[test]
    fn when_user_trust_wire_values() {
        for (t, wire) in [
            (UserTrust::Trusted, "trusted"),
            (UserTrust::Verified, "verified"),
            (UserTrust::Service, "service"),
        ] {
            let rule = DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Get,
                host: "api.example.com".into(),
                path_like: None,
                when_user: Some(UserCondition::TrustEquals { trust: t }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            };
            let spec = DeclarativePolicySpec {
                agent_id: "agent-1".into(),
                rules: vec![rule],
                ..Default::default()
            };
            let src = compile(&spec).unwrap();
            assert!(
                src.contains(&format!("context.user.trust == \"{wire}\"")),
                "missing trust wire {wire}: {src}"
            );
        }
    }

    #[test]
    fn unsafe_host_rejected() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Get,
            host: "api\".example.com".into(),
            path_like: None,
            when_user: None,
            when_context: None,
            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        assert!(matches!(
            compile(&spec),
            Err(CompileError::InvalidRule { idx: 0, .. })
        ));
    }

    #[test]
    fn path_like_and_when_user_combine_with_and() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Get,
            host: "api.example.com".into(),
            path_like: Some("/orders/*".into()),
            when_user: Some(UserCondition::EmailLike {
                pattern: "*@example.com".into(),
            }),
            when_context: None,
            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("context.path like \"/orders/*\""));
        assert!(src.contains("context.user.email like \"*@example.com\""));
        // Both clauses should appear inside a single `when {}` block.
        let when_start = src.find("when {").unwrap();
        let when_end = src[when_start..].find("}").unwrap();
        let when_body = &src[when_start..when_start + when_end];
        assert!(when_body.contains(" &&"));
    }

    // ── resource wildcard (`host: "*"` / `tool: "*"`) ─────────────

    /// `tool: "*"` emits `resource is Agentum::Resource` and no resource literal,
    /// so the rule matches any MCP tool name. Useful for Admin-role policies
    /// that would otherwise need to enumerate every tool.
    #[test]
    fn mcp_rule_with_wildcard_tool_emits_typed_any_resource() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: None,
                tool: "*".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains("resource  is Agentum::Resource"),
            "tool:* must emit typed-any head, got:\n{src}"
        );
        assert!(
            !src.contains("Agentum::Resource::"),
            "tool:* must NOT emit a resource literal, got:\n{src}"
        );
        // Action head still pins mcp.tool.call — wildcard is resource-only.
        assert!(src.contains("Agentum::Action::\"mcp.tool.call\""));
    }

    /// HTTP wildcard host — "any host for this method". Parallel to the MCP
    /// wildcard; the wildcard is MCP-motivated but the DSL stays
    /// symmetric across rule types.
    #[test]
    fn http_rule_with_wildcard_host_emits_typed_any_resource() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Get,
                host: "*".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("resource  is Agentum::Resource"));
        assert!(!src.contains("Agentum::Resource::"));
        assert!(src.contains("Agentum::Action::\"http.get\""));
    }

    /// Leading/trailing whitespace around the wildcard sentinel must be
    /// normalised by the same `trim()` the non-wildcard path uses — otherwise
    /// a careless caller sending `" *"` would silently compile to a literal
    /// resource named `" *"` that matches nothing.
    #[test]
    fn wildcard_sentinel_is_detected_after_trim() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: None,
                tool: "  *  ".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("resource  is Agentum::Resource"));
        assert!(!src.contains("Agentum::Resource::"));
    }

    /// `tool: "*"` + a user guard: `when_user` must still emit a `when {}`
    /// block; the wildcard only changes the resource head.
    #[test]
    fn wildcard_tool_preserves_when_user_clause() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: None,
                tool: "*".into(),
                when_user: Some(UserCondition::TrustEquals {
                    trust: UserTrust::Service,
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("resource  is Agentum::Resource"));
        assert!(src.contains("when {"));
        assert!(src.contains("context.user.trust == \"service\""));
    }

    /// `host: "*"` + `path_like`: wildcard + path glob should co-exist —
    /// "any host, but only these paths". path_like lives in `when {}`, host is
    /// the head.
    #[test]
    fn wildcard_host_preserves_path_like() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Get,
                host: "*".into(),
                path_like: Some("/health".into()),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("resource  is Agentum::Resource"));
        assert!(src.contains("context.path like \"/health\""));
    }

    /// Forbid wildcards are legal — "deny this action on every resource for
    /// this agent". Useful as a kill-switch before narrower permits.
    #[test]
    fn wildcard_forbid_compiles() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: false,
                server: None,
                tool: "*".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("forbid("));
        assert!(src.contains("resource  is Agentum::Resource"));
    }

    /// Only the literal `"*"` sentinel is a wildcard — `"**"`, `"*.example.com"`,
    /// etc. still compile to specific resource literals (they just won't match
    /// anything useful; callers get what they asked for).
    #[test]
    fn double_asterisk_is_not_a_wildcard() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::McpTool {
                permit: true,
                server: None,
                tool: "**".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("Agentum::Resource::\"**\""));
        assert!(!src.contains("resource  is Agentum::Resource"));
    }

    /// Regression guard: every `UserCondition` variant must be JSON-round-trippable
    /// end-to-end (serialize → deserialize → compile) under the internally-tagged
    /// layout. The original shape — tuple-newtype variants carrying a primitive
    /// (`EmailLike(String)`) — compiled but silently failed serde at runtime,
    /// blocking SDK submissions. All variants now carry struct payloads.
    #[test]
    fn user_condition_variants_all_json_round_trip() {
        let variants = [
            UserCondition::EmailLike {
                pattern: "*@example.com".into(),
            },
            UserCondition::AttributeEquals {
                key: "role".into(),
                value: "admin".into(),
            },
            UserCondition::TrustEquals {
                trust: UserTrust::Verified,
            },
        ];
        for (idx, uc) in variants.iter().enumerate() {
            // Wrap in a rule so the full spec path exercises the real extractor.
            let rule = DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Get,
                host: "api.example.com".into(),
                path_like: None,
                when_user: Some(uc.clone()),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            };
            let spec = DeclarativePolicySpec {
                agent_id: "agent-1".into(),
                rules: vec![rule],
                ..Default::default()
            };
            let json = serde_json::to_string(&spec)
                .unwrap_or_else(|e| panic!("variant #{idx} serialize: {e}"));
            let back: DeclarativePolicySpec = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("variant #{idx} deserialize ({json}): {e}"));
            assert_eq!(
                compile(&spec).unwrap(),
                compile(&back).unwrap(),
                "variant #{idx} compile mismatch (json: {json})",
            );
        }
    }

    // ── action wildcards + RBAC role shortcuts ────────────────────

    /// `HttpMethod::Any` must compile to an `action in [...]` list covering all
    /// five canonical HTTP verbs. The list form is the Cedar-supported way to
    /// permit multiple concrete action entities in a single policy.
    #[test]
    fn http_method_any_emits_action_in_list() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Any,
                host: "api.example.com".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        // All five verbs appear in the `action in [...]` list.
        assert!(src.contains("action    in ["), "got: {src}");
        for verb in [
            "http.get",
            "http.post",
            "http.put",
            "http.delete",
            "http.patch",
        ] {
            assert!(
                src.contains(&format!("Agentum::Action::\"{verb}\"")),
                "missing {verb} in action list, got:\n{src}"
            );
        }
        // And no specific `action == Agentum::Action::"http.get"` scope.
        assert!(!src.contains("action    == Agentum::Action"), "got: {src}");
    }

    /// `method: "*"` also accepts via JSON deserialization — the wire string
    /// `"*"` must round-trip to `HttpMethod::Any` (regression guard for the
    /// `#[serde(rename = "*")]` annotation).
    #[test]
    fn http_method_wildcard_deserializes_from_asterisk() {
        let json = r#"{
            "agent_id": "agent-1",
            "rules": [{
                "kind": "http",
                "permit": true,
                "method": "*",
                "host": "api.example.com"
            }]
        }"#;
        let spec: DeclarativePolicySpec = serde_json::from_str(json).unwrap();
        let src = compile(&spec).unwrap();
        assert!(src.contains("action    in ["), "got: {src}");
    }

    /// `DeclarativeRule::AllActions` emits bare `action,` + typed-any resource.
    /// This is the god-mode shape used for `admin { allow: "*" }` role shortcuts.
    #[test]
    fn all_actions_emits_bare_action_and_typed_any_resource() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::AllActions {
                permit: true,
                when_user: Some(UserCondition::AttributeEquals {
                    key: "role".into(),
                    value: "admin".into(),
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        // Bare `action,` — no `==` or `in` constraint.
        assert!(
            src.contains("\n  action,\n"),
            "AllActions must emit bare action slot, got:\n{src}"
        );
        assert!(!src.contains("Agentum::Action::"));
        // Typed-any resource.
        assert!(src.contains("resource  is Agentum::Resource"), "got: {src}");
        // User guard preserved.
        assert!(src.contains("context.user.attributes[\"role\"] == \"admin\""));
    }

    /// Roles section expands into per-action rules with an injected
    /// `AttributeEquals` guard, emitted after the explicit `rules` but
    /// interleaved by forbid/permit class.
    #[test]
    fn roles_section_expands_into_rules_with_role_guard() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "viewer".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::Patterns(vec![
                    "http.get:api.example.com/docs/*".into(),
                ])),
                deny: None,
            },
        );
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![],
            roles,
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("action    == Agentum::Action::\"http.get\""));
        assert!(src.contains("Agentum::Resource::\"api.example.com\""));
        assert!(src.contains("context.path like \"/docs/*\""));
        // Role guard injected.
        assert!(src.contains("context.user.attributes[\"role\"] == \"viewer\""));
    }

    /// Admin-style `allow: "*"` expands to an `AllActions` rule — no
    /// per-action enumeration. The reference example is a 3-role policy.
    #[test]
    fn admin_all_allow_star_becomes_one_all_actions_rule() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "admin".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::All),
                deny: None,
            },
        );
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![],
            roles,
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert_eq!(src.matches("permit(").count(), 1);
        assert!(src.contains("\n  action,\n"));
        assert!(src.contains("resource  is Agentum::Resource"));
        assert!(src.contains("context.user.attributes[\"role\"] == \"admin\""));
    }

    /// Custom `user_role_field` swaps the attribute key used in every
    /// role-expanded guard. Important for tenants whose SSO schema uses a
    /// different attribute (e.g. `group`, `job_title`).
    #[test]
    fn custom_user_role_field_swaps_attribute_key() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "ops".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::All),
                deny: None,
            },
        );
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![],
            roles,
            user_role_field: Some("group".into()),
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains("context.user.attributes[\"group\"] == \"ops\""),
            "got: {src}"
        );
        assert!(!src.contains("attributes[\"role\"]"));
    }

    /// Mixed explicit rules + roles: forbids come first, permits after, with
    /// role-derived rules interleaved in the correct group.
    #[test]
    fn mixed_rules_and_roles_preserve_forbid_before_permit_ordering() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "developer".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::Patterns(vec!["http.get:*/*".into()])),
                deny: Some(RolePatternList::Patterns(vec![
                    "http.post:api.example.com/admin".into(),
                ])),
            },
        );
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![
                DeclarativeRule::Http {
                    permit: true,
                    method: HttpMethod::Get,
                    host: "internal.example.com".into(),
                    path_like: None,
                    when_user: None,
                    when_context: None,
                    require_approval: false,
                    approval_config: None,
                    capability_required: None,
                },
                DeclarativeRule::Http {
                    permit: false,
                    method: HttpMethod::Delete,
                    host: "internal.example.com".into(),
                    path_like: None,
                    when_user: None,
                    when_context: None,
                    require_approval: false,
                    approval_config: None,
                    capability_required: None,
                },
            ],
            roles,
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        let first_forbid = src.find("forbid(").expect("has forbid");
        let first_permit = src.find("permit(").expect("has permit");
        assert!(
            first_forbid < first_permit,
            "forbid must come first:\n{src}"
        );
        // Both explicit and role-derived rules present.
        assert!(src.contains("internal.example.com"));
        assert!(src.contains("context.user.attributes[\"role\"] == \"developer\""));
    }

    /// JSON round-trip for `roles` + `user_role_field` wire shape (the SDKs
    /// send this shape over the wire — if serde drops a field, the SDK
    /// regression surfaces here).
    #[test]
    fn roles_section_json_round_trips() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "admin".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::All),
                deny: None,
            },
        );
        roles.insert(
            "viewer".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::Patterns(vec![
                    "http.get:api.example.com/*".into(),
                ])),
                deny: None,
            },
        );
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![],
            roles,
            user_role_field: Some("group".into()),
        };
        let json = serde_json::to_string(&spec).unwrap();
        let back: DeclarativePolicySpec = serde_json::from_str(&json).unwrap();
        assert_eq!(compile(&spec).unwrap(), compile(&back).unwrap());
        // Wire shape for `RolePatternList::All` is the JSON string `"*"`.
        assert!(json.contains("\"allow\":\"*\""), "got: {json}");
    }

    /// Invalid `user_role_field` surfaces a targeted error, not a confusing
    /// Cedar parse failure downstream.
    #[test]
    fn invalid_user_role_field_rejected() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "admin".into(),
            RoleDefinition {
                allow: Some(RolePatternList::All),
                deny: None,
            },
        );
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![],
            roles,
            user_role_field: Some("bad\"field".into()),
        };
        assert!(matches!(
            compile(&spec),
            Err(CompileError::InvalidUserRoleField { .. })
        ));
    }

    // ── when_context (request body fields) ────────────────────

    /// `FieldGreaterThan` emits the 3-clause Cedar guard
    /// (`context has request_data && context.request_data has "field" &&
    /// context.request_data["field"] > <value>`) with a bare Long literal.
    #[test]
    fn when_context_field_greater_than_emits_three_part_guard() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "claims.example.com".into(),
            path_like: None,
            when_user: None,
            when_context: Some(ContextCondition::FieldGreaterThan {
                field: "amount".into(),
                value: 10000,
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("context has request_data"), "got: {src}");
        assert!(
            src.contains("context.request_data has \"amount\""),
            "got: {src}"
        );
        assert!(
            src.contains("context.request_data[\"amount\"] > 10000"),
            "got: {src}"
        );
        // No quotes around the numeric literal — Cedar Long, not String.
        assert!(!src.contains("> \"10000\""), "got: {src}");
    }

    /// `FieldEquals` emits a quoted Cedar string literal on the RHS, and the
    /// same 3-part guard on the LHS.
    #[test]
    fn when_context_field_equals_emits_string_literal() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "claims.example.com".into(),
            path_like: None,
            when_user: None,
            when_context: Some(ContextCondition::FieldEquals {
                field: "claim_type".into(),
                value: "life".into(),
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains("context.request_data[\"claim_type\"] == \"life\""),
            "got: {src}"
        );
    }

    /// `FieldNotEquals` uses `!=` (Cedar's canonical inequality operator).
    #[test]
    fn when_context_field_not_equals_emits_bang_equals() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "claims.example.com".into(),
            path_like: None,
            when_user: None,
            when_context: Some(ContextCondition::FieldNotEquals {
                field: "region".into(),
                value: "sanctioned".into(),
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains("context.request_data[\"region\"] != \"sanctioned\""),
            "got: {src}"
        );
    }

    /// `FieldLessThan` with a negative value — Cedar Long literals can be
    /// negative; the emitter must preserve the sign verbatim.
    #[test]
    fn when_context_field_less_than_supports_negative_long() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "balances.example.com".into(),
            path_like: None,
            when_user: None,
            when_context: Some(ContextCondition::FieldLessThan {
                field: "delta".into(),
                value: -500,
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains("context.request_data[\"delta\"] < -500"),
            "got: {src}"
        );
    }

    /// Empty `field` name is rejected — the 3-part guard becomes nonsense
    /// without an identifier on the RHS of `has` / inside `[]`.
    #[test]
    fn when_context_empty_field_rejected() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "api.example.com".into(),
            path_like: None,
            when_user: None,
            when_context: Some(ContextCondition::FieldEquals {
                field: "   ".into(),
                value: "x".into(),
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        assert!(matches!(
            compile(&spec),
            Err(CompileError::InvalidRule { idx: 0, .. })
        ));
    }

    /// Unsafe characters in the field name or string value surface a
    /// targeted compile error — mirrors the validation already applied to
    /// `UserCondition::AttributeEquals`.
    #[test]
    fn when_context_unsafe_chars_rejected() {
        for rule in [
            // Bad field name.
            DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Post,
                host: "api.example.com".into(),
                path_like: None,
                when_user: None,
                when_context: Some(ContextCondition::FieldEquals {
                    field: "bad\"key".into(),
                    value: "x".into(),
                }),
                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
            // Bad string value.
            DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Post,
                host: "api.example.com".into(),
                path_like: None,
                when_user: None,
                when_context: Some(ContextCondition::FieldNotEquals {
                    field: "region".into(),
                    value: "bad\\value".into(),
                }),
                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
        ] {
            let spec = DeclarativePolicySpec {
                agent_id: "agent-1".into(),
                rules: vec![rule],
                ..Default::default()
            };
            assert!(matches!(
                compile(&spec),
                Err(CompileError::InvalidRule { idx: 0, .. })
            ));
        }
    }

    /// `when_user` + `when_context` combine in a single `when { … }` block
    /// joined with `&&`. Order in the emitted source is fixed (user first)
    /// so SDKs producing identical specs get stable output.
    #[test]
    fn when_user_and_when_context_combine_with_and() {
        let rule = DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "claims.example.com".into(),
            path_like: None,
            when_user: Some(UserCondition::TrustEquals {
                trust: UserTrust::Verified,
            }),
            when_context: Some(ContextCondition::FieldGreaterThan {
                field: "amount".into(),
                value: 10000,
            }),
            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        // Both clauses inside one `when { … }` block separated by `&&`.
        let when_start = src.find("when {").expect("has when block");
        let when_body = &src[when_start..src[when_start..].find("}").unwrap() + when_start];
        assert!(
            when_body.contains("context.user.trust == \"verified\""),
            "body: {when_body}"
        );
        assert!(
            when_body.contains("context.request_data[\"amount\"] > 10000"),
            "body: {when_body}"
        );
        assert!(when_body.contains(" &&"), "body: {when_body}");
    }

    /// JSON round-trip for every `ContextCondition` variant — verifies the
    /// `#[serde(tag = "kind")]` layout is deserialisable on the server and
    /// reachable by SDKs that emit the wire shape.
    #[test]
    fn context_condition_variants_all_json_round_trip() {
        let variants = [
            ContextCondition::FieldEquals {
                field: "claim_type".into(),
                value: "life".into(),
            },
            ContextCondition::FieldNotEquals {
                field: "region".into(),
                value: "sanctioned".into(),
            },
            ContextCondition::FieldGreaterThan {
                field: "amount".into(),
                value: 10000,
            },
            ContextCondition::FieldLessThan {
                field: "delta".into(),
                value: -500,
            },
        ];
        for (idx, cc) in variants.iter().enumerate() {
            let rule = DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Post,
                host: "api.example.com".into(),
                path_like: None,
                when_user: None,
                when_context: Some(cc.clone()),
                require_approval: false,
                approval_config: None,
                capability_required: None,
            };
            let spec = DeclarativePolicySpec {
                agent_id: "agent-1".into(),
                rules: vec![rule],
                ..Default::default()
            };
            let json = serde_json::to_string(&spec)
                .unwrap_or_else(|e| panic!("variant #{idx} serialize: {e}"));
            let back: DeclarativePolicySpec = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("variant #{idx} deserialize ({json}): {e}"));
            assert_eq!(
                compile(&spec).unwrap(),
                compile(&back).unwrap(),
                "variant #{idx} compile mismatch (json: {json})"
            );
            // Wire shape: `kind` discriminant + flat fields.
            assert!(
                json.contains("\"kind\":"),
                "variant #{idx}: missing kind tag in JSON: {json}"
            );
        }
    }

    /// `when_context` is legal on `McpTool` rules too — the HITL case
    /// (e.g. "deny mcp.tool.call transfer_funds when amount_usd > 100000")
    /// requires the clause to emit regardless of rule family. R23: for a
    /// tool call the request's fields are its arguments, so the clause
    /// reads `context.arguments` (nothing fills `context.request_data` for
    /// a tool call).
    #[test]
    fn when_context_on_mcp_tool_rule() {
        let rule = DeclarativeRule::McpTool {
            permit: false,
            server: None,
            tool: "transfer_funds".into(),
            when_user: None,
            when_context: Some(ContextCondition::FieldGreaterThan {
                field: "amount_usd".into(),
                value: 100000,
            }),
            require_approval: false,
            approval_config: None,
            when: vec![],
            unless: vec![],
            canonical: false,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(src.contains("forbid("));
        assert!(
            src.contains(
                "context has arguments && context.arguments has \"amount_usd\" && \
                 context.arguments[\"amount_usd\"] > 100000"
            ),
            "got: {src}"
        );
        assert!(!src.contains("request_data"), "got: {src}");
    }

    /// `when_context` is also legal on `AllActions` rules — a role with
    /// `allow: "*"` may still want "… but only when amount < 1000" for a
    /// scoped-admin definition.
    #[test]
    fn when_context_on_all_actions_rule() {
        let rule = DeclarativeRule::AllActions {
            permit: true,
            when_user: Some(UserCondition::AttributeEquals {
                key: "role".into(),
                value: "junior".into(),
            }),
            when_context: Some(ContextCondition::FieldLessThan {
                field: "amount".into(),
                value: 1000,
            }),
            require_approval: false,
            approval_config: None,
            capability_required: None,
        };
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![rule],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains("\n  action,\n"),
            "bare action head expected: {src}"
        );
        assert!(
            src.contains("context.user.attributes[\"role\"] == \"junior\""),
            "got: {src}"
        );
        assert!(
            src.contains("context.request_data[\"amount\"] < 1000"),
            "got: {src}"
        );
    }

    #[test]
    fn json_round_trip_preserves_shape() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![
                DeclarativeRule::Http {
                    permit: true,
                    method: HttpMethod::Get,
                    host: "api.example.com".into(),
                    path_like: Some("/orders/*".into()),
                    when_user: Some(UserCondition::TrustEquals {
                        trust: UserTrust::Verified,
                    }),
                    when_context: None,
                    require_approval: false,
                    approval_config: None,
                    capability_required: None,
                },
                DeclarativeRule::McpTool {
                    permit: false,
                    server: Some("github".into()),
                    tool: "create_pr".into(),
                    when_user: Some(UserCondition::AttributeEquals {
                        key: "role".into(),
                        value: "viewer".into(),
                    }),
                    when_context: None,
                    require_approval: false,
                    approval_config: None,
                    when: vec![],
                    unless: vec![],
                    canonical: false,
                    capability_required: None,
                },
            ],
            ..Default::default()
        };
        let json = serde_json::to_string(&spec).unwrap();
        let back: DeclarativePolicySpec = serde_json::from_str(&json).unwrap();
        let a = compile(&spec).unwrap();
        let b = compile(&back).unwrap();
        assert_eq!(a, b);
    }

    // ── `require_approval` + `approval_config` ────────────────────

    /// `require_approval: true` on a forbid rule emits `@advice("require_hitl")`
    /// immediately before `forbid(...)`. No params are emitted when
    /// `approval_config` is `None` — server-side defaults apply.
    #[test]
    fn require_approval_bare_emits_advice_annotation() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: false,
                method: HttpMethod::Post,
                host: "lab-api".into(),
                path_like: Some("/orders*".into()),
                when_user: None,
                when_context: None,
                require_approval: true,
                approval_config: None,
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains(r#"@advice("require_hitl")"#),
            "expected bare advice annotation, got:\n{src}"
        );
        // Annotation precedes the forbid on its own line.
        let advice_pos = src.find(r#"@advice("require_hitl")"#).unwrap();
        let forbid_pos = src.find("forbid(").unwrap();
        assert!(advice_pos < forbid_pos);
    }

    /// Params `approvals=N,timeout=S` are appended with a `:` separator when
    /// `approval_config` supplies them. Field order: approvals first, timeout
    /// second — keeps wire output stable across callers.
    #[test]
    fn require_approval_with_params_emits_colon_separated_args() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: false,
                method: HttpMethod::Post,
                host: "lab-api".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: true,
                approval_config: Some(ApprovalConfig {
                    required_approvals: Some(2),
                    timeout_seconds: Some(600),
                }),
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains(r#"@advice("require_hitl:approvals=2,timeout=600")"#),
            "got: {src}"
        );
    }

    /// Only the specified params are included — partial config must be
    /// emitted verbatim without filling in unspecified fields.
    #[test]
    fn require_approval_partial_params_ok() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: false,
                method: HttpMethod::Delete,
                host: "prod-db".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: true,
                approval_config: Some(ApprovalConfig {
                    required_approvals: None,
                    timeout_seconds: Some(300),
                }),
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        assert!(
            src.contains(r#"@advice("require_hitl:timeout=300")"#),
            "got: {src}"
        );
    }

    /// `require_approval: true` + `permit: true` is rejected — a HITL-gated
    /// permit is meaningless (the action would be allowed without approval).
    #[test]
    fn require_approval_on_permit_rule_rejected() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Post,
                host: "lab-api".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: true,
                approval_config: None,
                capability_required: None,
            }],
            ..Default::default()
        };
        assert!(matches!(
            compile(&spec),
            Err(CompileError::InvalidRule { idx: 0, .. })
        ));
    }

    /// `approval_config` without `require_approval: true` is a caller bug —
    /// surface it loudly instead of silently dropping the config.
    #[test]
    fn approval_config_without_require_approval_rejected() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: false,
                method: HttpMethod::Post,
                host: "lab-api".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: Some(ApprovalConfig {
                    required_approvals: Some(2),
                    timeout_seconds: None,
                }),
                capability_required: None,
            }],
            ..Default::default()
        };
        assert!(matches!(
            compile(&spec),
            Err(CompileError::InvalidRule { idx: 0, .. })
        ));
    }

    /// `require_approval` also works on `McpTool` and `AllActions` rule
    /// variants — not just HTTP.
    #[test]
    fn require_approval_on_mcp_and_all_actions() {
        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![
                DeclarativeRule::McpTool {
                    permit: false,
                    server: Some("stripe".into()),
                    tool: "charges.create".into(),
                    when_user: None,
                    when_context: None,
                    require_approval: true,
                    approval_config: None,
                    when: vec![],
                    unless: vec![],
                    canonical: false,
                    capability_required: None,
                },
                DeclarativeRule::AllActions {
                    permit: false,
                    when_user: None,
                    when_context: None,
                    require_approval: true,
                    approval_config: Some(ApprovalConfig {
                        required_approvals: Some(1),
                        timeout_seconds: None,
                    }),
                    capability_required: None,
                },
            ],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        // Two separate annotations, one per rule.
        assert_eq!(
            src.matches(r#"@advice("require_hitl"#).count(),
            2,
            "got: {src}"
        );
        assert!(src.contains(r#"@advice("require_hitl:approvals=1")"#));
    }

    /// End-to-end round-trip: JSON → DSL struct → compile → parse with
    /// `cedar-policy`. The emitted `@advice("require_hitl")` must not break
    /// Cedar parsing — proves we picked a key Cedar actually accepts.
    #[test]
    fn compiled_advice_annotation_parses_as_valid_cedar() {
        use cedar_policy::PolicySet;
        use std::str::FromStr;

        let spec = DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![DeclarativeRule::Http {
                permit: false,
                method: HttpMethod::Post,
                host: "lab-api".into(),
                path_like: Some("/orders*".into()),
                when_user: None,
                when_context: None,
                require_approval: true,
                approval_config: Some(ApprovalConfig {
                    required_approvals: Some(1),
                    timeout_seconds: Some(300),
                }),
                capability_required: None,
            }],
            ..Default::default()
        };
        let src = compile(&spec).unwrap();
        let ps = PolicySet::from_str(&src).expect("compiled output must parse as Cedar");
        // The policy must be accessible via policy().annotation("advice").
        let p = ps.policies().next().expect("at least one policy");
        assert_eq!(
            p.annotation("advice"),
            Some("require_hitl:approvals=1,timeout=300")
        );
    }
}
