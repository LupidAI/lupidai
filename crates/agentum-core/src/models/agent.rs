use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Per-agent authentication mode. `Authenticated` (the default,
/// matching migration 092's column default) refuses sessions that don't
/// carry a `user`/`user_token`/`service`; `Public` allows anonymous starts
/// (canonical user resolved via the tiered identity algorithm in
/// `routes/sessions.rs`). Orthogonal to `shared_user_model` (migration 086):
/// the latter affects the hijack-detector heuristic, this one gates
/// session start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    Public,
    #[default]
    Authenticated,
}

impl std::fmt::Display for AuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthMode::Public => write!(f, "public"),
            AuthMode::Authenticated => write!(f, "authenticated"),
        }
    }
}

impl std::str::FromStr for AuthMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "public" => Ok(AuthMode::Public),
            "authenticated" => Ok(AuthMode::Authenticated),
            other => Err(format!("unknown auth_mode: {other}")),
        }
    }
}

/// Per-agent governance posture (GOVERNED-CAPABILITY-LIFECYCLE, Phase A).
///
/// Controls how the declared-tools fence (Gate-1) treats undeclared tools:
///
/// * **`Observe`** — evaluate the fence but NEVER block. An undeclared tool
///   yields a "would-deny" signal so the caller can emit a `would_block` /
///   observed audit (learning mode), even when `declared_tools` is non-empty.
/// * **`Enforce`** — the declared set is the allowlist: undeclared tools are
///   blocked, and an EMPTY declared set means deny-ALL-tools (default-deny,
///   NOT unconstrained).
///
/// The field is stored NULLABLE on the agent row; `None` ("inherit") preserves
/// the EXACT legacy fence behavior (empty declared = no fence / allow-through;
/// non-empty = fence blocks undeclared). A `None` posture must never loosen or
/// tighten an existing agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum GovernancePosture {
    Observe,
    Enforce,
}

impl std::fmt::Display for GovernancePosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GovernancePosture::Observe => write!(f, "observe"),
            GovernancePosture::Enforce => write!(f, "enforce"),
        }
    }
}

impl std::str::FromStr for GovernancePosture {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "observe" => Ok(GovernancePosture::Observe),
            "enforce" => Ok(GovernancePosture::Enforce),
            other => Err(format!("unknown governance_posture: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum AgentStatus {
    Provisioning,
    Active,
    Inactive,
    Suspended,
    Quarantined,
    Decommissioned,
}

impl std::fmt::Display for AgentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentStatus::Provisioning => write!(f, "provisioning"),
            AgentStatus::Active => write!(f, "active"),
            AgentStatus::Inactive => write!(f, "inactive"),
            AgentStatus::Suspended => write!(f, "suspended"),
            AgentStatus::Quarantined => write!(f, "quarantined"),
            AgentStatus::Decommissioned => write!(f, "decommissioned"),
        }
    }
}

impl std::str::FromStr for AgentStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "provisioning" => Ok(AgentStatus::Provisioning),
            "active" => Ok(AgentStatus::Active),
            "inactive" => Ok(AgentStatus::Inactive),
            "suspended" => Ok(AgentStatus::Suspended),
            "quarantined" => Ok(AgentStatus::Quarantined),
            "decommissioned" => Ok(AgentStatus::Decommissioned),
            other => Err(format!("unknown status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum TrustLevel {
    Low,
    Medium,
    High,
}

impl TrustLevel {
    /// Returns a `'static` string slice — zero allocation, suitable for hot-path use
    /// in JSON context construction and log fields without calling `.to_string()`.
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            TrustLevel::Low => "low",
            TrustLevel::Medium => "medium",
            TrustLevel::High => "high",
        }
    }
}

impl std::fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TrustLevel {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "low" => Ok(TrustLevel::Low),
            "medium" => Ok(TrustLevel::Medium),
            "high" => Ok(TrustLevel::High),
            other => Err(format!("unknown trust level: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub agent_id: Uuid,
    /// Tenant that owns this agent. Defaults to the system tenant UUID for all
    /// rows created before multi-tenancy was introduced.
    pub tenant_id: String,
    pub name: String,
    pub owner_email: String,
    pub purpose: String,
    pub framework: String,
    pub declared_tools: Vec<String>,
    pub data_classes: Vec<String>,
    pub trust_level: TrustLevel,
    pub status: AgentStatus,
    pub version: i32,
    pub public_key_pem: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_active: Option<DateTime<Utc>>,
    /// `true` when this agent's identity is intentionally shared across
    /// many end-users (e.g. a LibreChat instance, an internal copilot
    /// Slack bot, any SaaS web app that fronts an LLM under a single
    /// AGENTUM_AGENT_ID). The session-hijack detector relaxes its rule
    /// for shared agents — a new IP from a *new* end-user is normal,
    /// not suspicious. False-positives in the alerts page motivated
    /// adding this; see migration 086 and `routes/sessions.rs` hijack
    /// block. Defaults `false`; operators can flip it explicitly per
    /// agent via the registration API or a future `PATCH /agents/:id`.
    #[serde(default)]
    pub shared_user_model: bool,
    /// Per-agent authentication mode. `Authenticated` (default)
    /// gates `start_session` on a `user`/`user_token`/`service` binding;
    /// `Public` permits anonymous starts. Migration 092 backs this column
    /// with `DEFAULT 'authenticated'` so existing agents stay locked down.
    #[serde(default)]
    pub auth_mode: AuthMode,
    /// Capabilities-v2. Higher-level agent powers that are
    /// NOT named LLM tools but ARE policy-relevant: `web_search`, RAG
    /// `file_search`, code-interpreter `execute_code`, `image_generation`,
    /// `ocr`, `artifacts`, MoA `chain`, etc. Stored as a JSON object on
    /// the agent row so we can grow the schema (add new bools) without a
    /// fresh migration. Cedar policies target these via
    /// `agent.capabilities.web_search` etc.
    ///
    /// Default-empty (`{}`) on rows created before migration 088 — the
    /// policy engine treats absent keys as `false`.
    #[serde(default)]
    pub capabilities: AgentCapabilities,
    /// Set to `Some(deleted_at)` when the agent's owning project's
    /// workspace has been soft-deleted (frozen-during-grace model).
    /// Populated by
    /// `AgentRegistry`'s SELECT helper via a `LEFT JOIN projects p ON ...`
    /// that exposes `p.deleted_at`. `None` for agents whose workspace is
    /// healthy AND for agents whose `project_id IS NULL`.
    ///
    /// Branch sites consult this flag (e.g. `launcher::heartbeat` returns
    /// 410 GONE; `sdk::verify_agent_in_tenant` logs a WARN). Filter sites
    /// add a `WHERE` predicate in their own SQL instead of relying on this
    /// flag, because the helper-level JOIN deliberately does NOT filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_archived_at: Option<DateTime<Utc>>,
    /// Per-agent governance posture (GOVERNED-CAPABILITY-LIFECYCLE Phase A).
    /// `None` ("inherit") preserves the EXACT legacy declared-tools fence
    /// behavior; `Some(Observe)` runs the fence in learning mode (never
    /// blocks, emits would-deny); `Some(Enforce)` makes the declared set a
    /// strict allowlist (empty = deny-all-tools). Backed by NULLABLE column
    /// `agents.governance_posture` (migration 202); default NULL so existing
    /// agents are byte-for-byte unaffected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_posture: Option<GovernancePosture>,
}

/// Open-ended map of capability flags. Specific named fields are surfaced
/// as typed booleans for the Agentum UI + Cedar context; arbitrary
/// extra keys round-trip through `extra` so customers can prototype new
/// capabilities without a server-side change. All fields are optional;
/// absent + `None` both mean "the agent has not asserted this capability."
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_search: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_search: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_code: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_generation: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocr: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<bool>,
    /// Caller-supplied capabilities Agentum doesn't know about yet.
    /// Round-tripped verbatim so unknown fields don't get dropped on
    /// the next sync.
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Per-agent declared MCP-server inventory entry.
/// One row in `agent_mcp_servers` ↔ one of these. `tools` carries the
/// LLM wire-format names (already including the `_mcp_<server>` suffix).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentMcpServer {
    pub server_name: String,
    /// `'stdio'`, `'streamable-http'`, `'sse'`, or `'unknown'`.
    pub transport: String,
    /// Upstream host the server makes outbound requests to (when known —
    /// e.g. `'api.firecrawl.dev'` for firecrawl-mcp). Empty string when
    /// the SDK can't determine it (most stdio MCPs).
    pub upstream: String,
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterAgentRequest {
    pub name: String,
    /// Owner of record. Required for the operator-facing `POST /agents`
    /// path (validated non-empty + well-formed by `register_agent_internal`).
    /// The project-onboard wizard does not collect it — `onboard_agent`
    /// fills it from the authenticated operator's email before the shared
    /// validator runs, so the field defaults to "" on the wire there.
    #[serde(default)]
    pub owner_email: String,
    /// Validated non-empty by `register_agent_internal`. Defaulted at the
    /// deserialization boundary so a minimal onboard body parses; an empty
    /// value still yields a clean 422 from the validator rather than an
    /// opaque serde "missing field" error.
    #[serde(default)]
    pub purpose: String,
    /// Optional metadata — no validator enforces it, and the onboard
    /// wizard's framework picker is explicitly optional.
    #[serde(default)]
    pub framework: String,
    #[serde(default)]
    pub declared_tools: Vec<String>,
    #[serde(default)]
    pub data_classes: Vec<String>,
    pub trust_level: Option<TrustLevel>,
    /// Which bundled starter policy to apply to the agent on registration.
    ///
    /// * `None` or `Some("default_observe")`: auto-apply a per-agent
    ///   Cedar permit rendered from
    ///   `policies/cedar/default_observe_permit.cedar` scoped to the new
    ///   agent's UUID. Prevents SDK probes from firing "no Cedar policy"
    ///   warnings out of the box.
    /// * `Some("empty")`: skip policy auto-apply. Appropriate for
    ///   locked-down tenants that require an explicit policy load.
    #[serde(default)]
    pub policy_profile: Option<String>,
    /// Mark this agent as shared across many end-users. Drives the
    /// hijack-detector heuristic. See `Agent::shared_user_model`.
    /// SDKs that mint per-user sessions under one agent_id (Express
    /// middleware, the LibreChat drop-in, internal copilot bots) should
    /// pass `true`. Defaults `false` so single-user agents keep the
    /// strict hijack rule. Operators on existing deployments are
    /// auto-flipped by migration 086's heuristic; this field lets new
    /// registrations be explicit instead.
    #[serde(default)]
    pub shared_user_model: bool,
    /// Capabilities-v2. Default-empty `{}`; SDKs that have
    /// computed the agent's higher-level powers (web_search, etc.)
    /// pass them through here.
    #[serde(default)]
    pub capabilities: AgentCapabilities,
    /// Per-agent authentication mode. Defaults to `Authenticated`
    /// (matches migration 092's column default). Operators set `Public`
    /// explicitly for unauthenticated demo / public-chatbot agents.
    #[serde(default)]
    pub auth_mode: AuthMode,
    /// Opt-in agent-scoped API key minting. When `Some(true)`, the
    /// API mints a fresh API key bound to this agent's UUID at registration
    /// time and embeds the plaintext (exactly once) in the create response
    /// alongside the existing `session_jwt`. The minted role is hard-clamped
    /// to `Operator` regardless of the caller's role. Defaults to `None`
    /// (no mint) so existing operator/CI flows are unchanged.
    #[serde(default)]
    pub mint_scoped_key: Option<bool>,
    /// Optional RFC 3339 expiration for the scoped key minted via
    /// `mint_scoped_key`. Ignored unless `mint_scoped_key == Some(true)`.
    /// Defaults to `None` (long-lived). Validated and enforced through the
    /// same `expires_at` path as `POST /admin/api-keys`.
    #[serde(default)]
    pub scoped_key_expires_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateAgentRequest {
    pub owner_email: Option<String>,
    pub purpose: Option<String>,
    pub framework: Option<String>,
    pub declared_tools: Option<Vec<String>>,
    pub data_classes: Option<Vec<String>>,
    pub trust_level: Option<TrustLevel>,
    /// Sync the capabilities-v2 object. `Some(_)` overwrites;
    /// `None` leaves the stored row untouched.
    #[serde(default)]
    pub capabilities: Option<AgentCapabilities>,
    /// Flip the agent between `public` and `authenticated`. `None`
    /// leaves the stored value unchanged.
    #[serde(default)]
    pub auth_mode: Option<AuthMode>,
    /// Operator write path for the observe→enforce least-privilege switch.
    /// `"observe"` / `"enforce"` set the per-agent posture override;
    /// `"inherit"` (or empty) clears it back to NULL (follow the global
    /// `gateway_mode`). `None` leaves the stored value untouched. Validated
    /// at the API layer; the registry normalizes `"inherit"`→NULL.
    #[serde(default)]
    pub governance_posture: Option<String>,
}

#[cfg(test)]
mod auth_mode_tests {
    use super::*;

    /// The default matches migration 092's column default
    /// (`'authenticated'`). Critical for secure-by-default: existing rows
    /// load with `auth_mode = Authenticated`, refusing anonymous starts
    /// until operators explicitly flip to `Public`.
    #[test]
    fn default_is_authenticated() {
        assert_eq!(AuthMode::default(), AuthMode::Authenticated);
    }

    /// The wire format is lowercase (`"public"` / `"authenticated"`),
    /// matching the Postgres CHECK constraint on `agents.auth_mode`.
    #[test]
    fn serialises_as_lowercase() {
        let auth = serde_json::to_value(AuthMode::Authenticated).expect("ser");
        assert_eq!(auth, serde_json::json!("authenticated"));
        let pub_ = serde_json::to_value(AuthMode::Public).expect("ser");
        assert_eq!(pub_, serde_json::json!("public"));

        // Round-trip back.
        let r: AuthMode = serde_json::from_value(serde_json::json!("public")).expect("de");
        assert_eq!(r, AuthMode::Public);
        let r: AuthMode = serde_json::from_value(serde_json::json!("authenticated")).expect("de");
        assert_eq!(r, AuthMode::Authenticated);
    }

    #[test]
    fn display_and_from_str_round_trip() {
        for mode in [AuthMode::Public, AuthMode::Authenticated] {
            let s = mode.to_string();
            let parsed: AuthMode = s.parse().expect("parse");
            assert_eq!(parsed, mode);
        }
        // Unknown strings are rejected.
        assert!("unknown".parse::<AuthMode>().is_err());
    }
}

#[cfg(test)]
mod workspace_archived_at_tests {
    use super::*;
    use uuid::Uuid;

    fn agent_with_archived(archived: Option<DateTime<Utc>>) -> Agent {
        Agent {
            agent_id: Uuid::nil(),
            tenant_id: "system".into(),
            name: "fixture".into(),
            owner_email: "ops@example.com".into(),
            purpose: "archived-test".into(),
            framework: "test".into(),
            declared_tools: vec![],
            data_classes: vec![],
            trust_level: TrustLevel::Medium,
            status: AgentStatus::Active,
            version: 1,
            public_key_pem: String::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_active: None,
            shared_user_model: false,
            auth_mode: AuthMode::Authenticated,
            capabilities: AgentCapabilities::default(),
            workspace_archived_at: archived,
            governance_posture: None,
        }
    }

    /// `Agent` struct serde round-trips `workspace_archived_at`
    /// for both `Some(ts)` and `None`. The `skip_serializing_if = "Option::is_none"`
    /// attribute means the key is OMITTED when `None`, which keeps the wire
    /// format backward-compatible for older consumers.
    #[test]
    fn workspace_archived_at_serde_round_trip_some() {
        let ts: DateTime<Utc> = "2026-05-20T12:00:00Z".parse().expect("parse ts");
        let agent = agent_with_archived(Some(ts));
        let v = serde_json::to_value(&agent).expect("serialize");
        // `Some(ts)` must surface as a top-level field.
        assert!(v.get("workspace_archived_at").is_some());
        let de: Agent = serde_json::from_value(v).expect("deserialize");
        assert_eq!(de.workspace_archived_at, Some(ts));
    }

    #[test]
    fn workspace_archived_at_serde_round_trip_none() {
        let agent = agent_with_archived(None);
        let v = serde_json::to_value(&agent).expect("serialize");
        // `None` is omitted under `skip_serializing_if = "Option::is_none"`.
        assert!(v.get("workspace_archived_at").is_none());
        let de: Agent = serde_json::from_value(v).expect("deserialize");
        assert_eq!(de.workspace_archived_at, None);
    }

    /// Agents with no `project_id` (LEFT JOIN yields NULL
    /// for `projects.deleted_at`) behave as healthy. The `#[serde(default)]`
    /// ensures absent JSON keys deserialize to `None`.
    #[test]
    fn workspace_archived_at_default_is_none() {
        // Build a JSON blob that omits workspace_archived_at entirely (the
        // shape an SDK / legacy producer would send).
        let v = serde_json::json!({
            "agent_id": Uuid::nil(),
            "tenant_id": "system",
            "name": "legacy",
            "owner_email": "ops@example.com",
            "purpose": "p",
            "framework": "f",
            "declared_tools": [],
            "data_classes": [],
            "trust_level": "medium",
            "status": "active",
            "version": 1,
            "public_key_pem": "",
            "created_at": Utc::now(),
            "updated_at": Utc::now(),
            "last_active": null,
        });
        let de: Agent = serde_json::from_value(v).expect("deserialize legacy shape");
        assert_eq!(de.workspace_archived_at, None);
    }
}
