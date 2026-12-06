use crate::models::agent::AgentStatus;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentumError {
    #[error("agent not found: {0}")]
    AgentNotFound(String),

    #[error("not found: {0}")]
    NotFound(String),

    /// Resource existed but is gone (soft-deleted past the grace window,
    /// purge-pending scope rejection, etc). Maps to HTTP 410 GONE — distinct
    /// from `NotFound` (404) so callers can distinguish "never existed" from
    /// "tombstoned, will not return". The first call sites are
    /// `groups.rs::resolve_grant_scope` and `projects.rs` restore-after-purge.
    #[error("gone: {0}")]
    Gone(String),

    #[error("agent is not active: {0}")]
    AgentNotActive(AgentStatus),

    #[error("invalid key: {0}")]
    InvalidKey(String),

    #[error("invalid token: {0}")]
    InvalidToken(String),

    #[error("token revoked: {0}")]
    TokenRevoked(String),

    #[error("token issuance failed: {0}")]
    TokenIssuance(String),

    #[error("policy parse error: {0}")]
    PolicyParse(String),

    #[error("invalid state transition from {from} to {to}")]
    InvalidStateTransition { from: String, to: String },

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("audit query failed: {0}")]
    AuditQuery(String),

    #[error("encryption error: {0}")]
    EncryptionError(String),

    #[error("gateway error: {0}")]
    Gateway(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("uuid error: {0}")]
    Uuid(#[from] uuid::Error),

    #[error("http error: {0}")]
    Http(String),

    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("conflict: {0}")]
    Conflict(String),

    /// Tenant is configured to require policy proposals — direct writes are
    /// refused with HTTP 423 Locked. Callers should POST to
    /// `/policies/proposals` instead.
    #[error("proposal required: {0}")]
    ProposalRequired(String),

    /// Tenant is in GitOps / bundle mode — direct policy + MCP writes are
    /// refused with HTTP 423 Locked. Callers must commit the change to
    /// the tenant's bundle source and wait for the next sync, or trigger
    /// a manual sync via `POST /admin/policy-bundle/sync/:tenant_id`.
    #[error("bundle read-only: {0}")]
    BundleReadOnly(String),

    // ── Structured variants ─────────────────────────────────────
    // These carry typed fields for precise pattern matching in tests and handlers,
    // unlike the stringly-typed variants above.
    /// Authentication failure with a machine-readable reason code.
    #[error("unauthorized: {reason}")]
    Unauthorized { reason: &'static str },

    /// API key has passed its expiration timestamp.
    #[error("api key expired")]
    KeyExpired,

    /// Request source IP is not in the key's allowed CIDR list.
    #[error("api key ip denied")]
    KeyIpDenied,

    /// Cedar policy explicitly denied the request.
    #[error("policy denied action '{action}' on '{resource}' for agent '{agent_id}'")]
    PolicyDenied {
        agent_id: String,
        action: String,
        resource: String,
    },

    /// Rate limit with a retry-after hint for the HTTP 429 response.
    #[error("rate limited: retry after {retry_after_secs}s")]
    RateLimitedStructured { retry_after_secs: u32 },

    /// Resource not found with typed resource kind and id.
    #[error("{resource_kind} not found: {id}")]
    ResourceNotFound {
        resource_kind: &'static str,
        id: String,
    },

    /// Caller is authenticated but the route requires a strictly higher
    /// role. Distinct from `PermissionDenied` (which covers policy / scope /
    /// tenant failures) so SDKs can programmatically surface "you need
    /// admin" vs "you're forbidden by policy."
    #[error("requires {required} role, caller has {actual}")]
    RoleInsufficient {
        required: &'static str,
        actual: &'static str,
    },

    /// Feature / backend is not yet implemented. Distinct from `Config` so
    /// callers can distinguish misconfiguration from missing implementation.
    #[error("not implemented: {0}")]
    NotImplemented(String),

    /// `start_session` was called against an agent with
    /// `auth_mode = 'authenticated'` but no user / user_token / service
    /// binding was supplied. Maps to HTTP 401 so SDKs can prompt the user.
    #[error("authentication required for agent {agent_id}: {message}")]
    AuthenticationRequired { agent_id: String, message: String },

    /// A DB-backed API key resolved with an empty `tenant_id`. The legacy
    /// YAML/HMAC path silently coerces this to `SYSTEM_TENANT_ID_STR` for
    /// backward compatibility, but DB-backed keys must always carry an
    /// explicit tenant — accepting empty here would silently grant
    /// cross-tenant blast radius.
    #[error("api key has empty tenant_id (DB-backed keys must carry tenant)")]
    EmptyTenantOnDbKey,

    /// `POST /api/v1/tenants/:tid/schema` rejected the candidate
    /// schema because at least one active Cedar policy refers to a
    /// dimension the new schema doesn't declare (or fails the
    /// strict validator). The payload is a typed JSON value (a
    /// `Vec<PolicyDiagnostic>` rendered via `serde_json::to_value`); the
    /// API layer surfaces it as 422 and embeds the value directly in the
    /// response body — no string round-trip.
    #[error("schema incompatible with active policy: {0}")]
    SchemaIncompatibleWithPolicy(serde_json::Value),

    /// A Cedar policy save referenced a capability id (via
    /// `principal.capabilities.contains("<id>")` / `.containsAny([...])`) that
    /// does not exist in the agent's live capability registry. The console
    /// builder uses a registry-backed `Select` (POLR-7) so authors can't typo
    /// an id; this variant is the API-direct defense-in-depth — it refuses a
    /// rule that would otherwise persist and silently never fire. The string is
    /// the offending capability id. The API layer surfaces it as 422.
    #[error("unknown capability id: {0}; not in the capability registry")]
    UnknownCapabilityId(String),

    /// Schema removes a dimension whose `dim_*` column has data
    /// within the 30-day retention window. Wired contractually now;
    /// emission deferred to a data-loss probe plus an
    /// `--allow-data-loss` flag. Maps to 409.
    #[error("removing dim '{dim}' would lose data within {last_seen_within_days} days")]
    DataLossNotAllowed {
        dim: String,
        last_seen_within_days: u32,
    },

    /// Schema changes the ClickHouse codec on an existing
    /// `dim_*` column. Detected by `ClickHouseAuditStore::apply_agent_schema`
    /// (the pre-ALTER `system.columns` probe). Maps to 409.
    #[error("codec change on dim '{dim}' rejected: {reason}")]
    CodecChangeRejected { dim: String, reason: String },

    /// Installing this agent's schema would push the
    /// tenant-wide ClickHouse materialised column union above the cap.
    #[error(
        "tenant column budget exceeded for tenant {tenant_id}: would reach {total} (cap {cap})"
    )]
    TenantColumnBudgetExceeded {
        cap: usize,
        total: usize,
        tenant_id: uuid::Uuid,
    },

    /// Enrolment request hit a project whose `kind` doesn't match
    /// the route's plane. `/sdk/register` requires `kind = agent`; `/device/enroll`
    /// and `/launcher/enroll` require `kind = endpoint`.
    #[error(
        "project {project_id} has kind={project_kind}; {route} requires kind={requested_kind}"
    )]
    ProjectKindMismatch {
        project_id: String,
        requested_kind: &'static str,
        project_kind: String,
        route: &'static str,
    },

    /// Operator requested a state mutation / read for an addon
    /// whose catalog `allowed_kinds` does not include the project's
    /// `ProjectKind`.
    #[error("addon {addon_id} not allowed for project {project_id} (kind={project_kind})")]
    AddonKindMismatch {
        addon_id: String,
        project_id: String,
        project_kind: String,
    },

    /// Enrol request carried `project_id` but no `workspace_id`.
    #[error("workspace_id is required when project_id is supplied ({route})")]
    WorkspaceIdRequiredWithProjectId { route: &'static str },

    /// Request shape failed a kind-conditional invariant.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Request was well-formed but semantically rejected.
    #[error("unprocessable: {0}")]
    Unprocessable(String),

    /// Audit dimension filter referenced a `dim_<key>` whose
    /// shape is not a legal dimension name (regex `^[a-z][a-z0-9_]{0,31}$`)
    /// OR which does not exist in the ClickHouse `audit_events` schema.
    /// Surfaced by `AuditStore::{query,count}` when the operator passes
    /// `?dim[<key>]=<value>` with an unrecognised key. Mapped by the API
    /// layer to HTTP 400 with `code: "unknown_dimension"`.
    #[error("unknown dimension: {0}")]
    UnknownDimension(String),

    /// Audit dimension filter referenced a dim whose materialised
    /// column has not been applied to the ClickHouse `audit_events` schema
    /// yet. Distinct from [`UnknownDimension`]: the dim name is well-formed
    /// (matches the regex) and may even be present in the tenant's
    /// `agent_schema`, but `ALTER TABLE ... ADD COLUMN dim_<name>
    /// MATERIALIZED dim_overflow['<name>']` has not run on this ClickHouse
    /// instance (e.g. boot race, schema-apply lag, or a deployment that
    /// predates the S1-05 fix). Without this variant, the WHERE clause
    /// would return zero rows silently because the column literally
    /// contains `''`. Mapped to HTTP 400 with
    /// `code: "dimension_not_materialized"` and surfaces the offending
    /// dim name so the operator can re-trigger the schema apply.
    #[error(
        "dimension '{dim_name}' is not yet materialised in audit_events (schema apply may be pending)"
    )]
    DimensionNotMaterialized { dim_name: String },

    /// Audit dimension filter exceeded the per-request cap (10
    /// entries). Hard-coded to bound the SQL build size and prevent
    /// `?dim[a]=1&dim[b]=2&...&dim[zzz]=N` abuse. Mapped to HTTP 400 with
    /// `code: "too_many_dimension_filters"`.
    #[error("too many dimension filters: got {got}, max {limit}")]
    DimensionLimitExceeded { limit: usize, got: usize },
}
