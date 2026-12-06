pub mod cache_warmup;
pub mod capability;
pub mod data_class;
pub mod hitl;
pub mod policy;
pub mod policy_validator;
pub mod storage;

// ENG-4 — the sqlx-free Cedar primitives (advice parser, deny codes,
// declared-tools fence, entity builder) now live in `agentum-authz-core`. They
// are re-exported here — both as modules (`agentum_authz::entities::*`,
// `agentum_authz::declared_tools::*`) and at the crate root (below) — so every
// existing dependent compiles against the original paths without source
// changes. The engine binaries (PDP / shield) depend on `agentum-authz-core`
// directly to avoid pulling `sqlx` through this crate.
pub use agentum_authz_core::{advice, declared_tools, entities};

pub use cache_warmup::{
    top_scope_value_dimension_maps, PgScopeValueProvider, ScopeValueProvider, DEFAULT_WARMUP_TOP_N,
};

pub use policy_validator::{
    overlay_from_agent_schema, validate_policy_against_schema, DiagnosticSeverity,
    PolicyDiagnostic, ValidatorError,
};
// R23 §1.3 / §6.2 — schema validation and the action-scope rewrite live in
// `agentum-authz-core` (the PDP links it too); re-exported so the platform
// crates reach them through this crate like the other Cedar primitives.
// `PolicyValidationMode` is `schema::ValidationMode` (off / warn /
// enforce), renamed here so it is not taken for Cedar's `ValidationMode`.
pub use agentum_authz_core::schema;
pub use agentum_authz_core::schema::{
    normalize_action_scopes, OverlayDim, OverlayType, PolicySchema, SchemaError, SchemaOverlay,
    ValidateOptions, ValidationMode as PolicyValidationMode,
};

pub use capability::{CapabilityToken, CapabilityTokenIssuer};
pub use data_class::{ClassificationResult, DataClassifier};
pub use declared_tools::{
    check_declared_tools, check_declared_tools_with_posture, DeclaredToolsMismatch,
    GovernancePosture, PostureDecision,
};
pub use entities::{
    agent_cedar_context_from_agent, agent_cedar_context_from_lookup, build_entities,
    build_entities_for, principal_dims_from_context, AgentCedarContext, EntitiesBuildError,
    McpServerView, OwnedMcpServerView,
};
pub use hitl::{ApprovalDecision, ApprovalRequest, ApprovalStatus, HumanApprovalGate};
// ENG-4 — `collect_advice`, `parse_require_hitl`, `validate_advice_annotations`,
// `AdviceParseError`, `DenyCode`, `HitlAdvice` moved to `agentum-authz-core`.
// Re-exported here at the crate root so existing dependents keep using
// `agentum_authz::DenyCode` etc. unchanged.
pub use agentum_authz_core::{
    collect_advice, parse_require_hitl, validate_advice_annotations, AdviceParseError, DenyCode,
    HitlAdvice,
};
pub use policy::{
    compute_policy_hash, compute_policy_hash_from_source, hash_authz_context,
    hash_authz_context_with_dims, mix_context_fingerprint, mix_mcp_identity, notify_policy_peers,
    policy_hash_hex, policy_hash_prefix, spawn_policy_notify_listener, AgentLifecyclePayload,
    AuthzDecision, AuthzRequest, CapabilityReloadPayload, DecisionSource, HitlDenyNotifyPayload,
    HitlGrantNotifyPayload, LoadedPolicy, Outcome, PolicyEngine, PolicyHash, PolicyInfo,
    PolicyReloadNotice, PolicyReloadPayload, ReloadCallback, SchemaReloadPayload,
    ADDON_STATE_RELOAD_CHANNEL, AGENT_LIFECYCLE_CHANNEL, CAPABILITY_RELOAD_CHANNEL,
    HITL_DENY_CHANNEL, HITL_GRANT_CHANNEL, KNOWN_REASONS, POLICY_HASH_NONE, POLICY_HASH_PREFIX_LEN,
    POLICY_RELOAD_CHANNEL, ROLE_GRANTS_RELOAD_CHANNEL, ROUTE_CACHE_BUST_CHANNEL,
    SCHEMA_RELOAD_CHANNEL,
};
// NOTE: `spawn_fs_watcher` and `PolicyWatcherHandle` were retired
// (filesystem-backed Cedar storage replaced by Postgres). Callers must now
// drive reloads through `PolicyStore` / `PolicyEngine::reload_tenant`.
// The production `PolicyStore` backend is `PgPolicyStore`; `MemoryPolicyStore`
// exists for tests and benchmarks so they don't need a live Postgres.
pub use storage::{
    is_valid_uuid, MemoryPolicyStore, PgPolicyStore, PgSchemaOverlayProvider, PolicyPutRequest,
    PolicyStore, PolicyStoreError, SchemaOverlayProvider, TenantPolicy, POLICY_VALIDATION_MODE_ENV,
};
