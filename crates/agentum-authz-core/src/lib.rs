//! `agentum-authz-core` — the sqlx-free Cedar primitives (ENG-4).
//!
//! Hosts the `@advice` parser + load-time validator, the categorical
//! [`DenyCode`] enum, the posture-aware `declared_tools` fence, and the shared
//! Cedar [`build_entities`] projection — everything from the old
//! `agentum-authz` that does NOT touch `sqlx`, the Postgres-backed
//! `PgPolicyStore`, or a `PgPool`. Engine binaries (the local PDP, the
//! endpoint shield) link this crate directly so they get the Cedar decision
//! primitives without pulling the platform's database stack.
//!
//! `agentum-authz` depends on this crate and `pub use`-re-exports every symbol
//! at the same paths it exposed before, so the platform crates (api, gateway,
//! mcp, …) compile unchanged.

pub mod advice;
pub mod declared_tools;
pub mod entities;
pub mod eval;
pub mod schema;

pub use advice::{
    collect_advice, parse_require_hitl, validate_advice_annotations, AdviceParseError, DenyCode,
    HitlAdvice,
};
pub use declared_tools::{
    check_declared_tools, check_declared_tools_with_posture, DeclaredToolsMismatch,
    GovernancePosture, PostureDecision,
};
pub use entities::{
    action_hierarchy_entities, action_hierarchy_entities_for, action_hierarchy_entities_json,
    action_hierarchy_entities_json_for, action_umbrella, agent_cedar_context_from_agent,
    agent_cedar_context_from_lookup, build_entities, build_entities_for,
    principal_dims_from_context, shell_sub_action_ancestors, shell_sub_action_umbrella,
    AgentCedarContext, EntitiesBuildError, McpServerView, OwnedMcpServerView, ACTION_UMBRELLA_MCP,
    ACTION_UMBRELLA_PROMPT, ACTION_UMBRELLA_TOOL,
};
pub use eval::{erroring_forbid, strip_json_nulls};
// R23 §1.3 / §6.2 — schema validation and the load-time action-scope
// rewrite. `ValidationMode` is this crate's (off / warn / enforce), not
// Cedar's.
pub use schema::{
    has_errors, normalize_action_scopes, validate, validate_with, DiagnosticSeverity, OverlayDim,
    OverlayType, PolicyDiagnostic, PolicySchema, SchemaError, SchemaOverlay, ValidateOptions,
    ValidationMode,
};
