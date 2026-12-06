//! Declarative Policy DSL → Cedar compiler.
//!
//! Lets developers express outbound-HTTP, MCP-tool, tool-call and program-run
//! authorization intent as JSON-friendly Rust values; `compile()` lowers them
//! to a valid Cedar source string that the existing
//! `agentum-authz::PolicyEngine` can load.
//!
//! # Rule kinds
//!
//! | `kind` | Rule | Scope it compiles to |
//! |---|---|---|
//! | `http` | an outbound HTTP request | `http.<method>` on the host |
//! | `mcp_tool` | an MCP tool call | `mcp.tool.call` on the tool, or with `canonical: true` the id `tool:mcp:<server>:<tool>` that holds on every plane |
//! | `tool` | a tool call (R23) | `tool:<name>`, or the `tool` umbrella for `"*"` |
//! | `program` | a program a shell tool runs (R23) | `tool:<shell>:[@<via>:]<bin>[:<verb>]` ids, a `…:*` group node, or the `program` umbrella plus `context.bin` / `context.verb` / `context.remote.via` |
//! | `all_actions` | everything | no action constraint |
//!
//! `tool`, `program` and `mcp_tool` rules take **fact conditions**
//! ([`FactCondition`]): `when` (all must hold) and `unless` (any one lifts the
//! rule), each a test of one typed fact of the request context
//! (`kube.namespace`, `arguments.repo`, `flag_values.--unit`). Facts,
//! operators and values are checked against the fact model of
//! `agentum-policy-model`, the model the Cedar schema is generated from.
//! Every kind takes `capability_required`.
//!
//! Nothing a rule says is dropped: a key its kind does not take is refused
//! when the spec is read, and a name that would be written as an action id
//! no request has (`server: "*"`, a two-part verb of a program other than
//! aws) is a compile error. What a condition says about a key the request
//! does not carry is fixed in [`facts`]: positive tests are false, negative
//! tests (`ne`, `not_in`, `not_like`, `is_empty`, `is_false`) are true.
//!
//! This crate only writes Cedar. It allows and denies nothing: the engines
//! decide, from the policy it wrote.
//!
//! # Wire shape
//!
//! ```no_run
//! use agentum_policy_dsl::{
//!     compile, DeclarativePolicySpec, DeclarativeRule, HttpMethod, UserCondition,
//! };
//!
//! let spec = DeclarativePolicySpec {
//!     agent_id: "agent-1".into(),
//!     rules: vec![
//!         DeclarativeRule::Http {
//!             permit: true,
//!             method: HttpMethod::Get,
//!             host: "api.example.com".into(),
//!             path_like: Some("/orders/*".into()),
//!             when_user: Some(UserCondition::EmailLike { pattern: "*@example.com".into() }),
//!             when_context: None,
//!             require_approval: false,
//!             approval_config: None,
//!             capability_required: None,
//!         },
//!     ],
//!     ..Default::default()
//! };
//! let cedar_src: String = compile(&spec).unwrap();
//! ```
//!
//! See `SDK_AGENT_ONBOARDING_PLAN.md` §1.4 for the design intent, and
//! `docs/CEDAR_POLICY_GUIDE.md` for the runtime Cedar contract this compiler
//! targets (action strings, resource shape, `context.user` record).

pub mod compiler;
pub mod facts;
pub mod openapi_import;
pub mod templates;

/// The Cedar harness of the integration tests, for the unit tests: schema
/// validation and decisions on real contexts (`tests/support/mod.rs`).
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
pub(crate) mod test_support;

pub use compiler::{
    compile, ApprovalConfig, CompileError, ContextCondition, DeclarativePolicySpec,
    DeclarativeRule, HttpMethod, RoleDefinition, RolePatternList, UserCondition, UserTrust,
};
pub use facts::{FactCondition, FactOp, FactValue};
pub use openapi_import::{
    import_openapi, Effect as OpenApiEffect, ImportError as OpenApiImportError,
    ImportInput as OpenApiImportInput, ImportOutput as OpenApiImportOutput,
    Override as OpenApiOverride,
};
