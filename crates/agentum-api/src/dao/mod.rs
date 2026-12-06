//! Crate-local DAO surface used by route handlers.
//!
//! Handlers that need to compose multiple SQL statements within a single
//! Postgres transaction live here. Single-statement reads/writes
//! continue to belong with their owning domain crate (e.g.
//! `agentum-identity::tenant_schema::store::PgAgentSchemaStore`).
//!
//! See [`tenant_schema`] for the transactional install DAO (per-agent; the
//! module path is kept for one cycle).

pub mod push_principals;
pub mod revision_apply_draft;
pub mod tenant_schema;

/// Friendlier alias for the per-agent DAO module.
pub use tenant_schema as agent_schema;
