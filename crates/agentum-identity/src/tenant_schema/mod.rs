//! Per-agent identity-schema persistence.
//!
//! Owns the `agent_schemas` Postgres table (formerly `tenant_schemas`) —
//! the parsed declarative dimension model uploaded by each *agent*. See
//! [`store::PgAgentSchemaStore`] for the DAO, and
//! `migrations/134_rename_tenant_schemas_to_agent_schemas.sql` for the
//! rename.
//!
//! The module directory is kept as `tenant_schema` to minimise import-graph
//! churn during the rollout; an immediate-follow-up cleanup
//! renames the directory to `agent_schema`.

pub mod store;

#[allow(deprecated)]
pub use store::{
    AgentSchemaStoreError,
    NewAgentSchema,
    // Deprecated aliases held for one cycle.
    NewTenantSchema,
    PgAgentSchemaStore,
    PgTenantSchemaStore,
    StoredAgentSchema,
    StoredTenantSchema,
    TenantSchemaStoreError,
};
