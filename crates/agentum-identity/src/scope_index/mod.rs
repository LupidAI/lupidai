//! Tenant scope-index persistence + async populator.
//!
//! Owns the `scope_index` Postgres table — the searchable directory of
//! known scope-dimension values per tenant. See
//! [`store::PgScopeIndexStore`] for the DAO,
//! [`populator::ScopeIndexPopulator`] for the background refresh task,
//! and `migrations/101_scope_index.sql` for the schema.
//!
//! The populator reads ClickHouse `dim_*` columns.

pub mod audit_reader;
pub mod identity_model_query;
pub mod populator;
pub mod store;

pub use audit_reader::{ScopeAuditQuery, ScopeAuditQueryError};
pub use identity_model_query::IdentityModelQuery;
pub use populator::ScopeIndexPopulator;
pub use store::{PgScopeIndexStore, ScopeIndexStoreError, ScopeRow, UpsertScope};
