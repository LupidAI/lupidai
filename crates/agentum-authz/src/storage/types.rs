//! Shared types for the [`PolicyStore`](super::PolicyStore) trait.
//!
//! These live in a separate module so both `FsPolicyStore` and
//! `PgPolicyStore` can refer to the same `TenantPolicy`,
//! `PolicyPutRequest`, and `PolicyStoreError` types without circular
//! `mod` declarations.

use crate::PolicyHash;
use serde::{Deserialize, Serialize};

/// One agent's policy as returned by the store.
///
/// `policy_hash` is the SHA-256 of `cedar_source` bytes. It MUST be
/// recomputed at write time inside the store implementation rather than
/// trusting whatever the caller supplied — a store that trusts an
/// externally-provided hash can silently disagree with the actual
/// content. Read-side callers can trust the hash because they didn't
/// compute it themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPolicy {
    pub agent_id: String,
    pub cedar_source: String,
    pub policy_hash: PolicyHash,
    /// One of: `"manual"`, `"declarative"`, `"bundle"`,
    /// `"default_permit"`. See migration 094 column comment for
    /// definitions. Stored as a `String` (not enum) so the store
    /// doesn't need to track every new author_mode the writers
    /// invent — the value is opaque to the store and only inspected
    /// by audit + dashboard code.
    pub author_mode: String,
    /// Free-text version label. `None` for ad-hoc manual edits.
    pub source_version: Option<String>,
}

/// Caller payload for [`PolicyStore::put_policy`](super::PolicyStore::put_policy).
///
/// The store recomputes `policy_hash` from `cedar_source` — callers
/// cannot influence the stored hash. The store also extracts the
/// `@advice` list from the source at write time; callers do not pass
/// pre-extracted advice. Both are denormalised in the storage row but
/// the source is authoritative.
#[derive(Debug, Clone)]
pub struct PolicyPutRequest {
    pub tenant_id: String,
    pub agent_id: String,
    pub cedar_source: String,
    pub author_mode: String,
    pub source_version: Option<String>,
    /// Operator email or system actor that issued the write. See the
    /// `last_editor` column comment in migration 094 for valid values.
    /// `None` is allowed but discouraged — audit trails are much more
    /// useful when this field is set.
    pub last_editor: Option<String>,
}

/// Errors that can occur during policy storage operations.
///
/// Designed to be wrappable by `agentum_core::AgentumError` at the API
/// boundary — callers in route handlers convert `PolicyStoreError::Database`
/// → `AgentumError::Database`, `PolicyStoreError::InvalidInput` →
/// `AgentumError::Config`, etc.
#[derive(Debug, thiserror::Error)]
pub enum PolicyStoreError {
    /// Filesystem IO error from `FsPolicyStore`. Never returned by
    /// `PgPolicyStore` — for the database backend, all IO failures
    /// surface as `Database`.
    #[error("policy store io: {0}")]
    Io(#[from] std::io::Error),

    /// Cedar source did not parse, or the `@advice` annotations were
    /// malformed. Returned by `put_policy` only — `list` and `get`
    /// never re-parse, they return the stored bytes verbatim and let
    /// the engine handle parsing on reload.
    #[error("policy parse: {0}")]
    Parse(String),

    /// Postgres / sqlx error from `PgPolicyStore`.
    #[error("policy store db: {0}")]
    Database(#[from] sqlx::Error),

    /// `get_policy` / `delete_policy` called with a (tenant_id, agent_id)
    /// that has no row in the store. `delete_policy` returns `Ok(false)`
    /// instead of this error when the row doesn't exist, so this variant
    /// is returned only by `get_policy` and only when callers explicitly
    /// asked for an existing row.
    #[error("policy not found: tenant={tenant_id} agent={agent_id}")]
    NotFound { tenant_id: String, agent_id: String },

    /// Input failed validation before any IO was attempted (e.g.
    /// non-UUID `tenant_id`, non-UUID `agent_id`, empty `cedar_source`
    /// when the caller requires non-empty). Stores do their best to
    /// reject early — the existing filesystem loader rejects non-UUID
    /// filenames at load time (`policy.rs:2039-2048`); this enum gives
    /// `PgPolicyStore` the same rejection up front.
    #[error("policy store invalid input: {0}")]
    InvalidInput(String),
}

impl PolicyStoreError {
    /// Convenience: produce an `InvalidInput` error from a static
    /// reason string. Used at the trait boundary before any store-
    /// specific IO is attempted.
    pub fn invalid<S: Into<String>>(reason: S) -> Self {
        Self::InvalidInput(reason.into())
    }
}
