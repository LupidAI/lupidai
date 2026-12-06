//! Typed errors for the capabilities crate.
//!
//! All public APIs in `agentum-capabilities` return [`Result<T>`], which is an
//! alias for `std::result::Result<T, CapabilityError>`. Downstream callers
//! (`agentum-api`, `agentum-pdp`, `agentum-revisions`) match on the variants
//! to map into HTTP status codes, audit-event reasons, and Cedar evaluation
//! outcomes.

use thiserror::Error;

/// Errors produced by the capability registry, closure builder, effective-set
/// resolver, toggle write path, and cache layer.
#[derive(Debug, Error)]
pub enum CapabilityError {
    /// A capability id was referenced but does not exist in the registry for
    /// the active revision.
    #[error("capability not found: {0}")]
    NotFound(String),

    /// A capability row already exists for the
    /// `(tenant_id, project_id, revision_id, capability_id)` tuple. Surfaced
    /// by [`registry::insert_revision_capabilities`](crate::registry::insert_revision_capabilities)
    /// when the bulk INSERT collides with an existing row (PK violation).
    /// Revision-apply (S3-19) should treat this as a programmer error — fresh
    /// revisions get fresh `revision_id`s, so a collision means a duplicate
    /// `capability_id` slipped past the manifest validator.
    #[error("capability already exists: {0}")]
    AlreadyExists(String),

    /// The capability tree failed structural validation (orphan parent,
    /// duplicate id, malformed path, etc.).
    #[error("invalid capability tree: {0}")]
    InvalidTree(String),

    /// A cycle was detected during closure-table construction or
    /// effective-set resolution.
    #[error("capability cycle detected: {0}")]
    Cycle(String),

    /// The capability tree exceeds the depth budget (max 6 per master design).
    #[error("max depth exceeded ({0} > 6)")]
    MaxDepthExceeded(u32),

    /// A capability declared a `parent_id` that does not appear in the input
    /// set for the revision. Surfaced by
    /// [`closure::build_closure`](crate::closure::build_closure) so a
    /// manifest that slipped past upstream validation fails the apply
    /// transaction *before* any closure rows are written.
    #[error("invalid parent: {cap_id}.parent_id = {parent_id} not in input set")]
    InvalidParent { cap_id: String, parent_id: String },

    /// The scope dimension declared on the agent does not match the dimension
    /// inferred from the requested scope path.
    #[error("scope_dimension mismatch: path has '{path_dim}', agent declared '{agent_dim}'")]
    ScopeDimensionMismatch { path_dim: String, agent_dim: String },

    /// The capability exists but is not marked customer-visible, so the
    /// toggle API may not mutate it.
    #[error("capability not customer-visible: {0}")]
    NotCustomerVisible(String),

    /// A capability was toggled on without its `requires` dependency also
    /// being effective-ON.
    #[error("requires dependency not satisfied: {cap} needs {missing}")]
    RequiresNotSatisfied { cap: String, missing: String },

    /// A capability that has been irreversibly disabled cannot be re-enabled.
    #[error("irreversibly disabled: {0}")]
    IrreversiblyDisabled(String),

    /// A child capability was enabled but its parent (or an ancestor) is
    /// currently effective-OFF. Per `capabilities.md` invariant 3, the toggle
    /// API must reject this write — the child cannot lift the parent gate.
    #[error("parent capability is off: cannot enable {child} while {parent} is off")]
    ParentOff { child: String, parent: String },

    /// Underlying database error from `sqlx`.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    /// JSON serialization / deserialization error (e.g., when round-tripping
    /// the cached effective set).
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Crate-local result alias.
pub type Result<T> = std::result::Result<T, CapabilityError>;
