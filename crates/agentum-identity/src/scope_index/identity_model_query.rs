//! Narrow read-side trait the scope-index populator needs to consult the
//! per-(tenant, agent) identity-model `audit` thread toggle.
//!
//! Lives in `agentum-identity` so the populator stays cycle-free. The
//! Postgres-backed implementation lives in `agentum-api`
//! (`scope_index_populator.rs`) where `AppState` and the `identity_models`
//! table access already exist — this crate gets only the trait, never the
//! `sqlx::PgPool`.

use async_trait::async_trait;
use uuid::Uuid;

/// Read-side query the scope populator needs from the identity-model store.
#[async_trait]
pub trait IdentityModelQuery: Send + Sync {
    /// Whether the `audit` thread is toggled on for `(tenant_id, agent_id)`.
    ///
    /// MUST default to `true` when no identity-model row exists for the agent
    /// (non-breaking: agents that never configured an identity model keep
    /// flowing dimensions into the scope index). A query failure should also
    /// degrade to `true` so a transient Postgres blip can't silently stop the
    /// populator from surfacing dims.
    async fn audit_thread_on(&self, tenant_id: Uuid, agent_id: Uuid) -> bool;
}
