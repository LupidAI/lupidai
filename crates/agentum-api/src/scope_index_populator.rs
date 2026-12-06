//! API-side spawn helper for the `scope_index` populator.
//!
//! [`agentum_identity::ScopeIndexPopulator`] is intentionally `AppState`-
//! free to avoid a `agentum-identity → agentum-api` dep cycle (the
//! reverse dep already exists). This thin helper translates `AppState`
//! into the two `Arc<>` stores the populator needs and invokes its
//! [`run`](agentum_identity::ScopeIndexPopulator::run) loop.
//!
//! Caller (in [`crate::spawn_background_tasks`]) wraps this in
//! `tokio::spawn(...)` — matches the precedent set by
//! [`crate::prompt_dedup::run_dedup_worker`].

use std::sync::Arc;

use agentum_identity::{IdentityModelQuery, ScopeIndexPopulator};
use async_trait::async_trait;
use uuid::Uuid;

use crate::routes::identity_models::load_identity_model_for_agent;
use crate::AppState;

/// Postgres-backed [`IdentityModelQuery`] for the scope-index populator.
///
/// Lives in `agentum-api` (not `agentum-identity`) so the `identity_models`
/// table access — which uses `AppState`'s native `workspaces_pg_pool` — stays
/// out of the lower-level identity crate. The populator only ever sees the
/// trait object (R51a), keeping `agentum-identity` free of the Postgres dep.
pub struct AppStateIdentityModelQuery {
    state: Arc<AppState>,
}

impl AppStateIdentityModelQuery {
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }
}

#[async_trait]
impl IdentityModelQuery for AppStateIdentityModelQuery {
    async fn audit_thread_on(&self, tenant_id: Uuid, agent_id: Uuid) -> bool {
        // Default-on when no row exists OR a query fails: agents that never
        // configured an identity model must keep flowing dims (non-breaking),
        // and a transient Postgres blip must not silently stop the populator.
        match load_identity_model_for_agent(&self.state, tenant_id, agent_id).await {
            Ok(Some(model)) => model.thread_on("audit"),
            Ok(None) => true,
            Err(_) => true,
        }
    }
}

/// Construct a [`ScopeIndexPopulator`] from `AppState` and run it
/// forever. Intended to be invoked via
/// `tokio::spawn(run_scope_index_populator(state.clone()))` from
/// [`crate::spawn_background_tasks`].
pub async fn run_scope_index_populator(state: Arc<AppState>) {
    let identity_model_query: Arc<dyn IdentityModelQuery> =
        Arc::new(AppStateIdentityModelQuery::new(state.clone()));
    let populator = ScopeIndexPopulator::new(
        state.tenant_schema_store.clone(),
        state.scope_index_store.clone(),
        state.scope_audit_query.clone(),
        identity_model_query,
    );
    populator.run().await;
}
