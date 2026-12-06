//! Cedar policy persistence helpers.
//!
//! Postgres is the only backend. Each helper is a thin wrapper around
//! `PolicyStore::put_policy` / `delete_policy` that centralises the
//! audit context (`author_mode`, `source_version`, `last_editor`) so
//! every route handler emits the same provenance shape into the
//! `cedar_policies` row.
//!
//! Cross-replica fan-out is handled automatically by the DB trigger on
//! `cedar_policies` (migration 094) which emits
//! `pg_notify('agentum_policy_reload', tenant_id)` on every
//! INSERT / UPDATE / DELETE. Callers are still responsible for
//! reloading THEIR OWN in-process engine after a successful write:
//!
//! ```ignore
//! cedar_policy_write::write_cedar_policy(...).await?;
//! state.policy.reload_tenant(&tenant_id).await?;
//! ```
//!
//! The reload-after-write pattern matches what every handler did
//! before this migration — only the storage primitive has changed.

use agentum_authz::storage::{PolicyPutRequest, PolicyStore};
use agentum_core::AgentumError;
use std::sync::Arc;

/// Upsert a Cedar policy into the canonical store. Callers must
/// reload the engine separately (`policy.reload_tenant(tenant).await`)
/// so the new bytes take effect in-process.
///
/// # Reachability contract (FIX-5, P5-3 — defense in depth)
///
/// This helper writes PDP-affecting Cedar directly to `cedar_policies` and
/// therefore BYPASSES the revision hash-chain / two-person gate. That is only
/// safe because every caller is one of the following legitimate entry points,
/// each of which either IS the gate's terminal step or is a
/// system-bootstrapped write that never carries an operator's console edit:
///
/// 1. **ApplyStep** — the terminal step of an approved revision. An
///    operator-authored Cedar edit reaches this ONLY after
///    `agentum_revisions::propose_and_maybe_apply` has run the gate
///    (`routes/revisions.rs`, `routes/policies.rs` direct-edit surfaces route
///    here through `propose_and_maybe_apply`; `fast_path_eligible(CedarPolicy)
///    == false` guarantees a distinct approver — see FIX-1 above).
/// 2. **proposal-approve** — `routes/policy_proposals.rs::approve_*` applies a
///    proposal that already cleared review.
/// 3. **bundle-sync** — `routes/policy_bundle.rs` mirrors a
///    centrally-authored/approved bundle into the store; not an operator edit.
/// 4. **system-register** — genesis default-permit / default-profile writes on
///    agent registration (`routes/sdk.rs`, `routes/agents.rs`) and
///    `routes/admin_bootstrap.rs`. These write a system-generated policy at
///    onboarding, never an operator's ad-hoc Cedar text.
///
/// DO NOT add a new caller that takes operator-supplied Cedar text and writes
/// it here directly: that would let a console edit land live without an
/// ApplyStep, silently bypassing the revision gate. Route operator Cedar edits
/// through `propose_and_maybe_apply` (the `routes/policies.rs` helpers) instead.
/// The test `operator_cedar_edit_routes_through_revision_gate` in
/// `routes/policies.rs` pins this invariant.
#[allow(clippy::too_many_arguments)]
pub async fn write_cedar_policy(
    store: &Arc<dyn PolicyStore>,
    tenant_id: &str,
    agent_id: &str,
    cedar_source: &str,
    author_mode: &str,
    source_version: Option<String>,
    last_editor: Option<&str>,
) -> Result<(), AgentumError> {
    store
        .put_policy(PolicyPutRequest {
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            cedar_source: cedar_source.to_string(),
            author_mode: author_mode.to_string(),
            source_version,
            last_editor: last_editor.map(String::from),
        })
        .await
        .map_err(|e| AgentumError::Gateway(format!("cedar policy DB write: {e}")))?;
    Ok(())
}

/// Delete a Cedar policy from the canonical store. Idempotent —
/// `NotFound` is converted to `Ok(())` so repeated calls are safe.
pub async fn delete_cedar_policy(
    store: &Arc<dyn PolicyStore>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<(), AgentumError> {
    store
        .delete_policy(tenant_id, agent_id)
        .await
        .map_err(|e| AgentumError::Gateway(format!("cedar policy DB delete: {e}")))?;
    Ok(())
}
