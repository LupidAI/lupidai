//! Glue between the API-side `OperatorIdentity` / scope-access layer and
//! the `agentum-revisions` orchestrator (Z24). Phase 2 mutation handlers
//! (Edit Agent, Policies, MCP servers, Addons, Schema, Alert rules, Vault)
//! use the helpers here to:
//!
//! 1. Translate the operator's effective project role into the
//!    [`agentum_revisions::CascadeRole`] enum the orchestrator's SOD
//!    check (Z22) takes.
//! 2. Resolve the operator's actor_pseudonym_id (S2-A03) — the orchestrator
//!    persists this onto `agent_revisions.submitted_by` so the future
//!    approver UI can render WHO proposed the change without leaking the
//!    raw operator identity.
//!
//! Lives in `agentum-api` (not `agentum-revisions`) because the OperatorRole
//! / OperatorIdentity types are API-layer concerns; pulling them into the
//! revisions crate would couple it to the auth middleware.

use std::sync::Arc;

use agentum_core::AgentumError;
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::dao::approval_keys::PgApprovalKeysDao;
use agentum_revisions::CascadeRole;
use uuid::Uuid;

use crate::middleware::auth::OperatorRole;
use crate::routes::policy_distribution::{policy_store, UrgentEvent};
use crate::state::AppState;

/// Translate an API-layer [`OperatorRole`] into the orchestrator's
/// [`CascadeRole`].
///
/// `SuperAdmin` collapses to `Owner` — for the purpose of project-scoped
/// SOD, a SuperAdmin acting on a project is at least as privileged as
/// an Owner. The "platform-level" semantics live elsewhere (e.g. the
/// SuperAdmin-only routes); the cascade check just needs the project-
/// role rank.
pub fn cascade_role_from_operator(role: &OperatorRole) -> CascadeRole {
    match role {
        OperatorRole::SuperAdmin | OperatorRole::Owner => CascadeRole::Owner,
        OperatorRole::Admin => CascadeRole::Admin,
        OperatorRole::Operator => CascadeRole::Operator,
        OperatorRole::Viewer => CascadeRole::Viewer,
    }
}

/// (F-58) Project the orchestrator's [`CascadeRole`] back onto the API-layer
/// [`OperatorRole`] so the revision approve gate can feed a VERIFIED-grant role
/// into the threshold / claimed-role checks (which take an [`OperatorRole`]).
///
/// `CascadeRole` has no `SuperAdmin` rank — the cascade plane tops out at
/// `Owner` (a tenant SuperAdmin grant maps to `Owner` via
/// [`cascade_role_from_grant_role`]). The mapping is therefore total and
/// monotone: it never widens authority relative to the verified grant.
pub trait CascadeRoleExt {
    fn into_operator_role(self) -> OperatorRole;
}

impl CascadeRoleExt for CascadeRole {
    fn into_operator_role(self) -> OperatorRole {
        match self {
            CascadeRole::Owner => OperatorRole::Owner,
            CascadeRole::Admin => OperatorRole::Admin,
            CascadeRole::Operator => OperatorRole::Operator,
            CascadeRole::Viewer => OperatorRole::Viewer,
        }
    }
}

/// Map a project-scoped grant [`Role`] (the `role_grants.role` PascalCase
/// string resolved by [`highest_role_at_scope`]) onto the orchestrator's
/// [`CascadeRole`].
///
/// (F-19) The cascade-SOD threshold must rest on the SAME authority the
/// `require_project_action_for_agent` route gate verified — the operator's
/// effective grant AT THE PROJECT — not the self-asserted tenant-role claim
/// carried by the operator HMAC. The mapping mirrors the cross-plane cascade
/// the resolver already encodes (`ROLE_PRECEDENCE` / `effective_actions`):
/// workspace/tenant grants that cascade into a project surface at the
/// equivalent project tier.
pub(crate) fn cascade_role_from_grant_role(role_str: &str) -> CascadeRole {
    match role_str {
        // Owner-equivalent: tenant root, workspace owner/admin (both cascade
        // to project-admin authority via the resolver's derived rule 1).
        "TenantSuperAdmin" | "TenantOwner" | "WorkspaceOwner" => CascadeRole::Owner,
        // Admin-equivalent.
        "WorkspaceAdmin" | "ProjectAdmin" | "TenantAdmin" => CascadeRole::Admin,
        // Operator/editor-equivalent (can act, cannot self-approve).
        "WorkspaceEditor" | "ProjectEditor" | "TenantOperator" => CascadeRole::Operator,
        // Everything read-only.
        _ => CascadeRole::Viewer,
    }
}

/// (F-19) Resolve the cascade-SOD `actor_role` from the operator's EFFECTIVE
/// PROJECT GRANT at `scope`, the same `role_grants`-derived source the
/// `require_project_action_for_agent` gate checks — closing the gap where the
/// self-approve threshold rode on the HMAC's self-asserted tenant role.
///
/// Platform / SuperAdmin operators and legacy HMAC tenant-admins hold no
/// project `role_grants` row (they pass the route gate via the platform
/// short-circuit, not a grant). For them `highest_role_at_scope` returns
/// `None`; we fall back to the operator's tenant role — which F-34
/// (`enforce_operator_role_grant`) has already clamped to the DB grant for
/// real operators, so it is no longer freely self-asserted. A resolver error
/// fails CLOSED to `Viewer` (the lowest authority — never widens self-approve).
pub async fn cascade_role_for_project_ids(
    state: &AppState,
    op: &crate::middleware::auth::OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
) -> CascadeRole {
    use crate::middleware::scope_access::{highest_role_at_scope, ResourceRef};

    // An agent-scoped API key is stored with its creator's email, so the
    // email-keyed grant lookup below would hand it the creator's approval
    // tier. Every caller's gate already refuses such a key (none of their
    // actions is in `AGENT_SCOPED_KEY_ACTIONS`); should one ever admit it, the
    // self-approve threshold fails closed to the lowest authority.
    if op.agent_scope.is_some() {
        return CascadeRole::Viewer;
    }

    let cascade = crate::routes::projects::lookup_cascade_for_workspace(
        &state.workspaces_pg_pool,
        workspace_id,
        &op.tenant_id,
    )
    .await;
    let resource = ResourceRef::Project {
        tenant_id: op.tenant_id.clone(),
        workspace_id,
        project_id,
        cascade_tenant_admins: cascade,
    };

    match highest_role_at_scope(&state.pool, &op.email, &op.tenant_id, &resource).await {
        // Grant-bearing operator: derive the cascade tier from the verified
        // project grant (the gate's source of truth).
        Ok(Some(role_str)) => cascade_role_from_grant_role(role_str),
        // No project grant (platform / SuperAdmin / legacy HMAC tenant-admin):
        // fall back to the F-34-clamped tenant role.
        Ok(None) => cascade_role_from_operator(&op.role),
        Err(e) => {
            tracing::warn!(
                operator = %op.email,
                tenant = %op.tenant_id,
                project = %project_id,
                error = %e,
                "F-19: highest_role_at_scope failed resolving cascade actor_role; \
                 failing closed to Viewer"
            );
            CascadeRole::Viewer
        }
    }
}

/// (F-19) Convenience wrapper over [`cascade_role_for_project_ids`] for callers
/// that hold a resolved [`ProjectScope`] (the shape `require_project_action_for_agent`
/// returns).
pub async fn cascade_role_for_project(
    state: &AppState,
    op: &crate::middleware::auth::OperatorIdentity,
    scope: &agentum_core::models::project::ProjectScope,
) -> CascadeRole {
    cascade_role_for_project_ids(state, op, scope.workspace_id, scope.project_id).await
}

/// Resolve the actor's pseudonym for the orchestrator's `submitted_by`
/// column. Wraps [`ActorPseudonymsDao::create_or_get`] so the call shape
/// is uniform across every Phase 2 handler.
///
/// `oidc_subject` is the stable OIDC `sub` claim for the operator (e.g.
/// `auth0|abc123`). The DAO encrypts it with the tenant's PII key and
/// derives a stable `pseudonym_id` for the `(tenant_id, oidc_subject)`
/// pair — re-callers get the same pseudonym back on every invocation, so
/// the "approved by" attribution UI can render consistent identity
/// across multiple revisions.
///
/// `email` + `display_name` are optional convenience denorms only used
/// at first-insert time; pass `None` on subsequent calls if the values
/// aren't readily available (the DAO ignores them for existing rows).
pub async fn resolve_actor_pseudonym(
    dao: &Arc<ActorPseudonymsDao>,
    tenant_id: Uuid,
    oidc_subject: &str,
    email: Option<&str>,
    display_name: Option<&str>,
) -> Result<Uuid, AgentumError> {
    dao.create_or_get(tenant_id, oidc_subject, email, display_name)
        .await
        .map_err(|e| AgentumError::Config(format!("actor pseudonym resolve: {e}")))
}

/// POLR-3: build the tenant approval-keys DAO the orchestrator's fast path
/// uses to sign its `server_attested` self-approval decision. Constructed
/// inline per the AppState contract (the DAO is deliberately NOT threaded
/// onto `AppState`; see the `revisions_cipher` doc comment), mirroring the
/// `revisions.rs` approve/rollback handlers.
pub fn approval_keys_dao(state: &AppState) -> PgApprovalKeysDao {
    PgApprovalKeysDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    )
}

/// GR-12: fast-path counterpart of `AppStateApplyHooks::broadcast_schema_change`
/// (`routes/revisions.rs::broadcast_schema_change`). Publishes an
/// `UrgentEvent::SchemaChanged` invalidation tick so subscribed PDPs
/// refetch their `EnforcementBundle` after a console fast-path apply
/// mutated a bundle input (`declared_tools` / `capabilities` /
/// `trust_level` / MCP inventory).
///
/// Subscribers treat `SchemaChanged` as a refetch tick; the hash is
/// informational, so `hash_seed`'s bytes (the revision or agent id)
/// stand in for a Cedar hash. `tenant_id` scopes delivery (GR-01) — it
/// is the raw tenant string the SSE plane matches on (UUID for DB-backed
/// operators, possibly a legacy string for YAML/HMAC ones).
///
/// Fire-and-forget — a "no subscribers" `send` outcome is not an error,
/// mirroring the toggle-handler publish path.
pub fn nudge_pdp_bundle_refetch(state: &AppState, tenant_id: String, hash_seed: Uuid) {
    let store = policy_store(state);
    let _ = store.publish_urgent(UrgentEvent::SchemaChanged {
        tenant_id,
        schema_version: chrono::Utc::now().timestamp_millis(),
        schema_hash: hex::encode(hash_seed.as_bytes()),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cascade_role_from_grant_role_maps_project_tiers() {
        // F-19: project-grant → cascade tier mapping mirrors the resolver's
        // cross-plane cascade. Owner-equivalent.
        assert_eq!(
            cascade_role_from_grant_role("ProjectAdmin"),
            CascadeRole::Admin
        );
        assert_eq!(
            cascade_role_from_grant_role("ProjectEditor"),
            CascadeRole::Operator
        );
        assert_eq!(
            cascade_role_from_grant_role("ProjectViewer"),
            CascadeRole::Viewer
        );

        // Workspace grants that cascade into the project.
        assert_eq!(
            cascade_role_from_grant_role("WorkspaceOwner"),
            CascadeRole::Owner
        );
        assert_eq!(
            cascade_role_from_grant_role("WorkspaceAdmin"),
            CascadeRole::Admin
        );
        assert_eq!(
            cascade_role_from_grant_role("WorkspaceEditor"),
            CascadeRole::Operator
        );
        assert_eq!(
            cascade_role_from_grant_role("WorkspaceViewer"),
            CascadeRole::Viewer
        );

        // Tenant-plane grants.
        assert_eq!(
            cascade_role_from_grant_role("TenantSuperAdmin"),
            CascadeRole::Owner
        );
        assert_eq!(
            cascade_role_from_grant_role("TenantOwner"),
            CascadeRole::Owner
        );
        assert_eq!(
            cascade_role_from_grant_role("TenantAdmin"),
            CascadeRole::Admin
        );
        assert_eq!(
            cascade_role_from_grant_role("TenantOperator"),
            CascadeRole::Operator
        );
        assert_eq!(
            cascade_role_from_grant_role("TenantViewer"),
            CascadeRole::Viewer
        );
        assert_eq!(
            cascade_role_from_grant_role("TenantAuditor"),
            CascadeRole::Viewer
        );

        // Unknown / unmapped → fail-closed to the lowest authority.
        assert_eq!(
            cascade_role_from_grant_role("Nonsense"),
            CascadeRole::Viewer
        );
    }

    #[test]
    fn cascade_role_into_operator_role_is_total_and_monotone() {
        // F-58: the verified-grant cascade role projects back onto the operator
        // ladder without widening authority. CascadeRole tops out at Owner — a
        // SuperAdmin cannot be synthesized from a project/workspace grant.
        assert_eq!(CascadeRole::Owner.into_operator_role(), OperatorRole::Owner);
        assert_eq!(CascadeRole::Admin.into_operator_role(), OperatorRole::Admin);
        assert_eq!(
            CascadeRole::Operator.into_operator_role(),
            OperatorRole::Operator
        );
        assert_eq!(
            CascadeRole::Viewer.into_operator_role(),
            OperatorRole::Viewer
        );

        // A grant-only ProjectEditor's verified cascade role projects to
        // Operator — strictly below Admin, so the approver-threshold gate
        // (Admin floor) rejects it regardless of any self-asserted HMAC role.
        let verified = cascade_role_from_grant_role("ProjectEditor").into_operator_role();
        assert_eq!(verified, OperatorRole::Operator);
        assert!(verified < OperatorRole::Admin);
    }

    #[test]
    fn cascade_role_from_operator_maps_every_variant() {
        assert_eq!(
            cascade_role_from_operator(&OperatorRole::SuperAdmin),
            CascadeRole::Owner
        );
        assert_eq!(
            cascade_role_from_operator(&OperatorRole::Owner),
            CascadeRole::Owner
        );
        assert_eq!(
            cascade_role_from_operator(&OperatorRole::Admin),
            CascadeRole::Admin
        );
        assert_eq!(
            cascade_role_from_operator(&OperatorRole::Operator),
            CascadeRole::Operator
        );
        assert_eq!(
            cascade_role_from_operator(&OperatorRole::Viewer),
            CascadeRole::Viewer
        );
    }
}

/// An agent-scoped key is stored with its creator's email; the cascade-SOD
/// tier must not resolve the creator's grant for it. DB-backed; skips
/// without Postgres.
#[cfg(test)]
mod agent_scoped_key_cascade_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    #[tokio::test]
    async fn scoped_key_never_carries_its_creators_approval_tier() {
        let Some(state) = state_or_skip("cascade_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let scoped = cascade_role_for_project_ids(
            &state,
            &fx.scoped_op(),
            fx.workspace_id,
            fx.agent_project_id,
        )
        .await;
        assert_eq!(
            scoped,
            CascadeRole::Viewer,
            "scoped key took the creator's tier"
        );
        // The creator's unscoped key: unchanged (TenantOwner / WorkspaceOwner).
        let unscoped = cascade_role_for_project_ids(
            &state,
            &fx.unscoped_op(),
            fx.workspace_id,
            fx.agent_project_id,
        )
        .await;
        assert_eq!(unscoped, CascadeRole::Owner);
    }
}
