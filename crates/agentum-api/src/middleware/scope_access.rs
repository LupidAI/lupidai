//! Hybrid HMAC + URL scope permission resolver.
//!
//! `OperatorIdentity` (from [`crate::middleware::auth`]) carries identity
//! only; scope binding (workspace_id / project_id) comes from the URL.
//! This module resolves `(operator, scope) → HashSet<Action>` by walking the
//! `role_grants` table (direct grants + group-mediated grants + cascade),
//! caches the result in an in-process `moka::future::Cache`, and exposes:
//!
//! - [`Action`] — the action vocabulary.
//! - [`ROLE_ACTIONS`] — static role → action set table.
//! - [`resolve_actions_for_role`] — scope-agnostic helper.
//! - [`ResourceRef`] — the resource currently being protected.
//! - [`effective_actions`] — the resolver.
//! - [`EffectiveActionsCache`] — `(operator, scope_kind, scope_id) → Arc<HashSet<Action>>`.
//! - [`require_action`] — axum middleware factory used by handlers.
//! - [`ScopeAccess`] — extractor variant for handlers that need the resolved set.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use axum::{
    body::Body,
    extract::{Path, State},
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension, Json,
};
use moka::future::Cache;
use once_cell::sync::Lazy;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::role_grant::{GranteeKind, Role, ScopeKind};
use agentum_core::AgentumError;

use crate::middleware::auth::{OperatorIdentity, PlatformRole};
use crate::state::AppState;

// ───── Action vocabulary ────────────────────────────────────────────────────

/// Closed action vocabulary.
///
/// `#[non_exhaustive]` so RBAC step-up / DSAR can later add tier-aware
/// variants such as `ProjectAuditReadRedacted` / `ProjectAuditReadRaw`
/// without breaking external callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Action {
    // Tenant plane.
    TenantRead,
    TenantSettingsWrite,
    TenantOperatorInvite,
    TenantOperatorSuspend,
    TenantOperatorRoleAssign,
    TenantBillingRead,
    TenantBillingWrite,
    TenantGroupCreate,
    TenantGroupDelete,
    TenantGroupMemberAssign,
    TenantAuditReadCrossWorkspace,
    // Write-class tenant-cross audit ops
    // (open/release legal holds, create/delete incident snapshots,
    // create/delete capture triggers, and `POST /audit/integrity/
    // rotate-key/:tenant_id`). Previously these surfaces shared the
    // read-class `TenantAuditReadCrossWorkspace` gate; separating them
    // lets `TenantAuditor` keep read-only access while write/destructive
    // ops require `TenantAdmin`+.
    TenantAuditWrite,
    TenantWorkspaceCreate,
    TenantWorkspaceDelete,
    TenantWorkspaceRestore,
    TenantWorkspaceBreakGlass,
    TenantWorkspaceList,
    // Gate the `/tenant/policies/{load,reload,active}` cluster. Single
    // variant covers read + write for v1. Splitting into Read/Write is a
    // follow-up if a TenantAuditor policy-read use case emerges.
    TenantPolicyManage,

    // Workspace plane.
    WorkspaceRead,
    WorkspaceSettingsWrite,
    WorkspacePolicyWrite,
    WorkspaceMemberInvite,
    WorkspaceMemberRoleAssign,
    WorkspaceMemberRemove,
    WorkspaceAddonEnable,
    WorkspaceAddonConfigure,
    WorkspaceAddonDisable,
    WorkspaceProjectCreate,
    WorkspaceProjectDelete,
    WorkspaceProjectRestore,
    // Operator-level gate for the three enrol endpoints
    // (`POST /sdk/register`, `POST /launcher/enroll`, `POST /device/enroll`)
    // when a `(workspace_id, project_id)` pair is supplied in the request
    // body. Distinct from `WorkspaceProjectCreate` because enrolment is
    // the moment a project's `kind_locked_at` flips and an agent/device is
    // attached to it — that's a different blast radius from creating an
    // empty project shell. Workspace plane: an Editor on workspace W can
    // enrol into any project in W; a Project-plane grant on project P is
    // also sufficient (see `ROLE_ACTIONS` for ProjectAdmin/Editor).
    WorkspaceProjectEnrol,
    WorkspaceAuditRead,
    WorkspaceUsageRead,
    // Read the "who can access this workspace" provenance panel
    // (`GET /workspaces/{ws}/access`). Read-only; granted to
    // every role that can already read the member list.
    WorkspaceAccessRead,
    // Workspace-aggregate alerts SSE stream and inventory list.
    // Project-plane actions cannot gate a workspace-scoped URL (the
    // `Action::plane()` invariant), so a dedicated workspace-plane variant
    // is required for the `/workspaces/{ws}/alerts/events` SSE stream and
    // the workspace-aggregate alerts list route.
    WorkspaceAlertsView,
    // Cross-project bulk alert ops
    // (`POST /workspaces/{ws}/alerts/bulk-transition` and `GET
    // .../alerts/dlq`). DLQ read is collapsed into this variant —
    // an operator who can issue cross-project bulk transitions can also
    // read the DLQ. Reviewers wanting tighter granularity can split off
    // `WorkspaceAlertsDlqRead` later.
    WorkspaceAlertsBulkTransition,
    // Gates the `GET /workspaces/{ws}/hitl/requests` workspace-aggregate
    // list route used by `command-palette.tsx`, `lupi-shell.tsx`, and
    // `use-workspace-sparklines-query.ts`. Read-class only; mutation ops
    // stay project-scoped under `ProjectHitlView`.
    WorkspaceHitlView,
    // Gates `POST /workspaces/{ws}/orphans/detect` which writes alert
    // rows (write op), and the `GET /workspaces/{ws}/orphans` list.
    WorkspaceOrphanDetect,

    // Project plane.
    ProjectRead,
    ProjectSettingsWrite,
    ProjectMemberInvite,
    ProjectMemberRoleAssign,
    ProjectMemberRemove,
    ProjectAddonEnable,
    ProjectAddonConfigure,
    ProjectAddonDisable,
    ProjectAgentOnboard,
    ProjectAgentConfigure,
    ProjectAgentPolicyEdit,
    ProjectAgentSuspend,
    ProjectAgentKill,
    // Read the agent detail page + schema viewer + reach tab + per-agent
    // audit tab. Replaces the coarse `require_role(Viewer)` gate on the 10
    // sites in `routes/agents.rs` + `routes/schema.rs`. Granted to
    // ProjectViewer/Editor/Admin + cascades to WorkspaceOwner/Admin
    // (rule 1) and WorkspaceEditor-creator-of (rule 2) via
    // `project_admin_actions()`.
    ProjectAgentRead,
    ProjectAuditRead,
    // Gate the destructive
    // `POST /workspaces/{ws}/projects/{p}/audit/prune` route (and
    // any future project-scoped destructive audit op), tightening prune
    // off the read gate.
    ProjectAuditWrite,
    // Gate the per-agent `GET /agents/:agent_id/scopes` route used by the
    // Customers tab. Mirrors `ProjectAuditRead`'s role set: an operator
    // who can read project audit can read the project's scope-value
    // summaries.
    ProjectScopesRead,
    ProjectAlertsView,
    ProjectAlertsAcknowledge,
    // Gate the postmortem-notes write surface
    // (`PUT /workspaces/:ws/projects/:p/alerts/:firing_id/notes`)
    // separately from the alert state-transition ack. Today granted to
    // the same role set as `ProjectAlertsAcknowledge` (ProjectAdmin /
    // ProjectEditor + workspace cascade) so v1 behaviour is unchanged;
    // the split exists so a tenant can later divorce "can ack alerts"
    // from "can write postmortems" without another schema migration.
    ProjectAlertsNotes,
    // HITL read (queue list + decide guard). Distinct from
    // ProjectAlertsView because HITL has decide/approve semantics that
    // outlive alerts viewing; keeping a dedicated variant preserves
    // long-term auditability when role sets diverge.
    ProjectHitlView,
    // Endpoint-audit read (`/api/v1/logs/{recent,events,devices,stream}`).
    // Plane-prefix naming for consistency with `ProjectAuditRead` /
    // `ProjectAlertsView` / `ProjectHitlView`. Distinct from
    // `ProjectAuditRead` because the endpoint audit surface has its own
    // ClickHouse table (`endpoint_audit_events`) populated by Shield
    // shippers, separate from the cloud-emit `audit_events` table — keeping
    // a dedicated variant preserves long-term auditability when role
    // sets diverge.
    ProjectEndpointAuditRead,
    ProjectUsersRead,
    ProjectSessionsRead,
    ProjectPoliciesRead,
    ProjectPoliciesWrite,
    ProjectVaultRead,
    ProjectVaultWrite,
    // Read the "who can access this project" provenance panel
    // (`GET /workspaces/{ws}/projects/{p}/access`). Read-only;
    // granted to every project-plane role (and via cascade, the
    // WorkspaceOwner/Admin per the resolver's derived rule 1).
    ProjectAccessRead,
    // Mint a short-lived revision push token.
    ProjectRevisionPush,
    // Revision lifecycle (alphabetical).
    ProjectRevisionApply,
    ProjectRevisionApprove,
    ProjectRevisionRead,
    ProjectRevisionReject,
    ProjectRevisionRollback,
    // MCP session surface.
    ProjectMcpSessionRead,
    // Project-scoped device listing (read-only).
    ProjectDevicesRead,
    // Project-scoped device-policy mutation.
    ProjectDevicesWrite,
    // Read the capability registry for a project's agent (R55). Dedicated,
    // semantically-correct read action replacing R53's pragmatic reuse of
    // `ProjectScopesRead` on the capability read routes. Granted in every
    // role set that has `ProjectScopesRead`.
    ProjectCapabilityRead,
    // Toggle a per-scope capability override (R55). Dedicated write action
    // replacing R53's pragmatic reuse of `ProjectPoliciesWrite` on the
    // capability write routes. Granted in every role set that has
    // `ProjectPoliciesWrite`.
    ProjectCapabilityToggle,
    // Manage an agent-scoped API key from the project surface (R55, ADR-0022).
    // A ProjectAdmin manages THEIR agent's keys without tenant-Admin; the
    // project key routes force `agent_scope` to the project's agent_id.
    // Granted in every role set that has `ProjectPoliciesWrite`.
    ProjectKeyManage,
}

/// Hand-rolled iterator over every variant. `strum::EnumIter` is not a
/// workspace dep. Keeping this aligned with the enum order so reviewers
/// can diff visually.
pub const ALL_ACTIONS: &[Action] = &[
    Action::TenantRead,
    Action::TenantSettingsWrite,
    Action::TenantOperatorInvite,
    Action::TenantOperatorSuspend,
    Action::TenantOperatorRoleAssign,
    Action::TenantBillingRead,
    Action::TenantBillingWrite,
    Action::TenantGroupCreate,
    Action::TenantGroupDelete,
    Action::TenantGroupMemberAssign,
    Action::TenantAuditReadCrossWorkspace,
    Action::TenantAuditWrite,
    Action::TenantWorkspaceCreate,
    Action::TenantWorkspaceDelete,
    Action::TenantWorkspaceRestore,
    Action::TenantWorkspaceBreakGlass,
    Action::TenantWorkspaceList,
    Action::TenantPolicyManage,
    Action::WorkspaceRead,
    Action::WorkspaceSettingsWrite,
    Action::WorkspacePolicyWrite,
    Action::WorkspaceMemberInvite,
    Action::WorkspaceMemberRoleAssign,
    Action::WorkspaceMemberRemove,
    Action::WorkspaceAddonEnable,
    Action::WorkspaceAddonConfigure,
    Action::WorkspaceAddonDisable,
    Action::WorkspaceProjectCreate,
    Action::WorkspaceProjectDelete,
    Action::WorkspaceProjectRestore,
    Action::WorkspaceProjectEnrol,
    Action::WorkspaceAuditRead,
    Action::WorkspaceUsageRead,
    Action::WorkspaceAccessRead,
    Action::WorkspaceAlertsView,
    Action::WorkspaceAlertsBulkTransition,
    Action::WorkspaceHitlView,
    Action::WorkspaceOrphanDetect,
    Action::ProjectRead,
    Action::ProjectSettingsWrite,
    Action::ProjectMemberInvite,
    Action::ProjectMemberRoleAssign,
    Action::ProjectMemberRemove,
    Action::ProjectAddonEnable,
    Action::ProjectAddonConfigure,
    Action::ProjectAddonDisable,
    Action::ProjectAgentOnboard,
    Action::ProjectAgentConfigure,
    Action::ProjectAgentPolicyEdit,
    Action::ProjectAgentSuspend,
    Action::ProjectAgentKill,
    Action::ProjectAgentRead,
    Action::ProjectAuditRead,
    Action::ProjectAuditWrite,
    Action::ProjectScopesRead,
    Action::ProjectAlertsView,
    Action::ProjectAlertsAcknowledge,
    Action::ProjectAlertsNotes,
    Action::ProjectHitlView,
    Action::ProjectEndpointAuditRead,
    Action::ProjectUsersRead,
    Action::ProjectSessionsRead,
    Action::ProjectPoliciesRead,
    Action::ProjectPoliciesWrite,
    Action::ProjectVaultRead,
    Action::ProjectVaultWrite,
    Action::ProjectAccessRead,
    Action::ProjectRevisionPush,
    Action::ProjectRevisionApply,
    Action::ProjectRevisionApprove,
    Action::ProjectRevisionRead,
    Action::ProjectRevisionReject,
    Action::ProjectRevisionRollback,
    Action::ProjectMcpSessionRead,
    Action::ProjectDevicesRead,
    Action::ProjectDevicesWrite,
    Action::ProjectCapabilityRead,
    Action::ProjectCapabilityToggle,
    Action::ProjectKeyManage,
];

impl Action {
    /// Iterator over every variant — used to build the SuperAdmin
    /// tenant-plane wildcard and for the `all_variants_total` unit test.
    pub fn all_variants() -> impl Iterator<Item = Action> {
        ALL_ACTIONS.iter().copied()
    }

    /// SECURITY BOUNDARY (RBAC-03a, D4 / R-CRIT1).
    ///
    /// `true` iff this action is **pure visibility** (no state mutation);
    /// `false` for anything that mutates. Drives the bounded platform
    /// Auditor/Support action sets — a misclassification here grants a
    /// cross-tenant write to a read-only platform role.
    ///
    /// This is an **explicit per-variant match with NO wildcard arm** so that
    /// adding a future `Action` variant forces a deliberate classification
    /// decision at compile time (the in-crate match over the
    /// `#[non_exhaustive]` enum is allowed and remains exhaustive).
    ///
    /// Non-obvious `false` cases (verified against their gated routes):
    ///
    /// * `ProjectHitlView` / `WorkspaceHitlView` — gate HITL decide
    ///   (approve/reject) + are conservatively withheld; mutation-class.
    /// * `WorkspaceOrphanDetect` — gates `POST /orphans/detect`, writes alert
    ///   rows; mutation-class.
    ///
    /// Non-obvious `true` cases: `ProjectVaultRead` returns secret *metadata*
    /// only; `ProjectAlertsView` / `WorkspaceAlertsView` do NOT gate ack (that
    /// split to `*Acknowledge`).
    pub fn is_read_only(&self) -> bool {
        use Action::*;
        match self {
            // ── Tenant plane ──
            TenantRead => true,
            TenantSettingsWrite => false,
            TenantOperatorInvite => false,
            TenantOperatorSuspend => false,
            TenantOperatorRoleAssign => false,
            TenantBillingRead => true,
            TenantBillingWrite => false,
            TenantGroupCreate => false,
            TenantGroupDelete => false,
            TenantGroupMemberAssign => false,
            TenantAuditReadCrossWorkspace => true,
            TenantAuditWrite => false,
            TenantWorkspaceCreate => false,
            TenantWorkspaceDelete => false,
            TenantWorkspaceRestore => false,
            TenantWorkspaceBreakGlass => false,
            TenantWorkspaceList => true,
            // Read+write cluster behind one variant → conservatively a mutation
            // gate (denied to platform read roles until split).
            TenantPolicyManage => false,
            // ── Workspace plane ──
            WorkspaceRead => true,
            WorkspaceSettingsWrite => false,
            WorkspacePolicyWrite => false,
            WorkspaceMemberInvite => false,
            WorkspaceMemberRoleAssign => false,
            WorkspaceMemberRemove => false,
            WorkspaceAddonEnable => false,
            WorkspaceAddonConfigure => false,
            WorkspaceAddonDisable => false,
            WorkspaceProjectCreate => false,
            WorkspaceProjectDelete => false,
            WorkspaceProjectRestore => false,
            WorkspaceProjectEnrol => false,
            WorkspaceAuditRead => true,
            WorkspaceUsageRead => true,
            WorkspaceAccessRead => true,
            WorkspaceAlertsView => true,
            WorkspaceAlertsBulkTransition => false,
            // Gates HITL decide/visibility — conservatively mutation-class.
            WorkspaceHitlView => false,
            // Writes alert rows on detect — mutation-class.
            WorkspaceOrphanDetect => false,
            // ── Project plane ──
            ProjectRead => true,
            ProjectSettingsWrite => false,
            ProjectMemberInvite => false,
            ProjectMemberRoleAssign => false,
            ProjectMemberRemove => false,
            ProjectAddonEnable => false,
            ProjectAddonConfigure => false,
            ProjectAddonDisable => false,
            ProjectAgentOnboard => false,
            ProjectAgentConfigure => false,
            ProjectAgentPolicyEdit => false,
            ProjectAgentSuspend => false,
            ProjectAgentKill => false,
            ProjectAgentRead => true,
            ProjectAuditRead => true,
            ProjectAuditWrite => false,
            ProjectScopesRead => true,
            ProjectAlertsView => true,
            ProjectAlertsAcknowledge => false,
            ProjectAlertsNotes => false,
            // Gates `POST .../hitl/requests/:id/decide` (approve/reject).
            ProjectHitlView => false,
            ProjectEndpointAuditRead => true,
            ProjectUsersRead => true,
            ProjectSessionsRead => true,
            ProjectPoliciesRead => true,
            ProjectPoliciesWrite => false,
            // Secret *metadata* read only.
            ProjectVaultRead => true,
            ProjectVaultWrite => false,
            ProjectAccessRead => true,
            ProjectRevisionPush => false,
            ProjectRevisionApply => false,
            ProjectRevisionApprove => false,
            ProjectRevisionRead => true,
            ProjectRevisionReject => false,
            ProjectRevisionRollback => false,
            ProjectMcpSessionRead => true,
            ProjectDevicesRead => true,
            ProjectDevicesWrite => false,
            ProjectCapabilityRead => true,
            ProjectCapabilityToggle => false,
            ProjectKeyManage => false,
        }
    }

    /// Plane (scope kind) this action targets — derived from the name
    /// prefix (`Tenant*` → Tenant, `Workspace*` → Workspace, `Project*`
    /// → Project). Used by the resolver to gate role/scope plane
    /// mismatches at evaluation time.
    pub fn plane(self) -> ScopeKind {
        use Action::*;
        match self {
            TenantRead
            | TenantSettingsWrite
            | TenantOperatorInvite
            | TenantOperatorSuspend
            | TenantOperatorRoleAssign
            | TenantBillingRead
            | TenantBillingWrite
            | TenantGroupCreate
            | TenantGroupDelete
            | TenantGroupMemberAssign
            | TenantAuditReadCrossWorkspace
            | TenantAuditWrite
            | TenantWorkspaceCreate
            | TenantWorkspaceDelete
            | TenantWorkspaceRestore
            | TenantWorkspaceBreakGlass
            | TenantWorkspaceList
            | TenantPolicyManage => ScopeKind::Tenant,
            WorkspaceRead
            | WorkspaceSettingsWrite
            | WorkspacePolicyWrite
            | WorkspaceMemberInvite
            | WorkspaceMemberRoleAssign
            | WorkspaceMemberRemove
            | WorkspaceAddonEnable
            | WorkspaceAddonConfigure
            | WorkspaceAddonDisable
            | WorkspaceProjectCreate
            | WorkspaceProjectDelete
            | WorkspaceProjectRestore
            | WorkspaceProjectEnrol
            | WorkspaceAuditRead
            | WorkspaceUsageRead
            | WorkspaceAccessRead
            | WorkspaceAlertsView
            | WorkspaceAlertsBulkTransition
            | WorkspaceHitlView
            | WorkspaceOrphanDetect => ScopeKind::Workspace,
            ProjectRead
            | ProjectSettingsWrite
            | ProjectMemberInvite
            | ProjectMemberRoleAssign
            | ProjectMemberRemove
            | ProjectAddonEnable
            | ProjectAddonConfigure
            | ProjectAddonDisable
            | ProjectAgentOnboard
            | ProjectAgentConfigure
            | ProjectAgentPolicyEdit
            | ProjectAgentSuspend
            | ProjectAgentKill
            | ProjectAgentRead
            | ProjectAuditRead
            | ProjectAuditWrite
            | ProjectScopesRead
            | ProjectAlertsView
            | ProjectAlertsAcknowledge
            | ProjectAlertsNotes
            | ProjectHitlView
            | ProjectEndpointAuditRead
            | ProjectUsersRead
            | ProjectSessionsRead
            | ProjectPoliciesRead
            | ProjectPoliciesWrite
            | ProjectVaultRead
            | ProjectVaultWrite
            | ProjectAccessRead
            | ProjectRevisionPush
            | ProjectRevisionApply
            | ProjectRevisionApprove
            | ProjectRevisionRead
            | ProjectRevisionReject
            | ProjectRevisionRollback
            | ProjectMcpSessionRead
            | ProjectDevicesRead
            | ProjectDevicesWrite
            | ProjectCapabilityRead
            | ProjectCapabilityToggle
            | ProjectKeyManage => ScopeKind::Project,
        }
    }
}

/// Convenience: ProjectAdmin's full action set, used by cascade rules
/// 1 and 2 (WorkspaceOwner/Admin cascade and WorkspaceEditor creator-of).
fn project_admin_actions() -> HashSet<Action> {
    use Action::*;
    HashSet::from([
        ProjectRead,
        ProjectSettingsWrite,
        ProjectMemberInvite,
        ProjectMemberRoleAssign,
        ProjectMemberRemove,
        ProjectAddonEnable,
        ProjectAddonConfigure,
        ProjectAddonDisable,
        ProjectAgentOnboard,
        ProjectAgentConfigure,
        ProjectAgentPolicyEdit,
        ProjectAgentSuspend,
        ProjectAgentKill,
        // Read counterparts and the revision-lifecycle actions.
        // ProjectAdmin gets all of them by convention; cascades to
        // WorkspaceOwner/Admin (rule 1) and WorkspaceEditor-creator-of
        // (rule 2) via this helper.
        ProjectAgentRead,
        ProjectAuditRead,
        // Destructive project-scoped audit ops (e.g. `audit/prune`).
        // Cascades through this helper to WorkspaceOwner/Admin (rule 1)
        // and WorkspaceEditor-creator-of (rule 2), matching
        // `ProjectAgentKill`'s pattern (also destructive, also in the
        // helper).
        ProjectAuditWrite,
        // Granted to every role that has `ProjectAuditRead` (read-class).
        // Scope-summary visibility is equivalent to audit-event visibility
        // in v1; splitting the two actions lets a tenant divorce them
        // later without a schema migration.
        ProjectScopesRead,
        ProjectAlertsView,
        ProjectAlertsAcknowledge,
        // Symmetric grant with `ProjectAlertsAcknowledge` so the v1
        // role-set is preserved. Splitting the action enables tenants to
        // divorce ack from notes-write later without a schema migration;
        // today every role that can ack can also write notes.
        ProjectAlertsNotes,
        ProjectHitlView,
        // Every role that grants ProjectAuditRead also grants
        // ProjectEndpointAuditRead; endpoint audit is read-only forensics,
        // equivalent access level. Prevents regression on the two
        // existing frontend consumers (`tenant/devices/audit/page.tsx`,
        // `tenant/devices/alerts/page.tsx`) which previously reached the
        // role-less `/logs/*` routes.
        ProjectEndpointAuditRead,
        ProjectUsersRead,
        ProjectSessionsRead,
        ProjectPoliciesRead,
        ProjectPoliciesWrite,
        ProjectVaultRead,
        ProjectVaultWrite,
        // ProjectAdmin can read the project access panel; via cascade
        // this also reaches WorkspaceOwner/Admin (derived rule 1 already
        // extends `project_admin_actions()` to them).
        ProjectAccessRead,
        // ProjectAdmin can mint revision push tokens.
        ProjectRevisionPush,
        // Full revision lifecycle.
        ProjectRevisionApply,
        ProjectRevisionApprove,
        ProjectRevisionRead,
        ProjectRevisionReject,
        ProjectRevisionRollback,
        // MCP session-read surface.
        ProjectMcpSessionRead,
        // Read-only project-scoped device listing.
        ProjectDevicesRead,
        // Destructive device-policy mutation.
        ProjectDevicesWrite,
        // R55: capability read mirrors ProjectScopesRead; capability toggle
        // and project key management mirror ProjectPoliciesWrite — all three
        // are in the ProjectAdmin set, cascading to WorkspaceOwner/Admin
        // (rule 1) and WorkspaceEditor-creator-of (rule 2) via this helper.
        ProjectCapabilityRead,
        ProjectCapabilityToggle,
        ProjectKeyManage,
    ])
}

/// Tenant-plane wildcard for `TenantSuperAdmin` — every action whose
/// `plane() == ScopeKind::Tenant`. SuperAdmin does NOT receive an
/// unbounded workspace/project wildcard; foreign workspace access must go
/// through the break-glass API which inserts a real timed `role_grants`
/// row.
fn tenant_plane_wildcard() -> HashSet<Action> {
    Action::all_variants()
        .filter(|a| a.plane() == ScopeKind::Tenant)
        .collect()
}

// ───── Static role → action map ─────────────────────────────────────────────

/// Keyed by the typed `Role` enum so a typo is a compile error (no
/// `is_known_role` helper required).
///
/// Notes:
/// - `TenantSuperAdmin` resolves to the **tenant-plane wildcard only**.
///   The resolver applies it lazily through [`resolve_actions_for_role`].
/// - Workspace→Project cascade for `WorkspaceOwner` / `WorkspaceAdmin`
///   is *not* enumerated here; it's a derived rule applied by
///   [`effective_actions`] when the requested resource is a Project.
/// - `WorkspaceEditor` is `ProjectAdmin` on projects they created —
///   derived rule, see [`effective_actions`].
/// - `WorkspaceViewer` is `ProjectRead` on projects where they have an
///   explicit project-plane grant — derived rule, see
///   [`effective_actions`].
/// - `TenantAuditor` is `WorkspaceAuditRead` on every workspace in their
///   tenant — derived rule.
pub static ROLE_ACTIONS: Lazy<HashMap<Role, HashSet<Action>>> = Lazy::new(|| {
    use Action::*;
    use Role::*;

    let mut m = HashMap::new();

    // Tenant plane.
    m.insert(TenantSuperAdmin, tenant_plane_wildcard());

    m.insert(
        TenantOwner,
        HashSet::from([
            TenantRead,
            TenantSettingsWrite,
            TenantOperatorInvite,
            TenantOperatorSuspend,
            TenantOperatorRoleAssign,
            TenantBillingRead,
            TenantBillingWrite,
            TenantGroupCreate,
            TenantGroupDelete,
            TenantGroupMemberAssign,
            TenantWorkspaceCreate,
            TenantWorkspaceDelete,
            TenantWorkspaceRestore,
            TenantWorkspaceList,
            // Tenant policy management. Historically lumped under
            // `settings.write`; broken out because policy is a separate
            // compliance surface.
            TenantPolicyManage,
            // TenantOwner has every `tenant.*` action except
            // `tenant.workspace.break-glass`. The tenant-plane wildcard
            // is reserved for TenantSuperAdmin, so each applicable
            // `tenant.*` variant is enumerated explicitly.
            // `TenantAuditReadCrossWorkspace` is one such tenant-plane
            // action; without it, the `/tenant/audit/*` routes would 403
            // a TenantOwner, contradicting the doc-comment at
            // `routes/tenant_audit.rs:25-27`.
            TenantAuditReadCrossWorkspace,
            // Write-class tenant-cross audit ops. TenantOwner has every
            // `tenant.*` action except `tenant.workspace.break-glass`.
            TenantAuditWrite,
        ]),
    );

    m.insert(
        TenantAdmin,
        HashSet::from([
            TenantRead,
            TenantSettingsWrite,
            TenantOperatorInvite,
            TenantOperatorSuspend,
            TenantOperatorRoleAssign,
            TenantWorkspaceCreate,
            TenantWorkspaceList,
            TenantBillingRead,
            TenantGroupCreate,
            TenantGroupDelete,
            TenantGroupMemberAssign,
            // Tenant policy management; see TenantOwner note.
            // Operator/Viewer/Auditor explicitly deny.
            TenantPolicyManage,
            // Read-class tenant-cross audit. TenantAdmin administers the
            // tenant and must read `/tenant/audit/*`; without this the
            // route 403s a TenantAdmin caller (G-R1). TenantOwner has it
            // at `:568`; mirrored here.
            TenantAuditReadCrossWorkspace,
            // Destructive tenant-cross audit ops belong to TenantAdmin+.
            // Explicitly NOT granted to TenantAuditor (read-only role by
            // design) or to TenantOperator/Viewer.
            TenantAuditWrite,
        ]),
    );

    m.insert(
        TenantOperator,
        HashSet::from([TenantRead, TenantWorkspaceCreate, TenantWorkspaceList]),
    );

    m.insert(
        TenantViewer,
        HashSet::from([TenantRead, TenantWorkspaceList]),
    );

    m.insert(
        TenantAuditor,
        HashSet::from([
            TenantRead,
            TenantAuditReadCrossWorkspace,
            TenantWorkspaceList,
        ]),
    );

    // Workspace plane.
    m.insert(
        WorkspaceOwner,
        HashSet::from([
            WorkspaceRead,
            WorkspaceSettingsWrite,
            WorkspacePolicyWrite,
            WorkspaceMemberInvite,
            WorkspaceMemberRoleAssign,
            WorkspaceMemberRemove,
            WorkspaceAddonEnable,
            WorkspaceAddonConfigure,
            WorkspaceAddonDisable,
            WorkspaceProjectCreate,
            WorkspaceProjectDelete,
            WorkspaceProjectRestore,
            // Enrol is a project-bearing mutation; any workspace-plane
            // role that can create projects can also enrol agents/devices
            // into them.
            WorkspaceProjectEnrol,
            WorkspaceAuditRead,
            WorkspaceUsageRead,
            // Anyone who can read the member list can read the workspace
            // access panel.
            WorkspaceAccessRead,
            // Workspace-aggregate alerts + HITL views, cross-project bulk
            // transition, and the orphan detect write op. Editor/Viewer
            // gating handled below.
            WorkspaceAlertsView,
            WorkspaceAlertsBulkTransition,
            WorkspaceHitlView,
            WorkspaceOrphanDetect,
        ]),
    );

    m.insert(
        WorkspaceAdmin,
        HashSet::from([
            WorkspaceRead,
            WorkspaceSettingsWrite,
            WorkspaceMemberInvite,
            WorkspaceMemberRoleAssign,
            WorkspaceMemberRemove,
            WorkspaceAddonEnable,
            WorkspaceAddonConfigure,
            WorkspaceAddonDisable,
            WorkspaceProjectCreate,
            WorkspaceProjectDelete,
            WorkspaceProjectRestore,
            // See WorkspaceOwner note.
            WorkspaceProjectEnrol,
            WorkspaceAuditRead,
            WorkspaceUsageRead,
            // See WorkspaceOwner note.
            WorkspaceAccessRead,
            // Same set as WorkspaceOwner.
            WorkspaceAlertsView,
            WorkspaceAlertsBulkTransition,
            WorkspaceHitlView,
            WorkspaceOrphanDetect,
        ]),
    );

    m.insert(
        WorkspaceEditor,
        HashSet::from([
            WorkspaceRead,
            WorkspaceProjectCreate,
            // WorkspaceEditor already creates projects; allow them to
            // also drive the enrol flow against projects in this
            // workspace.
            WorkspaceProjectEnrol,
            WorkspaceAuditRead,
            WorkspaceUsageRead,
            // See WorkspaceOwner note.
            WorkspaceAccessRead,
            // Workspace-aggregate alerts view is operator-level
            // (analogous to `WorkspaceUsageRead` which Editor gets).
            // BulkTransition + OrphanDetect stay Admin-and-up
            // (destructive / write); HitlView stays Admin-and-up too
            // (workspace-aggregate read; mirrors the existing audit/usage
            // promotion bar where bulk inter-project ops are reserved to
            // Admin).
            WorkspaceAlertsView,
        ]),
    );

    m.insert(
        WorkspaceViewer,
        HashSet::from([
            WorkspaceRead,
            WorkspaceAuditRead,
            // See WorkspaceOwner note.
            WorkspaceAccessRead,
        ]),
    );

    // Project plane.
    m.insert(ProjectAdmin, project_admin_actions());

    m.insert(
        ProjectEditor,
        HashSet::from([
            ProjectRead,
            ProjectSettingsWrite,
            ProjectAgentConfigure,
            ProjectAgentPolicyEdit,
            ProjectAuditRead,
            // Mirror ProjectAuditRead.
            ProjectScopesRead,
            ProjectAlertsView,
            ProjectAlertsAcknowledge,
            // See `project_admin_actions` note; ProjectEditor matches
            // ProjectAdmin on this pair so the split is a no-op for v1
            // role assignments.
            ProjectAlertsNotes,
            ProjectHitlView,
            // Same set as ProjectAuditRead.
            ProjectEndpointAuditRead,
            ProjectUsersRead,
            ProjectSessionsRead,
            ProjectPoliciesRead,
            ProjectPoliciesWrite,
            ProjectVaultRead,
            ProjectVaultWrite,
            ProjectAddonEnable,
            ProjectAddonConfigure,
            ProjectAddonDisable,
            // ProjectEditor can read the project access panel.
            ProjectAccessRead,
            // ProjectEditor can mint revision push tokens.
            ProjectRevisionPush,
            // Agent-read + revision lifecycle (Editor).
            ProjectAgentRead,
            ProjectRevisionRead,
            ProjectRevisionApply,
            ProjectRevisionApprove,
            // MCP session-read.
            ProjectMcpSessionRead,
            // Read-only device fleet visibility.
            ProjectDevicesRead,
            // Device-policy mutation (editor tier; NOT viewer).
            ProjectDevicesWrite,
            // R55: Editor has ProjectScopesRead + ProjectPoliciesWrite, so it
            // mirrors all three new capability/key actions.
            ProjectCapabilityRead,
            ProjectCapabilityToggle,
            ProjectKeyManage,
        ]),
    );

    m.insert(
        ProjectViewer,
        HashSet::from([
            ProjectRead,
            ProjectAuditRead,
            // Mirror ProjectAuditRead.
            ProjectScopesRead,
            ProjectAlertsView,
            ProjectHitlView,
            // Same set as ProjectAuditRead.
            ProjectEndpointAuditRead,
            ProjectUsersRead,
            ProjectSessionsRead,
            ProjectPoliciesRead,
            // ProjectViewer can read the project access panel.
            ProjectAccessRead,
            // Read-only agent + revision surface (Viewer).
            ProjectAgentRead,
            ProjectRevisionRead,
            // MCP session-read.
            ProjectMcpSessionRead,
            // Devices read is read-only forensics granted to every
            // project-plane role.
            ProjectDevicesRead,
            // R55: Viewer has ProjectScopesRead but NOT ProjectPoliciesWrite,
            // so it mirrors only the read-class capability action — no
            // ProjectCapabilityToggle / ProjectKeyManage.
            ProjectCapabilityRead,
        ]),
    );

    m
});

/// The scope plane a role belongs to. Used by the resolver to drop
/// grants where `role_plane(role) != grant.scope_kind` (a logic error
/// — rejected at insert time, ignored at resolve time as defence in
/// depth).
///
/// Implemented here as a free function rather than `impl Role` because
/// `Role` is defined in `agentum-core` and Rust orphan rules forbid
/// adding inherent methods from a downstream crate.
pub fn role_plane(role: Role) -> ScopeKind {
    match role {
        Role::TenantSuperAdmin
        | Role::TenantOwner
        | Role::TenantAdmin
        | Role::TenantOperator
        | Role::TenantViewer
        | Role::TenantAuditor => ScopeKind::Tenant,
        Role::WorkspaceOwner
        | Role::WorkspaceAdmin
        | Role::WorkspaceEditor
        | Role::WorkspaceViewer => ScopeKind::Workspace,
        Role::ProjectAdmin | Role::ProjectEditor | Role::ProjectViewer => ScopeKind::Project,
    }
}

/// Static action set for a single role, before any derived expansion.
/// The resolver applies derived rules (workspace→project cascade,
/// creator-of-project, TenantAuditor cross-workspace) on top of this.
pub fn resolve_actions_for_role(role: Role) -> HashSet<Action> {
    ROLE_ACTIONS.get(&role).cloned().unwrap_or_default()
}

// ───── ResourceRef + cache key ──────────────────────────────────────────────

/// What the current request is operating on. Built by middleware from
/// the request URL (workspace_id / project_id path segments) plus a
/// resolver-local SELECT of `workspaces.cascade_tenant_admins`.
#[derive(Clone, Debug)]
pub enum ResourceRef {
    Tenant {
        tenant_id: String,
    },
    Workspace {
        tenant_id: String,
        workspace_id: Uuid,
        /// Captured at resolve time; the resolver fetches this from
        /// `workspaces.cascade_tenant_admins` when not pre-loaded.
        cascade_tenant_admins: bool,
    },
    Project {
        tenant_id: String,
        workspace_id: Uuid,
        project_id: Uuid,
        cascade_tenant_admins: bool,
    },
}

impl ResourceRef {
    pub fn scope_kind(&self) -> ScopeKind {
        match self {
            ResourceRef::Tenant { .. } => ScopeKind::Tenant,
            ResourceRef::Workspace { .. } => ScopeKind::Workspace,
            ResourceRef::Project { .. } => ScopeKind::Project,
        }
    }

    pub fn scope_id(&self) -> String {
        match self {
            ResourceRef::Tenant { tenant_id } => tenant_id.clone(),
            ResourceRef::Workspace { workspace_id, .. } => workspace_id.to_string(),
            ResourceRef::Project { project_id, .. } => project_id.to_string(),
        }
    }

    fn tenant_id(&self) -> &str {
        match self {
            ResourceRef::Tenant { tenant_id }
            | ResourceRef::Workspace { tenant_id, .. }
            | ResourceRef::Project { tenant_id, .. } => tenant_id.as_str(),
        }
    }

    fn workspace_id(&self) -> Option<Uuid> {
        match self {
            ResourceRef::Tenant { .. } => None,
            ResourceRef::Workspace { workspace_id, .. }
            | ResourceRef::Project { workspace_id, .. } => Some(*workspace_id),
        }
    }

    fn project_id(&self) -> Option<Uuid> {
        match self {
            ResourceRef::Project { project_id, .. } => Some(*project_id),
            _ => None,
        }
    }

    fn cascade_tenant_admins(&self) -> bool {
        match self {
            ResourceRef::Tenant { .. } => false,
            ResourceRef::Workspace {
                cascade_tenant_admins,
                ..
            }
            | ResourceRef::Project {
                cascade_tenant_admins,
                ..
            } => *cascade_tenant_admins,
        }
    }
}

/// Cache key for [`EffectiveActionsCache`]. We do **not** include
/// `tenant_id` because workspace/project ids are globally unique UUIDs;
/// for `scope_kind = Tenant`, `scope_id == tenant_id`.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct CacheKey {
    pub operator_email: String,
    pub scope_kind: ScopeKind,
    pub scope_id: String,
}

// ───── EffectiveActionsCache ────────────────────────────────────────────────

/// In-process moka cache for resolver results. Mirrors `DbApiKeyCache`'s
/// shape (capacity + TTL + `invalidate_all`) but adds `get_with` for
/// stampede coalescing — under burst load 50 concurrent misses on the
/// same key produce exactly one DB roundtrip.
///
/// Internally `Send + Sync + Clone` (a shallow `Arc` clone of the
/// underlying segments) so `AppState` holds it directly without an
/// outer `Arc<>`.
#[derive(Clone)]
pub struct EffectiveActionsCache {
    inner: Cache<CacheKey, Arc<HashSet<Action>>>,
}

impl EffectiveActionsCache {
    pub fn new() -> Self {
        // Capacity 10_000, TTL 30s.
        let inner = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(30))
            .build();
        Self { inner }
    }

    pub async fn get(&self, key: &CacheKey) -> Option<Arc<HashSet<Action>>> {
        self.inner.get(key).await
    }

    pub async fn insert(&self, key: CacheKey, value: Arc<HashSet<Action>>) {
        self.inner.insert(key, value).await;
    }

    /// Stampede-coalesced miss path. `init` runs at most once per key
    /// across concurrent waiters; on `Err(_)` the entry is NOT inserted
    /// so the next call retries. Errors are propagated as `Arc<E>` to
    /// match moka's `try_get_with` contract.
    pub async fn get_with<F, E>(
        &self,
        key: CacheKey,
        init: F,
    ) -> Result<Arc<HashSet<Action>>, Arc<E>>
    where
        F: std::future::Future<Output = Result<HashSet<Action>, E>>,
        E: Send + Sync + 'static,
    {
        self.inner
            .try_get_with(key, async move { init.await.map(Arc::new) })
            .await
    }

    /// Drop every entry. Called by the `agentum_role_grants_reload`
    /// pg_notify bridge.
    pub fn invalidate_all(&self) {
        self.inner.invalidate_all();
    }

    /// Test/debug helper — current entry count after pending writes settle.
    #[cfg(test)]
    pub async fn entry_count(&self) -> u64 {
        self.inner.run_pending_tasks().await;
        self.inner.entry_count()
    }
}

impl Default for EffectiveActionsCache {
    fn default() -> Self {
        Self::new()
    }
}

// ───── SQL helpers ──────────────────────────────────────────────────────────

/// A single row returned by [`fetch_grants`]. We avoid `query_as!` to
/// keep this resolver buildable without `cargo sqlx prepare` round-trips
/// in every contributor's working tree (the rest of `agentum-api` uses
/// the same dynamic `query()` + `Row::try_get` style; see
/// `routes/agents.rs:587`).
#[derive(Debug, Clone)]
struct GrantRow {
    grant_id: Uuid,
    role: Role,
    scope_kind: ScopeKind,
    scope_id: String,
    grantee_kind: GranteeKind,
}

/// Run the UNION query for every grant applicable to this operator in
/// the requested resource's ancestor chain. Direct grants and
/// group-mediated grants are unioned in SQL so we make one round-trip.
///
/// **Precedence:** the `expires_at` filter is wrapped in parentheses so
/// `AND` does not bind tighter than the `OR` arms in the grantee/scope
/// clauses. Without parens an expired direct grant would leak in
/// through the group-grant arm.
async fn fetch_grants(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
) -> Result<Vec<GrantRow>, AgentumError> {
    // Workspace/project ids stored as TEXT in role_grants.scope_id — we
    // bind their string representation (or empty string if absent;
    // the AND-clause arm gated on the matching scope_kind handles the
    // missing case correctly because '' will never match a real UUID).
    let ws_text = workspace_id.map(|u| u.to_string()).unwrap_or_default();
    let pj_text = project_id.map(|u| u.to_string()).unwrap_or_default();

    let sql = r#"
        SELECT
            rg.grant_id::text AS grant_id,
            rg.role           AS role,
            rg.scope_kind::text AS scope_kind,
            rg.scope_id       AS scope_id,
            rg.grantee_kind::text AS grantee_kind
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
          AND (
            (rg.scope_kind = 'tenant'    AND rg.scope_id = $1)
            OR (rg.scope_kind = 'workspace' AND rg.scope_id = $3)
            OR (rg.scope_kind = 'project'   AND rg.scope_id = $4)
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .bind(&ws_text)
        .bind(&pj_text)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let grant_id_text: String = row.try_get("grant_id")?;
        let grant_id = Uuid::parse_str(&grant_id_text).map_err(|e| {
            AgentumError::Config(format!("role_grants.grant_id: {grant_id_text}: {e}"))
        })?;
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => {
                // Parsing delegates to `<Role as FromStr>` (serde
                // derive). Drift between the DB string and the enum still
                // ends up here — log with both the bad value and the
                // grant_id so DBAs can locate the row.
                tracing::warn!(
                    role = %role_text,
                    grant_id = %grant_id,
                    "unrecognized role string in role_grants row — ignoring"
                );
                continue;
            }
        };
        let scope_kind_text: String = row.try_get("scope_kind")?;
        let scope_kind = match scope_kind_text.as_str() {
            "tenant" => ScopeKind::Tenant,
            "workspace" => ScopeKind::Workspace,
            "project" => ScopeKind::Project,
            other => {
                tracing::warn!(
                    grant_id = %grant_id,
                    scope_kind = other,
                    "role_grants row contains unknown scope_kind; ignoring"
                );
                continue;
            }
        };
        let scope_id: String = row.try_get("scope_id")?;
        let grantee_kind_text: String = row.try_get("grantee_kind")?;
        let grantee_kind = match grantee_kind_text.as_str() {
            "operator" => GranteeKind::Operator,
            "group" => GranteeKind::Group,
            other => {
                tracing::warn!(
                    grant_id = %grant_id,
                    grantee_kind = other,
                    "role_grants row contains unknown grantee_kind; ignoring"
                );
                continue;
            }
        };
        out.push(GrantRow {
            grant_id,
            role,
            scope_kind,
            scope_id,
            grantee_kind,
        });
    }

    Ok(out)
}

/// `true` if a tenant-plane grant should apply to a workspace/project
/// resource. Tenant grants only cascade when the workspace opts in via
/// `cascade_tenant_admins = TRUE`.
fn cascade_allowed(grant_scope: ScopeKind, resource: &ResourceRef) -> bool {
    match (grant_scope, resource) {
        (ScopeKind::Tenant, ResourceRef::Tenant { .. }) => true,
        (ScopeKind::Tenant, ResourceRef::Workspace { .. })
        | (ScopeKind::Tenant, ResourceRef::Project { .. }) => resource.cascade_tenant_admins(),
        // Workspace grant against the parent workspace, or against a
        // project inside that workspace.
        (ScopeKind::Workspace, ResourceRef::Workspace { .. })
        | (ScopeKind::Workspace, ResourceRef::Project { .. }) => true,
        // Project grants only apply to the project they target.
        (ScopeKind::Project, ResourceRef::Project { .. }) => true,
        // Anything else is a non-applicable grant — e.g. a workspace
        // grant when the request is a tenant-plane action.
        _ => false,
    }
}

/// Looks up a workspace's `cascade_tenant_admins` flag. Returns
/// `Ok(None)` if the workspace doesn't exist (or belongs to a different
/// tenant — handled as 404 by the extractor).
async fn lookup_workspace_cascade(
    // `&sqlx::PgPool` (not `&AnyPool`): AnyPool cannot decode
    // `cascade_tenant_admins BOOL` at runtime. The `$1::uuid` cast and
    // `.bind(workspace_id.to_string())` are harmless redundancy on
    // PgPool and document the historical fix.
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<Option<bool>, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT cascade_tenant_admins
        FROM workspaces
        WHERE workspace_id = $1::uuid
          AND tenant_id    = $2
        -- Intentionally NO `deleted_at IS NULL` filter: soft-deleted workspaces
        -- must remain resolvable so RESTORE can authorize against the cascade
        -- flag of the tombstoned row. Handlers downstream decide whether the
        -- soft-deleted state is itself a 404/409/200-with-flag.
        "#,
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;

    match row {
        Some(r) => Ok(Some(r.try_get::<bool, _>("cascade_tenant_admins")?)),
        None => Ok(None),
    }
}

/// Returns `projects.created_by_email` for the project, scoped to the
/// (workspace, tenant) pair so a cross-tenant guess can never leak a
/// row. `Ok(None)` if the project doesn't exist under the declared
/// parent.
async fn lookup_project_creator(
    pool: &sqlx::AnyPool,
    project_id: Uuid,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<Option<String>, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT created_by_email
        FROM projects
        WHERE project_id   = $1::uuid
          AND workspace_id = $2::uuid
          AND tenant_id    = $3
          AND deleted_at IS NULL
        "#,
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;

    match row {
        Some(r) => Ok(Some(r.try_get::<String, _>("created_by_email")?)),
        None => Ok(None),
    }
}

// ───── Resolver ─────────────────────────────────────────────────────────────

/// Compute the effective set of actions `operator_email` has at
/// `resource`. Union of direct + group-mediated grants + cascade + four
/// derived rules.
///
/// **Parity contract.** This resolver is the AUTHORITATIVE cascade
/// implementation. The hand-written cascade SQL in
/// `routes/workspaces.rs::get_workspace_access` and
/// `routes/projects.rs::get_project_access` MUST stay faithful to the
/// cascade rules encoded here (`cascade_allowed` + derived rules 1, 2 & 6):
/// all tenant roles cascade when `cascade_tenant_admins = TRUE` (and the
/// admin-class tenant roles — SuperAdmin/Owner/Admin — additionally pick
/// up the ProjectAdmin action set at project resources, rule 6 / N27);
/// WorkspaceOwner/Admin cascade ProjectAdmin to every project;
/// WorkspaceEditor cascades ProjectAdmin only to projects they created;
/// WorkspaceViewer is NOT blanket-cascaded. The integration property
/// test `cascade_matches_resolver` guards this parity.
///
/// Caller is expected to populate `resource.cascade_tenant_admins`
/// (workspace/project variants); if the workspace lookup is not pre-run
/// the extractor in this module fetches it before calling.
pub async fn effective_actions(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    resource: &ResourceRef,
) -> Result<HashSet<Action>, AgentumError> {
    // 1) Single UNION query over direct + group grants.
    let grants = fetch_grants(
        pool,
        operator_email,
        tenant_id,
        resource.workspace_id(),
        resource.project_id(),
    )
    .await?;

    let mut actions: HashSet<Action> = HashSet::new();

    // For derived rule 3 (WorkspaceViewer member-of-project), we need to
    // know whether the operator has any project-plane grant at this
    // resource's project. We collect this from the same `grants` slice.
    let project_id_match = resource.project_id();
    let has_project_grant = project_id_match
        .map(|pid| {
            grants
                .iter()
                .any(|g| g.scope_kind == ScopeKind::Project && g.scope_id == pid.to_string())
        })
        .unwrap_or(false);

    for grant in &grants {
        // Plane gate — defence in depth. These are rejected at insert
        // time; the resolver ignores them at resolve time.
        if role_plane(grant.role) != grant.scope_kind {
            tracing::warn!(
                grant_id = %grant.grant_id,
                role = ?grant.role,
                scope_kind = ?grant.scope_kind,
                "role/scope plane mismatch — ignoring grant"
            );
            continue;
        }

        // Cascade gate.
        if !cascade_allowed(grant.scope_kind, resource) {
            continue;
        }

        // Base actions from the static map.
        actions.extend(resolve_actions_for_role(grant.role));

        // Derived rule 4 — TenantAuditor cross-workspace.
        // Static map gives TenantAuditor `TenantAuditReadCrossWorkspace`;
        // here we add `WorkspaceAuditRead` when the resource is a
        // workspace (NOT a project).
        if grant.role == Role::TenantAuditor {
            if let ResourceRef::Workspace { .. } = resource {
                actions.insert(Action::WorkspaceAuditRead);
            }
        }

        // Derived rule 5 — same-tenant WorkspaceRead cascade (US-1 / R6).
        // A tenant-scoped Owner/Admin/SuperAdmin implicitly gets the
        // READ-ONLY workspace surface (enough to load
        // `GET /workspaces/{ws}` and its sessions/users panels) for
        // workspaces in THEIR tenant that opt in via
        // `cascade_tenant_admins = TRUE`. Same-tenant is guaranteed by
        // `fetch_grants` (scoped to the operator's `tenant_id`, which
        // equals the resource's tenant); a foreign-tenant operator has no
        // matching grant row, so no cascade fires and break-glass stays
        // the only cross-tenant path. Read-only ONLY — no write action is
        // ever added here (decision D8, minimal blast radius).
        //
        // The flag is re-checked as defence in depth even though the
        // `cascade_allowed` gate above already skipped tenant grants when
        // the flag is `FALSE`.
        if matches!(
            grant.role,
            Role::TenantSuperAdmin | Role::TenantOwner | Role::TenantAdmin
        ) {
            if let ResourceRef::Workspace { .. } = resource {
                if resource.cascade_tenant_admins() {
                    actions.insert(Action::WorkspaceRead);
                    actions.insert(Action::WorkspaceAccessRead);
                    actions.insert(Action::WorkspaceAuditRead);
                    actions.insert(Action::WorkspaceUsageRead);
                }
            }
        }

        // Derived rule 6 (N27) — Tenant→Project admin cascade.
        // A tenant-plane administrator (`TenantSuperAdmin` / `TenantOwner`
        // / `TenantAdmin`) whose grant cascades into a project (the
        // `cascade_allowed` gate above only lets a tenant grant through
        // when the owning workspace opted in via
        // `cascade_tenant_admins = TRUE`) receives the SAME project action
        // set that `WorkspaceOwner` / `WorkspaceAdmin` cascade (rule 1).
        //
        // Without this, a cascaded TenantOwner resolved to only its static
        // `tenant.*` set at a project resource — so every
        // `ProjectRevision*` / `ProjectAgent*` / `ProjectPolicies*` verb
        // 403'd ("permission denied: ProjectRevisionRead") and an explicit
        // WorkspaceAdmin + ProjectAdmin grant had to be hand-inserted,
        // contradicting the console's "Owner inherits from Admin" model
        // and `get_project_access` Arm 4 (which already lists the tenant
        // grant as a `cascade` member). Segregation of duties is
        // untouched: proposer≠approver is enforced per-decision in
        // `agentum_revisions::approval::record_approval_decision`, not by
        // withholding the action.
        //
        // Scope is deliberately Project-only. Rule 5 keeps the Workspace
        // surface READ-ONLY for cascaded tenant admins (decision D8).
        if matches!(resource, ResourceRef::Project { .. })
            && matches!(
                grant.role,
                Role::TenantSuperAdmin | Role::TenantOwner | Role::TenantAdmin
            )
            && resource.cascade_tenant_admins()
        {
            actions.extend(project_admin_actions());
        }

        // Derived rule 1 — Workspace→Project cascade.
        // WorkspaceOwner and WorkspaceAdmin at the parent workspace
        // cascade ProjectAdmin actions to every project in W.
        if matches!(resource, ResourceRef::Project { .. })
            && matches!(grant.role, Role::WorkspaceOwner | Role::WorkspaceAdmin)
        {
            actions.extend(project_admin_actions());
        }

        // Derived rule 2 — WorkspaceEditor creator-of-project.
        if grant.role == Role::WorkspaceEditor {
            if let ResourceRef::Project {
                project_id,
                workspace_id,
                tenant_id: t,
                ..
            } = resource
            {
                let creator = lookup_project_creator(pool, *project_id, *workspace_id, t).await?;
                if creator.as_deref() == Some(operator_email) {
                    actions.extend(project_admin_actions());
                }
            }
        }

        // Derived rule 3 — WorkspaceViewer member-of-project.
        // ProjectRead iff an explicit project-plane grant exists at
        // this project (direct OR via group). `has_project_grant` was
        // computed above off the same UNION result.
        if grant.role == Role::WorkspaceViewer
            && matches!(resource, ResourceRef::Project { .. })
            && has_project_grant
        {
            actions.insert(Action::ProjectRead);
        }
    }

    Ok(actions)
}

// ───── Highest-role-at-scope helper ─────────────────────────────────────────

/// Static precedence table mapping each [`Role`] to a numeric rank where
/// LARGER = more powerful at the requested scope.
///
/// Used by [`highest_role_at_scope`] to populate the `my_role` field on
/// search-result rows. The ordering matches the cascade rules already
/// encoded in [`effective_actions`]:
///
/// - `TenantSuperAdmin` is the tenant-wide override and outranks every
///   workspace/project grant at any scope.
/// - Workspace-plane grants outrank project-plane grants because the
///   resolver treats a workspace grant as cascading into every project
///   under that workspace (derived rule 1).
/// - Within the workspace plane: Owner, Admin, Editor, Viewer (descending).
/// - Within the tenant plane: TenantOwner, TenantAdmin, TenantOperator,
///   TenantViewer, TenantAuditor (descending). These tenant-plane roles
///   are placed BELOW the workspace plane because the search row's
///   scope is itself a workspace/project: a `WorkspaceAdmin` grant on
///   THIS workspace is more relevant to render in `my_role` than a
///   blanket tenant-plane grant. `TenantAuditor` lands last on the
///   tenant plane (read-only).
///
/// `None` if the operator holds no grants at all; callers treat that as
/// "filter this row out" (cannot deep-link without read access).
const ROLE_PRECEDENCE: &[(Role, u8)] = &[
    // Tenant-wide override.
    (Role::TenantSuperAdmin, 100),
    // Workspace plane (more specific than tenant plane at workspace/project scope).
    (Role::WorkspaceOwner, 80),
    (Role::WorkspaceAdmin, 75),
    (Role::WorkspaceEditor, 70),
    (Role::WorkspaceViewer, 65),
    // Project plane.
    (Role::ProjectAdmin, 60),
    (Role::ProjectEditor, 55),
    (Role::ProjectViewer, 50),
    // Tenant plane (broad but coarser-grained than workspace/project grants).
    (Role::TenantOwner, 40),
    (Role::TenantAdmin, 35),
    (Role::TenantOperator, 30),
    (Role::TenantViewer, 25),
    (Role::TenantAuditor, 20),
];

fn role_precedence(role: Role) -> u8 {
    ROLE_PRECEDENCE
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, rank)| *rank)
        .unwrap_or(0)
}

/// Stable string identifier for a [`Role`], matching the on-disk PascalCase
/// values used everywhere else (`role_grants.role`, serde, sqlx). Returns a
/// `&'static str` so callers can serialise it without allocating.
fn role_str(role: Role) -> &'static str {
    match role {
        Role::TenantSuperAdmin => "TenantSuperAdmin",
        Role::TenantOwner => "TenantOwner",
        Role::TenantAdmin => "TenantAdmin",
        Role::TenantOperator => "TenantOperator",
        Role::TenantViewer => "TenantViewer",
        Role::TenantAuditor => "TenantAuditor",
        Role::WorkspaceOwner => "WorkspaceOwner",
        Role::WorkspaceAdmin => "WorkspaceAdmin",
        Role::WorkspaceEditor => "WorkspaceEditor",
        Role::WorkspaceViewer => "WorkspaceViewer",
        Role::ProjectAdmin => "ProjectAdmin",
        Role::ProjectEditor => "ProjectEditor",
        Role::ProjectViewer => "ProjectViewer",
    }
}

/// Highest-power role grant the operator has at the given `resource`.
/// Used by `GET /api/v1/search` to populate the `my_role` field on each
/// result row.
///
/// Returns `None` if the operator has no applicable grant at the scope —
/// callers should treat that as "filter this row out" because the
/// operator cannot navigate to it.
///
/// Reuses [`fetch_grants`] (same UNION query as [`effective_actions`])
/// and applies the same plane gate + cascade gate so the surfaced role
/// matches the one that would actually grant the action. Precedence
/// matches the cascade rules encoded above in [`ROLE_PRECEDENCE`].
pub async fn highest_role_at_scope(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    resource: &ResourceRef,
) -> Result<Option<&'static str>, AgentumError> {
    let grants = fetch_grants(
        pool,
        operator_email,
        tenant_id,
        resource.workspace_id(),
        resource.project_id(),
    )
    .await?;

    let mut best: Option<(u8, &'static str)> = None;
    for grant in &grants {
        // Same defence-in-depth gates as effective_actions.
        if role_plane(grant.role) != grant.scope_kind {
            continue;
        }
        if !cascade_allowed(grant.scope_kind, resource) {
            continue;
        }
        let rank = role_precedence(grant.role);
        let name = role_str(grant.role);
        match best {
            Some((cur, _)) if cur >= rank => {}
            _ => best = Some((rank, name)),
        }
    }
    Ok(best.map(|(_, name)| name))
}

/// Earliest `expires_at` across the operator's active grants applicable
/// at `resource`.
///
/// Returns `None` when the operator has no expiring grants at the scope
/// (either no grants at all, or all applicable grants are non-expiring).
/// Returns `Some(min_expires_at)` when at least one applicable grant has
/// a future `expires_at`. The semantics intentionally mirror
/// `fetch_grants`'s `(rg.expires_at IS NULL OR rg.expires_at > NOW())`
/// filter — expired rows are excluded, so this returns the earliest
/// expiry among the *still-active* set.
///
/// Mirrors the grantee + scope-arm logic of [`fetch_grants`] but computes
/// `MIN(expires_at)` server-side to avoid pulling rows we don't need.
pub async fn earliest_grant_expiry(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    resource: &ResourceRef,
) -> Result<Option<DateTime<Utc>>, AgentumError> {
    let ws_text = resource
        .workspace_id()
        .map(|u| u.to_string())
        .unwrap_or_default();
    let pj_text = resource
        .project_id()
        .map(|u| u.to_string())
        .unwrap_or_default();

    // Cast the timestamp to TEXT so `sqlx::Any` can decode it; `chrono`
    // type decoders are gated on a concrete database backend and not
    // available through the runtime-erased `Any` pool that the rest of
    // this module uses. Mirrors the `parse_db_timestamp` pattern used by
    // `routes/groups.rs:206`.
    let sql = r#"
        SELECT CAST(MIN(rg.expires_at) AS TEXT) AS earliest
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND rg.expires_at IS NOT NULL
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
          AND (
            (rg.scope_kind = 'tenant'    AND rg.scope_id = $1)
            OR (rg.scope_kind = 'workspace' AND rg.scope_id = $3)
            OR (rg.scope_kind = 'project'   AND rg.scope_id = $4)
          )
    "#;

    let row = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .bind(&ws_text)
        .bind(&pj_text)
        .fetch_optional(pool)
        .await?;

    let Some(row) = row else {
        return Ok(None);
    };
    // `CAST(MIN(...) AS TEXT)` surfaces as `Option<String>` — NULL when
    // no rows match.
    let earliest_text: Option<String> = row.try_get("earliest").unwrap_or(None);
    Ok(earliest_text.as_deref().and_then(parse_db_timestamp))
}

/// Parse a Postgres `CAST(... AS TEXT)` timestamp into `DateTime<Utc>`.
/// Mirrors `routes/groups.rs:206::parse_db_timestamp` and
/// `routes/projects.rs::parse_db_timestamp`; kept local so this module
/// has no dependency on those route files.
fn parse_db_timestamp(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

// ───── audit-row scope filter helper ────────────────────────────────────────

/// Compute the set of `project_id`s the operator has any
/// `ProjectAuditRead` access to (directly or via a group-mediated
/// grant), OR `None` if the operator has tenant-wide audit-read access
/// (in which case no per-row filter is needed).
///
/// `None` means "no filter — show all rows in the tenant"; `Some(set)`
/// means "only rows whose `project_id` is in this set". Rows whose
/// `project_id` is NULL (legitimately tenant-wide or historical) are
/// dropped when a filter is in force — operators without tenant-wide
/// audit access never see scope-less rows.
///
/// **Three unrestricted-access paths**, any of which returns `Ok(None)`:
///
/// 1. **Legacy `OperatorRole::Admin+` (or `Owner`/`SuperAdmin`).** The
///    legacy RBAC model already granted tenant-wide audit visibility
///    to these roles; preserving that behaviour means we exempt them
///    here. Route-level `require_role(&op, OperatorRole::Viewer)` and
///    `reject_scoped_key(&op)` guards still apply, so a header-based
///    operator without an API key never reaches this helper with a
///    project scope.
/// 2. **No project-plane grants at all.** Legacy operators (those
///    minted before workspaces/projects existed) hold no `role_grants`
///    rows. Stripping their visibility silently would break
///    upgrade-in-place customers — the concern is operators who DO hold
///    a project-plane grant and the implicit-scope effect accidentally
///    widens it back to tenant-wide. An operator with zero project-plane
///    grants is pure-legacy; the legacy `require_role` gate is the only
///    scope check that applies. Once any project-plane grant exists, the
///    filter engages and constrains the operator to exactly their
///    granted projects.
/// 3. **`TenantAuditReadCrossWorkspace` action** held at the tenant
///    scope (e.g. `TenantAuditor`, `TenantOwner`, `TenantAdmin`, or
///    `SuperAdmin` via the cascade). Resolved through
///    [`effective_actions`] so the same `EffectiveActionsCache` warms
///    both code paths.
///
/// The project-set query reads `role_grants` directly because no
/// analogous "list all scopes I have action X on" surface exists today
/// and we don't want to call `effective_actions` once per project row
/// to enumerate.
///
/// **Known under-permissiveness (documented).** Workspace-plane grants
/// (e.g. `WorkspaceViewer` on workspace W) do NOT today expand to the
/// project ids under W in this set. A workspace-scoped operator must
/// also hold a direct project-plane grant to see the project's audit
/// rows. This is *under-permissive*, not over-permissive — it's safe
/// to ship and a follow-up can enumerate workspace-child projects.
///
/// Keyed on an email, so it cannot see an agent-scoped key: handlers use
/// [`allowed_project_ids_for_audit_for_op`].
pub async fn allowed_project_ids_for_audit(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03b read widen: platform operators (SuperAdmin/Support/Auditor) get
    // the unrestricted list (`Ok(None)`) — equivalent to `can_read_all_tenants()`.
    if platform_role.is_platform() {
        return Ok(None);
    }
    // 1a) Legacy tenant-wide RBAC. Operators with the legacy
    //     `Admin`/`Owner`/`SuperAdmin` header role have always had
    //     tenant-wide audit visibility; preserving that contract here.
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    // 1b) Tenant-wide check via the existing resolver — honours
    //     cascade, SuperAdmin wildcard, and group-mediated tenant grants.
    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // 2) Project-scoped grants — direct or via group. We collect every
    //    project-plane grant; the role's static action set is checked
    //    in code so that a role that doesn't include `ProjectAuditRead`
    //    (e.g. a hypothetical future read-only project role) doesn't
    //    accidentally widen visibility.
    //
    // Workspace-plane grants are expanded to the projects they contain
    // via a UNION ALL leg. Without this leg a `WorkspaceAdmin@ws`
    // operator (whose role's static action set cascades to
    // `ProjectAuditRead` per `effective_actions`) would get
    // `Some(empty_set)` here and be strict-denied by the handler — even
    // though the `require_action(ProjectAuditRead)` route_layer let them
    // in. The two enforcement layers now agree.
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    // Zero project-plane grants → strict deny-all: an empty allowed set
    // causes `apply_scope_filter` to drop every row. Tenant-wide audit
    // visibility now requires an explicit tenant-plane grant (e.g.
    // `TenantAuditor` carrying `TenantAuditReadCrossWorkspace`) or the
    // legacy `OperatorRole >= Admin` HMAC short-circuit above.
    if rows.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue, // unrecognized role string — ignore
        };
        // Plane gate — defence in depth (mirrors `effective_actions`).
        // For workspace-source rows the role must be workspace-plane;
        // for project-source rows it must be project-plane. Mismatched
        // pairings (e.g. a project-plane role accidentally stored at
        // scope_kind='workspace') are skipped.
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade (mirrors
        // `effective_actions` so the two enforcement layers — route_layer
        // require_action + this post-filter — agree on which projects a
        // workspace-plane operator can read.
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        if !actions.contains(&Action::ProjectAuditRead) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// `allowed_project_ids_for_audit`'s parallel for the `alerts` route.
/// Gated on [`Action::ProjectAlertsView`].
///
/// Semantics mirror the audit helper:
/// * Owner / SuperAdmin → `None` (unrestricted within the tenant).
/// * Legacy tenant-wide RBAC (`OperatorRole::Admin` or higher) → `None`.
/// * Operator with project-plane grants → `Some(allowed_set)`.
/// * Operator with zero grants → strict empty set (the caller renders this
///   as the `1 = 0` deny-all clause or 403 depending on the route shape).
pub async fn allowed_project_ids_for_alerts(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03b read widen: platform operators get the unrestricted list.
    if platform_role.is_platform() {
        return Ok(None);
    }
    // Legacy tenant-wide RBAC.
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    // Tenant-wide check — TenantAuditReadCrossWorkspace is the only
    // tenant-plane action that elevates a non-Admin operator today. There
    // is no separate `TenantAlertsRead` action, so the audit cross-workspace
    // grant is the closest analogue. Mirrors the audit helper.
    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // Project-scoped grants — direct or via group.
    //
    // Also expand workspace-plane grants to their contained projects
    // (see `allowed_project_ids_for_audit` for the rationale).
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    if rows.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade (mirrors effective_actions).
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        if !actions.contains(&Action::ProjectAlertsView) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// `allowed_project_ids_for_alerts` resolved through the `agents` table
/// to yield the 1:1 agent_id projection.
///
/// The `alerts` table has only `agent_id` + `tenant_id` (mig 006); it has
/// no `project_id` column. To filter by project the caller must first
/// resolve the project allowlist to its corresponding agent_id set via
/// the DB-enforced 1:1 `agents.project_id` invariant (mig 113).
///
/// Returns:
/// * `None` → operator is unrestricted (Owner / SuperAdmin / legacy Admin
///   / `TenantAuditReadCrossWorkspace`); the caller skips the agent_id
///   filter entirely.
/// * `Some(set)` → strict allowlist. Empty set = deny-all (the caller
///   renders this as `WHERE 1 = 0`).
///
/// Uses `state.workspaces_pg_pool` (typed PgPool) because the agents-table
/// query binds `UUID[]` natively. The audit-plane filter operates on the
/// `alerts` table via `state.pool` (AnyPool) in the caller; the two pools
/// hit different tables intentionally.
///
/// An agent-scoped key gets the deny-all set before its creator's
/// email-keyed grants are consulted ([`agent_key_read_allowlist`]).
pub async fn allowed_agent_ids_for_alerts(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    let allowed_projects = allowed_project_ids_for_alerts(
        &state.pool,
        &op.email,
        tenant_id,
        &op.role,
        op.platform_role,
    )
    .await?;

    let project_ids: HashSet<String> = match allowed_projects {
        None => return Ok(None),
        Some(s) => s,
    };

    if project_ids.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    // Convert text scope_ids → Uuid[] for the PgPool query. Silently drop
    // malformed entries (defence in depth — `role_grants.scope_id` is text
    // but should always parse cleanly when scope_kind='project').
    let project_uuids: Vec<Uuid> = project_ids
        .iter()
        .filter_map(|s| Uuid::parse_str(s).ok())
        .collect();

    if project_uuids.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    // `project_id IS NOT NULL` is belt-and-braces — `uq_agents_project`
    // partial unique index (mig 113) already excludes nulls, but pinning
    // it here keeps the predicate independent of index-only optimisations.
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT agent_id FROM agents \
         WHERE tenant_id = $1 \
           AND project_id = ANY($2::uuid[]) \
           AND project_id IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(&project_uuids)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(Some(rows.into_iter().collect()))
}

/// `allowed_project_ids_for_audit`'s parallel for the endpoint-audit
/// read plane (`/api/v1/logs/{recent,events,devices,stream}`).
/// Gated on [`Action::ProjectEndpointAuditRead`].
///
/// Semantics mirror the audit/alerts helpers:
/// * Owner / SuperAdmin → `None` (unrestricted within the tenant).
/// * Legacy tenant-wide RBAC (`OperatorRole::Admin` or higher) → `None`.
/// * Operator with `TenantAuditReadCrossWorkspace` (typically `TenantAuditor`)
///   → `None` (the same short-circuit the audit/alerts helpers use; there
///   is no separate `TenantEndpointAuditReadCrossWorkspace` action at HEAD).
/// * Operator with project-plane grants → `Some(allowed_set)`.
/// * Operator with zero grants → strict empty set (the caller renders this
///   as deny-all).
///
/// Keyed on an email, so it cannot see an agent-scoped key: handlers use
/// [`allowed_project_ids_for_endpoint_audit_for_op`].
pub async fn allowed_project_ids_for_endpoint_audit(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03b read widen: platform operators get the unrestricted list.
    if platform_role.is_platform() {
        return Ok(None);
    }
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // Also expand workspace-plane grants to their contained projects
    // (see `allowed_project_ids_for_audit` for the rationale).
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    if rows.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade (mirrors effective_actions).
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        if !actions.contains(&Action::ProjectEndpointAuditRead) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// Endpoint-plane analogue of [`allowed_agent_ids_for_alerts`].
///
/// Resolves the operator's project allowlist (via
/// [`allowed_project_ids_for_endpoint_audit`]) into the 1:1 agent_id
/// projection via the DB-enforced `uq_agents_project` invariant (mig 113).
///
/// Returns:
/// * `None` → operator is unrestricted (Owner / SuperAdmin / legacy Admin
///   / `TenantAuditReadCrossWorkspace`); the caller skips the agent_id
///   filter entirely.
/// * `Some(set)` → strict allowlist. Empty set = deny-all (the caller
///   short-circuits to a 200 empty-result response).
///
/// `agents.agent_id` is `TEXT` (mig 001:2), so the return type is
/// `HashSet<String>` not `HashSet<Uuid>`. The endpoint-audit ClickHouse
/// query stores `agent_id UUID`; the consuming filter struct
/// [`agentum_audit::EndpointEventFilter`] (`Vec<String>`) maps each text
/// id to the same deterministic UUID the ingest path uses
/// (`endpoint_logs.rs:430-441`) so the IN-list compares apples-to-apples.
///
/// Uses `state.workspaces_pg_pool` (typed PgPool) because the agents-table
/// query binds `UUID[]` natively. The endpoint-audit filter operates on
/// the ClickHouse `endpoint_audit_events` table via `state.endpoint_durable`
/// in the caller; the two pools hit different stores intentionally.
///
/// An agent-scoped key gets the deny-all set before its creator's
/// email-keyed grants are consulted ([`agent_key_read_allowlist`]).
pub async fn allowed_agent_ids_for_endpoint_audit(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    let allowed_projects = allowed_project_ids_for_endpoint_audit(
        &state.pool,
        &op.email,
        tenant_id,
        &op.role,
        op.platform_role,
    )
    .await?;

    let project_ids: HashSet<String> = match allowed_projects {
        None => return Ok(None),
        Some(s) => s,
    };

    if project_ids.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let project_uuids: Vec<Uuid> = project_ids
        .iter()
        .filter_map(|s| Uuid::parse_str(s).ok())
        .collect();

    if project_uuids.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let rows = sqlx::query_scalar::<_, String>(
        "SELECT agent_id FROM agents \
         WHERE tenant_id = $1 \
           AND project_id = ANY($2::uuid[]) \
           AND project_id IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(&project_uuids)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(Some(rows.into_iter().collect()))
}

/// `allowed_project_ids_for_audit`'s parallel for the `hitl` plane.
/// Gated on [`Action::ProjectHitlView`].
///
/// Keyed on an email, so it cannot see an agent-scoped key: handlers use
/// [`allowed_project_ids_for_hitl_for_op`].
pub async fn allowed_project_ids_for_hitl(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03e review cosmetic: narrowed from `is_platform()` to SuperAdmin-only
    // so the two layers tell the same story. The `require_action(ProjectHitlView)`
    // route gate (hitl.rs) already denies Support/Auditor before this helper runs
    // (ProjectHitlView is not in their action sets — `is_read_only() == false`),
    // so the `is_platform()` early-return only ever fired for SuperAdmin in
    // practice. Gating on SuperAdmin here is behavior-preserving for the
    // reachable cases and no longer implies Support/Auditor get an unrestricted
    // HITL project list (they do not).
    if matches!(platform_role, PlatformRole::SuperAdmin) {
        return Ok(None);
    }
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // Workspace-plane grants are expanded to the projects they contain
    // via a UNION ALL leg, so a `WorkspaceAdmin` operator whose role's
    // static action set cascades to `ProjectHitlView` is admitted here in
    // lock-step with the route_layer `require_action(ProjectHitlView)`.
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    if rows.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade (mirrors effective_actions).
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        if !actions.contains(&Action::ProjectHitlView) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// `allowed_project_ids_for_audit`'s parallel for the `sessions` plane.
///
/// Returns `None` for an unrestricted (Owner) operator and
/// `Some(allowed_set)` for everyone else. Mirrors `allowed_project_ids_for_audit`
/// with two deliberate differences:
///
/// 1. **Role-action check.** Uses [`Action::ProjectSessionsRead`] in
///    place of `ProjectAuditRead` (the corresponding sessions-plane
///    grant).
/// 2. **No tenant-wide cross-workspace short-circuit.** No
///    `Action::TenantSessionsReadCrossWorkspace` variant exists at HEAD.
///    Only `Owner` bypasses the project-grants query; any other role
///    evaluates the grants query directly.
///
/// Per-row strict-NULL filtering at the caller (mirroring
/// `apply_scope_filter` in `routes/audit.rs`) drops rows whose
/// `project_id` is NULL or absent from the returned set.
///
/// Keyed on an email, so it cannot see an agent-scoped key: handlers use
/// [`allowed_project_ids_for_sessions_for_op`].
pub async fn allowed_project_ids_for_sessions(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // Owner / SuperAdmin: unrestricted sessions visibility (one-per-tenant
    // root + platform-level operator). Platform Support/Auditor also get the
    // unrestricted list (RBAC-03b read widen). Admin and below MUST evaluate
    // the grants query — there is no tenant-wide sessions-read action today.
    if platform_role.is_platform() || operator_role.is_owner() || operator_role.is_super_admin() {
        return Ok(None);
    }

    // Project-scoped grants — direct or via group.
    // Workspace-plane grants are expanded to the projects they contain
    // via a UNION ALL leg, so a `WorkspaceAdmin` operator whose role's
    // static action set cascades to `ProjectSessionsRead` is admitted
    // here in lock-step with the route_layer
    // `require_action(ProjectSessionsRead)`.
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    // Zero scoped grants → strict deny-all: an empty allowed set
    // drops every row. Tenant-wide sessions visibility now requires
    // an Owner / SuperAdmin role (the only short-circuits above).
    if rows.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue, // unrecognized role string — ignore
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade (mirrors effective_actions).
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        if !actions.contains(&Action::ProjectSessionsRead) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// `allowed_project_ids_for_audit`'s parallel for the `devices` plane.
/// Gated on [`Action::ProjectDevicesRead`].
///
/// Returns:
/// * `None` → operator is unrestricted within the tenant (Owner /
///   SuperAdmin / legacy Admin / `TenantAuditReadCrossWorkspace`); the
///   caller skips the project filter entirely and runs the existing
///   tenant-only query unchanged. **This preserves the TenantAdmin /
///   TenantOwner / TenantAuditor paths verbatim.**
/// * `Some(set)` → strict allowlist of project UUIDs. Empty set =
///   deny-all: the caller short-circuits to an empty result without
///   issuing a SQL query (kind-leak-safe — no 404/403 distinction).
///
/// Semantics mirror `allowed_project_ids_for_audit` exactly — see that
/// helper's doc-comment for the legacy-compat env-var and the
/// under-permissiveness caveat (workspace-plane grants do NOT today
/// expand to the project ids under the workspace; a workspace operator
/// must hold a direct project-plane grant).
pub async fn allowed_project_ids_for_devices(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03b read widen: platform operators get the unrestricted list.
    if platform_role.is_platform() {
        return Ok(None);
    }
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // Workspace-plane grants expand to contained projects via UNION ALL
    // (mirrors `allowed_project_ids_for_sessions`). Without this leg, a
    // WorkspaceAdmin can't read project-scoped devices despite the static
    // role-action map cascading them through Derived Rule 1.
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    if rows.is_empty() {
        if rbac_legacy_compat_enabled() {
            return Ok(None);
        }
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade.
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        if !actions.contains(&Action::ProjectDevicesRead) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// `allowed_project_ids_for_audit`'s parallel for the `agents` list
/// plane. Gated on [`Action::ProjectRead`] (the canonical project-plane
/// read action; every project-plane role carries it).
///
/// Returns:
/// * `None` → operator is unrestricted within the tenant (Owner /
///   SuperAdmin / legacy Admin / `TenantAuditReadCrossWorkspace`); the
///   caller skips the project filter entirely. **This preserves the
///   TenantAdmin / TenantOwner / TenantAuditor paths verbatim.**
/// * `Some(set)` → strict allowlist of project UUIDs. Empty set =
///   deny-all: the caller short-circuits to an empty result without
///   running the SQL.
///
/// Semantics mirror `allowed_project_ids_for_audit` — see that helper's
/// doc-comment for the legacy-compat env-var and the
/// under-permissiveness caveat.
pub async fn allowed_project_ids_for_agents(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03b read widen: platform operators get the unrestricted list.
    if platform_role.is_platform() {
        return Ok(None);
    }
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // Workspace-plane grants expand to contained projects via UNION ALL.
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    if rows.is_empty() {
        if rbac_legacy_compat_enabled() {
            return Ok(None);
        }
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade.
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        // ProjectRead is the canonical project-plane gate; every project-plane
        // role + (post-cascade) WorkspaceOwner/Admin carries it.
        if !actions.contains(&Action::ProjectRead) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// `allowed_project_ids_for_agents`' sibling for the revision-listing
/// plane. Identical to that helper in every respect except the per-row
/// action gate: it requires [`Action::ProjectRevisionRead`] (not
/// `ProjectRead`) so a Viewer who can see agents but not revisions is
/// filtered out of `list_revisions` (GR-11).
///
/// Returns the same `Option<HashSet<String>>` contract:
/// * `None` → unrestricted within the tenant (Owner / SuperAdmin / legacy
///   Admin / `TenantAuditReadCrossWorkspace`); the caller skips the
///   project filter entirely.
/// * `Some(set)` → strict allowlist of project UUIDs. Empty = deny-all.
///
/// Keyed on an email, so it cannot see an agent-scoped key: handlers use
/// [`allowed_project_ids_for_revisions_for_op`].
pub async fn allowed_project_ids_for_revisions(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    tenant_id: &str,
    operator_role: &crate::middleware::auth::OperatorRole,
    platform_role: PlatformRole,
) -> Result<Option<HashSet<String>>, AgentumError> {
    // RBAC-03b read widen: platform operators get the unrestricted list.
    if platform_role.is_platform() {
        return Ok(None);
    }
    if *operator_role >= crate::middleware::auth::OperatorRole::Admin {
        return Ok(None);
    }

    let tenant_scope = ResourceRef::Tenant {
        tenant_id: tenant_id.to_string(),
    };
    let tenant_actions = effective_actions(pool, operator_email, tenant_id, &tenant_scope).await?;
    if tenant_actions.contains(&Action::TenantAuditReadCrossWorkspace) {
        return Ok(None);
    }

    // Workspace-plane grants expand to contained projects via UNION ALL.
    let sql = r#"
        SELECT 'project' AS source, rg.role, rg.scope_id AS project_id
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'project'
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )

        UNION ALL

        SELECT 'workspace' AS source, rg.role, p.project_id::text AS project_id
        FROM role_grants rg
        JOIN projects p ON p.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id = $1
          AND rg.scope_kind = 'workspace'
          AND p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
    "#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(operator_email)
        .fetch_all(pool)
        .await?;

    if rows.is_empty() {
        if rbac_legacy_compat_enabled() {
            return Ok(None);
        }
        return Ok(Some(HashSet::new()));
    }

    let mut allowed = HashSet::new();
    for row in rows {
        let role_text: String = row.try_get("role")?;
        let role = match role_text.parse::<Role>() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let source: String = row.try_get("source")?;
        let expected_plane = match source.as_str() {
            "workspace" => ScopeKind::Workspace,
            _ => ScopeKind::Project,
        };
        if role_plane(role) != expected_plane {
            continue;
        }
        // Derived rule 1 — workspace→project cascade.
        let mut actions = resolve_actions_for_role(role);
        if source == "workspace" && matches!(role, Role::WorkspaceOwner | Role::WorkspaceAdmin) {
            actions.extend(project_admin_actions());
        }
        // ProjectRevisionRead is the per-row gate (vs ProjectRead in the
        // agents sibling) — every project-plane role + post-cascade
        // WorkspaceOwner/Admin carries it via `project_admin_actions`.
        if !actions.contains(&Action::ProjectRevisionRead) {
            continue;
        }
        let scope_id: String = row.try_get("project_id")?;
        allowed.insert(scope_id);
    }

    Ok(Some(allowed))
}

/// Tenant-plane action gate with the **OperatorRole bridge** (B3 P2–P5).
///
/// Authorizes `action` against the caller's OWN tenant if ANY of:
///   * **(a)** `op.platform_role.is_platform()` — the existing superadmin /
///     platform short-circuit (cross-tenant authority from the verified
///     identity, never `role_grants`).
///   * **(b)** the legacy HMAC tenant-admin compat: `op.role >= legacy_min`
///     (rank-ordered, so `legacy_min = Admin` admits `Admin`/`Owner`/
///     `SuperAdmin`). This preserves the deliberate behaviour that legacy
///     HMAC tenant-admin operators — `platform_role = None`, often with NO
///     `role_grants` row — keep working on the flat tenant routes (the 36
///     inline HMAC-admin tests). The bridge authorizes ONLY within the
///     caller's own tenant: the resolved `ResourceRef::Tenant` carries
///     `op.tenant_id`, and any cross-tenant request body / target is fenced
///     by the handler's existing manual tenant checks, so cross-tenant
///     isolation is preserved.
///   * **(c)** `effective_actions(ResourceRef::Tenant)` contains `action` —
///     grant-bearing operators (finer per-action scoping via `role_grants`).
///
/// Returns `Ok(())` on authorize, `AgentumError::PermissionDenied` (→ 403)
/// otherwise. Fail-CLOSED: any resolver error propagates.
///
/// `legacy_min` is the route's pre-existing `require_role` minimum so the
/// bridge admits exactly the legacy operators who already passed the flat
/// gate — never widening, only preserving. Tenant-plane mutation routes pass
/// `OperatorRole::Admin`.
pub(crate) async fn require_tenant_action(
    state: &AppState,
    op: &crate::middleware::auth::OperatorIdentity,
    action: Action,
    legacy_min: crate::middleware::auth::OperatorRole,
) -> Result<(), AgentumError> {
    // (0) Agent-scoped API keys never hold a tenant-plane action: they are
    //     confined to their own agent (see `AGENT_SCOPED_KEY_ACTIONS`). This
    //     runs BEFORE the platform and legacy-role arms so a scoped key minted
    //     with an `admin` / `superadmin` role cannot reach tenant-wide writes.
    if op.agent_scope.is_some() {
        return Err(AgentumError::PermissionDenied(format!(
            "{action:?}: agent-scoped api keys cannot perform tenant-wide operations"
        )));
    }
    // (a) Platform short-circuit — cross-tenant authority from the verified
    //     identity. The bounded platform sets already encode read/write split.
    if let Some(set) = platform_action_set(op) {
        return if set.contains(&action) {
            Ok(())
        } else {
            Err(AgentumError::PermissionDenied(format!("{action:?}")))
        };
    }
    // (b) Legacy HMAC tenant-admin compat — within the caller's own tenant.
    if op.role >= legacy_min {
        return Ok(());
    }
    // (c) Grant-bearing operators — resolve effective actions at the tenant
    //     scope and check membership.
    let resource = ResourceRef::Tenant {
        tenant_id: op.tenant_id.clone(),
    };
    let actions = effective_actions(&state.pool, &op.email, &op.tenant_id, &resource).await?;
    if actions.contains(&action) {
        Ok(())
    } else {
        Err(AgentumError::PermissionDenied(format!("{action:?}")))
    }
}

/// Resolve `agent_id` → ProjectScope via the cached `state.agent_resolver`,
/// then require `action` in the operator's effective set at that project.
///
/// Fail-CLOSED contract:
///   * unknown agent OR no project binding  → PermissionDenied (403)
///   * cross-tenant agent                   → NotFound (404, existence-masking,
///     mirrors revisions.rs `load_and_authorize`)
///   * action not in effective set          → PermissionDenied (403)
///
/// No OperatorRole short-circuit and no SuperAdmin bypass — identical
/// strictness to `require_action` and to the /sdk/register slow-path enrol
/// gate (`routes/sdk.rs`). Owner-approved breaking change: operators (incl.
/// legacy HMAC Admin/Owner) without role_grants rows lose these verbs.
pub(crate) async fn require_project_action_for_agent(
    state: &AppState,
    op: &crate::middleware::auth::OperatorIdentity,
    agent_id: &str,
    action: Action,
) -> Result<agentum_core::models::project::ProjectScope, AgentumError> {
    // An agent-scoped key may only act on its own agent, and only with the
    // runtime action subset — checked before any resolution so the platform
    // short-circuit below can't widen a scoped key.
    check_agent_key_may_act(op, agent_id, action)?;
    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            AgentumError::PermissionDenied(format!(
                "{action:?}: agent {agent_id} has no project binding; \
                 attach the agent to a project first"
            ))
        })?;
    // RBAC-03a (D3 / R-CRIT2): platform short-circuit at the TOP, before the
    // cross-tenant guard below. The set is sourced from the verified
    // `op.platform_role`, never `role_grants`. A platform operator acting
    // cross-tenant is authorized here (or 403'd) by the platform set, not by
    // tenant equality. This also fixes a pre-existing SuperAdmin regression
    // (a SuperAdmin acting cross-tenant was denied here before).
    if let Some(set) = platform_action_set(op) {
        return if set.contains(&action) {
            Ok(scope)
        } else {
            Err(AgentumError::PermissionDenied(format!(
                "{action:?} on project {}",
                scope.project_id
            )))
        };
    }
    // Non-platform operators stay strictly tenant-bound: a cross-tenant agent
    // is existence-masked as 404 (R-CRIT2 — the platform check above already
    // returned for platform roles, so this only fences ordinary operators).
    if !op.platform_role.is_platform() && scope.tenant_id != op.tenant_id {
        return Err(AgentumError::NotFound(format!("agent {agent_id}")));
    }
    let cascade = crate::routes::projects::lookup_cascade_for_workspace(
        &state.workspaces_pg_pool,
        scope.workspace_id,
        &op.tenant_id,
    )
    .await; // fail-CLOSED bool
    let resource = ResourceRef::Project {
        tenant_id: op.tenant_id.clone(),
        workspace_id: scope.workspace_id,
        project_id: scope.project_id,
        cascade_tenant_admins: cascade,
    };
    let actions = effective_actions_for_op(state, op, &resource).await?;
    if !actions.contains(&action) {
        return Err(AgentumError::PermissionDenied(format!(
            "{action:?} on project {}",
            scope.project_id
        )));
    }
    Ok(scope)
}

/// Per-agent action gate with the **OperatorRole bridge** (B3 P5).
///
/// Same shape as [`require_project_action_for_agent`] but adds the legacy
/// HMAC tenant-admin compat arm so the flat `/agents/:id/*` routes keep
/// working for legacy operators that already passed the route's
/// `require_role` minimum, while still admitting grant-bearing scoped
/// operators via `role_grants`.
///
/// Authorizes if ANY of:
///   * **(a)** `op.platform_role` is platform — the platform short-circuit
///     (cross-tenant authority from the verified identity).
///   * **(b)** `op.role >= legacy_min` — legacy HMAC compat. Authorizes
///     within the caller's own tenant WITHOUT requiring a `role_grants` row
///     or a project binding on the agent. This arm runs BEFORE the agent
///     resolve so legacy operators are never 403'd for an agent that lacks a
///     project binding (preserving the inline HMAC-admin / operator-lifecycle
///     tests verbatim). Cross-tenant isolation is enforced by the wrapped
///     handler's own `agent.tenant_id != op.tenant_id → 404` guard (kept as
///     defence in depth in every flat agent handler).
///   * **(c)** `action` is in the operator's effective set at the agent's
///     project (`role_grants` scoping) — for grant-bearing operators that do
///     NOT meet `legacy_min`.
///
/// Resolution order:
///   * platform                             → authorize/deny by bounded set
///   * legacy `op.role >= legacy_min`       → authorize (handler enforces the
///     404 existence-mask + tenant ownership downstream)
///   * cross-tenant agent (grant path)      → NotFound (404, existence-mask)
///   * unknown agent OR no project binding  → PermissionDenied (403)
///   * action not in effective set          → PermissionDenied (403)
pub(crate) async fn require_project_action_for_agent_bridged(
    state: &AppState,
    op: &crate::middleware::auth::OperatorIdentity,
    agent_id: &str,
    action: Action,
    legacy_min: crate::middleware::auth::OperatorRole,
) -> Result<(), AgentumError> {
    // (0) Agent-scoped keys: own agent + runtime action subset only, before
    //     the platform / legacy-role arms can admit them.
    check_agent_key_may_act(op, agent_id, action)?;

    // (a) Platform short-circuit — sourced from the verified identity, never
    //     role_grants. A platform operator acting cross-tenant is authorized
    //     (or 403'd) here by the bounded platform set.
    if let Some(set) = platform_action_set(op) {
        return if set.contains(&action) {
            Ok(())
        } else {
            Err(AgentumError::PermissionDenied(format!("{action:?}")))
        };
    }

    // (b) Legacy HMAC compat — within the caller's own tenant. Runs BEFORE the
    //     agent resolve so an agent without a project binding does not 403 a
    //     legacy operator. The wrapped handler keeps its own `require_role` +
    //     tenant-ownership guards (404 cross-tenant), so this arm never widens
    //     beyond what the flat route already allowed.
    if op.role >= legacy_min {
        return Ok(());
    }

    // (c) Grant-bearing operators below `legacy_min`. Resolve the agent →
    //     ProjectScope; unknown agent / no project binding is a 403 (mirrors
    //     `require_project_action_for_agent`).
    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            AgentumError::PermissionDenied(format!(
                "{action:?}: agent {agent_id} has no project binding; \
                 attach the agent to a project first"
            ))
        })?;

    // A cross-tenant agent is existence-masked as 404.
    if scope.tenant_id != op.tenant_id {
        return Err(AgentumError::NotFound(format!("agent {agent_id}")));
    }

    let cascade = crate::routes::projects::lookup_cascade_for_workspace(
        &state.workspaces_pg_pool,
        scope.workspace_id,
        &op.tenant_id,
    )
    .await; // fail-CLOSED bool
    let resource = ResourceRef::Project {
        tenant_id: op.tenant_id.clone(),
        workspace_id: scope.workspace_id,
        project_id: scope.project_id,
        cascade_tenant_admins: cascade,
    };
    let actions = effective_actions_for_op(state, op, &resource).await?;
    if actions.contains(&action) {
        Ok(())
    } else {
        Err(AgentumError::PermissionDenied(format!(
            "{action:?} on project {}",
            scope.project_id
        )))
    }
}

// ───── Agent-scoped API key confinement ─────────────────────────────────────

/// The only actions an **agent-scoped** API key (`OperatorIdentity.agent_scope`
/// set) may exercise on a permission-gated route, and only on its own agent's
/// project.
///
/// Scoped keys are stored with the minting operator's email, so without this
/// confinement `role_grants` resolution handed the agent's runtime credential
/// every permission its creator holds (invite members, delete projects,
/// approve its own revisions or HITL requests, …). The set is the runtime
/// surface the SDK / PDP actually reach through a permission gate:
///
/// * `ProjectAgentRead` — `GET /agents/:id/schema`, `/schema/stream`,
///   `GET /policies/:agent_id` (central-fallback policy read).
/// * `WorkspaceProjectEnrol` — `/sdk/register` fast-path self re-register
///   (`routes/sdk.rs`, gated through [`require_project_action_for_agent`]).
///
/// The result is always intersected with the minting email's real grants, so
/// a scoped key can never hold more than its creator does.
pub(crate) const AGENT_SCOPED_KEY_ACTIONS: &[Action] =
    &[Action::ProjectAgentRead, Action::WorkspaceProjectEnrol];

/// Per-agent gate check for agent-scoped keys: the target agent must be the
/// key's own agent and `action` must be in [`AGENT_SCOPED_KEY_ACTIONS`].
/// Unscoped credentials pass unconditionally. Returns 403-class
/// `PermissionDenied` on violation.
pub(crate) fn check_agent_key_may_act(
    op: &OperatorIdentity,
    agent_id: &str,
    action: Action,
) -> Result<(), AgentumError> {
    let Some(scope) = op.agent_scope.as_deref() else {
        return Ok(());
    };
    if scope != agent_id {
        return Err(AgentumError::PermissionDenied(format!(
            "{action:?}: api key is scoped to agent '{scope}', cannot operate on '{agent_id}'"
        )));
    }
    if !AGENT_SCOPED_KEY_ACTIONS.contains(&action) {
        return Err(AgentumError::PermissionDenied(format!(
            "{action:?}: not permitted for an agent-scoped api key"
        )));
    }
    Ok(())
}

/// Pure confinement of an effective action set for an agent-scoped key.
///
/// `key_project` is the project the key's agent is bound to (in the caller's
/// tenant), or `None` when the agent is unknown / unattached / foreign. The
/// key keeps only [`AGENT_SCOPED_KEY_ACTIONS`], and only when `resource` is
/// exactly that project; tenant / workspace resources and other projects
/// resolve to the empty set (fail closed).
pub(crate) fn confine_actions_to_agent_key(
    actions: &HashSet<Action>,
    key_project: Option<Uuid>,
    resource: &ResourceRef,
) -> HashSet<Action> {
    match (resource, key_project) {
        (ResourceRef::Project { project_id, .. }, Some(bound)) if *project_id == bound => actions
            .iter()
            .copied()
            .filter(|a| AGENT_SCOPED_KEY_ACTIONS.contains(a))
            .collect(),
        _ => HashSet::new(),
    }
}

/// Resolve the project an agent-scoped key's agent belongs to, within the
/// key's own tenant. `Ok(None)` for unscoped keys and for agents that are
/// unknown, unattached, or in another tenant.
async fn agent_key_bound_project(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<Uuid>, AgentumError> {
    let Some(agent) = op.agent_scope.as_deref() else {
        return Ok(None);
    };
    let scope = state
        .agent_resolver
        .resolve(agent)
        .await
        .map_err(AgentumError::Database)?;
    Ok(scope
        .filter(|s| s.tenant_id == op.tenant_id)
        .map(|s| s.project_id))
}

/// Scope-aware variant of [`effective_actions`] for handlers that resolve a
/// caller's actions directly (instead of through [`require_action`]).
///
/// Identical to `effective_actions(pool, op.email, op.tenant_id, resource)`
/// for unscoped credentials. For an agent-scoped key the set is confined via
/// [`confine_actions_to_agent_key`], so the key never inherits its creator's
/// grants beyond the agent-runtime subset on its own project. Prefer this over
/// the raw resolver whenever an `OperatorIdentity` is in hand.
pub(crate) async fn effective_actions_for_op(
    state: &AppState,
    op: &OperatorIdentity,
    resource: &ResourceRef,
) -> Result<HashSet<Action>, AgentumError> {
    let actions = effective_actions(&state.pool, &op.email, &op.tenant_id, resource).await?;
    if op.agent_scope.is_none() {
        return Ok(actions);
    }
    let bound = agent_key_bound_project(state, op).await?;
    Ok(confine_actions_to_agent_key(&actions, bound, resource))
}

// ───── Agent-scoped API keys on the read-visibility filters ─────────────────

/// Project-plane read actions behind the per-plane visibility filters
/// (`allowed_project_ids_for_{audit,alerts,endpoint_audit,hitl,sessions,revisions}`
/// and the `allowed_agent_ids_for_*` projections). None of them is in
/// [`AGENT_SCOPED_KEY_ACTIONS`] (pinned by a test), which is what makes
/// [`agent_key_read_allowlist`]'s deny-all answer the confined one.
#[cfg(test)]
const READ_FILTER_ACTIONS: &[Action] = &[
    Action::ProjectAuditRead,
    Action::ProjectAlertsView,
    Action::ProjectEndpointAuditRead,
    Action::ProjectHitlView,
    Action::ProjectSessionsRead,
    Action::ProjectRevisionRead,
];

/// Read-visibility allowlist of an agent-scoped API key: `Some(empty)`
/// (deny-all) when `op` is agent-scoped, `None` for every other credential,
/// which then runs the email-keyed filter unchanged.
///
/// The per-plane filters resolve `role_grants` by the caller's EMAIL and
/// return "unrestricted" for an Admin+ key role. An agent-scoped key is
/// stored with its creator's email and role, so through them it would read
/// its creator's audit log, sessions, HITL queue, revisions and endpoint
/// logs. Confined to [`AGENT_SCOPED_KEY_ACTIONS`], it holds none of the read
/// actions those filters gate on, on any project, so its allowlist is empty.
/// The SDK reads none of these planes with its key (approval polling uses
/// the session-JWT `/hitl/agent/requests` route).
fn agent_key_read_allowlist(op: &OperatorIdentity) -> Option<HashSet<String>> {
    op.agent_scope.as_ref().map(|_| HashSet::new())
}

/// [`allowed_project_ids_for_audit`] for an [`OperatorIdentity`]: the same
/// answer for unscoped credentials, deny-all for an agent-scoped key
/// ([`agent_key_read_allowlist`]). Handlers use this form.
pub(crate) async fn allowed_project_ids_for_audit_for_op(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    allowed_project_ids_for_audit(
        &state.pool,
        &op.email,
        &op.tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
}

/// [`allowed_project_ids_for_endpoint_audit`] for an [`OperatorIdentity`];
/// deny-all for an agent-scoped key (see [`agent_key_read_allowlist`]).
pub(crate) async fn allowed_project_ids_for_endpoint_audit_for_op(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    allowed_project_ids_for_endpoint_audit(
        &state.pool,
        &op.email,
        &op.tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
}

/// [`allowed_project_ids_for_hitl`] for an [`OperatorIdentity`]; deny-all
/// for an agent-scoped key (see [`agent_key_read_allowlist`]).
pub(crate) async fn allowed_project_ids_for_hitl_for_op(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    allowed_project_ids_for_hitl(
        &state.pool,
        &op.email,
        &op.tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
}

/// [`allowed_project_ids_for_sessions`] for an [`OperatorIdentity`];
/// deny-all for an agent-scoped key (see [`agent_key_read_allowlist`]).
pub(crate) async fn allowed_project_ids_for_sessions_for_op(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    allowed_project_ids_for_sessions(
        &state.pool,
        &op.email,
        &op.tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
}

/// [`allowed_project_ids_for_revisions`] for an [`OperatorIdentity`];
/// deny-all for an agent-scoped key (see [`agent_key_read_allowlist`]).
pub(crate) async fn allowed_project_ids_for_revisions_for_op(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<Option<HashSet<String>>, AgentumError> {
    if let Some(deny_all) = agent_key_read_allowlist(op) {
        return Ok(Some(deny_all));
    }
    allowed_project_ids_for_revisions(
        &state.pool,
        &op.email,
        &op.tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
}

/// Read the deployment-wide legacy-compat flag.
///
/// `AGENTUM_RBAC_LEGACY_COMPAT=true` (case-insensitive) restores the
/// legacy behaviour of granting tenant-wide audit read to operators who
/// hold *zero* project-plane grants. Any other value (unset, `false`,
/// `0`, `no`, …) keeps the strict default: zero grants →
/// `Some(empty_set)` → every row filtered out.
///
/// The flag is intentionally read on every call (rather than cached at
/// startup) so a deployment can flip it without restarting; the call
/// site is cold (audit list/timeline/trace handlers) and the env read
/// is a single syscall, so the cost is negligible.
///
/// Startup-time announcement happens in `AppState::from_config` so
/// operators see a single warn-level log line at boot when the flag is
/// active.
fn rbac_legacy_compat_enabled() -> bool {
    matches!(
        std::env::var("AGENTUM_RBAC_LEGACY_COMPAT")
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Ok("true") | Ok("1") | Ok("yes") | Ok("on")
    )
}

// ───── Extractor + middleware factory ───────────────────────────────────────

/// 403 / 404 envelope returned by the middleware. Conforms to the
/// shared `{ error, code }` JSON shape used elsewhere in this crate
/// (see `error.rs:122`).
#[derive(Debug)]
pub enum ScopeAccessError {
    /// The route path declared a workspace/project that does not
    /// belong to the caller's tenant, or does not exist. Returned as
    /// 404 to avoid leaking cross-tenant existence.
    ResourceNotFound,
    /// The path declared `(workspace_id, project_id)` but the project
    /// is not in the workspace. 400 — caller's URL is malformed.
    ProjectWorkspaceMismatch,
    /// The operator extension was never populated. The `api_key_middleware`
    /// must run before this extractor; surfacing as 401 keeps the contract.
    MissingOperator,
    /// The operator authenticated but lacks the requested action.
    PermissionDenied { action: Action },
    /// DB/IO error during resolution.
    Internal(String),
}

impl IntoResponse for ScopeAccessError {
    fn into_response(self) -> Response {
        match self {
            Self::ResourceNotFound => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "resource not found", "code": "resource_not_found" })),
            )
                .into_response(),
            Self::ProjectWorkspaceMismatch => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "project does not belong to the declared workspace",
                    "code": "project_workspace_mismatch"
                })),
            )
                .into_response(),
            Self::MissingOperator => (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "missing operator identity",
                    "code": "missing_operator"
                })),
            )
                .into_response(),
            Self::PermissionDenied { action } => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "permission denied",
                    "code": "permission_denied",
                    "action": format!("{:?}", action),
                })),
            )
                .into_response(),
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "scope_access internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "internal error", "code": "internal" })),
                )
                    .into_response()
            }
        }
    }
}

impl From<AgentumError> for ScopeAccessError {
    fn from(e: AgentumError) -> Self {
        Self::Internal(e.to_string())
    }
}

/// Resolved per-request access set. Handlers that need to branch on
/// "did the operator have action X *or* Y" can take this via
/// `Extension<ScopeAccess>` if a route's middleware populates it.
#[derive(Clone, Debug)]
pub struct ScopeAccess {
    pub resource: ResourceRef,
    pub actions: Arc<HashSet<Action>>,
}

/// Look at the URL path captures to build a `ResourceRef`. We rely on
/// `axum::extract::Path` already having parsed the segments, so this
/// helper is just a discriminator on which segments are present. Routes
/// that take no path segments resolve to the operator's own tenant.
async fn resolve_resource_ref(
    state: &AppState,
    op: &OperatorIdentity,
    scope: UrlScope,
    action: Action,
) -> Result<ResourceRef, ScopeAccessError> {
    let tenant_id = op.tenant_id.clone();

    // F-55 — the RESTORE action targets a soft-deleted project, so the
    // resolver must NOT filter `deleted_at IS NULL` for it (mirrors the
    // workspace-restore path, where `lookup_workspace_cascade` keeps
    // tombstoned workspaces resolvable). Without this carve-out every
    // `POST .../restore` 404s in the scope resolver before the handler
    // runs, making project restore unreachable via the route.
    let include_soft_deleted = matches!(action, Action::WorkspaceProjectRestore);
    let project_deleted_at_filter = if include_soft_deleted {
        ""
    } else {
        "AND deleted_at IS NULL"
    };

    // `/agents/:agent_id/scopes` only carries an agent_id; resolve it to
    // a ProjectScope via the cached `agent_resolver` and rewrite into the
    // FlatProjectPath arm. Cross-tenant agents and unattached agents both
    // surface as 404 so an operator scanning IDs cannot infer existence.
    let (workspace_id, project_id) = if let Some(agent_id) = scope.agent_id {
        let resolved = state
            .agent_resolver
            .resolve(&agent_id.to_string())
            .await
            .map_err(|e| ScopeAccessError::Internal(e.to_string()))?
            .ok_or(ScopeAccessError::ResourceNotFound)?;
        // RBAC-03a (R-CRIT2): platform operators (SuperAdmin/Support/Auditor)
        // may resolve agents cross-tenant; ordinary operators are
        // existence-masked. Swapped from `is_super_admin()` — also fixes a
        // pre-existing SuperAdmin cross-tenant regression here.
        if !op.platform_role.is_platform() && resolved.tenant_id != tenant_id {
            return Err(ScopeAccessError::ResourceNotFound);
        }
        (Some(resolved.workspace_id), Some(resolved.project_id))
    } else {
        (scope.workspace_id, scope.project_id)
    };

    match (workspace_id, project_id) {
        (None, None) => Ok(ResourceRef::Tenant { tenant_id }),
        (Some(ws_id), None) => {
            let cascade =
                lookup_workspace_cascade(&state.workspaces_pg_pool, ws_id, &tenant_id).await?;
            match cascade {
                Some(c) => Ok(ResourceRef::Workspace {
                    tenant_id,
                    workspace_id: ws_id,
                    cascade_tenant_admins: c,
                }),
                None => Err(ScopeAccessError::ResourceNotFound),
            }
        }
        (Some(ws_id), Some(pj_id)) => {
            let cascade =
                lookup_workspace_cascade(&state.workspaces_pg_pool, ws_id, &tenant_id).await?;
            let cascade = match cascade {
                Some(c) => c,
                None => return Err(ScopeAccessError::ResourceNotFound),
            };
            // Verify the project belongs to the declared workspace
            // (and to this tenant). 400 on mismatch, 404 on absent.
            let row = sqlx::query(&format!(
                r#"
                SELECT workspace_id::text AS workspace_id
                FROM projects
                WHERE project_id = $1::uuid
                  AND tenant_id  = $2
                  {project_deleted_at_filter}
                "#,
            ))
            .bind(pj_id.to_string())
            .bind(&tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| ScopeAccessError::Internal(e.to_string()))?;

            let actual_ws: String = match row {
                Some(r) => r
                    .try_get("workspace_id")
                    .map_err(|e| ScopeAccessError::Internal(e.to_string()))?,
                None => return Err(ScopeAccessError::ResourceNotFound),
            };
            if actual_ws != ws_id.to_string() {
                return Err(ScopeAccessError::ProjectWorkspaceMismatch);
            }

            Ok(ResourceRef::Project {
                tenant_id,
                workspace_id: ws_id,
                project_id: pj_id,
                cascade_tenant_admins: cascade,
            })
        }
        // Flat `/addons/effective/:project_id` is the canonical path.
        // Look up `workspace_id` from the `projects` row (scoped to the
        // caller's tenant) so the resolver can build a proper
        // `ResourceRef::Project`. Without this arm the request resolved
        // to `ResourceRef::Tenant`, and `Action::ProjectRead` (a
        // project-plane action) was always denied — every legitimate
        // caller saw a 403 on the canonical addon-effective URL.
        //
        // The SELECT also fetches `workspaces.cascade_tenant_admins` so
        // tenant-plane operators still cascade through into the project
        // scope. One round trip via the JOIN.
        (None, Some(pj_id)) => {
            let row = sqlx::query(
                r#"
                SELECT p.workspace_id::text AS workspace_id,
                       w.cascade_tenant_admins
                FROM projects p
                JOIN workspaces w
                  ON w.workspace_id = p.workspace_id
                 AND w.tenant_id    = p.tenant_id
                 AND w.deleted_at IS NULL
                WHERE p.project_id = $1::uuid
                  AND p.tenant_id  = $2
                  AND p.deleted_at IS NULL
                "#,
            )
            .bind(pj_id.to_string())
            .bind(&tenant_id)
            .fetch_optional(&state.workspaces_pg_pool)
            .await
            .map_err(|e| ScopeAccessError::Internal(e.to_string()))?;

            match row {
                Some(r) => {
                    let workspace_id_str: String = r
                        .try_get("workspace_id")
                        .map_err(|e| ScopeAccessError::Internal(e.to_string()))?;
                    let workspace_id = Uuid::parse_str(&workspace_id_str)
                        .map_err(|e| ScopeAccessError::Internal(e.to_string()))?;
                    let cascade: bool = r
                        .try_get("cascade_tenant_admins")
                        .map_err(|e| ScopeAccessError::Internal(e.to_string()))?;
                    Ok(ResourceRef::Project {
                        tenant_id,
                        workspace_id,
                        project_id: pj_id,
                        cascade_tenant_admins: cascade,
                    })
                }
                None => Err(ScopeAccessError::ResourceNotFound),
            }
        }
    }
}

/// Bounded cross-tenant READ set for platform `Auditor` — every read-only
/// action, nothing that mutates (compiler-checked via [`Action::is_read_only`]).
fn platform_auditor_actions() -> HashSet<Action> {
    ALL_ACTIONS
        .iter()
        .copied()
        .filter(|a| a.is_read_only())
        .collect()
}

/// Bounded set for platform `Support` — the auditor read set plus two
/// containment-class remediation verbs (agent suspend + alert ack). NO other
/// writes: no kill, configure, capability toggle, audit/IdP/limits writes.
fn platform_support_actions() -> HashSet<Action> {
    let mut s = platform_auditor_actions();
    s.insert(Action::ProjectAgentSuspend); // bounded remediation: containment
    s.insert(Action::ProjectAlertsAcknowledge);
    s
}

/// Platform short-circuit for action resolution (RBAC-03a, D3). Replaces the
/// former `super_admin_action_set`.
///
/// Returns the platform wildcard / bounded set for the verified
/// [`PlatformRole`], or `None` to fall through to `role_grants`. The set is
/// built from `op.platform_role` (the HMAC/OIDC-verified identity), NOT from
/// `role_grants`, so a platform operator has cross-tenant authority without a
/// per-tenant grant row. Callers MUST short-circuit on `Some(..)` BEFORE
/// consulting the decision cache so the tenant-scoped set is never cached under
/// a tenant key (G1, PASS2-RBAC-01).
fn platform_action_set(op: &OperatorIdentity) -> Option<Arc<HashSet<Action>>> {
    match op.platform_role {
        PlatformRole::SuperAdmin => Some(Arc::new(Action::all_variants().collect())),
        PlatformRole::Support => Some(Arc::new(platform_support_actions())),
        PlatformRole::Auditor => Some(Arc::new(platform_auditor_actions())),
        PlatformRole::None => None,
    }
}

/// Resolve the operator's effective action set at the resource,
/// hitting the cache first. Agent-scoped API keys are then confined to
/// their own agent's project and the runtime action subset
/// ([`confine_actions_to_agent_key`]). The cache stores the unconfined
/// per-email set, so confinement is applied per request and a scoped key can
/// never poison the entry its creator's console session reads.
async fn resolve_actions_cached(
    state: &AppState,
    op: &OperatorIdentity,
    resource: &ResourceRef,
) -> Result<Arc<HashSet<Action>>, ScopeAccessError> {
    let actions = resolve_actions_cached_unconfined(state, op, resource).await?;
    if op.agent_scope.is_none() {
        return Ok(actions);
    }
    let bound = agent_key_bound_project(state, op)
        .await
        .map_err(|e| ScopeAccessError::Internal(e.to_string()))?;
    Ok(Arc::new(confine_actions_to_agent_key(
        &actions, bound, resource,
    )))
}

async fn resolve_actions_cached_unconfined(
    state: &AppState,
    op: &OperatorIdentity,
    resource: &ResourceRef,
) -> Result<Arc<HashSet<Action>>, ScopeAccessError> {
    if let Some(set) = platform_action_set(op) {
        // Platform operator (SuperAdmin/Support/Auditor): cross-tenant authority
        // from the verified HMAC/OIDC identity (matches `require_super_admin`'s
        // trust model + `auth.rs` "platform operators have cross-tenant
        // visibility"). Sourced from `op.platform_role`, NOT `role_grants`, so
        // it works on any tenant without a per-tenant grant row. Returns BEFORE
        // the `CacheKey` so we never cache the set under a tenant-scoped key.
        // This also resolves the G3 tenant-scope-mismatch — the `role_grants`
        // SQL is never reached for a platform operator (G1, PASS2-RBAC-01).
        return Ok(set);
    }

    let key = CacheKey {
        operator_email: op.email.clone(),
        scope_kind: resource.scope_kind(),
        scope_id: resource.scope_id(),
    };

    let resource_for_init = resource.clone();
    let pool = state.pool.clone();
    let operator_email = op.email.clone();
    let tenant_id = op.tenant_id.clone();

    state
        .effective_actions_cache
        .get_with::<_, AgentumError>(key, async move {
            effective_actions(&pool, &operator_email, &tenant_id, &resource_for_init).await
        })
        .await
        .map_err(|e| ScopeAccessError::Internal(e.to_string()))
}

/// Path captures the middleware understands. axum's `Path` extractor
/// over a non-matching tuple silently misses, so we accept whichever
/// shape the route declared. Routes that use neither shape fall through
/// to the tenant scope.
#[derive(serde::Deserialize)]
struct WorkspacePath {
    workspace_id: Uuid,
}

#[derive(serde::Deserialize)]
struct ProjectPath {
    workspace_id: Uuid,
    project_id: Uuid,
}

/// Flat `/addons/effective/:project_id` shape. Captured separately so
/// `url_scope` can return `(None, Some(project_id))` and
/// `resolve_resource_ref` can resolve the parent workspace from the
/// project row.
#[derive(serde::Deserialize)]
struct FlatProjectPath {
    project_id: Uuid,
}

/// Flat `/agents/:agent_id/scopes` shape. Captured separately so
/// `url_scope` can surface the agent_id and `resolve_resource_ref` can
/// resolve the parent project via the cached `state.agent_resolver`. The
/// agent's project_id then flows through the same project-plane gating as
/// `FlatProjectPath`.
#[derive(serde::Deserialize)]
struct FlatAgentPath {
    agent_id: Uuid,
}

/// URL captures the scope-access middleware understands. The middleware
/// resolves whichever shape the matched route declared and then derives
/// a [`ResourceRef`] downstream.
#[derive(Clone, Debug, Default)]
pub(crate) struct UrlScope {
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub agent_id: Option<Uuid>,
}

/// Pull workspace / project / agent captures from the matched URL.
/// We try the project shape first (most specific), then the workspace-only
/// shape, then the flat project-only shape, then the flat agent-only
/// shape, else fall back to the tenant scope. Errors are swallowed
/// because a missing capture is a normal "this route doesn't have one"
/// outcome — the resolver routes that downstream.
async fn url_scope(parts: &mut http::request::Parts) -> UrlScope {
    use axum::extract::FromRequestParts;
    if let Ok(Path(p)) = Path::<ProjectPath>::from_request_parts(parts, &()).await {
        return UrlScope {
            workspace_id: Some(p.workspace_id),
            project_id: Some(p.project_id),
            agent_id: None,
        };
    }
    if let Ok(Path(p)) = Path::<WorkspacePath>::from_request_parts(parts, &()).await {
        return UrlScope {
            workspace_id: Some(p.workspace_id),
            project_id: None,
            agent_id: None,
        };
    }
    if let Ok(Path(p)) = Path::<FlatProjectPath>::from_request_parts(parts, &()).await {
        return UrlScope {
            workspace_id: None,
            project_id: Some(p.project_id),
            agent_id: None,
        };
    }
    if let Ok(Path(p)) = Path::<FlatAgentPath>::from_request_parts(parts, &()).await {
        return UrlScope {
            workspace_id: None,
            project_id: None,
            agent_id: Some(p.agent_id),
        };
    }
    UrlScope::default()
}

/// Axum middleware factory: `from_fn_with_state(state.clone(), require_action(Action::X))`.
/// On 403 the response body is the structured `permission_denied`
/// envelope; on 404 (cross-tenant or missing resource) the body is
/// `resource_not_found`.
pub fn require_action(
    action: Action,
) -> impl Fn(
    State<Arc<AppState>>,
    Extension<OperatorIdentity>,
    Request<Body>,
    Next,
) -> futures::future::BoxFuture<'static, Response>
       + Clone {
    move |State(state): State<Arc<AppState>>,
          Extension(op): Extension<OperatorIdentity>,
          req: Request<Body>,
          next: Next| {
        let action = action;
        let state = state.clone();
        Box::pin(async move {
            // Split the request so we can drive the `Path` extractor
            // (it operates on `Parts`) and still reassemble the
            // request for `next.run`.
            let (mut parts, body) = req.into_parts();

            let scope = url_scope(&mut parts).await;

            let resource = match resolve_resource_ref(state.as_ref(), &op, scope, action).await {
                Ok(r) => r,
                Err(e) => return e.into_response(),
            };

            let actions = match resolve_actions_cached(state.as_ref(), &op, &resource).await {
                Ok(a) => a,
                Err(e) => return e.into_response(),
            };

            if !actions.contains(&action) {
                return ScopeAccessError::PermissionDenied { action }.into_response();
            }

            // Inject the resolved ScopeAccess for handlers that want
            // to introspect the action set.
            parts.extensions.insert(ScopeAccess { resource, actions });

            let req = Request::from_parts(parts, body);
            next.run(req).await
        })
    }
}

// ───── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn role_set(actions: &[Action]) -> HashSet<Action> {
        actions.iter().copied().collect()
    }

    // 1) Action::plane round-trip.
    #[test]
    fn action_plane_matches_prefix() {
        for a in Action::all_variants() {
            let plane = a.plane();
            let dbg = format!("{:?}", a);
            match plane {
                ScopeKind::Tenant => assert!(dbg.starts_with("Tenant"), "{dbg} not Tenant"),
                ScopeKind::Workspace => {
                    assert!(dbg.starts_with("Workspace"), "{dbg} not Workspace")
                }
                ScopeKind::Project => assert!(dbg.starts_with("Project"), "{dbg} not Project"),
            }
        }
    }

    #[test]
    fn all_variants_total_matches_const() {
        assert_eq!(Action::all_variants().count(), ALL_ACTIONS.len());
        // 79 total = 18 Tenant + 20 Workspace + 41 Project. Bump this
        // number deliberately if you add a variant.
        assert_eq!(ALL_ACTIONS.len(), 79);
        let tenant = Action::all_variants()
            .filter(|a| a.plane() == ScopeKind::Tenant)
            .count();
        let workspace = Action::all_variants()
            .filter(|a| a.plane() == ScopeKind::Workspace)
            .count();
        let project = Action::all_variants()
            .filter(|a| a.plane() == ScopeKind::Project)
            .count();
        assert_eq!((tenant, workspace, project), (18, 20, 41));
    }

    #[test]
    fn role_plane_matches_role_prefix() {
        for (role, scope) in [
            (Role::TenantSuperAdmin, ScopeKind::Tenant),
            (Role::TenantOwner, ScopeKind::Tenant),
            (Role::TenantAdmin, ScopeKind::Tenant),
            (Role::TenantOperator, ScopeKind::Tenant),
            (Role::TenantViewer, ScopeKind::Tenant),
            (Role::TenantAuditor, ScopeKind::Tenant),
            (Role::WorkspaceOwner, ScopeKind::Workspace),
            (Role::WorkspaceAdmin, ScopeKind::Workspace),
            (Role::WorkspaceEditor, ScopeKind::Workspace),
            (Role::WorkspaceViewer, ScopeKind::Workspace),
            (Role::ProjectAdmin, ScopeKind::Project),
            (Role::ProjectEditor, ScopeKind::Project),
            (Role::ProjectViewer, ScopeKind::Project),
        ] {
            assert_eq!(role_plane(role), scope, "{role:?} plane mismatch");
        }
    }

    #[test]
    fn role_actions_static_map_covers_every_role() {
        // Every role except none — TenantSuperAdmin is inserted as the
        // tenant-plane wildcard at module init.
        for role in [
            Role::TenantSuperAdmin,
            Role::TenantOwner,
            Role::TenantAdmin,
            Role::TenantOperator,
            Role::TenantViewer,
            Role::TenantAuditor,
            Role::WorkspaceOwner,
            Role::WorkspaceAdmin,
            Role::WorkspaceEditor,
            Role::WorkspaceViewer,
            Role::ProjectAdmin,
            Role::ProjectEditor,
            Role::ProjectViewer,
        ] {
            assert!(
                ROLE_ACTIONS.contains_key(&role),
                "ROLE_ACTIONS missing {role:?}"
            );
        }
    }

    #[test]
    fn super_admin_wildcard_covers_tenant_plane_only() {
        let set = resolve_actions_for_role(Role::TenantSuperAdmin);
        let tenant_actions: HashSet<Action> = Action::all_variants()
            .filter(|a| a.plane() == ScopeKind::Tenant)
            .collect();
        assert_eq!(set, tenant_actions);
        // Negative — SuperAdmin must NOT carry workspace/project
        // actions in the static map; foreign workspace access goes
        // through break-glass.
        assert!(!set.contains(&Action::WorkspaceRead));
        assert!(!set.contains(&Action::ProjectRead));
    }

    #[test]
    fn role_from_str_round_trip() {
        for r in [
            Role::TenantSuperAdmin,
            Role::ProjectAdmin,
            Role::WorkspaceViewer,
        ] {
            let s = format!("{:?}", r);
            assert_eq!(s.parse::<Role>().unwrap(), r);
        }
        assert!("WokspaceAdmin".parse::<Role>().is_err());
        assert!("".parse::<Role>().is_err());
    }

    #[test]
    fn cascade_gate_blocks_tenant_to_workspace_without_flag() {
        let ws = ResourceRef::Workspace {
            tenant_id: "t".into(),
            workspace_id: Uuid::new_v4(),
            cascade_tenant_admins: false,
        };
        assert!(!cascade_allowed(ScopeKind::Tenant, &ws));
        let ws_on = ResourceRef::Workspace {
            tenant_id: "t".into(),
            workspace_id: Uuid::new_v4(),
            cascade_tenant_admins: true,
        };
        assert!(cascade_allowed(ScopeKind::Tenant, &ws_on));
    }

    #[test]
    fn cascade_gate_allows_workspace_to_project() {
        let pj = ResourceRef::Project {
            tenant_id: "t".into(),
            workspace_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            cascade_tenant_admins: false,
        };
        assert!(cascade_allowed(ScopeKind::Workspace, &pj));
        assert!(cascade_allowed(ScopeKind::Project, &pj));
    }

    #[test]
    fn project_admin_actions_covers_every_project_variant() {
        let set = project_admin_actions();
        for a in Action::all_variants().filter(|a| a.plane() == ScopeKind::Project) {
            assert!(set.contains(&a), "missing {a:?}");
        }
    }

    #[test]
    fn workspace_admin_does_not_have_policy_write() {
        // WorkspaceAdmin is WorkspaceOwner − WorkspacePolicyWrite.
        let admin = resolve_actions_for_role(Role::WorkspaceAdmin);
        assert!(!admin.contains(&Action::WorkspacePolicyWrite));
        let owner = resolve_actions_for_role(Role::WorkspaceOwner);
        assert!(owner.contains(&Action::WorkspacePolicyWrite));
    }

    #[test]
    fn workspace_editor_has_project_create_but_no_project_actions_in_static_map() {
        let set = resolve_actions_for_role(Role::WorkspaceEditor);
        assert!(set.contains(&Action::WorkspaceProjectCreate));
        // No project-plane actions in the static map — those come from
        // derived rule 2 (creator-of-project) at resolve time.
        for a in &set {
            assert!(
                a.plane() != ScopeKind::Project,
                "{a:?} leaked into static map"
            );
        }
    }

    #[test]
    fn project_viewer_minimal() {
        let set = resolve_actions_for_role(Role::ProjectViewer);
        assert!(set.contains(&Action::ProjectRead));
        assert!(set.contains(&Action::ProjectAuditRead));
        assert!(!set.contains(&Action::ProjectAgentConfigure));
    }

    #[test]
    fn project_editor_includes_addon_actions() {
        let set = resolve_actions_for_role(Role::ProjectEditor);
        for a in [
            Action::ProjectAddonEnable,
            Action::ProjectAddonConfigure,
            Action::ProjectAddonDisable,
        ] {
            assert!(set.contains(&a), "ProjectEditor missing {a:?}");
        }
        // ProjectEditor does NOT have member-admin actions.
        assert!(!set.contains(&Action::ProjectMemberRemove));
    }

    // Guard the six new project-plane variants land in the right buckets
    // across `project_admin_actions()` and the per-role static map.
    // Cascade-derived behavior (WorkspaceOwner/Admin → ProjectAdmin) is
    // covered transitively by
    // `project_admin_actions_covers_every_project_variant`.

    #[test]
    fn project_admin_includes_new_revision_and_agent_read_actions() {
        let set = project_admin_actions();
        for a in [
            Action::ProjectAgentRead,
            Action::ProjectRevisionRead,
            Action::ProjectRevisionApply,
            Action::ProjectRevisionApprove,
            Action::ProjectRevisionReject,
            Action::ProjectRevisionRollback,
        ] {
            assert!(set.contains(&a), "project_admin_actions missing {a:?}");
        }
    }

    #[test]
    fn project_viewer_grants_project_agent_read_and_revision_read() {
        let set = resolve_actions_for_role(Role::ProjectViewer);
        assert!(set.contains(&Action::ProjectAgentRead));
        assert!(set.contains(&Action::ProjectRevisionRead));
        // Viewer must NOT receive any revision write-class action.
        for a in [
            Action::ProjectRevisionApply,
            Action::ProjectRevisionApprove,
            Action::ProjectRevisionReject,
            Action::ProjectRevisionRollback,
            Action::ProjectRevisionPush,
        ] {
            assert!(!set.contains(&a), "ProjectViewer must not have {a:?}");
        }
    }

    #[test]
    fn project_editor_grants_revision_approve_and_apply_but_not_reject_or_rollback() {
        let set = resolve_actions_for_role(Role::ProjectEditor);
        // Editor receives the two consensual lifecycle actions.
        assert!(set.contains(&Action::ProjectRevisionRead));
        assert!(set.contains(&Action::ProjectRevisionApply));
        assert!(set.contains(&Action::ProjectRevisionApprove));
        assert!(set.contains(&Action::ProjectAgentRead));
        // Editor must NOT receive the destructive lifecycle reversals;
        // those live with ProjectAdmin.
        assert!(!set.contains(&Action::ProjectRevisionReject));
        assert!(!set.contains(&Action::ProjectRevisionRollback));
        // ProjectAdmin must receive both.
        let admin = resolve_actions_for_role(Role::ProjectAdmin);
        assert!(admin.contains(&Action::ProjectRevisionReject));
        assert!(admin.contains(&Action::ProjectRevisionRollback));
    }

    #[test]
    fn project_alerts_notes_granted_alongside_acknowledge_for_v1() {
        // Splitting the action is only useful if it can later diverge
        // from `ProjectAlertsAcknowledge`. For v1 the two MUST resolve to
        // the same role set (preserving the pre-split behaviour). Asserted
        // here so a future hand-edit that drops Notes from one of the
        // roles without dropping Acknowledge (or vice versa) fails loud.
        for role in [Role::ProjectAdmin, Role::ProjectEditor] {
            let set = resolve_actions_for_role(role);
            assert!(
                set.contains(&Action::ProjectAlertsAcknowledge),
                "{role:?} must have ProjectAlertsAcknowledge"
            );
            assert!(
                set.contains(&Action::ProjectAlertsNotes),
                "{role:?} must have ProjectAlertsNotes (v1 parity with Acknowledge)"
            );
        }
        // ProjectViewer must have NEITHER (notes is a write surface).
        let viewer = resolve_actions_for_role(Role::ProjectViewer);
        assert!(!viewer.contains(&Action::ProjectAlertsAcknowledge));
        assert!(!viewer.contains(&Action::ProjectAlertsNotes));
    }

    #[test]
    fn project_alerts_notes_is_project_plane() {
        // Plane prefix must match — `Action::plane()` derives via the
        // debug-name prefix gate (`action_plane_matches_prefix`).
        assert_eq!(Action::ProjectAlertsNotes.plane(), ScopeKind::Project);
        // Membership in ALL_ACTIONS — without this, the resolver never
        // grants the action regardless of role mapping (see the
        // `WorkspaceProjectEnrol` regression).
        assert!(
            ALL_ACTIONS.contains(&Action::ProjectAlertsNotes),
            "ProjectAlertsNotes missing from ALL_ACTIONS — resolver will never grant it"
        );
    }

    // R55 — dedicated capability + key actions. The grant matrix mirrors the
    // action each new one shadows: ProjectCapabilityRead ↔ ProjectScopesRead;
    // ProjectCapabilityToggle / ProjectKeyManage ↔ ProjectPoliciesWrite.

    #[test]
    fn r55_new_actions_are_project_plane_and_in_all_actions() {
        for a in [
            Action::ProjectCapabilityRead,
            Action::ProjectCapabilityToggle,
            Action::ProjectKeyManage,
        ] {
            assert_eq!(a.plane(), ScopeKind::Project, "{a:?} must be project plane");
            assert!(
                ALL_ACTIONS.contains(&a),
                "{a:?} missing from ALL_ACTIONS — resolver will never grant it"
            );
        }
    }

    #[test]
    fn r55_capability_read_mirrors_scopes_read_grant_matrix() {
        // Every static role set that has ProjectScopesRead must also have
        // ProjectCapabilityRead, and vice versa.
        for role in [Role::ProjectAdmin, Role::ProjectEditor, Role::ProjectViewer] {
            let set = resolve_actions_for_role(role);
            assert_eq!(
                set.contains(&Action::ProjectScopesRead),
                set.contains(&Action::ProjectCapabilityRead),
                "{role:?}: ProjectCapabilityRead must mirror ProjectScopesRead"
            );
        }
        // project_admin_actions() (the cascade source) carries both.
        let admin = project_admin_actions();
        assert!(admin.contains(&Action::ProjectCapabilityRead));
    }

    #[test]
    fn r55_toggle_and_key_manage_mirror_policies_write_grant_matrix() {
        for role in [Role::ProjectAdmin, Role::ProjectEditor, Role::ProjectViewer] {
            let set = resolve_actions_for_role(role);
            let has_write = set.contains(&Action::ProjectPoliciesWrite);
            assert_eq!(
                has_write,
                set.contains(&Action::ProjectCapabilityToggle),
                "{role:?}: ProjectCapabilityToggle must mirror ProjectPoliciesWrite"
            );
            assert_eq!(
                has_write,
                set.contains(&Action::ProjectKeyManage),
                "{role:?}: ProjectKeyManage must mirror ProjectPoliciesWrite"
            );
        }
        // ProjectViewer must NOT receive either write-class action.
        let viewer = resolve_actions_for_role(Role::ProjectViewer);
        assert!(!viewer.contains(&Action::ProjectCapabilityToggle));
        assert!(!viewer.contains(&Action::ProjectKeyManage));
        // project_admin_actions() carries both write-class actions.
        let admin = project_admin_actions();
        assert!(admin.contains(&Action::ProjectCapabilityToggle));
        assert!(admin.contains(&Action::ProjectKeyManage));
    }

    #[test]
    fn tenant_auditor_static_set_does_not_include_workspace_audit_read() {
        // Derived rule 4 supplies WorkspaceAuditRead at resolve time; the
        // static map must NOT pre-grant it.
        let set = resolve_actions_for_role(Role::TenantAuditor);
        assert!(!set.contains(&Action::WorkspaceAuditRead));
        assert!(set.contains(&Action::TenantAuditReadCrossWorkspace));
    }

    #[test]
    fn tenant_owner_static_set_includes_audit_read_cross_workspace() {
        // "TenantOwner := all tenant.* except tenant.workspace.break-glass."
        // `tenant.audit.read-cross-workspace` IS a `tenant.*` action,
        // so it must be in TenantOwner's static set. Without this, the
        // `/tenant/audit/*` routes 403 a TenantOwner caller, contradicting
        // the documented behaviour (`tenant_audit.rs` doc-comment).
        let set = resolve_actions_for_role(Role::TenantOwner);
        assert!(
            set.contains(&Action::TenantAuditReadCrossWorkspace),
            "TenantOwner must have TenantAuditReadCrossWorkspace (master design §5.4:398-399)"
        );
        // The single documented exclusion: break-glass is reserved for
        // TenantSuperAdmin only.
        assert!(
            !set.contains(&Action::TenantWorkspaceBreakGlass),
            "TenantOwner must NOT have TenantWorkspaceBreakGlass (reserved for TenantSuperAdmin)"
        );
    }

    #[test]
    fn tenant_admin_static_set_includes_audit_read_cross_workspace() {
        // G-R1 (PASS2-RBAC-01): TenantAdmin administers the tenant and must
        // read `/tenant/audit/*`. Mirrors the TenantOwner invariant above;
        // without it a TenantAdmin caller 403s on the tenant-audit routes.
        let set = resolve_actions_for_role(Role::TenantAdmin);
        assert!(
            set.contains(&Action::TenantAuditReadCrossWorkspace),
            "TenantAdmin must have TenantAuditReadCrossWorkspace (G-R1)"
        );
    }

    // ── G1 (PASS2-RBAC-01): platform SuperAdmin short-circuit ────────────
    // A platform SuperAdmin's authority comes from the verified HMAC
    // identity (`op.role`), not from `role_grants`. `super_admin_action_set`
    // is the pure helper `resolve_actions_cached` short-circuits on BEFORE
    // building the (tenant-scoped) cache key.

    fn super_admin_identity() -> OperatorIdentity {
        OperatorIdentity {
            email: "root@platform.local".into(),
            role: crate::middleware::auth::OperatorRole::SuperAdmin,
            platform_role: PlatformRole::SuperAdmin,
            // Any tenant — a SuperAdmin with NO grant row in this tenant.
            tenant_id: "00000000-0000-0000-0000-0000000000ff".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn g1_super_admin_resolves_to_full_action_set() {
        let op = super_admin_identity();
        let set =
            platform_action_set(&op).expect("SuperAdmin must short-circuit to a wildcard set");
        // Full vocabulary — every variant in ALL_ACTIONS.
        assert_eq!(
            set.len(),
            ALL_ACTIONS.len(),
            "SuperAdmin wildcard must contain every Action variant"
        );
        for a in Action::all_variants() {
            assert!(set.contains(&a), "SuperAdmin wildcard missing {a:?}");
        }
    }

    #[test]
    fn g1_super_admin_can_read_any_tenant() {
        // The action a `require_action(TenantRead)` gate checks — a SuperAdmin
        // with zero role_grants in this tenant must still carry it.
        let op = super_admin_identity();
        let set = platform_action_set(&op).expect("SuperAdmin short-circuit");
        assert!(
            set.contains(&Action::TenantRead),
            "SuperAdmin must pass require_action(TenantRead) for any tenant (G1)"
        );
    }

    #[test]
    fn g1_non_super_admin_does_not_short_circuit() {
        // Owner is the highest tenant role but is NOT a platform SuperAdmin;
        // it must fall through to the role_grants resolver, not the wildcard.
        let op = OperatorIdentity {
            email: "owner@tenant.local".into(),
            role: crate::middleware::auth::OperatorRole::Owner,
            platform_role: PlatformRole::None,
            tenant_id: "00000000-0000-0000-0000-0000000000ff".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        };
        assert!(
            platform_action_set(&op).is_none(),
            "non-platform operator must NOT short-circuit to the wildcard set (G1)"
        );
    }

    // ── RBAC-03a: platform action sets + is_read_only classifier ─────────

    fn platform_identity(pr: PlatformRole) -> OperatorIdentity {
        OperatorIdentity {
            email: "p@platform.local".into(),
            role: crate::middleware::auth::OperatorRole::Viewer,
            platform_role: pr,
            tenant_id: "00000000-0000-0000-0000-0000000000ff".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn rbac03a_platform_action_set_shapes() {
        // Test #3: SuperAdmin → all 79; Auditor → only read-only actions
        // (count == is_read_only count); Support → auditor ∪ {Suspend, Ack};
        // None → None.
        let read_only_count = ALL_ACTIONS.iter().filter(|a| a.is_read_only()).count();

        let sa = platform_action_set(&platform_identity(PlatformRole::SuperAdmin))
            .expect("SuperAdmin set");
        assert_eq!(sa.len(), ALL_ACTIONS.len());
        assert_eq!(ALL_ACTIONS.len(), 79);

        let auditor =
            platform_action_set(&platform_identity(PlatformRole::Auditor)).expect("Auditor set");
        assert_eq!(
            auditor.len(),
            read_only_count,
            "Auditor set must equal the read-only action count"
        );
        assert!(
            auditor.iter().all(|a| a.is_read_only()),
            "every Auditor action must be read-only"
        );

        let support =
            platform_action_set(&platform_identity(PlatformRole::Support)).expect("Support set");
        assert_eq!(
            support.len(),
            read_only_count + 2,
            "Support = auditor ∪ {{Suspend, Ack}}"
        );
        assert!(support.contains(&Action::ProjectAgentSuspend));
        assert!(support.contains(&Action::ProjectAlertsAcknowledge));

        assert!(platform_action_set(&platform_identity(PlatformRole::None)).is_none());
    }

    #[test]
    fn rbac03a_platform_sets_contain_no_dangerous_writes() {
        // Test #4 (SECURITY BOUNDARY denylist): neither bounded platform set
        // may contain any of these mutation actions.
        let mut union = platform_support_actions();
        union.extend(platform_auditor_actions());
        for forbidden in [
            Action::ProjectHitlView,
            Action::WorkspaceHitlView,
            Action::WorkspaceOrphanDetect,
            Action::ProjectAgentKill,
            Action::ProjectCapabilityToggle,
            Action::TenantAuditWrite,
            Action::ProjectAgentConfigure,
            Action::ProjectRevisionApply,
            Action::ProjectRevisionApprove,
        ] {
            assert!(
                !union.contains(&forbidden),
                "platform read/support sets must NOT contain {forbidden:?} (security boundary)"
            );
        }
    }

    #[test]
    fn rbac03a_is_read_only_classification() {
        // Test #5: the non-obvious mutation-gating *View/*Detect actions are
        // false; genuine reads are true.
        assert!(!Action::ProjectHitlView.is_read_only());
        assert!(!Action::WorkspaceHitlView.is_read_only());
        assert!(!Action::WorkspaceOrphanDetect.is_read_only());
        assert!(Action::ProjectAuditRead.is_read_only());
        assert!(Action::ProjectVaultRead.is_read_only());
        // Sanity: every Tenant/Workspace/Project *Write maps to false.
        assert!(!Action::TenantSettingsWrite.is_read_only());
        assert!(!Action::ProjectPoliciesWrite.is_read_only());
        assert!(!Action::ProjectKeyManage.is_read_only());
    }

    #[test]
    fn rbac03a_require_project_action_for_agent_bypass_bounds() {
        // Test #6 (pure-logic surrogate for the AppState-bound path): the
        // platform bypass that `require_project_action_for_agent` consults
        // grants Support `ProjectAgentSuspend`, denies it `ProjectAgentKill`,
        // and denies Auditor `ProjectAgentSuspend`.
        let support = platform_action_set(&platform_identity(PlatformRole::Support))
            .expect("Support short-circuit");
        assert!(
            support.contains(&Action::ProjectAgentSuspend),
            "Support is allowed bounded remediation (suspend)"
        );
        assert!(
            !support.contains(&Action::ProjectAgentKill),
            "Support is denied agent kill"
        );

        let auditor = platform_action_set(&platform_identity(PlatformRole::Auditor))
            .expect("Auditor short-circuit");
        assert!(
            !auditor.contains(&Action::ProjectAgentSuspend),
            "Auditor is read-only — denied suspend"
        );
    }

    // Guard the 9 new variants land in the right buckets. Cascade-derived
    // behavior (WorkspaceOwner/Admin → ProjectAdmin via
    // `project_admin_actions()`) is covered transitively by
    // `project_admin_actions_covers_every_project_variant`.

    #[test]
    fn project_admin_includes_new_v2_variants() {
        // The orphaned `ProjectMcpServerRead`/`ProjectMcpServerWrite`
        // variants were removed; only `ProjectAuditWrite` and
        // `ProjectMcpSessionRead` remain as the added project surface that
        // ProjectAdmin must carry.
        let set = project_admin_actions();
        for a in [Action::ProjectAuditWrite, Action::ProjectMcpSessionRead] {
            assert!(set.contains(&a), "project_admin_actions missing {a:?}");
        }
    }

    #[test]
    fn project_viewer_grants_mcp_session_read_only() {
        let set = resolve_actions_for_role(Role::ProjectViewer);
        assert!(set.contains(&Action::ProjectMcpSessionRead));
        // Read-class only — no audit-write.
        assert!(!set.contains(&Action::ProjectAuditWrite));
    }

    #[test]
    fn project_editor_grants_mcp_session_read_but_not_audit_write() {
        let set = resolve_actions_for_role(Role::ProjectEditor);
        assert!(set.contains(&Action::ProjectMcpSessionRead));
        // ProjectAuditWrite is destructive and Admin-only (matches
        // `ProjectAgentKill` pattern). Editor must NOT receive it.
        assert!(!set.contains(&Action::ProjectAuditWrite));
        // ProjectAdmin must receive ProjectAuditWrite.
        let admin = resolve_actions_for_role(Role::ProjectAdmin);
        assert!(admin.contains(&Action::ProjectAuditWrite));
    }

    // Guard the new tenant-plane variant. Role matrix: TenantOwner +
    // TenantAdmin (+ TenantSuperAdmin via the tenant-plane wildcard) get
    // it; TenantAuditor + TenantOperator + TenantViewer explicitly deny.

    #[test]
    fn tenant_audit_write_plane_is_tenant() {
        assert_eq!(Action::TenantAuditWrite.plane(), ScopeKind::Tenant);
    }

    #[test]
    fn tenant_audit_write_granted_to_admin_owner_superadmin_only() {
        let super_admin = resolve_actions_for_role(Role::TenantSuperAdmin);
        let owner = resolve_actions_for_role(Role::TenantOwner);
        let admin = resolve_actions_for_role(Role::TenantAdmin);
        // Granted to Owner + Admin + SuperAdmin (the last via the
        // tenant-plane wildcard at `tenant_plane_wildcard()`).
        assert!(super_admin.contains(&Action::TenantAuditWrite));
        assert!(
            owner.contains(&Action::TenantAuditWrite),
            "TenantOwner must have TenantAuditWrite"
        );
        assert!(
            admin.contains(&Action::TenantAuditWrite),
            "TenantAdmin must have TenantAuditWrite"
        );
        // Read-only / operator / viewer roles must NOT receive the
        // destructive write-class action.
        let auditor = resolve_actions_for_role(Role::TenantAuditor);
        let operator = resolve_actions_for_role(Role::TenantOperator);
        let viewer = resolve_actions_for_role(Role::TenantViewer);
        assert!(
            !auditor.contains(&Action::TenantAuditWrite),
            "TenantAuditor is read-only by design — must NOT have TenantAuditWrite (spec Open Q1)"
        );
        assert!(!operator.contains(&Action::TenantAuditWrite));
        assert!(!viewer.contains(&Action::TenantAuditWrite));
        // TenantAuditor retains its read-class action.
        assert!(auditor.contains(&Action::TenantAuditReadCrossWorkspace));
    }

    #[test]
    fn workspace_admin_owner_grant_alerts_bulk_transition_editor_viewer_deny() {
        let owner = resolve_actions_for_role(Role::WorkspaceOwner);
        let admin = resolve_actions_for_role(Role::WorkspaceAdmin);
        let editor = resolve_actions_for_role(Role::WorkspaceEditor);
        let viewer = resolve_actions_for_role(Role::WorkspaceViewer);

        assert!(owner.contains(&Action::WorkspaceAlertsBulkTransition));
        assert!(admin.contains(&Action::WorkspaceAlertsBulkTransition));
        assert!(!editor.contains(&Action::WorkspaceAlertsBulkTransition));
        assert!(!viewer.contains(&Action::WorkspaceAlertsBulkTransition));

        // WorkspaceAlertsView is operator-class (Editor + Admin + Owner);
        // Viewer is denied (alerts triage is operator-level).
        assert!(owner.contains(&Action::WorkspaceAlertsView));
        assert!(admin.contains(&Action::WorkspaceAlertsView));
        assert!(editor.contains(&Action::WorkspaceAlertsView));
        assert!(!viewer.contains(&Action::WorkspaceAlertsView));

        // WorkspaceHitlView + WorkspaceOrphanDetect are Admin-and-up.
        assert!(owner.contains(&Action::WorkspaceHitlView));
        assert!(admin.contains(&Action::WorkspaceHitlView));
        assert!(!editor.contains(&Action::WorkspaceHitlView));
        assert!(!viewer.contains(&Action::WorkspaceHitlView));
        assert!(owner.contains(&Action::WorkspaceOrphanDetect));
        assert!(admin.contains(&Action::WorkspaceOrphanDetect));
        assert!(!editor.contains(&Action::WorkspaceOrphanDetect));
        assert!(!viewer.contains(&Action::WorkspaceOrphanDetect));
    }

    #[test]
    fn tenant_policy_manage_admin_owner_superadmin_only() {
        // TenantSuperAdmin gets it via the tenant-plane wildcard.
        let super_admin = resolve_actions_for_role(Role::TenantSuperAdmin);
        assert!(super_admin.contains(&Action::TenantPolicyManage));
        // TenantOwner + TenantAdmin get it explicitly.
        let owner = resolve_actions_for_role(Role::TenantOwner);
        let admin = resolve_actions_for_role(Role::TenantAdmin);
        assert!(owner.contains(&Action::TenantPolicyManage));
        assert!(admin.contains(&Action::TenantPolicyManage));
        // Operator/Viewer/Auditor explicitly deny.
        let operator = resolve_actions_for_role(Role::TenantOperator);
        let viewer = resolve_actions_for_role(Role::TenantViewer);
        let auditor = resolve_actions_for_role(Role::TenantAuditor);
        assert!(!operator.contains(&Action::TenantPolicyManage));
        assert!(!viewer.contains(&Action::TenantPolicyManage));
        assert!(!auditor.contains(&Action::TenantPolicyManage));
    }

    #[test]
    fn role_set_helper_matches_static_count_for_owner() {
        // Sanity for the test scaffolding itself.
        let s = role_set(&[Action::TenantRead, Action::TenantWorkspaceCreate]);
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn cache_key_eq_and_hash_consistent() {
        let k1 = CacheKey {
            operator_email: "a@b.c".into(),
            scope_kind: ScopeKind::Project,
            scope_id: "00000000-0000-0000-0000-000000000001".into(),
        };
        let k2 = CacheKey {
            operator_email: "a@b.c".into(),
            scope_kind: ScopeKind::Project,
            scope_id: "00000000-0000-0000-0000-000000000001".into(),
        };
        assert_eq!(k1, k2);
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h1 = DefaultHasher::new();
        let mut h2 = DefaultHasher::new();
        k1.hash(&mut h1);
        k2.hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());
    }

    #[tokio::test]
    async fn cache_invalidate_all_drops_entries() {
        let c = EffectiveActionsCache::new();
        let k = CacheKey {
            operator_email: "a@b.c".into(),
            scope_kind: ScopeKind::Tenant,
            scope_id: "t".into(),
        };
        c.insert(k.clone(), Arc::new(HashSet::from([Action::TenantRead])))
            .await;
        assert!(c.get(&k).await.is_some());
        c.invalidate_all();
        // moka's invalidate_all is async-eventual; force drain.
        let _ = c.entry_count().await;
        assert!(c.get(&k).await.is_none());
    }

    #[tokio::test]
    async fn cache_get_with_returns_inserted_value() {
        let c = EffectiveActionsCache::new();
        let k = CacheKey {
            operator_email: "a@b.c".into(),
            scope_kind: ScopeKind::Tenant,
            scope_id: "t".into(),
        };
        let v: Result<_, Arc<AgentumError>> = c
            .get_with::<_, AgentumError>(k.clone(), async {
                Ok(HashSet::from([Action::TenantRead]))
            })
            .await;
        let v = v.expect("init ok");
        assert!(v.contains(&Action::TenantRead));
        // Second call hits the cached entry.
        let v2: Result<_, Arc<AgentumError>> = c
            .get_with::<_, AgentumError>(k.clone(), async {
                // Should NOT be reached — assert via a different
                // contents.
                Ok(HashSet::new())
            })
            .await;
        let v2 = v2.expect("cached");
        assert!(v2.contains(&Action::TenantRead));
    }

    // Integration tests for `effective_actions`, `lookup_*`, the
    // cascade resolver, derived rules 1/2/3/4 and the cross-tenant 404
    // path require a live Postgres instance. They are scaffolded under
    // `tests/scope_access_resolver.rs` (gated by the standard sqlx
    // env-var convention) and registered here so reviewers can find
    // them. The unit coverage above exercises every pure function.
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier (WS-07/08/09)"]
    fn direct_grant_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn group_grant_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn cascade_on_off_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn super_admin_break_glass_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn tenant_auditor_cross_workspace_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn expired_grant_dropped_with_parens_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn mixed_direct_and_group_union_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn workspace_admin_project_cascade_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn workspace_editor_creator_of_project_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn workspace_viewer_member_of_project_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn cache_hit_no_db_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn cache_invalidation_pg_notify_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn cache_stampede_single_db_query_smoke() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn cross_tenant_returns_404_smoke() {}

    // ── workspace+group RBAC on enrol routes ─────────────────────────────
    // The three enrol routes (`POST /sdk/register`, `POST /launcher/enroll`,
    // `POST /device/enroll`) gate the new `Action::WorkspaceProjectEnrol`
    // via `effective_actions`. The full HTTP-level dispatch (DTO 400,
    // cross-workspace 404, RBAC 403, kind 400, viewer-cannot-enrol,
    // group-grant-allows) lives under the integration tier because it
    // requires a live Postgres + a real `AppState`. Pure-logic invariants
    // — that the new action is wired to the right roles, the right plane,
    // and surfaces a stable structured error code for the DTO-consistency
    // 400 — are pinned here.

    #[test]
    fn ws_mc_09_enrol_action_is_in_all_actions() {
        // The action must be enumerated in `ALL_ACTIONS` so every
        // role-resolution helper sees it; missing here means the resolver
        // would silently never grant it even when the static map says yes.
        assert!(
            ALL_ACTIONS.contains(&Action::WorkspaceProjectEnrol),
            "WorkspaceProjectEnrol missing from ALL_ACTIONS — resolver will never grant it"
        );
    }

    #[test]
    fn ws_mc_09_enrol_action_is_workspace_plane() {
        // Plane is derived from the `Workspace*` debug-name prefix; this
        // is the contract `Action::plane()` enforces. If the name ever
        // changes (e.g. `ProjectEnrol`) the plane derivation must move
        // with it — otherwise the resolver checks the wrong scope kind.
        assert_eq!(Action::WorkspaceProjectEnrol.plane(), ScopeKind::Workspace);
    }

    #[test]
    fn ws_mc_09_workspace_owner_can_enrol() {
        // WorkspaceOwner is the highest workspace-plane role; must hold
        // the new action.
        let set = resolve_actions_for_role(Role::WorkspaceOwner);
        assert!(
            set.contains(&Action::WorkspaceProjectEnrol),
            "WorkspaceOwner missing WorkspaceProjectEnrol"
        );
    }

    #[test]
    fn ws_mc_09_workspace_admin_can_enrol() {
        // WorkspaceAdmin (= Owner − PolicyWrite) is the canonical operator
        // role; must hold the new action.
        let set = resolve_actions_for_role(Role::WorkspaceAdmin);
        assert!(
            set.contains(&Action::WorkspaceProjectEnrol),
            "WorkspaceAdmin missing WorkspaceProjectEnrol"
        );
    }

    #[test]
    fn ws_mc_09_workspace_editor_can_enrol() {
        // WorkspaceEditor is the operator-tier role that owns
        // project-create + agent-onboarding; must hold the new action.
        let set = resolve_actions_for_role(Role::WorkspaceEditor);
        assert!(
            set.contains(&Action::WorkspaceProjectEnrol),
            "WorkspaceEditor missing WorkspaceProjectEnrol"
        );
    }

    #[test]
    fn ws_mc_09_viewer_cannot_enrol_in_own_workspace() {
        // Viewer roles must NOT receive the new action. Even with a
        // direct workspace-viewer grant, the operator cannot enrol —
        // `effective_actions` will not return the action and the inline
        // check in sdk_register / launcher_enroll / device_enroll returns
        // 403.
        let set = resolve_actions_for_role(Role::WorkspaceViewer);
        assert!(
            !set.contains(&Action::WorkspaceProjectEnrol),
            "WorkspaceViewer should NOT carry WorkspaceProjectEnrol — viewers must hit 403"
        );
        // Project-plane viewers also can't enrol (the action is a
        // workspace-plane action; project viewers see only project
        // reads).
        let pv = resolve_actions_for_role(Role::ProjectViewer);
        assert!(
            !pv.contains(&Action::WorkspaceProjectEnrol),
            "ProjectViewer should NOT carry WorkspaceProjectEnrol"
        );
    }

    // ── workspace RBAC on tenant-wide device + agent routes ──────────────
    // Pure-logic invariants for the new `Action::ProjectDevicesWrite`
    // variant plus the two `allowed_project_ids_for_{devices,agents}`
    // helpers. The full HTTP-level cross-workspace scenarios (404 vs 403,
    // viewer-cannot-write, TenantAdmin-sees-all) need a live AppState + DB
    // and live under the integration tier; the matrix below is the
    // minimum that compile-time pins the role-action wiring.
    //
    // The action-count invariant is already covered by
    // `all_variants_total_matches_const` above.

    #[test]
    fn ws_mc_12_devices_write_action_is_in_all_actions() {
        // Without ALL_ACTIONS membership the resolver silently never
        // grants the action even if a role-map says yes.
        assert!(
            ALL_ACTIONS.contains(&Action::ProjectDevicesWrite),
            "ProjectDevicesWrite missing from ALL_ACTIONS — resolver will never grant it"
        );
    }

    #[test]
    fn ws_mc_12_devices_write_action_is_project_plane() {
        assert_eq!(Action::ProjectDevicesWrite.plane(), ScopeKind::Project);
    }

    #[test]
    fn ws_mc_12_project_admin_can_write_device_policy() {
        let set = resolve_actions_for_role(Role::ProjectAdmin);
        assert!(
            set.contains(&Action::ProjectDevicesWrite),
            "ProjectAdmin missing ProjectDevicesWrite"
        );
    }

    #[test]
    fn ws_mc_12_project_editor_can_write_device_policy() {
        let set = resolve_actions_for_role(Role::ProjectEditor);
        assert!(
            set.contains(&Action::ProjectDevicesWrite),
            "ProjectEditor missing ProjectDevicesWrite"
        );
    }

    #[test]
    fn ws_mc_12_project_viewer_cannot_write_device_policy() {
        // Viewer is the read-only tier — writes must hit 403 in the route.
        let set = resolve_actions_for_role(Role::ProjectViewer);
        assert!(
            !set.contains(&Action::ProjectDevicesWrite),
            "ProjectViewer must NOT carry ProjectDevicesWrite (read-only tier)"
        );
    }

    // ── enrol-route error-code tail ──────────────────────────────────────

    #[test]
    fn ws_mc_09_missing_workspace_id_error_carries_stable_code() {
        // DTO consistency: `project_id` Some + `workspace_id` None →
        // `WorkspaceIdRequiredWithProjectId`. The
        // `route` field must round-trip the canonical handler tag so
        // SDKs and frontend code can byte-match on it. The API-error
        // renderer at `crates/agentum-api/src/error.rs` maps this to
        // 400 + `code: "workspace_id_required_with_project_id"` + the
        // route, but the underlying error variant is the contract; the
        // three routes pass their respective tags.
        for route in ["sdk_register", "launcher_enroll", "device_enroll"] {
            let err = agentum_core::AgentumError::WorkspaceIdRequiredWithProjectId { route };
            let msg = err.to_string();
            assert!(
                msg.contains(route),
                "error message must carry route tag for SDK error parsing: got {msg}"
            );
        }
    }

    // ── GR-11 / GR-13 revision-action primitives ─────────────────────────

    #[test]
    fn gr11_revision_lifecycle_actions_in_all_actions() {
        for a in [
            Action::ProjectRevisionApply,
            Action::ProjectRevisionApprove,
            Action::ProjectRevisionReject,
            Action::ProjectRevisionRollback,
            Action::ProjectRevisionRead,
        ] {
            assert!(
                ALL_ACTIONS.contains(&a),
                "{a:?} missing from ALL_ACTIONS — resolver will never grant it"
            );
        }
    }

    #[test]
    fn gr11_no_vocabulary_bump() {
        // Duplicate of the canonical 79-count pin, placed beside the new
        // revision helpers so a stray vocab bump in this bundle fails twice.
        assert_eq!(ALL_ACTIONS.len(), 79);
    }

    #[test]
    fn gr11_role_coverage() {
        // ProjectAdmin holds all four verbs (via project_admin_actions).
        let admin = resolve_actions_for_role(Role::ProjectAdmin);
        for a in [
            Action::ProjectRevisionApply,
            Action::ProjectRevisionApprove,
            Action::ProjectRevisionReject,
            Action::ProjectRevisionRollback,
        ] {
            assert!(admin.contains(&a), "ProjectAdmin must hold {a:?}");
        }
        // ProjectEditor holds Apply + Approve but NOT Reject / Rollback.
        let editor = resolve_actions_for_role(Role::ProjectEditor);
        assert!(editor.contains(&Action::ProjectRevisionApply));
        assert!(editor.contains(&Action::ProjectRevisionApprove));
        assert!(!editor.contains(&Action::ProjectRevisionReject));
        assert!(!editor.contains(&Action::ProjectRevisionRollback));
        // ProjectViewer holds only ProjectRevisionRead.
        let viewer = resolve_actions_for_role(Role::ProjectViewer);
        assert!(viewer.contains(&Action::ProjectRevisionRead));
        for a in [
            Action::ProjectRevisionApply,
            Action::ProjectRevisionApprove,
            Action::ProjectRevisionReject,
            Action::ProjectRevisionRollback,
        ] {
            assert!(!viewer.contains(&a), "ProjectViewer must not hold {a:?}");
        }
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn gr13_evicted_operator_fast_path_403() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn gr11_viewer_without_project_grant_apply_403() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn gr11_project_admin_apply_200() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn gr11_list_revisions_filtered_by_grant() {}
    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn gr04_enroll_response_carries_tenant_id() {}
}

#[cfg(test)]
mod allowed_project_ids_for_sessions_tests {
    //! Tests for [`allowed_project_ids_for_sessions`], mirroring the
    //! audit-helper test layout. Pure-function role short-circuits are
    //! tested in-process; DB-backed branches stub out and live under the
    //! integration tier (gated on `TEST_DATABASE_URL`).
    //!
    //! The two helpers diverge in two places intentionally:
    //!   1. No `Action::TenantSessionsReadCrossWorkspace` short-circuit
    //!      (variant does not exist at HEAD).
    //!   2. Only `Owner`/`SuperAdmin` bypass the project-grants query;
    //!      `Admin` and below always evaluate grants.

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn owner_returns_none() {
        // OperatorRole::Owner → unrestricted, helper short-circuits to
        // Ok(None) without touching role_grants.
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn super_admin_returns_none() {
        // OperatorRole::SuperAdmin → same short-circuit.
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn admin_without_sessions_grants_returns_empty_set() {
        // OperatorRole::Admin without any project-plane grant →
        // Ok(Some(HashSet::new())); this is the strict-default for
        // non-Owner roles (the audit helper would short-circuit Admin to
        // Ok(None) but `_for_sessions` does not).
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn project_scoped_returns_grant_set() {
        // ProjectAdmin on project P → Ok(Some({P})).
    }
}

#[cfg(test)]
mod allowed_project_ids_for_devices_tests {
    //! Tests for [`super::allowed_project_ids_for_devices`].
    //!
    //! Pure-logic invariants are pinned here. The Admin/Owner/SuperAdmin
    //! short-circuit runs *before* any DB call, so a lazy `AnyPool` with
    //! a bogus URL is safe — the early `Ok(None)` never touches the
    //! connection. Branches that need `role_grants` rows or
    //! `effective_actions` resolution are gated `#[ignore]` and run under
    //! the integration tier.
    use super::*;
    use crate::middleware::auth::OperatorRole;

    /// Build a lazy `AnyPool` that never connects. Safe for tests whose
    /// code path returns before any `fetch_*` call.
    fn fake_pool() -> sqlx::AnyPool {
        // SQLite in-memory URL; lazy connect means the pool is created
        // without actually opening a connection.
        sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect_lazy("sqlite::memory:")
            .expect("lazy AnyPool")
    }

    #[tokio::test]
    async fn ws_mc_12_allowed_project_ids_for_devices_returns_none_for_tenant_admin() {
        // OperatorRole::Admin >= OperatorRole::Admin → first short-circuit
        // returns Ok(None). This is the "preserve TenantAdmin sees all
        // devices" guarantee.
        let pool = fake_pool();
        let out = allowed_project_ids_for_devices(
            &pool,
            "ops@example.com",
            "00000000-0000-0000-0000-000000000001",
            &OperatorRole::Admin,
            PlatformRole::None,
        )
        .await
        .expect("short-circuits before DB");
        assert!(
            out.is_none(),
            "TenantAdmin must yield None (unrestricted) — got {out:?}"
        );
    }

    #[tokio::test]
    async fn ws_mc_12_allowed_project_ids_for_devices_returns_none_for_owner() {
        let pool = fake_pool();
        let out = allowed_project_ids_for_devices(
            &pool,
            "owner@example.com",
            "00000000-0000-0000-0000-000000000001",
            &OperatorRole::Owner,
            PlatformRole::None,
        )
        .await
        .expect("short-circuits before DB");
        assert!(out.is_none(), "Owner must yield None — got {out:?}");
    }

    #[tokio::test]
    async fn ws_mc_12_allowed_project_ids_for_devices_returns_none_for_super_admin() {
        let pool = fake_pool();
        let out = allowed_project_ids_for_devices(
            &pool,
            "platform@agentum.dev",
            "00000000-0000-0000-0000-000000000001",
            &OperatorRole::SuperAdmin,
            PlatformRole::SuperAdmin,
        )
        .await
        .expect("short-circuits before DB");
        assert!(out.is_none(), "SuperAdmin must yield None — got {out:?}");
    }

    #[tokio::test]
    async fn rbac_03b_allowed_project_ids_returns_none_for_platform_support_and_auditor() {
        // RBAC-03b: platform Support/Auditor (OperatorRole::Viewer +
        // PlatformRole::{Support,Auditor}) must short-circuit to Ok(None)
        // (unrestricted list) across the audit / sessions / devices / agents
        // helpers — the platform-read early-return fires before any DB work.
        let pool = fake_pool();
        let tid = "00000000-0000-0000-0000-000000000001";
        for pr in [PlatformRole::Support, PlatformRole::Auditor] {
            let audit = allowed_project_ids_for_audit(
                &pool,
                "support@agentum.dev",
                tid,
                &OperatorRole::Viewer,
                pr,
            )
            .await
            .expect("short-circuits before DB");
            assert!(audit.is_none(), "{pr:?} audit must be unrestricted");

            let sessions = allowed_project_ids_for_sessions(
                &pool,
                "support@agentum.dev",
                tid,
                &OperatorRole::Viewer,
                pr,
            )
            .await
            .expect("short-circuits before DB");
            assert!(sessions.is_none(), "{pr:?} sessions must be unrestricted");

            let devices = allowed_project_ids_for_devices(
                &pool,
                "support@agentum.dev",
                tid,
                &OperatorRole::Viewer,
                pr,
            )
            .await
            .expect("short-circuits before DB");
            assert!(devices.is_none(), "{pr:?} devices must be unrestricted");

            let agents = allowed_project_ids_for_agents(
                &pool,
                "support@agentum.dev",
                tid,
                &OperatorRole::Viewer,
                pr,
            )
            .await
            .expect("short-circuits before DB");
            assert!(agents.is_none(), "{pr:?} agents must be unrestricted");
        }
    }

    // Branches below need `role_grants` rows + `effective_actions`
    // resolution. They live under the integration tier (gated on
    // `TEST_DATABASE_URL`) and are stubbed here so a reviewer reading
    // the helper sees every branch its semantics must cover.

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn project_scoped_returns_set() {
        // ProjectViewer on project P with no tenant-wide actions →
        // Ok(Some({P})).
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn ws_mc_12_allowed_project_ids_for_devices_returns_empty_for_no_grants() {
        // Operator/Viewer + 0 project-plane grants +
        // AGENTUM_RBAC_LEGACY_COMPAT unset → Ok(Some(HashSet::new()));
        // the caller short-circuits to an empty result without querying.
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn legacy_compat_empty_grants_returns_none() {
        // Viewer + 0 grants + AGENTUM_RBAC_LEGACY_COMPAT=true →
        // Ok(None) (legacy visibility for the migration window).
    }

    #[test]
    #[ignore = "requires live Postgres; runs in integration tier"]
    fn tenant_auditor_returns_none_via_cross_workspace_action() {
        // TenantAuditor holds `TenantAuditReadCrossWorkspace`; the
        // tenant-actions short-circuit returns Ok(None) without
        // running the project-grants query.
    }
}

#[cfg(test)]
mod allowed_project_ids_for_agents_tests {
    //! Tests for [`super::allowed_project_ids_for_agents`]. Same shape +
    //! early-return guarantee as the devices helper.
    use super::*;
    use crate::middleware::auth::OperatorRole;

    fn fake_pool() -> sqlx::AnyPool {
        sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect_lazy("sqlite::memory:")
            .expect("lazy AnyPool")
    }

    #[tokio::test]
    async fn ws_mc_12_allowed_project_ids_for_agents_returns_none_for_tenant_admin() {
        let pool = fake_pool();
        let out = allowed_project_ids_for_agents(
            &pool,
            "ops@example.com",
            "00000000-0000-0000-0000-000000000001",
            &OperatorRole::Admin,
            PlatformRole::None,
        )
        .await
        .expect("short-circuits before DB");
        assert!(out.is_none(), "TenantAdmin must yield None — got {out:?}");
    }
}

#[cfg(test)]
mod us1_workspace_read_cascade_tests {
    //! US-1 / R6 — same-tenant WorkspaceRead cascade (decision D8).
    //!
    //! These tests resolve [`super::effective_actions`] against a real
    //! `role_grants` table, so they need Postgres (the resolver's UNION
    //! query uses `NOW()` and `::text` casts, which SQLite cannot run).
    //! When `TEST_DATABASE_URL` (or the default localhost DSN) is
    //! unreachable they skip cleanly — surface a CI infra gap rather than
    //! silently passing (project test convention).
    use super::*;

    /// Per-test isolated Postgres schema holding just the `role_grants`
    /// and `group_memberships` tables the resolver reads. Returns `None`
    /// when no Postgres is reachable so the caller can skip cleanly.
    async fn grants_pool() -> Option<sqlx::AnyPool> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .ok()?;
        let schema = format!("us1_cascade_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::query(
            "CREATE TABLE role_grants (\
                grant_id         TEXT NOT NULL PRIMARY KEY,\
                tenant_id        TEXT NOT NULL,\
                grantee_kind     TEXT NOT NULL,\
                grantee_id       TEXT NOT NULL,\
                role             TEXT NOT NULL,\
                scope_kind       TEXT NOT NULL,\
                scope_id         TEXT NOT NULL,\
                granted_by_email TEXT NOT NULL DEFAULT '',\
                granted_at       TIMESTAMPTZ NOT NULL DEFAULT now(),\
                expires_at       TIMESTAMPTZ\
            )",
        )
        .execute(&pool)
        .await
        .ok()?;
        sqlx::query(
            "CREATE TABLE group_memberships (\
                group_id        TEXT NOT NULL,\
                operator_email  TEXT NOT NULL\
            )",
        )
        .execute(&pool)
        .await
        .ok()?;
        Some(pool)
    }

    /// Seed a tenant-scoped operator grant.
    async fn seed_tenant_grant(pool: &sqlx::AnyPool, email: &str, tenant: &str, role: &str) {
        sqlx::query(
            "INSERT INTO role_grants \
             (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) \
             VALUES ($1, $2, 'operator', $3, $4, 'tenant', $2)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(email)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed tenant grant");
    }

    fn workspace_ref(tenant: &str, cascade: bool) -> ResourceRef {
        ResourceRef::Workspace {
            tenant_id: tenant.to_string(),
            workspace_id: Uuid::new_v4(),
            cascade_tenant_admins: cascade,
        }
    }

    /// (a) Tenant SuperAdmin + workspace in same tenant +
    /// `cascade_tenant_admins = TRUE` → `WorkspaceRead` granted.
    #[tokio::test]
    async fn flag_on_grants_workspace_read() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip flag_on_grants_workspace_read: no Postgres");
            return;
        };
        let tenant = "t-us1-a";
        let email = "superadmin@example.com";
        seed_tenant_grant(&pool, email, tenant, "TenantSuperAdmin").await;

        let ws = workspace_ref(tenant, true);
        let actions = effective_actions(&pool, email, tenant, &ws)
            .await
            .expect("resolve");
        assert!(
            actions.contains(&Action::WorkspaceRead),
            "flag-on same-tenant SuperAdmin must get WorkspaceRead — got {actions:?}"
        );
    }

    /// (b) Same setup but `cascade_tenant_admins = FALSE` → still denied
    /// (opt-in respected).
    #[tokio::test]
    async fn flag_off_denies_workspace_read() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip flag_off_denies_workspace_read: no Postgres");
            return;
        };
        let tenant = "t-us1-b";
        let email = "owner@example.com";
        seed_tenant_grant(&pool, email, tenant, "TenantOwner").await;

        let ws = workspace_ref(tenant, false);
        let actions = effective_actions(&pool, email, tenant, &ws)
            .await
            .expect("resolve");
        assert!(
            !actions.contains(&Action::WorkspaceRead),
            "flag-off must NOT grant WorkspaceRead (opt-in) — got {actions:?}"
        );
    }

    /// (c) Cross-tenant → denied. The operator's grant lives in tenant A;
    /// the workspace belongs to tenant B. No grant row matches, so no
    /// cascade fires.
    #[tokio::test]
    async fn cross_tenant_denies_workspace_read() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip cross_tenant_denies_workspace_read: no Postgres");
            return;
        };
        let home_tenant = "t-us1-home";
        let foreign_tenant = "t-us1-foreign";
        let email = "admin@example.com";
        seed_tenant_grant(&pool, email, home_tenant, "TenantAdmin").await;

        // Resolve against the FOREIGN tenant's workspace (flag on), which
        // is how the extractor would call it for a foreign resource.
        let ws = workspace_ref(foreign_tenant, true);
        let actions = effective_actions(&pool, email, foreign_tenant, &ws)
            .await
            .expect("resolve");
        assert!(
            !actions.contains(&Action::WorkspaceRead),
            "cross-tenant must NOT grant WorkspaceRead (break-glass only) — got {actions:?}"
        );
    }

    /// (d) No write action leaks. The cascade is read-only: even a
    /// flag-on same-tenant SuperAdmin gets none of the workspace write
    /// verbs.
    #[tokio::test]
    async fn no_write_action_leaked() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip no_write_action_leaked: no Postgres");
            return;
        };
        let tenant = "t-us1-d";
        let email = "superadmin@example.com";
        seed_tenant_grant(&pool, email, tenant, "TenantSuperAdmin").await;

        let ws = workspace_ref(tenant, true);
        let actions = effective_actions(&pool, email, tenant, &ws)
            .await
            .expect("resolve");

        for write in [
            Action::WorkspaceSettingsWrite,
            Action::WorkspacePolicyWrite,
            Action::WorkspaceMemberInvite,
            Action::WorkspaceMemberRoleAssign,
            Action::WorkspaceMemberRemove,
            Action::WorkspaceProjectCreate,
            Action::WorkspaceProjectDelete,
            Action::WorkspaceProjectRestore,
            Action::WorkspaceProjectEnrol,
            Action::WorkspaceAddonEnable,
            Action::WorkspaceAddonConfigure,
            Action::WorkspaceAddonDisable,
            Action::WorkspaceAlertsBulkTransition,
            Action::WorkspaceOrphanDetect,
        ] {
            assert!(
                !actions.contains(&write),
                "cascade must not leak write action {write:?} — got {actions:?}"
            );
        }
    }

    // ───── N27 — derived rule 6: tenant admin → project admin cascade ─────

    fn project_ref(tenant: &str, cascade: bool) -> ResourceRef {
        ResourceRef::Project {
            tenant_id: tenant.to_string(),
            workspace_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            cascade_tenant_admins: cascade,
        }
    }

    /// (a) A TenantOwner cascaded into a project (flag ON) must hold the
    /// full ProjectAdmin set — in particular every `ProjectRevision*` verb
    /// the console's revision approval flow gates on. This is the exact
    /// live failure: "permission denied: ProjectRevisionRead" for a
    /// TenantOwner with `cascade_tenant_admins = TRUE`.
    #[tokio::test]
    async fn n27_tenant_owner_cascades_project_admin_set_when_flag_on() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip n27_tenant_owner_cascades_project_admin_set_when_flag_on: no Postgres");
            return;
        };
        let tenant = "t-n27-a";
        let email = "owner@example.com";
        seed_tenant_grant(&pool, email, tenant, "TenantOwner").await;

        let project = project_ref(tenant, true);
        let actions = effective_actions(&pool, email, tenant, &project)
            .await
            .expect("resolve");
        for required in project_admin_actions() {
            assert!(
                actions.contains(&required),
                "cascaded TenantOwner must hold {required:?} — got {actions:?}"
            );
        }
        for revision in [
            Action::ProjectRevisionRead,
            Action::ProjectRevisionApprove,
            Action::ProjectRevisionApply,
            Action::ProjectRevisionReject,
            Action::ProjectRevisionRollback,
            Action::ProjectRevisionPush,
        ] {
            assert!(actions.contains(&revision), "missing {revision:?}");
        }
    }

    /// (b) TenantSuperAdmin and TenantAdmin cascade the same way as
    /// TenantOwner ("Owner inherits from Admin").
    #[tokio::test]
    async fn n27_superadmin_and_admin_cascade_project_admin_set() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip n27_superadmin_and_admin_cascade_project_admin_set: no Postgres");
            return;
        };
        let tenant = "t-n27-b";
        for (email, role) in [
            ("sa@example.com", "TenantSuperAdmin"),
            ("admin@example.com", "TenantAdmin"),
        ] {
            seed_tenant_grant(&pool, email, tenant, role).await;
            let project = project_ref(tenant, true);
            let actions = effective_actions(&pool, email, tenant, &project)
                .await
                .expect("resolve");
            assert!(
                actions.is_superset(&project_admin_actions()),
                "{role} must cascade the ProjectAdmin set — got {actions:?}"
            );
        }
    }

    /// (c) Workspace sovereignty is preserved: with the flag OFF the
    /// tenant grant does not cascade at all — no project action leaks.
    #[tokio::test]
    async fn n27_flag_off_denies_project_actions() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip n27_flag_off_denies_project_actions: no Postgres");
            return;
        };
        let tenant = "t-n27-c";
        let email = "owner@example.com";
        seed_tenant_grant(&pool, email, tenant, "TenantOwner").await;

        let project = project_ref(tenant, false);
        let actions = effective_actions(&pool, email, tenant, &project)
            .await
            .expect("resolve");
        assert!(
            !actions.contains(&Action::ProjectRevisionRead)
                && !actions.contains(&Action::ProjectRevisionApprove),
            "flag-off must NOT cascade project actions — got {actions:?}"
        );
    }

    /// (d) Non-admin tenant roles (Operator / Viewer / Auditor) cascade
    /// only their static `tenant.*` set — rule 6 is admin-class only.
    #[tokio::test]
    async fn n27_non_admin_tenant_roles_do_not_get_project_admin() {
        let Some(pool) = grants_pool().await else {
            eprintln!("skip n27_non_admin_tenant_roles_do_not_get_project_admin: no Postgres");
            return;
        };
        let tenant = "t-n27-d";
        for (email, role) in [
            ("op@example.com", "TenantOperator"),
            ("viewer@example.com", "TenantViewer"),
            ("auditor@example.com", "TenantAuditor"),
        ] {
            seed_tenant_grant(&pool, email, tenant, role).await;
            let project = project_ref(tenant, true);
            let actions = effective_actions(&pool, email, tenant, &project)
                .await
                .expect("resolve");
            assert!(
                !actions.contains(&Action::ProjectRevisionApprove)
                    && !actions.contains(&Action::ProjectAgentConfigure),
                "{role} must NOT receive ProjectAdmin actions — got {actions:?}"
            );
        }
    }
}

#[cfg(test)]
mod agent_scoped_key_confinement_tests {
    //! Agent-scoped API keys (`agent_scope` set) are stored with the minting
    //! operator's email. Before the confinement, `role_grants` resolution gave
    //! the agent's runtime key every permission its creator held. These tests
    //! pin the pure confinement rules the gates now apply.
    use super::*;

    const TENANT: &str = "00000000-0000-0000-0000-00000000a11c";

    fn scoped_op(agent: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "creator@tenant.test".into(),
            role: crate::middleware::auth::OperatorRole::Operator,
            platform_role: PlatformRole::None,
            tenant_id: TENANT.into(),
            agent_scope: Some(agent.into()),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn project(project_id: Uuid) -> ResourceRef {
        ResourceRef::Project {
            tenant_id: TENANT.into(),
            workspace_id: Uuid::new_v4(),
            project_id,
            cascade_tenant_admins: false,
        }
    }

    /// Everything a tenant/workspace owner holds — what a scoped key used to
    /// inherit from its creator.
    fn creator_actions() -> HashSet<Action> {
        Action::all_variants().collect()
    }

    #[test]
    fn scoped_key_keeps_only_runtime_actions_on_its_own_project() {
        let own = Uuid::new_v4();
        let got = confine_actions_to_agent_key(&creator_actions(), Some(own), &project(own));
        let want: HashSet<Action> = AGENT_SCOPED_KEY_ACTIONS.iter().copied().collect();
        assert_eq!(got, want);
        for dangerous in [
            Action::ProjectMemberInvite,
            Action::WorkspaceProjectDelete,
            Action::ProjectRevisionApprove,
            Action::ProjectHitlView,
            Action::ProjectCapabilityToggle,
            Action::ProjectKeyManage,
            Action::ProjectRevisionPush,
        ] {
            assert!(
                !got.contains(&dangerous),
                "scoped key must not hold {dangerous:?}"
            );
        }
    }

    #[test]
    fn scoped_key_never_inherits_more_than_its_creator() {
        let own = Uuid::new_v4();
        let creator: HashSet<Action> = [Action::ProjectAgentRead].into_iter().collect();
        let got = confine_actions_to_agent_key(&creator, Some(own), &project(own));
        assert_eq!(got, creator, "intersection with the creator's grants");
    }

    #[test]
    fn scoped_key_gets_nothing_outside_its_project() {
        let own = Uuid::new_v4();
        let all = creator_actions();
        assert!(confine_actions_to_agent_key(&all, Some(own), &project(Uuid::new_v4())).is_empty());
        assert!(confine_actions_to_agent_key(
            &all,
            Some(own),
            &ResourceRef::Tenant {
                tenant_id: TENANT.into()
            }
        )
        .is_empty());
        assert!(confine_actions_to_agent_key(
            &all,
            Some(own),
            &ResourceRef::Workspace {
                tenant_id: TENANT.into(),
                workspace_id: Uuid::new_v4(),
                cascade_tenant_admins: true,
            }
        )
        .is_empty());
    }

    #[test]
    fn scoped_key_with_unresolvable_agent_fails_closed() {
        let p = Uuid::new_v4();
        assert!(confine_actions_to_agent_key(&creator_actions(), None, &project(p)).is_empty());
    }

    #[test]
    fn per_agent_gate_allows_only_own_agent_and_runtime_actions() {
        let op = scoped_op("agent-a");
        assert!(check_agent_key_may_act(&op, "agent-a", Action::ProjectAgentRead).is_ok());
        assert!(check_agent_key_may_act(&op, "agent-a", Action::WorkspaceProjectEnrol).is_ok());
        for denied in [
            Action::ProjectAgentConfigure,
            Action::ProjectAgentKill,
            Action::ProjectRevisionApprove,
            Action::ProjectAuditRead,
        ] {
            let err = check_agent_key_may_act(&op, "agent-a", denied)
                .expect_err("non-runtime action must be refused");
            assert!(matches!(err, AgentumError::PermissionDenied(_)), "{err:?}");
        }
        let err = check_agent_key_may_act(&op, "agent-b", Action::ProjectAgentRead)
            .expect_err("another agent must be refused");
        assert!(matches!(err, AgentumError::PermissionDenied(_)), "{err:?}");
    }

    #[test]
    fn per_agent_gate_is_a_no_op_for_unscoped_credentials() {
        let mut op = scoped_op("agent-a");
        op.agent_scope = None;
        assert!(check_agent_key_may_act(&op, "agent-b", Action::ProjectAgentKill).is_ok());
    }

    #[test]
    fn runtime_action_set_is_minimal() {
        // Adding to this set widens what every SDK key in the field can do;
        // change it deliberately.
        assert_eq!(
            AGENT_SCOPED_KEY_ACTIONS,
            &[Action::ProjectAgentRead, Action::WorkspaceProjectEnrol]
        );
    }

    #[test]
    fn read_filters_hold_no_runtime_action() {
        // `agent_key_read_allowlist` answers deny-all because a scoped key
        // holds none of these. Granting one to scoped keys means the read
        // filters must return the key's own project instead — revisit them.
        for action in READ_FILTER_ACTIONS {
            assert!(
                !AGENT_SCOPED_KEY_ACTIONS.contains(action),
                "{action:?} is now an agent-key action; update agent_key_read_allowlist"
            );
        }
    }

    #[test]
    fn read_allowlist_is_deny_all_only_for_scoped_keys() {
        assert_eq!(
            agent_key_read_allowlist(&scoped_op("agent-a")),
            Some(HashSet::new())
        );
        let mut unscoped = scoped_op("agent-a");
        unscoped.agent_scope = None;
        assert_eq!(agent_key_read_allowlist(&unscoped), None);
    }
}

/// The per-plane read-visibility filters (`*_for_op`, `allowed_agent_ids_*`)
/// must not hand an agent-scoped key its creator's audit / session / HITL /
/// revision / endpoint-log visibility, and must answer exactly as before for
/// the creator's own unscoped key. DB-backed (skips without Postgres).
#[cfg(test)]
mod agent_scoped_key_read_filter_tests {
    use super::*;
    use crate::middleware::auth::OperatorRole;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip, Fixture};

    type Allow = Option<HashSet<String>>;

    /// Every handler-facing read filter for `op`, in a fixed order.
    async fn for_op_filters(state: &AppState, op: &OperatorIdentity) -> Vec<(&'static str, Allow)> {
        vec![
            (
                "audit",
                allowed_project_ids_for_audit_for_op(state, op)
                    .await
                    .expect("audit"),
            ),
            (
                "endpoint_audit",
                allowed_project_ids_for_endpoint_audit_for_op(state, op)
                    .await
                    .expect("endpoint_audit"),
            ),
            (
                "hitl",
                allowed_project_ids_for_hitl_for_op(state, op)
                    .await
                    .expect("hitl"),
            ),
            (
                "sessions",
                allowed_project_ids_for_sessions_for_op(state, op)
                    .await
                    .expect("sessions"),
            ),
            (
                "revisions",
                allowed_project_ids_for_revisions_for_op(state, op)
                    .await
                    .expect("revisions"),
            ),
            (
                "agents_endpoint_audit",
                allowed_agent_ids_for_endpoint_audit(state, op, &op.tenant_id)
                    .await
                    .expect("agents_endpoint_audit"),
            ),
            (
                "agents_alerts",
                allowed_agent_ids_for_alerts(state, op, &op.tenant_id)
                    .await
                    .expect("agents_alerts"),
            ),
        ]
    }

    /// The email-keyed filters the `*_for_op` forms wrap — what every
    /// credential got before the fix.
    async fn email_keyed_project_filters(
        state: &AppState,
        op: &OperatorIdentity,
    ) -> Vec<(&'static str, Allow)> {
        let (pool, email, tenant, role, platform) = (
            &state.pool,
            op.email.as_str(),
            op.tenant_id.as_str(),
            &op.role,
            op.platform_role,
        );
        vec![
            (
                "audit",
                allowed_project_ids_for_audit(pool, email, tenant, role, platform)
                    .await
                    .expect("audit"),
            ),
            (
                "endpoint_audit",
                allowed_project_ids_for_endpoint_audit(pool, email, tenant, role, platform)
                    .await
                    .expect("endpoint_audit"),
            ),
            (
                "hitl",
                allowed_project_ids_for_hitl(pool, email, tenant, role, platform)
                    .await
                    .expect("hitl"),
            ),
            (
                "sessions",
                allowed_project_ids_for_sessions(pool, email, tenant, role, platform)
                    .await
                    .expect("sessions"),
            ),
            (
                "revisions",
                allowed_project_ids_for_revisions(pool, email, tenant, role, platform)
                    .await
                    .expect("revisions"),
            ),
        ]
    }

    fn assert_all_deny_all(label: &str, got: &[(&'static str, Allow)]) {
        for (plane, allow) in got {
            assert_eq!(
                allow.as_ref(),
                Some(&HashSet::new()),
                "{label}: {plane} filter must be deny-all for an agent-scoped key"
            );
        }
    }

    /// A non-admin operator holding only a `ProjectAdmin` grant on the
    /// agent's project — the filters' grant path (no Admin+ short-circuit).
    async fn project_admin_op(state: &AppState, fx: &Fixture) -> OperatorIdentity {
        let email = "project-admin@secreads.test";
        sqlx::query(
            "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
                                      scope_kind, scope_id, granted_by_email) \
             VALUES ($1::uuid, $2, 'operator', $3, 'ProjectAdmin', 'project'::scope_kind_t, $4, $3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&fx.tenant_id)
        .bind(email)
        .bind(fx.agent_project_id.to_string())
        .execute(&state.pool)
        .await
        .expect("seed ProjectAdmin grant");
        OperatorIdentity {
            email: email.into(),
            role: OperatorRole::Viewer,
            ..fx.unscoped_op()
        }
    }

    #[tokio::test]
    async fn read_filters_deny_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("read_filters_scoped_owner").await else {
            return;
        };
        let fx = seed(&state).await;

        // Owner-role key: the email-keyed filters short-circuit to
        // "unrestricted" — that is what the scoped key used to get.
        let unscoped = fx.unscoped_op();
        for (plane, allow) in email_keyed_project_filters(&state, &unscoped).await {
            assert_eq!(allow, None, "precondition: {plane} unrestricted for Owner");
        }
        assert_all_deny_all(
            "Owner-role scoped key",
            &for_op_filters(&state, &fx.scoped_op()).await,
        );

        // Same scoped key minted with a sub-Admin role: the grant path must
        // not resolve the creator's TenantOwner/WorkspaceOwner grants either.
        let mut operator_scoped = fx.scoped_op();
        operator_scoped.role = OperatorRole::Operator;
        assert_all_deny_all(
            "Operator-role scoped key",
            &for_op_filters(&state, &operator_scoped).await,
        );

        // Creator's unscoped key: unchanged — every filter unrestricted.
        for (plane, allow) in for_op_filters(&state, &unscoped).await {
            assert_eq!(allow, None, "unscoped Owner key lost {plane} visibility");
        }
    }

    #[tokio::test]
    async fn read_filters_deny_agent_scoped_key_of_project_grant_creator() {
        let Some(state) = state_or_skip("read_filters_scoped_project_admin").await else {
            return;
        };
        let fx = seed(&state).await;
        let creator = project_admin_op(&state, &fx).await;
        let own_project: HashSet<String> = [fx.agent_project_id.to_string()].into();

        // The creator's unscoped key: identical to the email-keyed filters,
        // and narrowed to the granted project (not unrestricted, not empty).
        let before = email_keyed_project_filters(&state, &creator).await;
        let after = for_op_filters(&state, &creator).await;
        for ((plane, was), (_, now)) in before.iter().zip(after.iter()) {
            assert_eq!(was, now, "unscoped {plane} filter changed");
        }
        for (plane, allow) in &before {
            if *plane == "sessions" || *plane == "revisions" || *plane == "audit" {
                assert_eq!(
                    allow.as_ref(),
                    Some(&own_project),
                    "precondition: {plane} narrowed to the granted project"
                );
            }
        }

        // A key that creator scoped to the agent: deny-all, not the
        // creator's project set.
        let scoped = OperatorIdentity {
            agent_scope: Some(fx.sdk_agent_id.clone()),
            ..creator
        };
        assert_all_deny_all(
            "project-grant creator's scoped key",
            &for_op_filters(&state, &scoped).await,
        );
    }
}
