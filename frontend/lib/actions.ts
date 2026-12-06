/**
 * Action vocabulary.
 *
 * SOURCE OF TRUTH is the Rust enum at
 *   crates/agentum-api/src/middleware/scope_access.rs (71 variants). MCP
 *   server CRUD stays tenant-shared and gates on `TenantSettingsWrite`
 *   (there are no per-project MCP-server actions). `TenantAuditWrite`
 *   gates write-class tenant-cross audit ops (legal-holds open/release,
 *   incident-snapshots create, capture-trigger create/delete, and
 *   `POST /audit/integrity/rotate-key/:tenant_id`), distinct from the
 *   read-class `TenantAuditReadCrossWorkspace` gate.
 * rendered as Debug form (PascalCase) by `GET /api/v1/_meta/actions`
 * (`crates/agentum-api/src/routes/meta.rs` uses `format!("{a:?}")`).
 *
 * The vocabulary fixture at
 *   frontend/lib/__fixtures__/action-vocabulary.json
 * is the checked-in snapshot of the live `/_meta/actions` response. The
 * lint hook at
 *   frontend/scripts/check-action-vocabulary.mjs
 * diffs this file against the fixture and fails the build on drift.
 *
 * IMPORTANT: action strings are PascalCase, NOT dot-notation. Mirror the
 * Rust enum exactly — `"ProjectPolicyWrite"`, NOT `"project.policy.write"`.
 *
 * v1 vs v1.5:
 *   - v1 (today): the `<ActionGate>` component derives its allow/deny
 *     decision from `useEffectiveActions(scope)`, which in v1 reads the
 *     legacy single `DashboardRole` off the NextAuth session.
 *   - v1.5: same component, same vocabulary — the hook is swapped to call
 *     `GET /api/v1/me/effective-actions` via TanStack Query. No component
 *     change needed.
 */

export type ScopeKind = "tenant" | "workspace" | "project"

/** All 79 actions, PascalCase per backend Debug rendering. */
export type Action =
  // Tenant plane (18) — scope_access.rs
  | "TenantRead"
  | "TenantSettingsWrite"
  | "TenantOperatorInvite"
  | "TenantOperatorSuspend"
  | "TenantOperatorRoleAssign"
  | "TenantBillingRead"
  | "TenantBillingWrite"
  | "TenantGroupCreate"
  | "TenantGroupDelete"
  | "TenantGroupMemberAssign"
  | "TenantAuditReadCrossWorkspace"
  // Write-class tenant-cross audit ops (legal-holds open/release,
  // incident-snapshots create, capture create/delete, integrity
  // rotate-key).
  | "TenantAuditWrite"
  | "TenantWorkspaceCreate"
  | "TenantWorkspaceDelete"
  | "TenantWorkspaceRestore"
  | "TenantWorkspaceBreakGlass"
  | "TenantWorkspaceList"
  // Tenant policy management cluster.
  | "TenantPolicyManage"
  // Workspace plane (20) — scope_access.rs
  | "WorkspaceRead"
  | "WorkspaceSettingsWrite"
  | "WorkspacePolicyWrite"
  | "WorkspaceMemberInvite"
  | "WorkspaceMemberRoleAssign"
  | "WorkspaceMemberRemove"
  | "WorkspaceAddonEnable"
  | "WorkspaceAddonConfigure"
  | "WorkspaceAddonDisable"
  | "WorkspaceProjectCreate"
  | "WorkspaceProjectDelete"
  | "WorkspaceProjectRestore"
  | "WorkspaceProjectEnrol"
  | "WorkspaceAuditRead"
  | "WorkspaceUsageRead"
  // Read the workspace access provenance panel.
  | "WorkspaceAccessRead"
  // Workspace-aggregate alerts, HITL, and orphan-detect surfaces.
  | "WorkspaceAlertsView"
  | "WorkspaceAlertsBulkTransition"
  | "WorkspaceHitlView"
  | "WorkspaceOrphanDetect"
  // Project plane (41) — scope_access.rs. Order mirrors the live
  // ALL_ACTIONS / the fixture verbatim; the lint hook is order-sensitive.
  | "ProjectRead"
  | "ProjectSettingsWrite"
  | "ProjectMemberInvite"
  | "ProjectMemberRoleAssign"
  | "ProjectMemberRemove"
  | "ProjectAddonEnable"
  | "ProjectAddonConfigure"
  | "ProjectAddonDisable"
  | "ProjectAgentOnboard"
  | "ProjectAgentConfigure"
  | "ProjectAgentPolicyEdit"
  | "ProjectAgentSuspend"
  | "ProjectAgentKill"
  // Read counterpart for the agent detail / schema / reach / per-agent
  // audit tabs.
  | "ProjectAgentRead"
  | "ProjectAuditRead"
  // Destructive project-scoped audit ops (audit/prune); Admin-only.
  | "ProjectAuditWrite"
  // List scope_index values for the agent. Backend gate matches the rust
  // `Action::ProjectScopesRead` middleware (mirrors ProjectAuditRead
  // resolution).
  | "ProjectScopesRead"
  | "ProjectAlertsView"
  | "ProjectAlertsAcknowledge"
  // Write postmortem notes on a firing. Split off
  // `ProjectAlertsAcknowledge` so a tenant can later separate "can ack
  // alerts" from "can write postmortems".
  | "ProjectAlertsNotes"
  | "ProjectHitlView"
  | "ProjectEndpointAuditRead"
  | "ProjectUsersRead"
  | "ProjectSessionsRead"
  | "ProjectPoliciesRead"
  | "ProjectPoliciesWrite"
  | "ProjectVaultRead"
  | "ProjectVaultWrite"
  // Read the project access provenance panel.
  | "ProjectAccessRead"
  // Mint short-lived revision push tokens.
  | "ProjectRevisionPush"
  // Revision lifecycle. Strict alphabetic order inside the block; the
  // lint hook is order-sensitive against the Rust ALL_ACTIONS.
  | "ProjectRevisionApply"
  | "ProjectRevisionApprove"
  | "ProjectRevisionRead"
  | "ProjectRevisionReject"
  | "ProjectRevisionRollback"
  // MCP session reads. There are no per-project MCP-server actions: MCP
  // server CRUD stays tenant-shared and gates on `TenantSettingsWrite`.
  | "ProjectMcpSessionRead"
  | "ProjectDevicesRead"
  | "ProjectDevicesWrite"
  // Spec-3 per-scope capability registry (R34/R55): read gates the tab,
  // toggle gates the write affordance.
  | "ProjectCapabilityRead"
  | "ProjectCapabilityToggle"
  // Project-scoped API-key self-service (R55): mint/list/revoke/rotate the
  // project agent's keys.
  | "ProjectKeyManage"

/**
 * Iteration order matches `ALL_ACTIONS` const in scope_access.rs verbatim.
 * The lint check at `scripts/check-action-vocabulary.mjs` diffs this
 * constant against the JSON fixture, so the ordering MUST be stable.
 */
export const ALL_ACTIONS: readonly Action[] = [
  // Tenant
  "TenantRead",
  "TenantSettingsWrite",
  "TenantOperatorInvite",
  "TenantOperatorSuspend",
  "TenantOperatorRoleAssign",
  "TenantBillingRead",
  "TenantBillingWrite",
  "TenantGroupCreate",
  "TenantGroupDelete",
  "TenantGroupMemberAssign",
  "TenantAuditReadCrossWorkspace",
  "TenantAuditWrite",
  "TenantWorkspaceCreate",
  "TenantWorkspaceDelete",
  "TenantWorkspaceRestore",
  "TenantWorkspaceBreakGlass",
  "TenantWorkspaceList",
  "TenantPolicyManage",
  // Workspace
  "WorkspaceRead",
  "WorkspaceSettingsWrite",
  "WorkspacePolicyWrite",
  "WorkspaceMemberInvite",
  "WorkspaceMemberRoleAssign",
  "WorkspaceMemberRemove",
  "WorkspaceAddonEnable",
  "WorkspaceAddonConfigure",
  "WorkspaceAddonDisable",
  "WorkspaceProjectCreate",
  "WorkspaceProjectDelete",
  "WorkspaceProjectRestore",
  "WorkspaceProjectEnrol",
  "WorkspaceAuditRead",
  "WorkspaceUsageRead",
  "WorkspaceAccessRead",
  "WorkspaceAlertsView",
  "WorkspaceAlertsBulkTransition",
  "WorkspaceHitlView",
  "WorkspaceOrphanDetect",
  // Project
  "ProjectRead",
  "ProjectSettingsWrite",
  "ProjectMemberInvite",
  "ProjectMemberRoleAssign",
  "ProjectMemberRemove",
  "ProjectAddonEnable",
  "ProjectAddonConfigure",
  "ProjectAddonDisable",
  "ProjectAgentOnboard",
  "ProjectAgentConfigure",
  "ProjectAgentPolicyEdit",
  "ProjectAgentSuspend",
  "ProjectAgentKill",
  "ProjectAgentRead",
  "ProjectAuditRead",
  "ProjectAuditWrite",
  "ProjectScopesRead",
  "ProjectAlertsView",
  "ProjectAlertsAcknowledge",
  "ProjectAlertsNotes",
  "ProjectHitlView",
  "ProjectEndpointAuditRead",
  "ProjectUsersRead",
  "ProjectSessionsRead",
  "ProjectPoliciesRead",
  "ProjectPoliciesWrite",
  "ProjectVaultRead",
  "ProjectVaultWrite",
  "ProjectAccessRead",
  "ProjectRevisionPush",
  "ProjectRevisionApply",
  "ProjectRevisionApprove",
  "ProjectRevisionRead",
  "ProjectRevisionReject",
  "ProjectRevisionRollback",
  "ProjectMcpSessionRead",
  "ProjectDevicesRead",
  "ProjectDevicesWrite",
  "ProjectCapabilityRead",
  "ProjectCapabilityToggle",
  "ProjectKeyManage",
] as const

/**
 * Resource scope used by `<ActionGate>` and `useEffectiveActions`.
 * `id` is a UUID for workspace/project scopes; for tenant scope it is the
 * caller's tenant_id (UUID).
 */
export interface ActionScope {
  kind: ScopeKind
  id: string
}

/**
 * Plane an action targets, derived from the PascalCase prefix. Mirrors
 * `Action::plane()` at `scope_access.rs:185-241`.
 */
export function actionPlane(a: Action): ScopeKind {
  if (a.startsWith("Tenant")) return "tenant"
  if (a.startsWith("Workspace")) return "workspace"
  return "project"
}
