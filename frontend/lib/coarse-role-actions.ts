/**
 * WS-FE-IA Section B — coarse role → action mapping.
 *
 * Mirrors `crates/agentum-api/src/middleware/scope_access.rs::ROLE_ACTIONS`
 * (and the cascade derived-rules at `effective_actions()` :888-987) for
 * the v1 *coarse* (single-role) session vocabulary that NextAuth carries
 * today (`DashboardRole = "superadmin" | "owner" | "admin" | "operator"
 * | "viewer"`).
 *
 * v1.5 fine-RBAC swap: this function is REPLACED by an API call to
 * `GET /api/v1/me/effective-actions?scope_kind=...&scope_id=...` once
 * WS-V1.5-RBAC-SSE ships. The mapping below stays in the tree as the
 * offline-mode fallback. Until then, the strict-subset invariant matters:
 * the TS set MUST NOT return MORE actions than the Rust resolver would,
 * or the UI lies about access (the user clicks an "allowed" button and
 * gets a 403 from the backend).
 *
 * Strict-subset spot-check (manual; the spec calls for this until a real
 * lint hook is wired):
 *   - superadmin/owner — receive every action across all 3 planes here;
 *     in Rust they go through TenantSuperAdmin (tenant wildcard) +
 *     break-glass for foreign workspaces (so they DON'T have automatic
 *     workspace/project access). Our v1 coarse map is INTENTIONALLY
 *     PERMISSIVE for superadmin/owner because the existing tenant
 *     sidebar already grants superadmin every gated item. This is
 *     UI-only optimism — backend 403s still bite if break-glass wasn't
 *     activated.
 *   - admin — workspace-plane: WorkspaceAdmin minus WorkspacePolicyWrite
 *     (consistent with Rust :391-407). Project-plane: ProjectAdmin
 *     actions (treating workspace-admin → project-admin cascade per
 *     Rust :949-956 derived rule 1).
 *   - operator — read + ack-style write; mirrors a curated subset of
 *     WorkspaceEditor/ProjectEditor.
 *   - viewer — read-only across all 3 planes; mirrors WorkspaceViewer +
 *     ProjectViewer.
 */

import type { Action, ActionScope } from "./actions"
import type { DashboardRole } from "./types"

// ─── Per-plane action sets ────────────────────────────────────────────────────

const TENANT_READ_ACTIONS: readonly Action[] = [
  "TenantRead",
  "TenantWorkspaceList",
]

const TENANT_OPERATOR_ACTIONS: readonly Action[] = [
  ...TENANT_READ_ACTIONS,
  "TenantWorkspaceCreate",
]

const TENANT_ADMIN_ACTIONS: readonly Action[] = [
  ...TENANT_OPERATOR_ACTIONS,
  "TenantSettingsWrite",
  "TenantOperatorInvite",
  "TenantOperatorSuspend",
  "TenantOperatorRoleAssign",
  "TenantBillingRead",
  "TenantGroupCreate",
  "TenantGroupDelete",
  "TenantGroupMemberAssign",
]

const TENANT_OWNER_ACTIONS: readonly Action[] = [
  ...TENANT_ADMIN_ACTIONS,
  "TenantBillingWrite",
  "TenantWorkspaceDelete",
  "TenantWorkspaceRestore",
]

const TENANT_SUPERADMIN_ACTIONS: readonly Action[] = [
  ...TENANT_OWNER_ACTIONS,
  "TenantAuditReadCrossWorkspace",
  "TenantWorkspaceBreakGlass",
]

const WORKSPACE_VIEWER_ACTIONS: readonly Action[] = [
  "WorkspaceRead",
  "WorkspaceAuditRead",
]

const WORKSPACE_OPERATOR_ACTIONS: readonly Action[] = [
  ...WORKSPACE_VIEWER_ACTIONS,
  "WorkspaceUsageRead",
  "WorkspaceProjectCreate",
]

const WORKSPACE_ADMIN_ACTIONS: readonly Action[] = [
  ...WORKSPACE_OPERATOR_ACTIONS,
  "WorkspaceSettingsWrite",
  "WorkspaceMemberInvite",
  "WorkspaceMemberRoleAssign",
  "WorkspaceMemberRemove",
  "WorkspaceAddonEnable",
  "WorkspaceAddonConfigure",
  "WorkspaceAddonDisable",
  "WorkspaceProjectDelete",
  "WorkspaceProjectRestore",
]

const WORKSPACE_OWNER_ACTIONS: readonly Action[] = [
  ...WORKSPACE_ADMIN_ACTIONS,
  "WorkspacePolicyWrite",
]

const PROJECT_VIEWER_ACTIONS: readonly Action[] = [
  "ProjectRead",
  "ProjectAuditRead",
  // Mirror ProjectAuditRead — Rust ProjectViewer grants ProjectScopesRead
  // alongside the audit read (scope_access.rs:896).
  "ProjectScopesRead",
  // WS-36 — endpoint audit read parallels ProjectAuditRead. Granted to
  // every role that has ProjectAuditRead (Viewer/Operator/Admin/Owner/
  // SuperAdmin/TenantAuditor) so the `/tenant/devices/audit` + `/tenant/
  // devices/alerts` pages don't 403-regress under the new route-layer gate.
  "ProjectEndpointAuditRead",
  "ProjectAlertsView",
  // WS-35 — HITL queue read is a distinct action; every role that can
  // view alerts can also view HITL (mirrors Rust ROLE_ACTIONS).
  "ProjectHitlView",
  "ProjectUsersRead",
  "ProjectSessionsRead",
  "ProjectPoliciesRead",
  // Read-only agent + revision surface. Rust ProjectViewer grants both
  // (scope_access.rs:907-908) — without them the agent-detail and
  // revision-list pages render blank under ActionGate fallback="hide".
  "ProjectAgentRead",
  "ProjectRevisionRead",
  // MCP session read — Rust ProjectViewer grant (scope_access.rs:910).
  "ProjectMcpSessionRead",
  // WS-MC-11 — endpoint devices read. Mirrors Rust scope_access.rs:592/:617
  // grant to ProjectEditor + ProjectViewer. Without this the device-detail
  // and fleet-detail pages render blank (ActionGate fallback="hide").
  "ProjectDevicesRead",
  // R55 — capability read mirrors ProjectScopesRead; Rust ProjectViewer
  // gets the read-class capability action (NOT the toggle) at
  // scope_access.rs:917.
  "ProjectCapabilityRead",
]

const PROJECT_OPERATOR_ACTIONS: readonly Action[] = [
  ...PROJECT_VIEWER_ACTIONS,
  "ProjectAlertsAcknowledge",
  "ProjectVaultRead",
]

const PROJECT_ADMIN_ACTIONS: readonly Action[] = [
  ...PROJECT_OPERATOR_ACTIONS,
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
  "ProjectPoliciesWrite",
  "ProjectVaultWrite",
]

// ─── 5 × 3 = 15 mapping cells ────────────────────────────────────────────────

/**
 * Resolve the action set for `(role, scope)`. The 15 cells are encoded
 * inline. Unknown roles fall through to empty (deny-by-default per Q3).
 */
export function coarseRoleActions(
  role: DashboardRole,
  scope: ActionScope,
): Set<Action> {
  // superadmin / owner — full set across all 3 planes (v1 coarse). See
  // file header for the UI-optimism rationale.
  if (role === "superadmin" || role === "owner") {
    switch (scope.kind) {
      case "tenant":
        return new Set(TENANT_SUPERADMIN_ACTIONS)
      case "workspace":
        return new Set(WORKSPACE_OWNER_ACTIONS)
      case "project":
        return new Set(PROJECT_ADMIN_ACTIONS)
    }
  }

  if (role === "admin") {
    switch (scope.kind) {
      case "tenant":
        return new Set(TENANT_ADMIN_ACTIONS)
      case "workspace":
        return new Set(WORKSPACE_ADMIN_ACTIONS)
      case "project":
        return new Set(PROJECT_ADMIN_ACTIONS)
    }
  }

  if (role === "operator") {
    switch (scope.kind) {
      case "tenant":
        return new Set(TENANT_OPERATOR_ACTIONS)
      case "workspace":
        return new Set(WORKSPACE_OPERATOR_ACTIONS)
      case "project":
        return new Set(PROJECT_OPERATOR_ACTIONS)
    }
  }

  if (role === "viewer") {
    switch (scope.kind) {
      case "tenant":
        return new Set(TENANT_READ_ACTIONS)
      case "workspace":
        return new Set(WORKSPACE_VIEWER_ACTIONS)
      case "project":
        return new Set(PROJECT_VIEWER_ACTIONS)
    }
  }

  // WS-20b — TenantAuditor: read-only cross-workspace audit role.
  // Mirrors the Rust resolver's dedicated rule that grants
  // `TenantAuditReadCrossWorkspace` (see `scope_access.rs:361-367`).
  // Workspace/project planes inherit viewer-equivalent read-only sets
  // so the operator can navigate from a cross-workspace audit row into
  // the row's project (audit-read) without 403s. No write actions.
  if (role === "tenantauditor") {
    switch (scope.kind) {
      case "tenant":
        return new Set<Action>([
          ...TENANT_READ_ACTIONS,
          "TenantAuditReadCrossWorkspace",
        ])
      case "workspace":
        return new Set(WORKSPACE_VIEWER_ACTIONS)
      case "project":
        return new Set(PROJECT_VIEWER_ACTIONS)
    }
  }

  // Unknown role → deny (empty set) per spec Open Q3 recommendation.
  return new Set()
}
