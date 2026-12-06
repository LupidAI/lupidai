import { describe, it, expect } from "vitest"

import actionVocabulary from "@/lib/__fixtures__/action-vocabulary.json"
import { coarseRoleActions } from "@/lib/coarse-role-actions"
import type { Action, ActionScope } from "@/lib/actions"

type VocabEntry = { action: Action; plane: "tenant" | "workspace" | "project" }

const VOCAB = actionVocabulary as VocabEntry[]

// Read-actions follow the `*Read` / `*View` suffix convention. The viewer
// role for each plane is the strictest subset that the Rust resolver grants;
// every read action in the vocabulary should be reachable by a viewer unless
// explicitly opted out below.
//
// Opt-outs exist only when Rust's ROLE_ACTIONS withholds the read from the
// plane's Viewer role (e.g. access-list reads are admin-gated). Add an entry
// with a one-line justification.
const VIEWER_EXCLUDED: Record<VocabEntry["plane"], readonly Action[]> = {
  tenant: [
    // TenantAuditReadCrossWorkspace is gated to TenantAuditor (its own
    // dedicated role), not the plain viewer.
    "TenantAuditReadCrossWorkspace",
    // TenantBillingRead is admin-tier in Rust ROLE_ACTIONS.
    "TenantBillingRead",
  ],
  workspace: [
    // WorkspaceAccessRead — viewing the member roster is admin-only in Rust.
    "WorkspaceAccessRead",
    // WorkspaceUsageRead is operator-tier (cost/usage data), not viewer.
    "WorkspaceUsageRead",
    // WorkspaceAlertsView is Editor-tier in Rust ROLE_ACTIONS — the
    // workspace-aggregate alerts view is promoted alongside WorkspaceUsageRead
    // (scope_access.rs:822), NOT granted to the plain WorkspaceViewer.
    "WorkspaceAlertsView",
    // WorkspaceHitlView is Admin-and-up in Rust — the workspace-aggregate HITL
    // view stays reserved to Admin/Owner (scope_access.rs:769/:797), unlike its
    // project-plane counterpart which every project role gets.
    "WorkspaceHitlView",
  ],
  project: [
    // ProjectAccessRead — viewing the member roster is admin-only in Rust.
    "ProjectAccessRead",
    // ProjectVaultRead is operator-tier (secret material), not viewer.
    "ProjectVaultRead",
  ],
}

const READ_SUFFIX = /(Read|View|List)$/

const VIEWER_SCOPE: Record<VocabEntry["plane"], ActionScope> = {
  tenant: { kind: "tenant", id: "tenant-test" },
  workspace: { kind: "workspace", id: "ws-test" },
  project: { kind: "project", id: "proj-test" },
}

describe("coarse-role-actions drift guard", () => {
  it.each(["tenant", "workspace", "project"] as const)(
    "every read action in the %s plane is granted to its viewer role (or explicitly excluded)",
    (plane) => {
      const viewerSet = coarseRoleActions("viewer", VIEWER_SCOPE[plane])
      const excluded = new Set<Action>(VIEWER_EXCLUDED[plane])

      const missing = VOCAB.filter(
        (entry) =>
          entry.plane === plane &&
          READ_SUFFIX.test(entry.action) &&
          !excluded.has(entry.action) &&
          !viewerSet.has(entry.action),
      ).map((entry) => entry.action)

      // If this fires, either:
      //   1. add the action to its plane's *_VIEWER_ACTIONS in
      //      coarse-role-actions.ts (TS drifted from Rust ROLE_ACTIONS), or
      //   2. add it to VIEWER_EXCLUDED above with a justification (Rust
      //      intentionally withholds the read from the Viewer role).
      expect(missing).toEqual([])
    },
  )

  it("ProjectDevicesRead is granted to project viewers (WS-MC-11 regression)", () => {
    const viewerSet = coarseRoleActions("viewer", VIEWER_SCOPE.project)
    expect(viewerSet.has("ProjectDevicesRead")).toBe(true)
  })
})
