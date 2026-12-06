"use client"

/**
 * Workspace Home page (UX overhaul W3-T1).
 *
 * Mounts `<WorkspaceOverview>`: the get-started checklist, the page
 * header, the "Needs attention" KPI tiles, the compact trend + attention
 * list, and the project cards. The posture *details* (full observability
 * page) live on `/posture`. Surrounding chrome (sidebar, section tabs,
 * `PageContainer`) is owned by `layout.tsx`.
 *
 * Gated on `WorkspaceRead` (mirrors the Overview tab gate in
 * `components/workspace-tab-strip.tsx`).
 */

import { useWorkspaceContext } from "@/contexts/workspace-context"
import { ActionGate } from "@/components/action-gate"
import { WorkspaceOverview } from "@/components/workspace/workspace-overview"

export default function WorkspaceHomePage() {
  const { workspace } = useWorkspaceContext()
  return (
    <ActionGate
      action="WorkspaceRead"
      scope={{ kind: "workspace", id: workspace.workspace_id }}
      fallback="hide"
    >
      <WorkspaceOverview workspace={workspace} />
    </ActionGate>
  )
}
