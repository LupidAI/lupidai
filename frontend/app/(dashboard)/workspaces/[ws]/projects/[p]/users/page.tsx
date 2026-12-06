"use client"

/**
 * /workspaces/[ws]/projects/[p]/users — primary surface, project-scoped.
 *
 * Thin wrapper over the shared `<UsersPanel>` (SUC-UI-2). The panel body
 * (KPI strip → filter strip → cohort heatmap → active grid + recent users →
 * drawer) is reused by the agent submodule Users tab so the two views no
 * longer diverge.
 */

import { useSearchParams } from "next/navigation"

import { UsersPanel } from "@/components/users/users-panel"
import { useProjectContext } from "@/contexts/project-context"

export default function UsersPage() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically. Default props (no explicit `agentId`,
  // not embedded) scope to the project's single agent exactly as before.
  //
  // `?agent=<id>` scopes the panel to that agent instead — the agent page's
  // Users deep link and its legacy `?tab=users` redirect land here, so a
  // device agent opened from the agent page keeps showing its OWN end users
  // (the old embedded agent tab passed `agentId={id}` the same way).
  const { project } = useProjectContext()
  const agentId = useSearchParams()?.get("agent") || undefined
  return (
    <UsersPanel
      ws={project.workspace_id}
      p={project.project_id}
      agentId={agentId}
    />
  )
}
