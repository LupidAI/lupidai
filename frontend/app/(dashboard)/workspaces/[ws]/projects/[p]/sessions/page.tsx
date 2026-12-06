"use client"

import { useSearchParams } from "next/navigation"

import { SessionsPanel } from "@/components/sessions/sessions-panel"
import { useProjectContext } from "@/contexts/project-context"

// Re-exported so existing consumers (and the LOG-FE2 unit test that imports
// `SessionCustomerCell` from this page path) keep resolving. The cell now
// lives in the shared panel (SUC-UI-2).
export { SessionCustomerCell } from "@/components/sessions/sessions-panel"

export default function SessionsPage() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically. The project Sessions page renders the
  // shared panel with default props (no explicit `agentId`, not embedded), so
  // it scopes to the project's single agent exactly as before.
  //
  // `?agent=<id>` scopes the panel to that agent instead — the agent page's
  // Sessions deep link and its legacy `?tab=sessions` redirect land here, so a
  // device agent opened from the agent page keeps showing its OWN sessions
  // (the old embedded agent tab passed `agentId={id}` the same way).
  const { project } = useProjectContext()
  const agentId = useSearchParams()?.get("agent") || undefined
  return (
    <SessionsPanel
      ws={project.workspace_id}
      p={project.project_id}
      agentId={agentId}
    />
  )
}
