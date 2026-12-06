"use client"
/**
 * Workspace events page (R12c, issue #4): the shared <EventExplorer> in
 * workspace scope — `GET /workspaces/:ws/events`, gated by
 * `WorkspaceAuditRead`, every project and plane in the workspace.
 */
import { Suspense } from "react"
import { useSearchParams } from "next/navigation"

import { EventExplorer } from "@/components/events/event-explorer"
import { filtersFromSearchParams } from "@/lib/events"
import { useWorkspaceContext } from "@/contexts/workspace-context"

function AuditMount() {
  // Deep links (`?agent=`, `?session_id=`, `?event=`, …) seed the filters.
  const sp = useSearchParams()
  const { workspace } = useWorkspaceContext()
  return (
    <EventExplorer
      key={sp?.toString() ?? ""}
      scope={{ kind: "workspace", workspaceId: workspace.workspace_id }}
      initialFilters={filtersFromSearchParams(sp)}
      title="Workspace events"
      description="Every event from every project in this workspace — agents, LLM traffic and devices — newest first."
      asPageHeader
    />
  )
}

export default function WorkspaceAuditPage() {
  return (
    <Suspense>
      <AuditMount />
    </Suspense>
  )
}
