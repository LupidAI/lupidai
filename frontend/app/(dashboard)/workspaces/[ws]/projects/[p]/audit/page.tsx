"use client"
/**
 * Project events page (R12c, issue #4): the shared <EventExplorer> over every
 * plane (SDK, LLM proxy, endpoint) for this project, plus the project-scope
 * integrity tools. The workspace rollup lives at `/workspaces/[ws]/audit`.
 */
import { Suspense } from "react"
import { useSearchParams } from "next/navigation"

import { ChainBrokenBanner } from "@/components/audit/chain-posture"
import { EventExplorer } from "@/components/events/event-explorer"
import { filtersFromSearchParams } from "@/lib/events"
import { CHAIN_BREAK_ANCHOR, ProjectAuditTools, useChainPosture } from "@/components/events/project-audit-tools"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"

function AuditMount() {
  // Deep links (`?agent=`, `?session_id=`, `?event=`, …) seed the filters.
  const sp = useSearchParams()
  const { project } = useProjectContext()
  const { workspace } = useWorkspaceContext()
  const { posture, verify } = useChainPosture(workspace.workspace_id, project.project_id)
  return (
    // The `events` destination bleeds (no max-width → the explorer's facet
    // rail + table stay full-width) but PageContainer then drops its gutter
    // too, so this page re-adds the standard one (Principle 6, W2P-T3): the
    // page header and facet rail line up with every other page.
    <div className="flex flex-col gap-3 px-4 py-5 md:px-6">
      {/* The integrity badge in the toolbar links here when the chain is broken. */}
      <div id={CHAIN_BREAK_ANCHOR} className="scroll-mt-20 empty:hidden">
        <ChainBrokenBanner state={posture} />
      </div>
      <EventExplorer
        key={sp?.toString() ?? ""}
        initialFilters={filtersFromSearchParams(sp)}
        scope={{ kind: "project", workspaceId: workspace.workspace_id, projectId: project.project_id }}
        title="Events"
        description={`Every event from ${project.name || "this project"}'s agent, LLM traffic and devices, newest first. Verify the audit chain or export a CSV from the toolbar.`}
        asPageHeader
        tools={
          <ProjectAuditTools
            workspaceId={workspace.workspace_id}
            projectId={project.project_id}
            posture={posture}
            onVerify={() => verify.mutate()}
            verifying={verify.isPending}
          />
        }
      />
    </div>
  )
}

export default function AuditPage() {
  return (
    <Suspense>
      <AuditMount />
    </Suspense>
  )
}
