"use client"

/**
 * Cross-workspace events (R12c, issue #4): the shared <EventExplorer> in
 * tenant scope — `GET /tenant/events`, every workspace, project and plane.
 * Filtering, facet counts, totals, paging and live updates all run on the
 * server; rows carry the workspace / project name they belong to.
 *
 * Access is gated by `<ActionGate action="TenantAuditReadCrossWorkspace"
 * scope={{ kind: "tenant", id: tenantId }} fallback="hide">`.
 */

import { Suspense } from "react"
import { useSearchParams } from "next/navigation"
import { useSession } from "next-auth/react"

import { ActionGate } from "@/components/action-gate"
import { EventExplorer } from "@/components/events/event-explorer"
import { filtersFromSearchParams } from "@/lib/events"

export default function TenantAuditPage() {
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""

  return (
    <ActionGate
      action="TenantAuditReadCrossWorkspace"
      scope={{ kind: "tenant", id: tenantId }}
      fallback="hide"
    >
      <Suspense>
        <TenantExplorer />
      </Suspense>
    </ActionGate>
  )
}

function TenantExplorer() {
  const sp = useSearchParams()
  return (
    <EventExplorer
      key={sp?.toString() ?? ""}
      scope={{ kind: "tenant" }}
      initialFilters={filtersFromSearchParams(sp)}
      title="Events — all workspaces"
      description="Every event across every workspace in this tenant, newest first. Rows carry the workspace and project they belong to."
      asPageHeader
    />
  )
}
