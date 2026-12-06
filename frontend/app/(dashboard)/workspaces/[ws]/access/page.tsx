"use client"

/**
 * Workspace access provenance (UX-52).
 *
 * Read-only view of every person with an effective role on the workspace,
 * and how they got it (direct / group / inherited from the tenant). Backed
 * by `GET /api/v1/workspaces/{ws}/access` via `api.workspaces.access.list`.
 * The cascade itself is explained once, on the Members tab.
 */

import { useQuery } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { useParams } from "next/navigation"

import { AccessTable } from "@/components/access/access-table"
import { PageHeader } from "@/components/page-header"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"

export default function WorkspaceAccessPage() {
  const params = useParams<{ ws: string }>()
  const ws = params?.ws
  const { user } = useAuth()

  const { data, isLoading } = useQuery({
    queryKey: ["workspaces", ws, "access"],
    queryFn: () => api.workspaces.access.list(ws as string),
    enabled: !!ws,
  })

  // Same key as the top-bar crumb, so this is a cache hit.
  const tenantId = user?.tenant_id
  const tenantQ = useQuery({
    queryKey: ["tenant", tenantId],
    queryFn: () => api.tenant.get(tenantId as string),
    enabled: !!tenantId,
    staleTime: 60 * 60 * 1000,
  })
  const tenantName = tenantQ.data?.name

  return (
    <div className="flex flex-col gap-4" data-testid="workspace-access-page">
      <PageHeader
        icon={ENTITY_ICONS.access}
        title="Access provenance"
        description={
          <span data-testid="access-provenance-caption">
            Who has a role on this workspace, and how they got it. Read-only;
            change roles on Members.
          </span>
        }
        testId="workspace-access-header"
      />
      {isLoading ? (
        <div className="flex items-center gap-2 py-10 text-sm text-fg-secondary">
          <Loader2 className="size-4 animate-spin" aria-hidden />
          Loading access…
        </div>
      ) : (
        <AccessTable
          rows={data?.rows ?? []}
          inheritedFrom={() => (tenantName ? `tenant ${tenantName}` : "the tenant")}
        />
      )}
    </div>
  )
}
