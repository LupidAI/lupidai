"use client"

/**
 * Project access provenance (UX-52).
 *
 * Read-only view of every person with an effective role on the project,
 * and how they got it (direct / group / inherited from the workspace or
 * tenant). Backed by `GET /api/v1/workspaces/{ws}/projects/{p}/access` via
 * `api.projects.access.list(ws, p)`. The cascade itself is explained once,
 * on the Members tab.
 */

import { useQuery } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { useParams } from "next/navigation"

import { AccessTable } from "@/components/access/access-table"
import { PageHeader } from "@/components/page-header"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"

export default function ProjectAccessPage() {
  const params = useParams<{ ws: string; p: string }>()
  const ws = params?.ws
  const p = params?.p
  const { workspace } = useWorkspaceContext()
  const { user } = useAuth()

  const { data, isLoading } = useQuery({
    queryKey: ["projects", ws, p, "access"],
    queryFn: () => api.projects.access.list(ws as string, p as string),
    enabled: !!ws && !!p,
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

  // Cascade rows carry a project role when they come from the workspace
  // and a tenant role when the workspace cascades tenant roles.
  const inheritedFrom = (row: { role: string }) =>
    row.role.startsWith("Project")
      ? `workspace ${workspace.name}`
      : tenantName
        ? `tenant ${tenantName}`
        : "the tenant"

  return (
    <div className="flex flex-col gap-4" data-testid="project-access-page">
      <PageHeader
        icon={ENTITY_ICONS.access}
        title="Access provenance"
        description={
          <span data-testid="access-provenance-caption">
            Who has a role on this project, and how they got it. Read-only;
            change roles on Members.
          </span>
        }
        testId="project-access-header"
      />
      {isLoading ? (
        <div className="flex items-center gap-2 py-10 text-sm text-fg-secondary">
          <Loader2 className="size-4 animate-spin" aria-hidden />
          Loading access…
        </div>
      ) : (
        <AccessTable rows={data?.rows ?? []} inheritedFrom={inheritedFrom} />
      )}
    </div>
  )
}
