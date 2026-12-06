"use client"

/**
 * Workspace Agents — the cross-project inventory (UX plan W3-T2, UX-29).
 *
 * The sidebar's "Agents" item, the `G A` chord (outside a project), the
 * palette's "Agents" entry and `/agents` all land here. One table of every
 * SDK agent, infrastructure agent and enrolled device in the workspace,
 * built client-side from the existing per-project agent and device lists
 * (`useWorkspaceAgentInventory`; no new backend).
 *
 * Filters live in the URL (`?status=silent`, `?plane=device`,
 * `?project=<id>`, `?q=`) so the workspace Home tiles and other pages can
 * deep-link a filtered view, and back/forward restores it.
 *
 * Replaces the interim per-project link cards from W2-T7 (the
 * `workspace-agents-*` test ids for the page, header, loading, error and
 * empty states are kept).
 */

import { Suspense, useCallback, useMemo } from "react"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { TriangleAlert } from "lucide-react"

import { AgentInventoryTable } from "@/components/agents/agent-inventory-table"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { Button } from "@/components/ui/button"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import {
  MAX_INVENTORY_PROJECTS,
  inventoryFiltersToSearch,
  parseInventoryFilters,
  projectKind,
  useWorkspaceAgentInventory,
  type InventoryFilters,
} from "@/hooks/use-workspace-agent-inventory"
import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons"
import type { Project } from "@/lib/types"

/**
 * Where "Enroll device" goes: the first endpoint project's Devices, else a
 * new project — but only for operators who may create one
 * (`WorkspaceProjectCreate`). `undefined` means "no enroll CTA".
 */
function enrollHref(
  ws: string,
  projects: ReadonlyArray<Project>,
  canCreateProject: boolean,
): string | undefined {
  const endpoint = projects.find((p) => projectKind(p) === "endpoint")
  if (endpoint) return `/workspaces/${ws}/projects/${endpoint.project_id}/devices`
  return canCreateProject ? `/workspaces/${ws}/projects/new` : undefined
}

function PartialLoadNotice({
  failed,
  onRetry,
}: {
  failed: ReadonlyArray<Project>
  onRetry: () => void
}) {
  const names = failed.map((p) => p.name).join(", ")
  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-2 rounded-lg border border-[color:var(--status-warn-border)] bg-[color:var(--status-warn-bg)] px-3 py-2 text-body text-foreground"
      data-testid="workspace-agents-partial"
    >
      <TriangleAlert className="size-4 shrink-0 text-[color:var(--status-warn-fg)]" aria-hidden />
      <span className="min-w-0 flex-1">
        Couldn&apos;t load agents from {failed.length === 1 ? "one project" : `${failed.length} projects`} ({names}).
        They&apos;re missing from this list.
      </span>
      <Button variant="outline" size="sm" onClick={onRetry}>
        Try again
      </Button>
    </div>
  )
}

function WorkspaceAgentsInventory() {
  const { workspace } = useWorkspaceContext()
  const ws = workspace.workspace_id
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()

  const filters = useMemo(() => parseInventoryFilters(searchParams), [searchParams])
  const setFilters = useCallback(
    (next: InventoryFilters) => {
      const qs = inventoryFiltersToSearch(next, searchParams ?? undefined)
      router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false })
    },
    [router, pathname, searchParams],
  )

  const inventory = useWorkspaceAgentInventory(ws)
  // "Create project" CTAs carry the same gate as the workspace Home header
  // and the sidebar / palette "New project" (WorkspaceProjectCreate). Hidden
  // while the effective actions load and on deny.
  const { actions: wsActions } = useEffectiveActions({ kind: "workspace", id: ws })
  const canCreateProject = wsActions?.has("WorkspaceProjectCreate") ?? false
  const createProjectAction = canCreateProject
    ? {
        label: "Create project",
        href: `/workspaces/${ws}/projects/new`,
        testId: "workspace-agents-create-project",
      }
    : undefined
  const { projects, rows, failedProjects, truncated, isLoading, isError, error, refetch } =
    inventory
  const enrollTo = enrollHref(ws, projects, canCreateProject)

  const noProjects = !isError && !isLoading && projects.length === 0
  const noAgents =
    !isError && !isLoading && projects.length > 0 && rows.length === 0 && failedProjects.length === 0

  return (
    <div className="flex flex-col gap-6" data-testid="workspace-agents-page">
      <PageHeader
        icon={ENTITY_ICONS.agent}
        title="Agents"
        description={`Every agent and enrolled device in ${workspace.name}.`}
        testId="workspace-agents-header"
      />

      {isError ? (
        <ErrorState
          title="Couldn't load projects"
          description="The project list for this workspace didn't load. Try again in a moment."
          details={error instanceof Error ? error : undefined}
          onRetry={refetch}
          testId="workspace-agents-error"
        />
      ) : isLoading && projects.length === 0 ? (
        <PageSkeleton variant="content" testId="workspace-agents-loading" />
      ) : noProjects ? (
        <EmptyState
          variant="page"
          icon={ENTITY_ICONS.agent}
          title="No agents yet"
          description={
            wsActions !== undefined && !canCreateProject
              ? "Agents belong to projects, and this workspace has none yet. Ask a workspace owner or admin to create one."
              : "Agents belong to projects. Create a project to connect an agent with the Lupid SDK or enroll devices."
          }
          primaryAction={createProjectAction}
          testId="workspace-agents-empty"
        />
      ) : noAgents ? (
        <EmptyState
          variant="page"
          icon={ENTITY_ICONS.agent}
          title="No agents yet"
          description="Connect an agent with the Lupid SDK, or enroll a laptop or server to govern the agents running on it."
          primaryAction={createProjectAction}
          secondaryAction={
            enrollTo
              ? {
                  label: "Enroll device",
                  href: enrollTo,
                  icon: PLANE_ICONS.endpoint,
                  testId: "workspace-agents-enroll-device",
                }
              : undefined
          }
          testId="workspace-agents-empty"
        />
      ) : (
        <>
          {failedProjects.length > 0 && (
            <PartialLoadNotice failed={failedProjects} onRetry={refetch} />
          )}
          {truncated && (
            <p className="text-meta text-fg-secondary" data-testid="workspace-agents-truncated">
              Showing agents from the first {MAX_INVENTORY_PROJECTS} of {projects.length} projects.
              Open a project to see the agents in the rest.
            </p>
          )}
          <div data-testid="workspace-agents-list">
            <AgentInventoryTable
              workspaceId={ws}
              rows={rows}
              projects={projects}
              filters={filters}
              onFiltersChange={setFilters}
              loading={isLoading}
            />
          </div>
        </>
      )}
    </div>
  )
}

export default function WorkspaceAgentsPage() {
  return (
    <Suspense fallback={<PageSkeleton variant="content" testId="workspace-agents-loading" />}>
      <WorkspaceAgentsInventory />
    </Suspense>
  )
}
