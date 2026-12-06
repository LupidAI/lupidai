"use client"

/**
 * Workspace picker (post-login landing when there is no last workspace).
 *
 * Renders a grid of `WorkspaceCard`s with a role-conditional create CTA and
 * an empty-state fallback. Live data via `api.workspaces.list`.
 *
 * Single-workspace forward (UX plan W3-T2, §3e): an operator with exactly
 * one workspace has nothing to pick, so the page `router.replace`s into it.
 * `?pick=1` shows the picker anyway (for the "Workspaces" entry points that
 * mean "show me the list").
 *
 * Cards lead with the workspace name, the humanised role ("Owner",
 * "Admin (via tenant)") and a status row (projects, agents, devices,
 * pending approvals); the slug is only in the name's tooltip. The agent
 * and device counts are the workspace Agents page's numbers (W3P-T2).
 *
 * Scaling: search + pagination are SERVER-driven (`q` / `limit` / `offset`).
 * A tenant with hundreds of workspaces never ships them all to the browser,
 * and the backend computes the heavy per-row counts only for the page slice.
 * `total` from the response drives the page math.
 */

import Link from "next/link"
import { Suspense, useEffect, useState } from "react"
import { useRouter, useSearchParams } from "next/navigation"
import { keepPreviousData, useQueries, useQuery } from "@tanstack/react-query"
import { ChevronLeft, ChevronRight, Plus, Search, X } from "lucide-react"

import { api } from "@/lib/api"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { Chip } from "@/components/chip"
import { PageContainer } from "@/components/page-container"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { buttonVariants } from "@/components/ui/button"
import { StatusBadge } from "@/components/ui/status-badge"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import {
  isDeviceAgent,
  MAX_INVENTORY_PROJECTS,
  projectKind,
} from "@/hooks/use-workspace-agent-inventory"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { useAuth } from "@/hooks/use-auth"
import { useScopeActions } from "@/hooks/use-workspace-badges-query"
import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons"
import { humanizeRole } from "@/lib/humanize"
import { cn } from "@/lib/utils"
import type { HitlResponse, Workspace } from "@/lib/types"

const PAGE_SIZE = 12
const SEARCH_DEBOUNCE_MS = 300
/** Agents fetched per card; matches the notification bell's shared query. */
const AGENT_INDEX_LIMIT = 200

export default function WorkspacesSelectorPage() {
  return (
    <Suspense
      fallback={
        <PageContainer>
          <PageSkeleton variant="page" testId="workspaces-loading" />
        </PageContainer>
      }
    >
      <WorkspacesSelector />
    </Suspense>
  )
}

function WorkspacesSelector() {
  const router = useRouter()
  const searchParams = useSearchParams()
  const forcePicker = searchParams?.get("pick") === "1"

  const [searchInput, setSearchInput] = useState("")
  const [query, setQuery] = useState("") // debounced
  const [page, setPage] = useState(0) // 0-based

  // Debounce the raw input into the server query. The page is reset to 0 in
  // the input handlers (a new search always starts at the first page), so
  // this effect only mirrors the debounced value into `query`.
  useEffect(() => {
    const t = setTimeout(() => setQuery(searchInput.trim()), SEARCH_DEBOUNCE_MS)
    return () => clearTimeout(t)
  }, [searchInput])

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ["workspaces", "list", { q: query, page }],
    queryFn: () =>
      api.workspaces.list({
        include: "member",
        q: query || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      }),
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  })

  const workspaces = data?.workspaces ?? []
  const total = data?.total ?? workspaces.length
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const isSearching = query.length > 0
  const noWorkspacesAtAll = !isLoading && !isError && total === 0 && !isSearching
  const searchMatchedNothing = !isLoading && !isError && total === 0 && isSearching

  // Exactly one workspace and nothing to search → go straight in.
  const onlyWorkspace =
    !forcePicker &&
    !isLoading &&
    !isError &&
    !isSearching &&
    searchInput === "" &&
    page === 0 &&
    total === 1 &&
    workspaces.length === 1
      ? workspaces[0]
      : null
  const forwardTo = onlyWorkspace ? `/workspaces/${onlyWorkspace.workspace_id}` : null
  useEffect(() => {
    if (forwardTo) router.replace(forwardTo)
  }, [forwardTo, router])

  // The workspace contract does NOT expose `can_create`; treat `undefined`
  // as permissive. With pagination we only see the current page, so fall back
  // to permissive when the page is empty.
  const canCreate =
    workspaces.length === 0 || workspaces.some((w) => w.can_create !== false)

  const rangeStart = total === 0 ? 0 : page * PAGE_SIZE + 1
  const rangeEnd = Math.min(total, page * PAGE_SIZE + workspaces.length)

  if (forwardTo) {
    return (
      <PageContainer data-testid="workspaces-forwarding">
        <PageSkeleton variant="page" testId="workspaces-loading" />
      </PageContainer>
    )
  }

  const createCta =
    canCreate && !noWorkspacesAtAll ? (
      <Link
        href="/workspaces/new"
        data-testid="workspaces-create-cta"
        className={cn(buttonVariants({ size: "sm" }))}
      >
        <Plus aria-hidden />
        New workspace
      </Link>
    ) : null

  return (
    <PageContainer data-testid="workspaces-selector">
      <PageHeader
        icon={ENTITY_ICONS.workspace}
        title="Workspaces"
        description="Pick a workspace to manage the agents, policies and add-ons inside it."
        primaryAction={createCta}
        testId="workspaces-header"
      />

      {/* Search toolbar — hidden only when there are genuinely no workspaces. */}
      {!noWorkspacesAtAll && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative w-full max-w-sm">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-fg-tertiary"
              aria-hidden
            />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => {
                setSearchInput(e.target.value)
                setPage(0)
              }}
              placeholder="Search by name or slug…"
              data-testid="workspaces-search"
              aria-label="Search workspaces"
              className={cn(
                "h-9 w-full rounded-md border border-border bg-card pl-8 pr-8 text-body",
                "placeholder:text-fg-tertiary",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:border-primary/40",
              )}
            />
            {searchInput && (
              <button
                type="button"
                onClick={() => {
                  setSearchInput("")
                  setPage(0)
                }}
                aria-label="Clear search"
                data-testid="workspaces-search-clear"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-fg-tertiary hover:text-foreground hover:bg-accent/40"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>
          {total > 0 && (
            <span
              className="text-meta tabular-nums text-fg-secondary"
              data-testid="workspaces-count"
              aria-live="polite"
            >
              {isSearching ? `${total} match${total === 1 ? "" : "es"}` : `${total} workspace${total === 1 ? "" : "s"}`}
            </span>
          )}
        </div>
      )}

      {isLoading && <WorkspaceGridSkeleton />}

      {isError && (
        <ErrorState
          title="Couldn't load workspaces"
          description="The workspace list didn't load. Try again in a moment."
          details={error instanceof Error ? error : undefined}
          onRetry={() => void refetch()}
          testId="workspaces-error"
        />
      )}

      {noWorkspacesAtAll && canCreate && (
        <EmptyState
          variant="page"
          icon={ENTITY_ICONS.workspace}
          title="No workspaces yet"
          description="Create your first workspace to get started, or ask your tenant admin to invite you."
          primaryAction={{
            label: "Create workspace",
            href: "/workspaces/new",
            icon: Plus,
            testId: "workspaces-empty-create-cta",
          }}
        />
      )}

      {/* Role-conditional empty state. */}
      {noWorkspacesAtAll && !canCreate && (
        <EmptyState
          variant="page"
          tone="locked"
          icon={ENTITY_ICONS.workspace}
          title="No workspaces yet"
          description="You haven't been added to a workspace. Ask your tenant admin to invite you."
          primaryAction={
            <a
              href="mailto:?subject=Workspace invite request&body=Please invite me to a workspace in Lupid."
              data-testid="workspaces-empty-email-admin"
              className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
            >
              Email an admin
            </a>
          }
        />
      )}

      {searchMatchedNothing && (
        <EmptyState
          icon={Search}
          title="No matching workspaces"
          description={`Nothing matches “${query}”. Try a different name or slug.`}
          primaryAction={
            <button
              type="button"
              onClick={() => {
                setSearchInput("")
                setPage(0)
              }}
              data-testid="workspaces-clear-search-cta"
              className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
            >
              Clear search
            </button>
          }
        />
      )}

      {!isLoading && !isError && total > 0 && (
        <>
          <div
            className={cn(
              "grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4",
              isFetching && "opacity-60 transition-opacity",
            )}
            data-testid="workspaces-grid"
          >
            {workspaces.map((ws) => (
              <WorkspaceCard key={ws.workspace_id} workspace={ws} />
            ))}
          </div>

          {(pageCount > 1 || total > PAGE_SIZE) && (
            <div
              className="flex flex-wrap items-center justify-between gap-3 pt-1"
              data-testid="workspaces-pagination"
            >
              <span className="text-meta tabular-nums text-fg-secondary">
                Showing {rangeStart}–{rangeEnd} of {total}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={page <= 0 || isFetching}
                  data-testid="workspaces-prev"
                  className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 text-body text-fg-secondary enabled:hover:text-foreground enabled:hover:bg-accent/40 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  <ChevronLeft className="size-3.5" aria-hidden />
                  Prev
                </button>
                <span
                  className="text-meta tabular-nums text-fg-secondary"
                  data-testid="workspaces-page-indicator"
                >
                  Page {page + 1} of {pageCount}
                </span>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
                  disabled={page >= pageCount - 1 || isFetching}
                  data-testid="workspaces-next"
                  className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 text-body text-fg-secondary enabled:hover:text-foreground enabled:hover:bg-accent/40 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  Next
                  <ChevronRight className="size-3.5" aria-hidden />
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </PageContainer>
  )
}

/**
 * N-2 — `my_role` is only populated from a direct per-workspace membership
 * row. A tenant admin/owner/superadmin with NO such row (access comes
 * entirely from `cascade_tenant_admins`) had `my_role: undefined`, and the
 * card fell back to the literal placeholder "member" — directly
 * contradicting its own cascade tooltip ("Tenant admins inherit Workspace
 * Admin"). Render the effective cascaded role instead whenever that's the
 * only reason the operator has access here. Roles go through
 * `humanizeRole` ("WorkspaceOwner" → "Owner").
 */
function effectiveRoleLabel(
  workspace: Workspace,
  isAdmin: boolean,
): { label: string; title: string; viaTenant: boolean } {
  if (!workspace.my_role && workspace.cascade_tenant_admins && isAdmin) {
    return {
      label: "Admin (via tenant)",
      title: "Tenant admins are admins of this workspace.",
      viaTenant: true,
    }
  }
  return {
    label: workspace.my_role ? humanizeRole(workspace.my_role) : "Member",
    title: "Your role in this workspace",
    viaTenant: false,
  }
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

/**
 * Agents / devices / pending approvals for one card. The numbers are the
 * ones the workspace Agents page (`/workspaces/[ws]/agents`) shows, so they
 * follow its rules (`useWorkspaceAgentInventory` / `buildInventoryRows`):
 *
 *   - agents  = agents of agent / infrastructure projects. An endpoint
 *     project's own declared agent and its per-device agents are NOT
 *     agents there (the project is listed through its devices), so they
 *     are subtracted from the workspace agent index.
 *   - devices = enrolled devices of endpoint projects (not device agents).
 *
 * No new backend: the workspace agent index, the project list and the
 * endpoint projects' agent + device lists all reuse the query keys the
 * notification bell, the inventory and the Devices list already use, so
 * the card shares their cache. A count that can't be read (403, error) is
 * simply not shown, never guessed.
 *
 * The picker lists every workspace the operator can see, including ones whose
 * approvals or inventory they cannot read. So every count query here is
 * `accessDenied: "local"`: a 403 hides that count and must never replace the
 * whole picker with the access-denied panel (the picker is where an operator
 * goes to get out of a workspace). Approvals are not even requested without
 * `WorkspaceHitlView` at that workspace, the same gate as the workspace
 * badges and the top-bar bell, because their shared `["approvals-hitl", ws]`
 * query cannot carry a reliable per-observer `meta`.
 */
function useWorkspaceCardStats(workspaceId: string) {
  const actions = useScopeActions("workspace", workspaceId)
  const canReadApprovals = actions?.has("WorkspaceHitlView") ?? false
  const agentsQ = useQuery({
    queryKey: ["workspace-agents-index", workspaceId],
    queryFn: () => api.workspaces.agents.list(workspaceId, { limit: AGENT_INDEX_LIMIT }),
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const hitlQ = useQuery<HitlResponse>({
    queryKey: ["approvals-hitl", workspaceId],
    queryFn: () => api.workspaces.hitl.list(workspaceId),
    enabled: canReadApprovals,
    staleTime: 30_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const projectsQ = useQuery({
    queryKey: ["projects", workspaceId],
    queryFn: () => api.projects.list(workspaceId),
    staleTime: 30_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })

  const allProjects = projectsQ.data?.projects
  // Same fan-out cap as the inventory, so both count the same projects.
  const projects = allProjects?.slice(0, MAX_INVENTORY_PROJECTS)
  const endpointProjects = (projects ?? []).filter((p) => projectKind(p) === "endpoint")
  const hasAgentProjects = (projects ?? []).some((p) => projectKind(p) !== "endpoint")

  // An endpoint project's agents only matter when there are agent projects
  // to tell them apart from; with none, the agents figure is simply 0.
  const endpointAgentsQs = useQueries({
    queries: (hasAgentProjects ? endpointProjects : []).map((p) => ({
      queryKey: ["agents-names", "project", p.project_id],
      queryFn: () => api.agents.list(workspaceId, p.project_id, { limit: AGENT_INDEX_LIMIT }),
      staleTime: 15_000,
      retry: false,
      meta: { accessDenied: ACCESS_DENIED_LOCAL },
    })),
  })
  const endpointDevicesQs = useQueries({
    queries: endpointProjects.map((p) => ({
      queryKey: ["devices", "list", "project", p.project_id],
      queryFn: () => api.devices.list({ workspace_id: workspaceId, project_id: p.project_id }),
      staleTime: 15_000,
      retry: false,
      meta: { accessDenied: ACCESS_DENIED_LOCAL },
    })),
  })

  const projectsTruncated = (allProjects?.length ?? 0) > MAX_INVENTORY_PROJECTS

  let agents: number | null = null
  let agentsTruncated = false
  if (projects) {
    if (!hasAgentProjects) {
      agents = 0
    } else if (agentsQ.data && endpointAgentsQs.every((q) => q.data)) {
      const workspaceAgents = agentsQ.data.agents.filter((a) => !isDeviceAgent(a)).length
      const endpointAgents = endpointAgentsQs.reduce(
        (n, q) => n + (q.data?.agents ?? []).filter((a) => !isDeviceAgent(a)).length,
        0,
      )
      agents = Math.max(0, workspaceAgents - endpointAgents)
      agentsTruncated = agentsQ.data.total > agentsQ.data.agents.length
    }
  }

  let devices: number | null = null
  let devicesTruncated = false
  if (projects && endpointDevicesQs.every((q) => q.data)) {
    devices = endpointDevicesQs.reduce((n, q) => n + (q.data?.devices.length ?? 0), 0)
    devicesTruncated = endpointDevicesQs.some(
      (q) => (q.data?.total ?? 0) > (q.data?.devices.length ?? 0),
    )
  }

  const pending = hitlQ.data
    ? (hitlQ.data.requests ?? []).filter((r) => r.status === "pending").length
    : null
  return {
    agents,
    agentsTruncated: agentsTruncated || projectsTruncated,
    devices,
    devicesTruncated: devicesTruncated || projectsTruncated,
    pending,
  }
}

function WorkspaceCard({ workspace }: { workspace: Workspace }) {
  const { isAdmin } = useAuth()
  const role = effectiveRoleLabel(workspace, isAdmin)
  const stats = useWorkspaceCardStats(workspace.workspace_id)
  const moreAgents = stats.agentsTruncated ? "+" : ""
  const moreDevices = stats.devicesTruncated ? "+" : ""
  return (
    <Link
      href={`/workspaces/${workspace.workspace_id}`}
      data-testid={`workspace-card-${workspace.slug}`}
      className={cn(
        "group relative flex flex-col gap-3 rounded-lg border border-border bg-card p-4 shadow-card",
        "hover:bg-surface-2 hover:border-fg-tertiary transition-colors duration-150",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <ENTITY_ICONS.workspace className="size-4 shrink-0 text-fg-tertiary" aria-hidden />
          <Tooltip>
            <TooltipTrigger
              render={
                <h2
                  className="truncate text-subhead font-semibold text-foreground"
                  data-testid="workspace-card-name"
                />
              }
            >
              {workspace.name}
            </TooltipTrigger>
            <TooltipContent>
              <span className="font-mono normal-case tracking-normal">
                {workspace.slug.toLowerCase()}
              </span>
            </TooltipContent>
          </Tooltip>
        </div>
        <Chip tone="muted" className="shrink-0 py-px" title={role.title} data-testid="workspace-card-role">
          {role.label}
        </Chip>
      </div>
      {workspace.description && (
        <p className="text-body text-fg-secondary line-clamp-2">{workspace.description}</p>
      )}
      <div
        className="mt-auto flex flex-wrap items-center gap-x-3 gap-y-1.5 text-meta text-fg-secondary"
        data-testid="workspace-card-status"
      >
        <span className="inline-flex items-center gap-1.5">
          <ENTITY_ICONS.project className="size-3.5 text-fg-tertiary" aria-hidden />
          {plural(workspace.project_count, "project", "projects")}
        </span>
        {stats.agents !== null && (
          <span className="inline-flex items-center gap-1.5" data-testid="workspace-card-agents">
            <ENTITY_ICONS.agent className="size-3.5 text-fg-tertiary" aria-hidden />
            {`${stats.agents}${moreAgents} ${stats.agents === 1 && !moreAgents ? "agent" : "agents"}`}
          </span>
        )}
        {stats.devices !== null && stats.devices > 0 && (
          <span className="inline-flex items-center gap-1.5" data-testid="workspace-card-devices">
            <PLANE_ICONS.endpoint className="size-3.5 text-fg-tertiary" aria-hidden />
            {`${stats.devices}${moreDevices} ${stats.devices === 1 && !moreDevices ? "device" : "devices"}`}
          </span>
        )}
        <span className="inline-flex items-center gap-1.5">
          <ENTITY_ICONS.member className="size-3.5 text-fg-tertiary" aria-hidden />
          {plural(workspace.member_count, "member", "members")}
        </span>
        {stats.pending !== null &&
          (stats.pending > 0 ? (
            <StatusBadge
              intent="pending"
              label={plural(stats.pending, "pending approval", "pending approvals")}
              testId="workspace-card-approvals"
            />
          ) : (
            <span className="inline-flex items-center gap-1.5" data-testid="workspace-card-approvals">
              <ENTITY_ICONS.approval className="size-3.5 text-fg-tertiary" aria-hidden />
              No pending approvals
            </span>
          ))}
      </div>
      {workspace.cascade_tenant_admins && !role.viaTenant && (
        <p className="text-meta text-fg-tertiary" title="Tenant admins are admins of this workspace.">
          Tenant admins have access
        </p>
      )}
    </Link>
  )
}

function WorkspaceGridSkeleton() {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4" aria-hidden>
      {Array.from({ length: PAGE_SIZE }).map((_, i) => (
        <div
          key={i}
          className="h-32 rounded-lg border border-border bg-surface-2 animate-pulse"
        />
      ))}
    </div>
  )
}
