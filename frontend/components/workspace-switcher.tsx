"use client"

/**
 * Scope switchers + crumb chain (UX plan W2-T4, UX-33 / UX-12).
 *
 * Renders `[mark] Tenant / Workspace ▾ / Project ▾ / Section / Entity` as
 * the top-bar crumbs. Every scope segment is a control:
 *
 *   - **Tenant** → link to `/tenant`.
 *   - **Workspace ▾** → popover picker (search, `← Tenant`, the workspaces
 *     with the active one's projects inline, "Create workspace",
 *     "Browse all"). The load-bearing query key
 *     `["workspaces", "list", "switcher"]` is preserved.
 *   - **Project ▾** → popover picker listing the workspace's projects with
 *     their plane icon (SDK / Endpoint / Infra) and a "New project" row
 *     (only with `WorkspaceProjectCreate`).
 *
 * Section and entity crumbs come from `lib/crumbs.ts`: sections carry the
 * nav-config labels (so they match the sidebar), and entity segments show
 * the cached name (device hostname, fleet name, "Revision #n", …) or a
 * generic label with the short id in a tooltip. A raw UUID is never shown.
 *
 * Scopes:
 *   - tenant / global: `[mark] Tenant [/ Section / Entity]`
 *   - workspace:       `[mark] Tenant / Workspace ▾ [/ Section / Entity]`
 *   - project:         `[mark] Tenant / Workspace ▾ / Project ▾ [/ Section / Entity]`
 */

import { Fragment, useCallback, useState } from "react"
import Link from "next/link"
import { usePathname, useRouter } from "next/navigation"
import { skipToken, useQuery } from "@tanstack/react-query"
import { Building2, Check, ChevronDown, Plus, LayoutGrid } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { parseCrumbs, withEntityName, type Crumb } from "@/lib/crumbs"
import { PLANE_ICONS } from "@/lib/entity-icons"
import { WORKSPACE_PICKER_HREF } from "@/lib/nav/config"
import { useAuth } from "@/hooks/use-auth"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { deriveScope, scopeIdsFromPath } from "@/hooks/use-active-scope"
import type { Project, ProjectKind, Workspace } from "@/lib/types"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command"

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Placeholder key observed when the current page has no entity crumb. */
const NO_ENTITY_KEY = ["crumbs", "entity", "none"] as const

/** Plane glyph for a project kind (§3f). Agent projects are SDK-governed. */
function planeIconFor(kind: ProjectKind | undefined) {
  if (kind === "endpoint") return PLANE_ICONS.endpoint
  if (kind === "infra") return PLANE_ICONS.infra
  return PLANE_ICONS.sdk
}

const SEGMENT_PARENT = "text-fg-secondary hover:text-foreground transition-colors duration-150"
const SEGMENT_CURRENT = "font-medium text-foreground"
/**
 * Width budget: the root is `max-w-full overflow-hidden` so it can never push
 * `<main>` into a horizontal scroll (measured 531px in a 189px slot at 380px
 * wide). Middle segments (tenant, workspace, project, section parents) are
 * `min-w-0` + truncate and give up width three times faster than the last
 * crumb, which stays readable longest.
 */
const SHRINK_MIDDLE = "min-w-0 shrink-[3] truncate"
const SHRINK_LAST = "min-w-0 shrink truncate"
const ROOT_CLASS =
  "inline-flex h-7 max-w-full min-w-0 items-center gap-1 overflow-hidden whitespace-nowrap rounded-md border border-border px-2 text-body"
const TRIGGER_CLASS = cn(
  "inline-flex min-w-0 shrink-[3] items-center gap-1 rounded-sm px-1",
  "font-medium text-foreground hover:bg-accent/40",
  "transition-colors duration-150 cursor-pointer outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
  "aria-expanded:bg-muted",
)

function Separator() {
  return (
    <span aria-hidden className="shrink-0 text-fg-tertiary px-0.5">
      /
    </span>
  )
}

export interface WorkspaceSwitcherProps {
  /**
   * Optional override for the active workspace id OR slug. When omitted, the
   * switcher derives the active workspace from `usePathname()` (the
   * `/workspaces/[ws]/...` segment). The list query may not be in cache yet,
   * so the trigger label falls back to the literal segment until the
   * workspaces resolve.
   */
  currentWorkspaceId?: string
}

export function WorkspaceSwitcher({ currentWorkspaceId }: WorkspaceSwitcherProps) {
  const [open, setOpen] = useState(false)
  const [projectOpen, setProjectOpen] = useState(false)
  const router = useRouter()
  const pathname = usePathname() ?? ""
  const scope = deriveScope(pathname)
  const { user, role, isLoading: authLoading } = useAuth()

  // Self-derive the active workspace from the URL when no explicit prop is
  // passed. Falls back to the prop (kept for back-compat with prop callers).
  const { workspaceSegment: pathWsId, projectSegment: pathProjectId } =
    scopeIdsFromPath(pathname)
  const activeWsRef = currentWorkspaceId ?? pathWsId
  // `/workspaces/new` and `/projects/new` are create pages, not entities —
  // `lib/crumbs.ts` already labels them ("New workspace" / "New project"),
  // so the switcher must not treat the literal `new` segment as an id.
  const wsIsCreatePage = activeWsRef === "new"
  const projectRef = pathProjectId === "new" ? null : pathProjectId

  // Load-bearing query key — preserved.
  const { data, isLoading } = useQuery({
    queryKey: ["workspaces", "list", "switcher"],
    queryFn: () => api.workspaces.list({ include: "member" }),
    staleTime: 60_000,
  })

  const workspaces = data?.workspaces ?? []
  const current = workspaces.find(
    (w) => w.workspace_id === activeWsRef || w.slug === activeWsRef,
  )

  // The active workspace's canonical id (for the project query, which is
  // keyed by id, and for the inline-list match below).
  const activeWsId = current?.workspace_id ?? (wsIsCreatePage ? null : pathWsId)

  // The active workspace's projects: drives the inline list in the workspace
  // picker, the project picker and the project crumb label. The project
  // layout fetches the same key shape, so at project scope this is a cache
  // read. 60s stale time mirrors the switcher list query.
  const { data: projectsData } = useQuery({
    queryKey: ["workspaces", activeWsId, "projects"],
    queryFn: () => api.projects.list(activeWsId as string),
    enabled: !!activeWsId && (open || projectOpen || !!projectRef),
    staleTime: 60_000,
  })
  const activeProjects: Project[] = projectsData?.projects ?? []

  // Tenant name for the crumb chain. Falls back to "Tenant"
  // until the operator-self-readable tenant detail resolves.
  const tenantId = user?.tenant_id
  const { data: tenant, isLoading: tenantLoading } = useQuery({
    queryKey: ["tenant", tenantId],
    queryFn: () => api.tenant.get(tenantId as string),
    enabled: !!tenantId,
    staleTime: 60 * 60 * 1000,
  })
  const tenantName = tenant?.name ?? "Tenant"
  // R95-11 — while the session / tenant detail is still resolving, show a
  // skeleton instead of flashing the generic "Tenant" before the real name.
  const tenantNamePending = !tenant && (authLoading || tenantLoading)
  const tenantCrumb = tenantNamePending ? (
    <span
      aria-hidden
      className="inline-block h-3.5 w-14 animate-pulse rounded-sm bg-muted align-middle"
      data-testid="workspace-switcher-tenant-skeleton"
    />
  ) : (
    tenantName
  )

  const activeProject = activeProjects.find(
    (p) => p.project_id === projectRef || p.slug === projectRef,
  )
  // N-4: the raw path segment is a UUID for an id-based route. Falling back
  // to it immediately flashes the UUID before the project list resolves and
  // the name replaces it. A slug-shaped segment has no such flash (it's
  // already a readable value), so only a UUID segment waits.
  const projectSlugPending = !!projectRef && !activeProject && UUID_RE.test(projectRef)
  const projectSegmentLabel =
    activeProject?.name || activeProject?.slug || (projectSlugPending ? null : projectRef ?? null)

  // Section + entity crumbs after the scope segments.
  const parsed = parseCrumbs(pathname, { ws: pathWsId, p: pathProjectId, role })
  // Observe the detail page's own query (no fetch of our own) so the crumb
  // swaps the generic label for the real name as soon as the page has it.
  const { data: entityData } = useQuery({
    queryKey: parsed.entity?.lookup?.key ?? NO_ENTITY_KEY,
    queryFn: skipToken,
  })
  const entityName = parsed.entity?.lookup ? parsed.entity.lookup.pick(entityData) : null
  const subCrumbs = withEntityName(parsed, entityName)

  const onSelectWorkspace = useCallback(
    (ws: Workspace) => {
      setOpen(false)
      router.push(`/workspaces/${ws.workspace_id}`)
    },
    [router],
  )

  const navigate = useCallback(
    (href: string) => {
      setOpen(false)
      setProjectOpen(false)
      router.push(href)
    },
    [router],
  )

  const triggerLabel =
    current?.name ??
    (isLoading ? "Loading…" : wsIsCreatePage ? "Pick a workspace" : activeWsRef || "Pick a workspace")
  const markInitial = (current?.name ?? tenantName ?? "L").charAt(0).toUpperCase()

  const mark = (
    <span
      aria-hidden
      className="flex h-5 w-5 shrink-0 items-center justify-center rounded-sm bg-gradient-to-br from-indigo-500 to-violet-500 text-meta font-bold text-white"
      data-testid="workspace-switcher-mark"
    >
      {markInitial}
    </span>
  )

  const subCrumbNodes = subCrumbs.map((crumb, idx) => (
    <Fragment key={`${idx}-${crumb.href ?? crumb.label}`}>
      <Separator />
      <SubCrumb crumb={crumb} idx={idx} isLast={idx === subCrumbs.length - 1} />
    </Fragment>
  ))

  // Tenant / global scope — no workspace selected. Just the mark + tenant
  // link (+ section crumbs such as `Settings / Governance` on /tenant/*).
  if (scope === "tenant" || scope === "global") {
    return (
      <div className={ROOT_CLASS} data-testid="workspace-switcher" data-scope={scope}>
        {mark}
        <Link
          href="/tenant"
          className={cn(
            subCrumbs.length === 0 ? cn(SEGMENT_CURRENT, SHRINK_LAST) : cn(SEGMENT_PARENT, SHRINK_MIDDLE),
            "hover:underline",
          )}
          data-testid="workspace-switcher-tenant-link"
        >
          {tenantCrumb}
        </Link>
        {subCrumbNodes}
      </div>
    )
  }

  const projectIsCurrent = subCrumbs.length === 0

  return (
    <div className={ROOT_CLASS} data-testid="workspace-switcher" data-scope={scope}>
      {mark}

      {/* Tenant-name segment — clickable to /tenant. */}
      <Link
        href="/tenant"
        className={cn(SEGMENT_PARENT, SHRINK_MIDDLE)}
        data-testid="workspace-switcher-tenant-link"
      >
        {tenantCrumb}
      </Link>

      <Separator />

      {/* Workspace-name segment — hosts the workspace picker. */}
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger
          data-testid="workspace-switcher-trigger"
          // WCAG 2.5.3: the visible label stays part of the accessible name.
          aria-label={current ? `Switch workspace, current: ${current.name}` : "Switch workspace"}
          className={TRIGGER_CLASS}
        >
          <span className="min-w-0 truncate max-w-[160px]">{triggerLabel}</span>
          <ChevronDown className="size-3 shrink-0 opacity-60" aria-hidden />
        </PopoverTrigger>

        <PopoverContent align="start" sideOffset={6} className="w-[280px] p-0">
          <Command
            // cmdk filters on the value of <CommandItem>; we set `value` to
            // `${name} ${slug}` so users can search by either.
            loop
          >
            <CommandInput placeholder="Search workspaces…" data-testid="workspace-switcher-search" />
            <CommandList>
              <CommandEmpty>No workspaces match.</CommandEmpty>

              {/* Tenant back-link — always visible above the workspace list. */}
              <CommandGroup>
                <CommandItem
                  value="__tenant__"
                  onSelect={() => navigate("/tenant")}
                  data-testid="workspace-switcher-tenant"
                >
                  <Building2 className="size-3.5 opacity-70" aria-hidden />
                  <span>← Tenant</span>
                </CommandItem>
              </CommandGroup>
              <CommandSeparator />

              <CommandGroup heading="Workspaces">
                {workspaces.map((ws) => {
                  const isCurrent = ws.workspace_id === activeWsRef || ws.slug === activeWsRef
                  const isActive = ws.workspace_id === activeWsId
                  return (
                    <div key={ws.workspace_id}>
                      <CommandItem
                        value={`${ws.name} ${ws.slug}`}
                        onSelect={() => onSelectWorkspace(ws)}
                        data-testid={`workspace-switcher-item-${ws.slug}`}
                      >
                        <span className="flex-1 truncate">{ws.name}</span>
                        {isCurrent && <Check className="ml-2 size-3.5 opacity-70" aria-hidden />}
                      </CommandItem>
                      {/* Inline project list — only for the ACTIVE workspace. */}
                      {isActive &&
                        activeProjects.map((p) => {
                          const PlaneIcon = planeIconFor(p.kind)
                          return (
                            <CommandItem
                              key={p.project_id}
                              value={`${ws.name} ${ws.slug} ${p.name} ${p.slug}`}
                              onSelect={() =>
                                navigate(`/workspaces/${ws.workspace_id}/projects/${p.project_id}`)
                              }
                              data-testid={`workspace-switcher-project-${p.slug}`}
                              className="pl-7"
                            >
                              <PlaneIcon className="size-3.5 opacity-60" aria-hidden />
                              <span className="flex-1 truncate text-fg-secondary">{p.name || p.slug}</span>
                            </CommandItem>
                          )
                        })}
                    </div>
                  )
                })}
              </CommandGroup>
              <CommandSeparator />
              <CommandGroup>
                <CommandItem
                  value="__create__"
                  onSelect={() => navigate("/workspaces/new")}
                  data-testid="workspace-switcher-create"
                >
                  <Plus className="size-3.5 opacity-70" aria-hidden />
                  <span>Create workspace</span>
                </CommandItem>
                <CommandItem
                  value="__browse__"
                  onSelect={() => navigate(WORKSPACE_PICKER_HREF)}
                  data-testid="workspace-switcher-browse-all"
                >
                  <LayoutGrid className="size-3.5 opacity-70" aria-hidden />
                  <span>Browse all workspaces</span>
                </CommandItem>
              </CommandGroup>
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>

      {/* Project segment (project scope only) — hosts the project picker. */}
      {(projectSegmentLabel || projectSlugPending) && (
        <>
          <Separator />
          {projectSlugPending ? (
            <span
              aria-hidden
              className="h-3.5 w-16 animate-pulse rounded-sm bg-muted"
              data-testid="workspace-switcher-crumb-project-skeleton"
            />
          ) : (
            <Popover open={projectOpen} onOpenChange={setProjectOpen}>
              <PopoverTrigger
                data-testid="workspace-switcher-project-trigger"
                // WCAG 2.5.3: the visible label stays part of the accessible name.
                aria-label={`Switch project, current: ${projectSegmentLabel}`}
                className={cn(
                  TRIGGER_CLASS,
                  projectIsCurrent ? "shrink" : "font-normal text-fg-secondary hover:text-foreground",
                )}
              >
                <span
                  className="min-w-0 truncate max-w-[160px]"
                  data-testid="workspace-switcher-crumb-project"
                >
                  {projectSegmentLabel}
                </span>
                <ChevronDown className="size-3 shrink-0 opacity-60" aria-hidden />
              </PopoverTrigger>

              <PopoverContent align="start" sideOffset={6} className="w-[280px] p-0">
                <Command loop>
                  <CommandInput
                    placeholder="Search projects…"
                    data-testid="workspace-switcher-project-search"
                  />
                  <CommandList>
                    <CommandEmpty>No projects match.</CommandEmpty>
                    <CommandGroup heading="Projects">
                      {activeProjects.map((p) => {
                        const PlaneIcon = planeIconFor(p.kind)
                        const isCurrent = p.project_id === activeProject?.project_id
                        return (
                          <CommandItem
                            key={p.project_id}
                            value={`${p.name} ${p.slug}`}
                            onSelect={() =>
                              navigate(`/workspaces/${activeWsId}/projects/${p.project_id}`)
                            }
                            data-testid={`workspace-switcher-project-item-${p.slug}`}
                          >
                            <PlaneIcon className="size-3.5 opacity-70" aria-hidden />
                            <span className="flex-1 truncate">{p.name || p.slug}</span>
                            {isCurrent && <Check className="ml-2 size-3.5 opacity-70" aria-hidden />}
                          </CommandItem>
                        )
                      })}
                    </CommandGroup>
                    {activeWsId && (
                      <NewProjectCommandRow
                        workspaceId={activeWsId}
                        onSelect={() => navigate(`/workspaces/${activeWsId}/projects/new`)}
                      />
                    )}
                  </CommandList>
                </Command>
              </PopoverContent>
            </Popover>
          )}
        </>
      )}

      {/* Section + entity crumbs (e.g. `Devices / laptop-01`). */}
      {subCrumbNodes}
    </div>
  )
}

/**
 * The project picker's "New project" row, shown only to operators who hold
 * `WorkspaceProjectCreate` on the workspace (the same gate as the workspace
 * Home header button and the sidebar / palette "New project" items).
 *
 * Hidden while the effective actions are still loading, and on deny. It
 * reads the hook directly instead of wrapping in `<ActionGate>`: the gate's
 * loading placeholder is `visibility: hidden`, but a cmdk item inside it
 * would still be reachable with the arrow keys and Enter.
 */
function NewProjectCommandRow({
  workspaceId,
  onSelect,
}: {
  workspaceId: string
  onSelect: () => void
}) {
  const { actions } = useEffectiveActions({ kind: "workspace", id: workspaceId })
  if (!actions?.has("WorkspaceProjectCreate")) return null
  return (
    <>
      <CommandSeparator />
      <CommandGroup>
        <CommandItem
          value="__new_project__"
          onSelect={onSelect}
          data-testid="workspace-switcher-project-create"
        >
          <Plus className="size-3.5 opacity-70" aria-hidden />
          <span>New project</span>
        </CommandItem>
      </CommandGroup>
    </>
  )
}

/**
 * One section/entity crumb. Parents link; the last crumb is plain text. An
 * unresolved entity (generic label) carries its short id in a tooltip; that
 * crumb is made focusable (`tabIndex={0}`) so keyboard users can reach the
 * tooltip, and the id is folded into the accessible name so screen-reader
 * and touch users get it without hovering.
 */
function SubCrumb({ crumb, idx, isLast }: { crumb: Crumb; idx: number; isLast: boolean }) {
  const testId = `workspace-switcher-crumb-sub-${idx}`
  const hintProps = crumb.idHint
    ? { tabIndex: 0, "aria-label": `${crumb.label} ${crumb.idHint}` }
    : {}
  const node =
    !isLast && crumb.href ? (
      <Link
        href={crumb.href}
        className={cn(SEGMENT_PARENT, SHRINK_MIDDLE, "max-w-[200px]")}
        data-testid={testId}
        {...hintProps}
      >
        {crumb.label}
      </Link>
    ) : (
      <span
        className={cn(SEGMENT_CURRENT, SHRINK_LAST, "max-w-[200px] rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/40")}
        data-testid={testId}
        aria-current="page"
        {...hintProps}
      >
        {crumb.label}
      </span>
    )
  if (!crumb.idHint) return node
  return (
    <Tooltip>
      <TooltipTrigger render={node} />
      <TooltipContent>
        <span className="font-mono">{crumb.idHint}</span>
      </TooltipContent>
    </Tooltip>
  )
}
