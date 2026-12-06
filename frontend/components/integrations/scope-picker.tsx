"use client"

/**
 * Scope picker for the add-to-scope drawer.
 *
 * Renders one option per `allowed_scopes` entry on the catalog row,
 * filtered against the user's workspaces / projects (we don't list
 * scopes the user has no access to). v1 uses a styled button-list
 * (no shadcn `RadioGroup` primitive is shipped at this writing); the
 * UX matches a radio group semantically.
 *
 * Selection rules:
 *   - Default selection: matches the caller's `defaultScope` if its
 *     kind is in `allowed_scopes`; otherwise first allowed scope.
 *   - When `addon.allowed_scopes` contains only one kind, the picker
 *     auto-collapses to a single static row (no interaction needed).
 */

import { useEffect, useMemo } from "react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type {
  AddonCatalogEntry,
  WorkspacesListResponse,
} from "@/lib/types"
import type { ScopeKind } from "@/lib/actions"
import { cn } from "@/lib/utils"

export interface ScopeValue {
  kind: ScopeKind
  id: string
}

export interface ScopePickerProps {
  addon: AddonCatalogEntry
  value: ScopeValue
  onChange: (next: ScopeValue) => void
  /**
   * When the picker is mounted from a page that already locks the
   * operator into a specific scope (e.g. the project-level integrations
   * page renders the drawer inside `/workspaces/:ws/projects/:p`), pass
   * that scope here. The picker:
   *   - skips fetching the tenant-wide workspace + project list
   *   - renders only the locked scope as a non-interactive row
   *   - hides any allowed_scopes entries that don't match (e.g. an
   *     addon with allowed_scopes=[tenant,workspace,project] mounted
   *     from a project page only shows the project row, since enabling
   *     it tenant- or workspace-wide from inside one project is almost
   *     never what the operator wants)
   *
   * Leave `undefined` from the tenant-level integrations management
   * page where the operator IS intentionally picking across scopes.
   */
  restrictTo?: ScopeValue
}

export function ScopePicker({
  addon,
  value,
  onChange,
  restrictTo,
}: ScopePickerProps) {
  // When `restrictTo` is set, hide every scope option except the one
  // matching its kind. This produces a single-row "you're enabling
  // here" affordance rather than a tenant-wide picker.
  const allowed = useMemo(() => {
    if (!restrictTo) return addon.allowed_scopes
    return addon.allowed_scopes.filter((k) => k === restrictTo.kind)
  }, [addon.allowed_scopes, restrictTo])

  const wsQuery = useQuery<WorkspacesListResponse>({
    queryKey: ["workspaces", "list", "for-scope-picker"],
    queryFn: () => api.workspaces.list(),
    // Skip the tenant-wide workspace fetch entirely when restricted to a
    // single scope — there's nothing to populate the picker with.
    enabled:
      !restrictTo &&
      (allowed.includes("workspace") || allowed.includes("project")),
    staleTime: 60 * 1000,
  })

  // Project list is fetched lazily per workspace; flatten across all
  // workspaces so the user can target any project they have access to.
  // For larger tenants this could be paginated; v1 ships the simple
  // version.
  const projectQueries = useQuery<{
    projects: Array<{
      project_id: string
      workspace_id: string
      name: string
      workspace_name: string
    }>
  }>({
    queryKey: ["projects", "flat-for-scope-picker"],
    queryFn: async () => {
      // restrictTo locks the picker to one scope; no need to walk the
      // workspace list and fan out N project-list fetches.
      if (restrictTo) return { projects: [] }
      const wsList = wsQuery.data?.workspaces ?? []
      const out: Array<{
        project_id: string
        workspace_id: string
        name: string
        workspace_name: string
      }> = []
      for (const ws of wsList) {
        try {
          const r = await api.projects.list(ws.workspace_id)
          for (const p of r.projects) {
            out.push({
              project_id: p.project_id,
              workspace_id: ws.workspace_id,
              name: p.name,
              workspace_name: ws.name,
            })
          }
        } catch {
          // Skip workspaces we can't list projects for (RBAC drop).
        }
      }
      return { projects: out }
    },
    enabled: !restrictTo && !!wsQuery.data && allowed.includes("project"),
    staleTime: 60 * 1000,
  })

  // Ensure selection is valid: if value.kind isn't in allowed, snap to
  // the first allowed kind.
  useEffect(() => {
    if (!allowed.includes(value.kind)) {
      const first = allowed[0]
      if (first === "tenant") onChange({ kind: "tenant", id: "" })
      else if (first === "workspace") {
        const wsId = wsQuery.data?.workspaces[0]?.workspace_id
        if (wsId) onChange({ kind: "workspace", id: wsId })
      } else if (first === "project") {
        const pId = projectQueries.data?.projects[0]?.project_id
        if (pId) onChange({ kind: "project", id: pId })
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [allowed, value.kind, wsQuery.data, projectQueries.data])

  const onlyOneOption = useMemo(() => allowed.length === 1, [allowed])

  // When restrictTo is set, lock the selection to the calling scope and
  // render only one row. The picker becomes a "you're enabling here"
  // affordance rather than a tenant-wide picker. Snap selection to the
  // locked value if the caller's defaultScope drifted.
  useEffect(() => {
    if (!restrictTo) return
    if (value.kind !== restrictTo.kind || value.id !== restrictTo.id) {
      onChange(restrictTo)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [restrictTo?.kind, restrictTo?.id])

  if (restrictTo) {
    const label =
      restrictTo.kind === "tenant"
        ? "Tenant-wide"
        : restrictTo.kind === "workspace"
          ? "This workspace"
          : "This project"
    const description =
      restrictTo.kind === "tenant"
        ? "Enabling at the tenant scope."
        : restrictTo.kind === "workspace"
          ? "Inherits to all projects in this workspace."
          : "Single-project enablement; overrides workspace + tenant."
    return (
      <div className="space-y-2">
        <div className="text-sm font-medium">Where to enable</div>
        <div className="space-y-1">
          <ScopeRow
            label={label}
            description={description}
            checked
            disabled
            onClick={() => {}}
            testid={`scope-picker-${restrictTo.kind}-${restrictTo.id || "tenant"}`}
          />
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-2">
      <div className="text-sm font-medium">Where to enable</div>
      <div className="space-y-1">
        {allowed.includes("tenant") && (
          <ScopeRow
            label="Tenant-wide"
            description="Defaults for every workspace + project."
            checked={value.kind === "tenant"}
            disabled={onlyOneOption}
            onClick={() => onChange({ kind: "tenant", id: "" })}
            testid="scope-picker-tenant"
          />
        )}
        {allowed.includes("workspace") &&
          (wsQuery.data?.workspaces ?? []).map((ws) => (
            <ScopeRow
              key={ws.workspace_id}
              label={`Workspace · ${ws.name}`}
              description="Inherits to all projects in this workspace."
              checked={
                value.kind === "workspace" && value.id === ws.workspace_id
              }
              onClick={() =>
                onChange({ kind: "workspace", id: ws.workspace_id })
              }
              testid={`scope-picker-workspace-${ws.workspace_id}`}
            />
          ))}
        {allowed.includes("project") &&
          (projectQueries.data?.projects ?? []).map((p) => (
            <ScopeRow
              key={p.project_id}
              label={`Project · ${p.workspace_name} / ${p.name}`}
              description="Single-project enablement; overrides workspace + tenant."
              checked={
                value.kind === "project" && value.id === p.project_id
              }
              onClick={() => onChange({ kind: "project", id: p.project_id })}
              testid={`scope-picker-project-${p.project_id}`}
            />
          ))}
      </div>
    </div>
  )
}

function ScopeRow({
  label,
  description,
  checked,
  disabled,
  onClick,
  testid,
}: {
  label: string
  description: string
  checked: boolean
  disabled?: boolean
  onClick: () => void
  testid: string
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={checked}
      disabled={disabled}
      onClick={onClick}
      className={cn(
        "flex w-full items-start gap-3 rounded-md border p-3 text-left text-sm transition",
        checked
          ? "border-primary bg-primary/5"
          : "border-border hover:bg-muted/40",
        disabled && "cursor-not-allowed opacity-60",
      )}
      data-testid={testid}
    >
      <span
        className={cn(
          "mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full border",
          checked ? "border-primary bg-primary text-primary-foreground" : "border-border",
        )}
        aria-hidden
      >
        {checked && <span className="h-1.5 w-1.5 rounded-full bg-current" />}
      </span>
      <span className="flex flex-col">
        <span className="font-medium">{label}</span>
        <span className="text-xs text-muted-foreground">{description}</span>
      </span>
    </button>
  )
}
