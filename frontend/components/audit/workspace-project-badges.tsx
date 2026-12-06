"use client"

/**
 * Workspace / project badges for cross-workspace audit rows.
 *
 * Renders `<workspace> / <project>` for a single audit event. Names are
 * looked up via `useWorkspaceProjectNames` (lazy per-row TanStack Query
 * fan-out, deduplicated across rows). While a name is in flight the
 * badge shows a `<Skeleton>` so the row height stays stable.
 *
 * Falls back to the raw ID (truncated) when the lookup fails or the
 * event lacks workspace/project ids (legacy events ingested before the
 * workspace retrofit).
 */

import { Skeleton } from "@/components/ui/skeleton"
import type { WorkspaceProjectNames } from "@/hooks/use-workspace-project-names"

interface WorkspaceProjectBadgesProps {
  workspaceId?: string | null
  projectId?: string | null
  names: WorkspaceProjectNames
}

function truncateId(id: string): string {
  return id.length > 8 ? `${id.slice(0, 8)}…` : id
}

function NameBadge({
  id,
  resolvedName,
  loading,
  label,
}: {
  id: string
  resolvedName: string | undefined
  loading: boolean
  label: "workspace" | "project"
}) {
  if (resolvedName) {
    return (
      <span
        className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-xs"
        data-testid={`audit-${label}-name`}
        title={id}
      >
        {resolvedName}
      </span>
    )
  }
  if (loading) {
    return (
      <Skeleton
        className="inline-block h-4 w-16 align-middle"
        data-testid={`audit-${label}-name-loading`}
      />
    )
  }
  return (
    <span
      className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-xs text-muted-foreground"
      data-testid={`audit-${label}-id-fallback`}
      title={id}
    >
      {truncateId(id)}
    </span>
  )
}

export function WorkspaceProjectBadges({
  workspaceId,
  projectId,
  names,
}: WorkspaceProjectBadgesProps) {
  const wid = workspaceId ?? ""
  const pid = projectId ?? ""

  if (!wid && !pid) {
    return (
      <span
        className="text-xs text-muted-foreground"
        data-testid="audit-no-workspace-project"
      >
        {"—"}
      </span>
    )
  }

  const wsName = wid ? names.workspaces.get(wid)?.name : undefined
  const wsLoading = wid ? names.loading.workspaces.has(wid) : false
  const projName = pid ? names.projects.get(pid)?.name : undefined
  const projLoading = pid ? names.loading.projects.has(pid) : false

  return (
    <span
      className="inline-flex items-center gap-1"
      data-testid="audit-workspace-project-badges"
    >
      {wid ? (
        <NameBadge
          id={wid}
          resolvedName={wsName}
          loading={wsLoading}
          label="workspace"
        />
      ) : null}
      {wid && pid ? (
        <span className="text-xs text-muted-foreground">{"/"}</span>
      ) : null}
      {pid ? (
        <NameBadge
          id={pid}
          resolvedName={projName}
          loading={projLoading}
          label="project"
        />
      ) : null}
    </span>
  )
}
