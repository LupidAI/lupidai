"use client"

/**
 * Lazy per-row workspace/project name resolution for the
 * cross-workspace audit page.
 *
 * The backend `GET /tenant/audit/events` response (re-using
 * `render_audit_event`) emits `workspace_id` and `project_id` as opaque
 * UUIDs. The UI wants human-readable names. Pre-fetching all workspaces
 * + every project would N+1 on wide tenants; instead we fan out one
 * `useQuery` per unique workspace and per unique (workspace, project)
 * pair visible on the current page. TanStack Query deduplicates
 * concurrent identical queries automatically (cross-row reuse free).
 *
 * Returns a Map keyed by the resource id, so a caller renders:
 *
 *   const names = useWorkspaceProjectNames(events)
 *   const w = names.workspaces.get(event.workspace_id ?? "")?.name
 *   const p = names.projects.get(event.project_id ?? "")?.name
 *
 * When a lookup is still in flight, `loading.workspaces.has(id)` /
 * `loading.projects.has(id)` returns true so the badges can render a
 * skeleton. Errors fall through silently — the UI shows the raw ID.
 */

import { useQueries } from "@tanstack/react-query"
import { useMemo } from "react"

import { api } from "@/lib/api"
import type { AuditEvent } from "@/lib/types"

export interface WorkspaceProjectNames {
  workspaces: Map<string, { name: string }>
  projects: Map<string, { name: string }>
  loading: {
    workspaces: Set<string>
    projects: Set<string>
  }
}

const EMPTY_RESULT: WorkspaceProjectNames = {
  workspaces: new Map(),
  projects: new Map(),
  loading: { workspaces: new Set(), projects: new Set() },
}

export function useWorkspaceProjectNames(
  events: ReadonlyArray<AuditEvent>,
): WorkspaceProjectNames {
  // Collect unique workspace IDs + (workspace, project) pairs from the
  // current page. Skip empty / nullish.
  const { uniqueWorkspaceIds, uniqueProjectPairs } = useMemo(() => {
    const ws = new Set<string>()
    // We need workspace_id to fetch a project via api.projects.get(ws, p),
    // so we key the project map on project_id but stash the parent ws.
    const projects = new Map<string, string>() // project_id → workspace_id
    for (const e of events) {
      const wid = e.workspace_id ?? ""
      const pid = e.project_id ?? ""
      if (wid) ws.add(wid)
      if (pid && wid) projects.set(pid, wid)
    }
    return {
      uniqueWorkspaceIds: Array.from(ws),
      uniqueProjectPairs: Array.from(projects.entries()).map(([pid, wid]) => ({
        projectId: pid,
        workspaceId: wid,
      })),
    }
  }, [events])

  const workspaceQueries = useQueries({
    queries: uniqueWorkspaceIds.map((id) => ({
      queryKey: ["workspace", id] as const,
      queryFn: () => api.workspaces.get(id),
      // Names rarely change; cache aggressively to keep the badges
      // resolved across page renders.
      staleTime: 5 * 60_000,
      gcTime: 30 * 60_000,
      retry: false,
    })),
  })

  const projectQueries = useQueries({
    queries: uniqueProjectPairs.map(({ projectId, workspaceId }) => ({
      queryKey: ["project", workspaceId, projectId] as const,
      queryFn: () => api.projects.get(workspaceId, projectId),
      staleTime: 5 * 60_000,
      gcTime: 30 * 60_000,
      retry: false,
    })),
  })

  // Stable string surrogates for the memo dependency list. The react-hooks
  // (React Compiler) rules require dep-array entries to be simple identifiers,
  // so the complex .join()/.map() expressions are hoisted into named consts
  // and referenced by name below.
  const workspaceIdsKey = uniqueWorkspaceIds.join("|")
  const projectIdsKey = uniqueProjectPairs.map((p) => p.projectId).join("|")
  const workspaceQueriesKey = workspaceQueries
    .map((q) => `${q.status}:${q.dataUpdatedAt}`)
    .join("|")
  const projectQueriesKey = projectQueries
    .map((q) => `${q.status}:${q.dataUpdatedAt}`)
    .join("|")

  return useMemo(() => {
    if (uniqueWorkspaceIds.length === 0 && uniqueProjectPairs.length === 0) {
      return EMPTY_RESULT
    }

    const workspaces = new Map<string, { name: string }>()
    const projects = new Map<string, { name: string }>()
    const loadingWorkspaces = new Set<string>()
    const loadingProjects = new Set<string>()

    uniqueWorkspaceIds.forEach((id, idx) => {
      const q = workspaceQueries[idx]
      if (!q) return
      if (q.data) {
        workspaces.set(id, { name: q.data.name })
      } else if (q.isLoading || q.isFetching) {
        loadingWorkspaces.add(id)
      }
    })

    uniqueProjectPairs.forEach(({ projectId }, idx) => {
      const q = projectQueries[idx]
      if (!q) return
      if (q.data) {
        projects.set(projectId, { name: q.data.name })
      } else if (q.isLoading || q.isFetching) {
        loadingProjects.add(projectId)
      }
    })

    return {
      workspaces,
      projects,
      loading: {
        workspaces: loadingWorkspaces,
        projects: loadingProjects,
      },
    }
    // queryHash arrays are stable across renders only when the inputs
    // are stable; depend on the queries' status surrogates instead.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspaceIdsKey, projectIdsKey, workspaceQueriesKey, projectQueriesKey])
}
