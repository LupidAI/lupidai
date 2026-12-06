"use client"

/**
 * Combined query for the 4 workspace-home stats.
 *
 * Aggregates across all projects in the workspace:
 *   - Agents healthy        — `Project[]` with an `agent_id` whose project
 *                             status is not "suspended"/"quarantined".
 *                             (`Project` has no top-level `status` field
 *                             today, so this falls back to "has agent_id"
 *                             unless the API later surfaces a status.)
 *   - Live sessions sum     — sum of `sessions.list({ agent_id, status:
 *                             "active" }).total` for each project's agent.
 *   - HITL pending sum      — `hitl.list({ workspace_id })` filtered to
 *                             status="pending".
 *   - Alerts unresolved sum — `alerts.list({ workspace_id, acked: false }).total`.
 *
 * Iterates projects in parallel via `Promise.all`. For typical tenants
 * (≤20 projects) this is fine; there is a hard cap of 50 to bound the
 * fan-out for very large tenants.
 *
 * Polls every 30s; 15s stale time. Each sub-query has its own `.catch()`
 * so a single failing project doesn't blank the workspace grid.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

const MAX_PROJECT_ITERATIONS = 50

export interface WorkspaceStats {
  agentsHealthy: number
  liveSessionsSum: number
  hitlPendingSum: number
  hitlOldestAge?: string
  alertsUnackedSum: number
  projectCount: number
}

function formatRelativeAge(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms) || ms < 0) return ""
  const m = Math.floor(ms / 60_000)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h`
  const d = Math.floor(h / 24)
  return `${d}d`
}

export function useWorkspaceStatsQuery(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace-stats", workspaceId],
    queryFn: async (): Promise<WorkspaceStats> => {
      const projectsResp = await api.projects
        .list(workspaceId)
        .catch(() => ({ projects: [] }))
      const list = projectsResp.projects ?? []

      const projectsWithAgent = list.filter((p) => p.agent_id)
      const agentsHealthy = projectsWithAgent.length

      const sample = projectsWithAgent.slice(0, MAX_PROJECT_ITERATIONS)
      const sessionsByProject = await Promise.all(
        sample.map((p) =>
          api.sessions
            .list(workspaceId, p.project_id, { agent_id: p.agent_id!, status: "active" })
            .then((r) => r.total ?? r.sessions?.length ?? 0)
            .catch(() => 0),
        ),
      )
      const liveSessionsSum = sessionsByProject.reduce((a, b) => a + b, 0)

      const hitlResp = await api.workspaces.hitl
        .list(workspaceId)
        .catch(() => ({ requests: [] }))
      const pending = (hitlResp.requests ?? []).filter(
        (r) => r.status === "pending",
      )

      const alertsResp = await api.workspaces.alerts
        .list(workspaceId, { acked: false })
        .catch(() => ({ alerts: [], total: 0, unacked_count: 0 }))

      return {
        agentsHealthy,
        liveSessionsSum,
        hitlPendingSum: pending.length,
        hitlOldestAge: pending[0]?.created_at
          ? formatRelativeAge(pending[0].created_at)
          : undefined,
        alertsUnackedSum: alertsResp.unacked_count ?? alertsResp.total ?? 0,
        projectCount: list.length,
      }
    },
    refetchInterval: 30_000,
    staleTime: 15_000,
  })
}
