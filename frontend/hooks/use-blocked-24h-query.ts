"use client"

/**
 * "Blocked · 24h" KPI for the project homes (W3-T3).
 *
 * Reads `total_denies` from the project audit timeline
 * (`GET …/audit/timeline`, R99) for the last 24 h, plus the 24 h before it
 * so the tile can show a delta. The timeline is scoped to every agent of the
 * project — including endpoint device agents — so the same hook serves the
 * SDK home (narrowed by `agent_id`) and the endpoint home (project-wide).
 *
 * `blocked` is `null` while the request fails, so the tile renders "—"
 * rather than a misleading 0.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

export interface Blocked24h {
  /** Enforced denies in the last 24 h; `null` when unavailable. */
  blocked: number | null
  /** Enforced denies in the 24 h before that; `null` when unavailable. */
  previous: number | null
}

const DAY_MS = 24 * 60 * 60 * 1000

export function blocked24hQueryKey(wsId: string, projectId: string, agentId: string | null) {
  return ["project-blocked-24h", wsId, projectId, agentId] as const
}

/** "+3 vs previous 24h" / "−2 vs previous 24h" / "No change"; null when unknown. */
export function blockedDeltaLabel(data: Blocked24h | undefined): string | null {
  if (!data || data.blocked == null || data.previous == null) return null
  const d = data.blocked - data.previous
  if (d === 0) return "No change vs previous 24h"
  return `${d > 0 ? "+" : "−"}${Math.abs(d).toLocaleString("en-US")} vs previous 24h`
}

export function useBlocked24hQuery(
  wsId: string,
  projectId: string,
  agentId: string | null = null,
) {
  return useQuery({
    queryKey: blocked24hQueryKey(wsId, projectId, agentId),
    queryFn: async (): Promise<Blocked24h> => {
      const now = Date.now()
      const dayAgo = new Date(now - DAY_MS).toISOString()
      const twoDaysAgo = new Date(now - 2 * DAY_MS).toISOString()
      const common = { bucket: "hour" as const, agent_id: agentId ?? undefined }
      const [current, previous] = await Promise.all([
        api.audit
          .timeline(wsId, projectId, { ...common, from: dayAgo })
          .then((r) => r.total_denies ?? 0)
          .catch(() => null),
        api.audit
          .timeline(wsId, projectId, { ...common, from: twoDaysAgo, to: dayAgo })
          .then((r) => r.total_denies ?? 0)
          .catch(() => null),
      ])
      return { blocked: current, previous }
    },
    refetchInterval: 30_000,
    staleTime: 15_000,
  })
}
