"use client"

import { useQuery } from "@tanstack/react-query"
import { useMemo } from "react"

import { api } from "@/lib/api"
import type { RecentFiring } from "@/lib/types"

interface Args {
  workspaceId: string
  from?: string
  to?: string
  projectId?: string
  enabled?: boolean
}

interface Result {
  firings: RecentFiring[]
  truncated: boolean
  isLoading: boolean
  isError: boolean
  correlationFor: (eventId: string) => RecentFiring[]
}

export function useFiringCorrelations({
  workspaceId,
  from,
  to,
  projectId,
  enabled = true,
}: Args): Result {
  const query = useQuery({
    queryKey: ["workspace", workspaceId, "recent-firings", { from, to, projectId }],
    queryFn: () => api.workspaces.recentFirings(workspaceId, { from, to, project_id: projectId }),
    enabled,
    refetchInterval: 30_000,
    staleTime: 15_000,
  })

  const map = useMemo(() => {
    const m = new Map<string, RecentFiring[]>()
    for (const f of query.data?.firings ?? []) {
      for (const eid of f.contributing_event_ids) {
        const existing = m.get(eid)
        if (existing) existing.push(f)
        else m.set(eid, [f])
      }
    }
    return m
  }, [query.data])

  return {
    firings: query.data?.firings ?? [],
    truncated: query.data?.truncated ?? false,
    isLoading: query.isLoading,
    isError: query.isError,
    correlationFor: (eventId: string) => map.get(eventId) ?? [],
  }
}
