"use client"
/**
 * U2 (R-5 / X-4) — agent id → name for one project, shared with the
 * revisions list's `["agents-names", "project", projectId]` cache entry.
 * A failed lookup yields no names; callers fall back to the short id.
 */
import { useMemo } from "react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

export function useProjectAgentNames(wsId: string, projectId: string): Record<string, string> {
  const q = useQuery({
    queryKey: ["agents-names", "project", projectId],
    queryFn: () => api.agents.list(wsId, projectId, { limit: 200 }),
    staleTime: 5 * 60_000,
    retry: false,
    enabled: !!wsId && !!projectId,
  })
  return useMemo(() => {
    const map: Record<string, string> = {}
    for (const a of q.data?.agents ?? []) if (a.name) map[a.agent_id] = a.name
    return map
  }, [q.data])
}
