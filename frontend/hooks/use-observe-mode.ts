"use client"

/**
 * Observe-mode signal hook.
 *
 * Returns `observeMode: true` when the project's active revision bundle is
 * in state `policy_not_yet_declared` (no live `agent_revisions` row for the
 * project's attached agent).
 *
 * Reuses the project-detail query key from the project layout
 * (`["projects", ws, p]`) so we do NOT spawn a duplicate fetch — the layout
 * has already cached the response by the time any nested page mounts the
 * banner. The hook is a pure selector over that cache.
 *
 * Fail-CLOSED toward "do not nag the operator with a wrong banner":
 * on error, unknown shape, or missing flag, return `observeMode: false`.
 * The literal field `policy_not_yet_declared === true` is the only opt-in.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

export interface ObserveModeState {
  observeMode: boolean
  loading: boolean
}

export function useObserveMode(ws: string, project: string): ObserveModeState {
  const q = useQuery({
    queryKey: ["projects", ws, project],
    queryFn: () => api.projects.get(ws, project),
    staleTime: 30_000,
    refetchOnWindowFocus: true,
    retry: 1,
  })

  if (q.isError) return { observeMode: false, loading: false }
  if (q.isLoading || !q.data) {
    return { observeMode: false, loading: q.isLoading }
  }
  return {
    observeMode: q.data.policy_not_yet_declared === true,
    loading: false,
  }
}
