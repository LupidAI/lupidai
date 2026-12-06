"use client"

/**
 * Shared project-scoped endpoint audit feed.
 *
 * Single source of truth for the endpoint plane's audit-event stream
 * within a single project. Backed by the
 *   GET /workspaces/{ws}/projects/{p}/audit/events
 * route, dispatched via `api.projectAuditEvents.list`.
 *
 * Read by:
 *   - `<EndpointCoveragePanel/>` for the 24h interception summary
 *   - `<DevicesTable/>` (single call lifted to the parent) for the
 *     per-row `<DeviceCoverageBadge/>` data
 *   - `<EndpointConversationsTimeline/>` for the grouped conversation
 *     rows
 *   - `<EndpointActivity/>` (N21) to enrich the verdict-only activity rows
 *     with the typed payload body (tool name / reason / host / prompt
 *     preview) — device scope passes `deviceId` so the slice is narrowed
 *     server-side (`?device_id=`) and keyed separately.
 *
 * All three components share the same `queryKey`, so React Query
 * deduplicates fetches across the tree — one network round-trip serves
 * the panel, every badge in the devices table, and the timeline.
 *
 * Locks:
 *
 *   - THIS HOOK is the ONLY caller of `api.projectAuditEvents.list`.
 *     Verify with `grep -r "api\.projectAuditEvents" frontend/` —
 *     every match outside this file is a contract violation.
 *
 *   - `refetchInterval: 30_000` and `staleTime: 15_000` exactly. The
 *     endpoint plane's writer flush cadence is >= 5 s, so polling
 *     faster than the stale-window is wasted RPC.
 *
 * SSE upgrade is explicitly deferred. The
 * `EndpointConversationsTimeline` is the natural mount point but the
 * raw-EventSource-without-onerror anti-pattern (hitl/page.tsx,
 * alerts/page.tsx) is exactly the trap this hook avoids by sticking to
 * polling.
 */

import { useQuery, type UseQueryResult } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type { EndpointDurableEvent } from "@/lib/types"

export interface UseProjectEndpointEventsOpts {
  workspaceId: string
  projectId: string
  /** Lookback window in hours. Default 24. Clamped to [1, 168]. */
  windowHours?: number
  /** Page size cap. Default 500 (matches the route's `min(500)` cap). */
  limit?: number
  /** N21: narrow to one enrolled device (`?device_id=`). Part of the key. */
  deviceId?: string
}

const HOUR_MS = 3_600_000

/** See file header. */
export function useProjectEndpointEvents(
  opts: UseProjectEndpointEventsOpts,
): UseQueryResult<EndpointDurableEvent[]> {
  const windowHours = Math.max(1, Math.min(168, opts.windowHours ?? 24))
  const limit = Math.max(1, Math.min(500, opts.limit ?? 500))

  return useQuery<EndpointDurableEvent[]>({
    // Stable across all three consumers so React Query dedupes the
    // fetch. `from` is intentionally NOT in the key — its value would
    // roll forward by milliseconds on every render and burst the
    // cache. Window/limit/project identify the slice; the actual
    // window timestamp is computed inside `queryFn` where impurity is
    // permitted.
    queryKey: [
      "endpoint-events",
      "project",
      opts.workspaceId,
      opts.projectId,
      windowHours,
      limit,
      opts.deviceId ?? null,
    ],
    queryFn: async () => {
      // Compute the lookback boundary at fetch time, not render time —
      // `Date.now` is impure and the React 19 lint rule rejects it in
      // the render body. Each refetch recomputes the window edge, so
      // the 30 s poll re-aligns the slice naturally.
      const from = new Date(
        Date.now() - windowHours * HOUR_MS,
      ).toISOString()
      const r = await api.projectAuditEvents.list({
        workspace_id: opts.workspaceId,
        project_id: opts.projectId,
        from,
        limit,
        device_id: opts.deviceId,
      })
      // The SDK-plane shape and the
      // endpoint-plane shape are structurally compatible (both expose
      // `device_id`, `agent_id`, `payload`), but rendering agent-plane
      // rows through endpoint-shaped components is undefined. Fail
      // loudly so a mis-mounted callsite surfaces in the React Query
      // error path instead of silently rendering empty buckets.
      if (r.kind !== "endpoint") {
        throw new Error(
          `useProjectEndpointEvents: project ${opts.projectId} resolved kind="${r.kind}", expected "endpoint"`,
        )
      }
      return r.events
    },
    refetchInterval: 30_000,
    staleTime: 15_000,
  })
}
