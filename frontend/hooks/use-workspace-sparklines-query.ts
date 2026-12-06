"use client"

/**
 * Per-workspace 7-day sparkline timeseries.
 *
 * One combined query per workspace returning:
 *   - alerts7d:  daily count of unacked alerts in the workspace over the
 *                last 7 days (`api.alerts.list({ workspace_id, from, acked: false })`)
 *   - hitl7d:    daily count of pending HITL requests
 *                (`api.hitl.list({ workspace_id })` filtered to `pending`).
 *   - openAlerts: the server's own uncapped count of open alerts in the
 *                workspace (`unacked_count` on the same alerts response).
 *                The alerts LIST is capped server-side (200 rows on the
 *                workspace route) and the sparkline only buckets the last
 *                7 days, so summing `alerts7d` undercounts — KPI tiles
 *                labelled "Open alerts" must read this instead.
 *
 * Used by `<WorkspacesGridCard>` on the tenant landing — one sparkline
 * pair per workspace card. The query lives on the WORKSPACE so React
 * Query can deduplicate identical fetches across multiple grid cards
 * if the user navigates between scopes.
 *
 * Bucket boundaries: today at 00:00 local + 6 day-offsets backwards.
 * Falls back to empty arrays on fetch failure so the sparkline renders
 * a flat baseline rather than blanking the whole card.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

const DAY_MS = 24 * 60 * 60 * 1000
const WINDOW_DAYS = 7

export interface SparklinePoint {
  /** ISO day stamp (YYYY-MM-DD). */
  d: string
  /** Bucketed count. */
  n: number
}

export interface WorkspaceSparklines {
  alerts7d: SparklinePoint[]
  hitl7d: SparklinePoint[]
  /**
   * Total open (unacked) alerts in the workspace, from the response's
   * uncapped `unacked_count` — NOT windowed to 7 days and NOT limited by
   * the list's row cap. Falls back to the returned row count when the
   * server omits the field, and to 0 when the fetch fails.
   */
  openAlerts: number
}

function dayBuckets(): { keys: string[]; starts: number[] } {
  const now = new Date()
  const todayStart = new Date(
    now.getFullYear(),
    now.getMonth(),
    now.getDate(),
  ).getTime()
  const keys: string[] = []
  const starts: number[] = []
  for (let i = WINDOW_DAYS - 1; i >= 0; i--) {
    const start = todayStart - i * DAY_MS
    starts.push(start)
    const d = new Date(start)
    keys.push(
      `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(
        d.getDate(),
      ).padStart(2, "0")}`,
    )
  }
  return { keys, starts }
}

function bucketize(
  events: { ts: string }[],
  buckets: { keys: string[]; starts: number[] },
): SparklinePoint[] {
  const counts = new Array<number>(buckets.starts.length).fill(0)
  for (const e of events) {
    const t = new Date(e.ts).getTime()
    if (!Number.isFinite(t)) continue
    // Walk backwards from newest bucket: the array is small (7), linear
    // scan is fine.
    for (let i = buckets.starts.length - 1; i >= 0; i--) {
      if (t >= buckets.starts[i]!) {
        counts[i]! += 1
        break
      }
    }
  }
  return buckets.keys.map((d, i) => ({ d, n: counts[i]! }))
}

/**
 * `enabled` lets callers gate the per-workspace fetch (e.g. when the
 * operator has no `WorkspaceAlertsView` / `WorkspaceHitlView` grant at
 * this workspace — the requests would 403 and pollute the browser
 * console for every tenant-overview render). When the query is gated
 * off, the consumer renders the same empty sparklines as it would on
 * a real-but-empty result, so the UX is identical to the
 * fully-permissioned-but-quiet case.
 */
export function useWorkspaceSparklinesQuery(
  workspaceId: string,
  options: { enabled?: boolean } = {},
) {
  const { enabled = true } = options
  return useQuery<WorkspaceSparklines>({
    queryKey: ["workspace-sparklines", workspaceId],
    enabled,
    queryFn: async () => {
      const buckets = dayBuckets()
      const from = new Date(buckets.starts[0]!).toISOString()

      const [alertsResp, hitlResp] = await Promise.all([
        api.workspaces.alerts
          .list(workspaceId, { from, acked: false, limit: 1000 })
          .catch(() => ({
            alerts: [] as Array<{ ts?: string; created_at?: string }>,
            unacked_count: 0,
          })),
        api.workspaces.hitl
          .list(workspaceId)
          .catch(() => ({ requests: [] as Array<{ created_at?: string; status?: string }> })),
      ])

      const alertsEvents = (alertsResp.alerts ?? []).map((a) => ({
        ts: (a as { ts?: string; created_at?: string }).ts ??
          (a as { ts?: string; created_at?: string }).created_at ??
          new Date(0).toISOString(),
      }))
      const hitlEvents = (hitlResp.requests ?? [])
        .filter((r) => (r as { status?: string }).status === "pending")
        .map((r) => ({
          ts:
            (r as { created_at?: string }).created_at ??
            new Date(0).toISOString(),
        }))

      // Defensive: a response missing `unacked_count` (older server) falls
      // back to the rows we got rather than NaN-ing the tenant KPI sum.
      const unacked = (alertsResp as { unacked_count?: unknown }).unacked_count
      const openAlerts =
        typeof unacked === "number" && Number.isFinite(unacked)
          ? unacked
          : (alertsResp.alerts ?? []).length

      return {
        alerts7d: bucketize(alertsEvents, buckets),
        hitl7d: bucketize(hitlEvents, buckets),
        openAlerts,
      }
    },
    refetchInterval: 60_000,
    staleTime: 30_000,
  })
}
