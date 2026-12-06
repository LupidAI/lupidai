"use client"

/**
 * ActivitySparkline — inline Recharts AreaChart for the U01b KPI strip's
 * "Total users" tile. Bound to `buckets[].total_users` over the analytics
 * window (default 30 days). Recharts applies stroke/fill as SVG attributes
 * (var(...) won't resolve), so the theme-tuned allow/verdigris color is read at
 * runtime via useOutcomeColors() (DS-2) instead of a hardcoded hex.
 */

import { Area, AreaChart, ResponsiveContainer } from "recharts"
import type { UserAnalyticsBucket } from "@/lib/types"
import { useOutcomeColors } from "@/hooks/use-outcome-colors"

interface Props {
  buckets: UserAnalyticsBucket[]
}

export function ActivitySparkline({ buckets }: Props) {
  const outcomeColors = useOutcomeColors()
  if (buckets.length === 0) {
    return (
      <div className="h-10 flex items-end" aria-hidden>
        <span className="text-meta text-fg-tertiary">No data</span>
      </div>
    )
  }
  // One-frame placeholder until the outcome colors resolve post-mount.
  if (!outcomeColors) {
    return <div className="h-10 w-full" data-testid="activity-sparkline" aria-hidden />
  }
  const latest = buckets[buckets.length - 1]?.total_users ?? 0
  // Recharts is happy with the bucket array directly — `dataKey="total_users"`.
  // ENT-3: the SVG sparkline is invisible to screen readers — wrap in a
  // role=img with a summary label + a visually-hidden data table mirroring the
  // per-day total-users series. The visual chart is aria-hidden.
  return (
    <div
      className="h-10 w-full"
      data-testid="activity-sparkline"
      role="img"
      aria-label={`Total users over ${buckets.length} days, most recent ${latest}.`}
    >
      <table className="sr-only" data-testid="activity-sparkline-sr-table">
        <caption>Total users per day</caption>
        <thead>
          <tr>
            <th scope="col">Date</th>
            <th scope="col">Total users</th>
          </tr>
        </thead>
        <tbody>
          {buckets.map((b, i) => (
            <tr key={i}>
              <td>{b.date}</td>
              <td>{b.total_users}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div aria-hidden="true" className="h-full w-full">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={buckets} margin={{ top: 2, right: 0, left: 0, bottom: 0 }}>
            <Area
              type="monotone"
              dataKey="total_users"
              stroke={outcomeColors.allow}
              strokeWidth={1.5}
              fill={outcomeColors.allow}
              fillOpacity={0.2}
              isAnimationActive={false}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}
