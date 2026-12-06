"use client"

/**
 * UserKpiStrip — four-tile KPI summary for the /users page. The "Total
 * users" tile carries the aggregate `ActivitySparkline`. Aggregates are
 * computed from the analytics buckets returned by `/agents/:id/analytics`;
 * `new_users` / `returning_users` are NOT in the backend response today so
 * we don't surface them (see U01b spec status block).
 */

import { Users, UserX, Bot, UserCheck } from "lucide-react"
import { ActivitySparkline } from "./activity-sparkline"
import { cn } from "@/lib/utils"
import type { UserAnalyticsResponse } from "@/lib/types"

interface Tile {
  label: string
  value: number
  Icon: React.ComponentType<{ className?: string }>
  /** Optional sub-element rendered under the value (e.g. the sparkline). */
  sub?: React.ReactNode
  /** Optional testid for the tile root. */
  testId?: string
  /** Optional native browser tooltip explaining the metric. */
  tooltip?: string
}

interface Props {
  analytics: UserAnalyticsResponse | null | undefined
  isLoading?: boolean
}

export function UserKpiStrip({ analytics, isLoading }: Props) {
  // Aggregate the buckets into a single "across the window" number per
  // dimension. The buckets are daily snapshots of distinct users *that day*,
  // so summing them is an upper bound (returning users count twice). The
  // sparkline keeps the day-by-day trend visible so operators can spot the
  // shape, not the absolute integral. A tighter "distinct users in window"
  // SELECT would need a backend change — out of scope per U01b.
  const sum = (key: keyof Pick<
    NonNullable<UserAnalyticsResponse["buckets"]>[number],
    "total_users" | "anonymous_users" | "service_users" | "human_users"
  >) => (analytics?.buckets ?? []).reduce((acc, b) => acc + (b[key] ?? 0), 0)

  // Honest labeling: each tile is a SUM across daily distinct counts, so a
  // user active on 10 days adds 10. "Total users" would be misread as
  // distinct people; "user-days" is the truthful unit. Distinct-in-window
  // would need a backend SELECT (out of U01b scope; tracked separately).
  const tipSuffix = "Sum of daily distinct counts across the window. A returning user is counted on each active day."
  const tiles: Tile[] = [
    {
      label: "User-days",
      value: sum("total_users"),
      Icon: Users,
      sub: <ActivitySparkline buckets={analytics?.buckets ?? []} />,
      testId: "kpi-total-users",
      tooltip: `Total user-days. ${tipSuffix}`,
    },
    {
      label: "Human (days)",
      value: sum("human_users"),
      Icon: UserCheck,
      testId: "kpi-human-users",
      tooltip: `Trusted + verified user-days. ${tipSuffix}`,
    },
    {
      label: "Service (days)",
      value: sum("service_users"),
      Icon: Bot,
      testId: "kpi-service-users",
      tooltip: `Service-identity user-days. ${tipSuffix}`,
    },
    {
      label: "Anonymous (days)",
      value: sum("anonymous_users"),
      Icon: UserX,
      testId: "kpi-anonymous-users",
      tooltip: `Anonymous user-days. ${tipSuffix}`,
    },
  ]

  return (
    <div
      className="grid grid-cols-2 md:grid-cols-4 gap-3"
      data-testid="user-kpi-strip"
    >
      {tiles.map(t => (
        <div
          key={t.label}
          className="bg-card border border-border rounded-md p-3 space-y-1.5"
          data-testid={t.testId}
          title={t.tooltip}
        >
          <div className="flex items-center gap-2">
            <t.Icon className={cn("size-3.5 text-muted-foreground", isLoading && "opacity-50")} aria-hidden />
            <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
              {t.label}
            </span>
          </div>
          <div className="text-xl font-semibold tabular-nums leading-none">
            {isLoading ? <span className="text-fg-tertiary">—</span> : t.value.toLocaleString()}
          </div>
          {t.sub}
        </div>
      ))}
    </div>
  )
}
