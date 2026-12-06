"use client"

/**
 * UserActivitySection — the US-6 "Activity" block of the user drawer.
 *
 * Consumes the US-5 endpoint via `api.users.toolUsage(...)`:
 *   { tools: [{tool, event_count, denied_count, distinct_sessions, last_seen_at}],
 *     hourly: number[24], behavior_analytics: boolean }
 *
 * Renders, for the selected user:
 *   - a per-tool table (tool · allowed · denied · total · distinct sessions ·
 *     last-seen), sortable, with deny rows visually flagged;
 *   - a 24h peak-usage histogram from `hourly[]` (small bar chart);
 *   - when `behavior_analytics` is false, a subtle hint that prompt/response
 *     bodies are not captured (operator-only surface).
 *
 * Recharts applies `fill` as an SVG attribute — `var(...)` does NOT resolve —
 * so the allow/deny bar colors are read at runtime via `useOutcomeColors()`
 * (DS-2) rather than a CSS token. The chart guards on `colors &&` per the
 * standard one-frame-placeholder pattern.
 */

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Bar, BarChart, Cell, ResponsiveContainer } from "recharts"
import { Skeleton } from "@/components/ui/skeleton"
import { EmptyState } from "@/components/empty-state"
import { useOutcomeColors } from "@/hooks/use-outcome-colors"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"
import type { UserToolUsage } from "@/lib/types"

type SortKey = "tool" | "allowed" | "denied" | "total" | "distinct_sessions" | "last_seen_at"

interface Props {
  wsId: string
  pId: string
  agentUserId: string
}

function allowedCount(t: UserToolUsage): number {
  // Server guarantees denied_count <= event_count, but clamp defensively so a
  // drifted row can never render a negative "allowed" figure.
  return Math.max(0, t.event_count - t.denied_count)
}

function ToolUsageTable({ tools }: { tools: UserToolUsage[] }) {
  const [sortKey, setSortKey] = useState<SortKey>("total")
  const [asc, setAsc] = useState(false)

  const sorted = useMemo(() => {
    const rows = [...tools]
    rows.sort((a, b) => {
      let cmp: number
      switch (sortKey) {
        case "tool":
          cmp = a.tool.localeCompare(b.tool)
          break
        case "allowed":
          cmp = allowedCount(a) - allowedCount(b)
          break
        case "denied":
          cmp = a.denied_count - b.denied_count
          break
        case "distinct_sessions":
          cmp = a.distinct_sessions - b.distinct_sessions
          break
        case "last_seen_at":
          cmp = new Date(a.last_seen_at).getTime() - new Date(b.last_seen_at).getTime()
          break
        case "total":
        default:
          cmp = a.event_count - b.event_count
          break
      }
      return asc ? cmp : -cmp
    })
    return rows
  }, [tools, sortKey, asc])

  function toggleSort(key: SortKey) {
    if (key === sortKey) {
      setAsc((v) => !v)
    } else {
      setSortKey(key)
      // Text column defaults to ascending; numeric columns to descending.
      setAsc(key === "tool")
    }
  }

  const columns: Array<{ key: SortKey; label: string; align: "left" | "right" }> = [
    { key: "tool", label: "Tool", align: "left" },
    { key: "allowed", label: "Allowed", align: "right" },
    { key: "denied", label: "Denied", align: "right" },
    { key: "total", label: "Total", align: "right" },
    { key: "distinct_sessions", label: "Sessions", align: "right" },
    { key: "last_seen_at", label: "Last seen", align: "right" },
  ]

  return (
    <div className="overflow-x-auto" data-testid="user-activity-tools-table">
      <table className="w-full text-body">
        <thead>
          <tr className="border-b border-border text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            {columns.map((c) => (
              <th
                key={c.key}
                scope="col"
                className={cn("py-1.5 font-normal", c.align === "right" ? "text-right" : "text-left")}
              >
                <button
                  type="button"
                  data-testid={`user-activity-sort-${c.key}`}
                  onClick={() => toggleSort(c.key)}
                  className={cn(
                    "inline-flex items-center gap-1 hover:text-foreground",
                    c.align === "right" && "flex-row-reverse",
                  )}
                >
                  {c.label}
                  {sortKey === c.key && (
                    <span aria-hidden className="text-[0.65rem]">{asc ? "▲" : "▼"}</span>
                  )}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((t) => {
            const denied = t.denied_count > 0
            return (
              <tr
                key={t.tool}
                data-testid="user-activity-tool-row"
                data-denied={denied ? "true" : "false"}
                className={cn(
                  "border-b border-border/20",
                  denied && "bg-rose-500/5",
                )}
              >
                <td className="py-1.5 pr-2 font-mono text-meta truncate max-w-[10rem]" title={t.tool}>
                  {t.tool}
                </td>
                <td className="py-1.5 text-right tabular-nums">{allowedCount(t).toLocaleString()}</td>
                <td
                  className={cn(
                    "py-1.5 text-right tabular-nums",
                    denied && "font-medium text-rose-700 dark:text-rose-300",
                  )}
                >
                  {t.denied_count.toLocaleString()}
                </td>
                <td className="py-1.5 text-right tabular-nums">{t.event_count.toLocaleString()}</td>
                <td className="py-1.5 text-right tabular-nums">{t.distinct_sessions.toLocaleString()}</td>
                <td className="py-1.5 text-right tabular-nums text-muted-foreground">
                  {fmtRelative(t.last_seen_at)}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function PeakUsageHistogram({ hourly }: { hourly: number[] }) {
  const colors = useOutcomeColors()
  // Normalize to exactly 24 buckets so a short/long array never mis-labels the
  // hour axis. Extra entries are dropped; missing ones read as zero.
  const data = useMemo(
    () =>
      Array.from({ length: 24 }, (_, hour) => ({
        hour,
        count: hourly[hour] ?? 0,
      })),
    [hourly],
  )
  const total = data.reduce((acc, d) => acc + d.count, 0)
  const peak = data.reduce((best, d) => (d.count > best.count ? d : best), data[0])

  if (total === 0) {
    return (
      <p
        data-testid="user-activity-histogram-empty"
        className="text-meta text-muted-foreground"
      >
        No tool activity recorded in this window.
      </p>
    )
  }

  return (
    <div
      className="space-y-1"
      data-testid="user-activity-histogram"
      role="img"
      aria-label={`Tool activity by hour of day (UTC). Peak at ${String(peak.hour).padStart(2, "0")}:00 with ${peak.count} calls.`}
    >
      <table className="sr-only" data-testid="user-activity-histogram-sr-table">
        <caption>Tool calls per hour of day (UTC)</caption>
        <thead>
          <tr>
            <th scope="col">Hour (UTC)</th>
            <th scope="col">Calls</th>
          </tr>
        </thead>
        <tbody>
          {data.map((d) => (
            <tr key={d.hour}>
              <td>{String(d.hour).padStart(2, "0")}:00</td>
              <td>{d.count}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="h-16 w-full" aria-hidden="true">
        {colors && (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data} margin={{ top: 2, right: 0, left: 0, bottom: 0 }}>
              <Bar dataKey="count" isAnimationActive={false} radius={[1, 1, 0, 0]}>
                {data.map((d) => (
                  <Cell
                    key={d.hour}
                    fill={d.hour === peak.hour ? colors.flag : colors.allow}
                    fillOpacity={d.count === 0 ? 0.15 : 0.75}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>
      <div
        className="flex justify-between text-[0.6rem] font-mono tabular-nums text-fg-secondary"
        aria-hidden
      >
        <span>00h</span>
        <span>06h</span>
        <span>12h</span>
        <span>18h</span>
        <span>23h</span>
      </div>
    </div>
  )
}

export function UserActivitySection({ wsId, pId, agentUserId }: Props) {
  const { data, isLoading, error } = useQuery({
    queryKey: ["user-tool-usage", wsId, pId, agentUserId],
    queryFn: () => api.users.toolUsage(wsId, pId, agentUserId, { limit: 100 }),
    refetchInterval: 30_000,
  })

  return (
    <div className="space-y-3" data-testid="user-activity-section">
      <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
        Activity
      </div>

      {isLoading ? (
        <div className="space-y-2" data-testid="user-activity-loading">
          <Skeleton className="h-16 w-full" />
          <Skeleton className="h-24 w-full" />
        </div>
      ) : error ? (
        <p
          role="alert"
          data-testid="user-activity-error"
          className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-meta text-rose-700 dark:text-rose-300"
        >
          Failed to load activity:{" "}
          {error instanceof Error ? error.message : "unknown error"}
        </p>
      ) : (
        <div className="space-y-4">
          {data && data.behavior_analytics === false && (
            <p
              data-testid="user-activity-analytics-off"
              className="rounded-md border border-border bg-muted/30 p-2 text-meta text-muted-foreground"
            >
              Prompts/responses hidden — behavior analytics off.
            </p>
          )}

          <div className="space-y-1.5">
            <div className="text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
              Peak usage (24h, UTC)
            </div>
            <PeakUsageHistogram hourly={data?.hourly ?? []} />
          </div>

          {data && data.tools.length > 0 ? (
            <ToolUsageTable tools={data.tools} />
          ) : (
            <EmptyState
              title="No tool calls"
              description="This user has not called any governed tools yet."
              eyebrow="activity"
            />
          )}
        </div>
      )}
    </div>
  )
}
