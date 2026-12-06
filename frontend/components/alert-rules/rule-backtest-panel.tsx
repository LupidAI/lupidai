"use client"

/**
 * Backtest panel.
 *
 * Runs `POST /alert-rules/:id/backtest` over a window and renders
 * `would_fire_count` + the hourly sparkline. Uses Recharts (the chart
 * lib already in the frontend — `components/users/activity-sparkline.tsx`
 * uses the same AreaChart pattern); no new chart dependency is added.
 */

import { useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis } from "recharts"
import { History, Loader2 } from "lucide-react"

import { Button } from "@/components/ui/button"
import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import { useChartPalette } from "@/hooks/use-chart-palette"
import type { AlertRuleBacktestResponse } from "@/lib/types"

const RANGES: Array<{ label: string; days: number }> = [
  { label: "Last 24h", days: 1 },
  { label: "Last 7d", days: 7 },
  { label: "Last 30d", days: 30 },
]

export function RuleBacktestPanel({ ruleId }: { ruleId: string }) {
  const [days, setDays] = useState<number>(7)
  const [result, setResult] = useState<AlertRuleBacktestResponse | null>(null)
  // CSS-variable chart palette — null on first render; gate the chart below.
  const palette = useChartPalette()

  const mut = useMutation({
    mutationFn: (rangeDays: number) => {
      const to = new Date()
      const from = new Date(to.getTime() - rangeDays * 86_400_000)
      return api.alertRules.backtest(ruleId, {
        from: from.toISOString(),
        to: to.toISOString(),
      })
    },
    onSuccess: (res) => setResult(res),
  })

  // The wire field is `hourly_sparkline` with `events` (NOT the old
  // `sparkline`/`value` the type used to claim) — reading the wrong key
  // made this chart silently always-empty.
  const sparkline = result?.hourly_sparkline ?? []

  return (
    <section
      className="flex flex-col gap-3 rounded-md border border-border bg-card p-4"
      data-testid="rule-backtest-panel"
    >
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <h2 className="text-sm font-semibold flex items-center gap-2">
          <History className="size-4" />
          Backtest
        </h2>
        <div className="flex flex-wrap items-center gap-1.5">
          {RANGES.map((r) => (
            <Button
              key={r.days}
              type="button"
              size="sm"
              variant={days === r.days ? "secondary" : "ghost"}
              data-testid={`backtest-range-${r.days}`}
              onClick={() => setDays(r.days)}
            >
              {r.label}
            </Button>
          ))}
          <Button
            type="button"
            size="sm"
            variant="outline"
            data-testid="rule-backtest-btn"
            disabled={mut.isPending}
            onClick={() => mut.mutate(days)}
          >
            {mut.isPending ? (
              <Loader2 className="size-3.5 animate-spin" />
            ) : (
              <History className="size-3.5" />
            )}
            Run backtest
          </Button>
        </div>
      </div>

      {mut.isError && (
        <p className="text-sm text-rose-600 dark:text-rose-400">
          {(mut.error as Error)?.message ?? "Backtest failed."}
        </p>
      )}

      {result && (
        <>
          <div
            data-testid="rule-backtest-summary"
            className="text-sm text-fg-secondary"
          >
            Would have fired{" "}
            <span className="font-semibold tabular-nums">
              {result.would_fire_count}
            </span>{" "}
            time{result.would_fire_count === 1 ? "" : "s"} in the last{" "}
            {days} day{days === 1 ? "" : "s"}
            {typeof result.observed === "number" && (
              <span className="text-muted-foreground">
                {" "}
                · {result.observed.toLocaleString()} events observed
              </span>
            )}
            .
          </div>
          <div className="h-24 w-full" data-testid="rule-backtest-sparkline">
            {sparkline.length === 0 ? (
              <div className="flex h-full items-center text-meta text-fg-tertiary">
                No data in this window.
              </div>
            ) : palette ? (
              // ENT-3: the SVG area chart is invisible to screen readers. Wrap
              // in a role=img with a summary label + a visually-hidden data
              // table mirroring the hourly events series. Visual chart is
              // aria-hidden.
              <div
                role="img"
                aria-label={`Backtest hourly events over ${sparkline.length} hours; would have fired ${result.would_fire_count} times.`}
                className="h-full w-full"
              >
                <table className="sr-only" data-testid="rule-backtest-sr-table">
                  <caption>Backtest hourly events</caption>
                  <thead>
                    <tr>
                      <th scope="col">Hour</th>
                      <th scope="col">Events</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sparkline.map((b, i) => (
                      <tr key={i}>
                        <td>{b.hour}</td>
                        <td>{b.events}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div aria-hidden="true" className="h-full w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={sparkline}
                  margin={{ top: 4, right: 4, left: 0, bottom: 0 }}
                >
                  <XAxis dataKey="hour" hide />
                  <Tooltip
                    cursor={{ stroke: palette.cursor, strokeWidth: 1 }}
                    contentStyle={{ fontSize: 12 }}
                    labelFormatter={(l) => fmtDateTime(String(l))}
                  />
                  <Area
                    type="monotone"
                    dataKey="events"
                    stroke={palette.healthy}
                    strokeWidth={1.5}
                    fill={palette.healthy}
                    fillOpacity={0.2}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
                </div>
              </div>
            ) : (
              // One-frame palette-resolve skeleton — keeps layout height stable.
              <div
                className="h-full w-full animate-pulse rounded bg-muted/20"
                data-testid="rule-backtest-sparkline-loading"
              />
            )}
          </div>
        </>
      )}
    </section>
  )
}
