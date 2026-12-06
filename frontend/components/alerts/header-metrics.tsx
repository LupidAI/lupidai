"use client"
/**
 * AlertsHeaderMetrics — top-of-page KPI strip for the project alerts
 * list.
 *
 * Renders four counter tiles (Open / Critical / Warning / Info) plus a
 * trend tile (24h delta vs prior 24h) and an MTTR tile. All numbers are
 * derived **client-side** from the already-loaded alerts list — no new
 * API call. The list parent (`<AlertsList>`) is the only consumer; the
 * component takes the same `Alert[]` array the list iterates over so
 * the rollup stays in lockstep with the rows.
 *
 * Numbers:
 *   - `velocity` — net new alerts in the last hour vs the prior hour
 *     (counts `occurrence_count` weighted, capped at ±999%).
 *   - `mttrMs`  — median time-to-resolve across rows that landed in a
 *     terminal status (`resolved` | `false_positive`).
 *
 * Layout uses bordered card tiles on `bg-card`.
 */
import { useMemo, useState } from "react"
import { TrendingDown, TrendingUp } from "lucide-react"

import type { Alert } from "@/lib/types"
import { fmtCompact } from "@/lib/format"
import { cn } from "@/lib/utils"

/**
 * Net delta of new alert occurrences last hour vs prior hour, returned
 * as a percentage (`-999..+999`, capped). When the prior hour saw zero
 * occurrences and the last hour saw anything, returns `999` (treat as
 * "very fast" — division by zero would be infinite). Returns `0` when
 * both windows are empty.
 */
export function computeVelocity(alerts: Alert[], now: number): number {
  const HR = 3_600_000
  let last = 0
  let prev = 0
  for (const a of alerts) {
    const age = now - new Date(a.ts).getTime()
    const occ = Math.max(1, a.occurrence_count ?? 1)
    if (age < 0 || age >= 2 * HR) continue
    if (age < HR) last += occ
    else prev += occ
  }
  if (prev === 0 && last === 0) return 0
  if (prev === 0) return 999
  const pct = ((last - prev) / prev) * 100
  return Math.max(-999, Math.min(999, Math.round(pct)))
}

/**
 * Median time-to-resolve in milliseconds across rows in a terminal
 * status. Returns `null` when no terminal rows are present so the tile
 * can fall back to "—".
 */
export function computeMttrMs(alerts: Alert[]): number | null {
  const durations: number[] = []
  for (const a of alerts) {
    if (a.status !== "resolved" && a.status !== "false_positive") continue
    if (!a.acked_at) continue
    const first = a.first_seen_at ?? a.ts
    const t0 = new Date(first).getTime()
    const t1 = new Date(a.acked_at).getTime()
    if (!Number.isFinite(t0) || !Number.isFinite(t1) || t1 < t0) continue
    durations.push(t1 - t0)
  }
  if (durations.length === 0) return null
  durations.sort((a, b) => a - b)
  const mid = Math.floor(durations.length / 2)
  return durations.length % 2 === 0
    ? Math.round((durations[mid - 1] + durations[mid]) / 2)
    : durations[mid]
}

export function fmtMttr(ms: number | null): string {
  if (ms === null) return "—"
  if (ms < 60_000) return `${Math.round(ms / 1000)}s`
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)}m`
  if (ms < 86_400_000) return `${(ms / 3_600_000).toFixed(1)}h`
  return `${(ms / 86_400_000).toFixed(1)}d`
}

interface AlertsHeaderMetricsProps {
  alerts: Alert[]
}

interface TileProps {
  label: string
  value: string
  tone?: "default" | "critical" | "warning" | "info" | "muted"
  hint?: string
  testid: string
}

function Tile({ label, value, tone = "default", hint, testid }: TileProps) {
  const toneClasses: Record<NonNullable<TileProps["tone"]>, string> = {
    default: "text-foreground",
    critical: "text-rose-600 dark:text-rose-400",
    warning: "text-amber-600 dark:text-amber-400",
    info: "text-sky-600 dark:text-sky-400",
    muted: "text-muted-foreground",
  }
  return (
    <div
      data-testid={testid}
      className="flex flex-col gap-1 rounded-md border border-border bg-card px-3 py-2 min-w-[90px]"
      title={hint}
    >
      <span className="text-meta font-mono text-muted-foreground">
        {label}
      </span>
      <span
        className={cn(
          "text-lg font-semibold tabular-nums leading-none",
          toneClasses[tone],
        )}
      >
        {value}
      </span>
    </div>
  )
}

export function AlertsHeaderMetrics({ alerts }: AlertsHeaderMetricsProps) {
  // Capture `now` once via lazy useState — `Date.now()` inside `useMemo`
  // trips `react-hooks/purity` because the render body must be pure. The
  // 1h velocity window is stable enough at session granularity that we
  // don't need it to refresh on every re-render.
  const [now] = useState(() => Date.now())
  const stats = useMemo(() => {
    let critical = 0
    let warning = 0
    let info = 0
    let open = 0
    for (const a of alerts) {
      if (a.severity === "critical") critical += 1
      else if (a.severity === "warning") warning += 1
      else info += 1
      const status = a.status ?? "open"
      if (status === "open" || status === "investigating") open += 1
    }
    return {
      critical,
      warning,
      info,
      open,
      total: alerts.length,
      velocity: computeVelocity(alerts, now),
      mttrMs: computeMttrMs(alerts),
    }
  }, [alerts, now])

  return (
    <div
      data-testid="alerts-header-metrics"
      className="flex flex-wrap items-stretch gap-2"
    >
      <Tile
        label="Open"
        value={fmtCompact(stats.open)}
        testid="alerts-header-metric-open"
        hint="Alerts in open or investigating state"
      />
      <Tile
        label="Crit"
        value={fmtCompact(stats.critical)}
        tone={stats.critical > 0 ? "critical" : "muted"}
        testid="alerts-header-metric-critical"
        hint={`${stats.critical.toLocaleString()} critical alerts in view`}
      />
      <Tile
        label="Warn"
        value={fmtCompact(stats.warning)}
        tone={stats.warning > 0 ? "warning" : "muted"}
        testid="alerts-header-metric-warning"
        hint={`${stats.warning.toLocaleString()} warning alerts in view`}
      />
      <Tile
        label="Info"
        value={fmtCompact(stats.info)}
        tone="muted"
        testid="alerts-header-metric-info"
        hint={`${stats.info.toLocaleString()} informational alerts in view`}
      />
      <Tile
        label="MTTR"
        value={fmtMttr(stats.mttrMs)}
        tone="muted"
        testid="alerts-header-metric-mttr"
        hint={
          stats.mttrMs === null
            ? "No resolved alerts in view"
            : "Median time-to-resolve over the loaded window"
        }
      />
      {stats.velocity !== 0 && (
        <div
          data-testid="alerts-header-metric-velocity"
          className={cn(
            "flex flex-col gap-1 rounded-md border bg-card px-3 py-2 min-w-[90px]",
            stats.velocity > 0
              ? "border-rose-500/40"
              : "border-emerald-500/40",
          )}
          title="Net new alerts in the last hour vs the prior hour"
        >
          <span className="text-meta font-mono text-muted-foreground">
            Trend
          </span>
          <span
            className={cn(
              "inline-flex items-center gap-1 text-lg font-semibold tabular-nums leading-none",
              stats.velocity > 0
                ? "text-rose-600 dark:text-rose-400"
                : "text-emerald-600 dark:text-emerald-400",
            )}
          >
            {stats.velocity > 0 ? (
              <TrendingUp className="h-4 w-4" aria-hidden />
            ) : (
              <TrendingDown className="h-4 w-4" aria-hidden />
            )}
            {stats.velocity > 0 ? "+" : ""}
            {stats.velocity}%
          </span>
        </div>
      )}
    </div>
  )
}
