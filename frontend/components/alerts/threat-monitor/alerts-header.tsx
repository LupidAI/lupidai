"use client"

/**
 * AlertsHeader — PageHeader + the KPI strip for the project alerts page.
 *
 *   Alerts   [No open alerts | 3 critical open]      ● Live  ↻ 14:02  ?
 *   (● Reconnecting / ● Paused — refresh to update when the stream is down)
 *   One-line description
 *   [Critical] [High] [Medium] [Median time to resolve] [Events per minute]
 *
 * Signal before text (Principle 1): the tiles answer "what is open and
 * how fast is it moving"; a count of 0 stays neutral grey.
 */

import { Loader2, RefreshCw, TrendingDown, TrendingUp } from "lucide-react"

import { StatGrid } from "@/components/dashboard/stat-grid"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { StatTile } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { SEVERITY_STATUS } from "@/lib/status"
import { cn } from "@/lib/utils"

import { KeyboardHelp } from "./keyboard-help"
import { LiveStatus } from "./live-status"
import { fmtDuration, type AlertsDataState } from "./model"

export interface AlertsHeaderProps {
  /** Open (unresolved) alerts by normalised severity. */
  critical: number
  high: number
  medium: number
  info: number
  /** Median time to resolve over the last 30 days (ms); null = nothing resolved yet. */
  mttrMs: number | null
  eventsPerMin: number
  /** Net new alerts: last hour minus the hour before. */
  hourlyDelta: number
  /**
   * Query state. While loading the tiles show skeletons and the status
   * badge is neutral; on error there is no status badge at all — the page
   * must not claim "No open alerts" it has not earned.
   */
  dataState?: AlertsDataState
  streamConnected: boolean
  /** The page gave up reconnecting the stream; a refresh re-arms it. */
  streamPaused?: boolean
  isFetching: boolean
  lastFetched: Date | null
  onRefresh: () => void
  /** Deep link base for the severity tiles (`?sev=<level>` is appended). */
  severityHref?: (level: "critical" | "high" | "medium") => string
}

export function AlertsHeader({
  critical,
  high,
  medium,
  info,
  mttrMs,
  eventsPerMin,
  hourlyDelta,
  dataState = "ready",
  streamConnected,
  streamPaused = false,
  isFetching,
  lastFetched,
  onRefresh,
  severityHref,
}: AlertsHeaderProps) {
  const open = critical + high + medium + info
  const loading = dataState === "loading"
  const status =
    dataState === "error" ? undefined : loading ? (
      <StatusBadge intent="neutral" label="Loading alerts…" testId="alerts-status-loading" />
    ) : open === 0 ? (
      <StatusBadge intent="ok" label="No open alerts" testId="alerts-all-clear" />
    ) : critical > 0 ? (
      <StatusBadge
        domain="severity"
        value="critical"
        label={`${critical} critical open`}
        testId="alerts-critical-open"
      />
    ) : (
      <StatusBadge intent="neutral" label={`${open} open`} testId="alerts-open-count" />
    )

  const unavailable = dataState !== "ready"
  // On error the tiles must not fall back to StatTile's "No data yet",
  // which implies nothing has happened; the data is simply unavailable.
  const errorCaption = dataState === "error" ? "Unavailable" : undefined

  const delta =
    hourlyDelta === 0
      ? undefined
      : {
          label: `${hourlyDelta > 0 ? "+" : ""}${hourlyDelta} in the last hour`,
          intent: hourlyDelta > 0 ? ("warn" as const) : ("ok" as const),
        }

  return (
    <div className="flex flex-col gap-4" data-testid="alerts-header">
      <PageHeader
        icon={ENTITY_ICONS.alert}
        title="Alerts"
        status={status}
        description="Alerts raised in this project, grouped so you can resolve related ones together."
        meta={
          dataState === "ready" && info > 0 ? (
            <span className="font-sans text-meta text-fg-tertiary">
              {info} informational {info === 1 ? "alert" : "alerts"} open
            </span>
          ) : undefined
        }
        secondaryActions={
          <div className="flex items-center gap-2">
            <LiveStatus connected={streamConnected} paused={streamPaused} />
            <Button
              variant="outline"
              size="sm"
              onClick={onRefresh}
              aria-label="Refresh"
              title="Refresh now (or press r)"
              data-testid="alerts-refresh"
            >
              {isFetching ? (
                <Loader2 aria-hidden className="animate-spin" />
              ) : (
                <RefreshCw aria-hidden />
              )}
              <span className="tabular-nums">
                {lastFetched
                  ? lastFetched.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })
                  : "—"}
              </span>
            </Button>
            <KeyboardHelp />
          </div>
        }
        testId="alerts-page-header"
      />

      {/* Not ready: skeletons while loading, "—" on error (never a 0 that
          reads as "nothing open"). */}
      <StatGrid testId="alerts-kpis">
        <StatTile
          label="Critical"
          value={unavailable ? null : critical}
          icon={SEVERITY_STATUS.critical.icon}
          positiveIntent="danger"
          href={severityHref?.("critical")}
          caption={errorCaption}
          loading={loading}
          testId="alerts-kpi-critical"
        />
        <StatTile
          label="High"
          value={unavailable ? null : high}
          icon={SEVERITY_STATUS.high.icon}
          positiveIntent="danger"
          href={severityHref?.("high")}
          caption={errorCaption}
          loading={loading}
          testId="alerts-kpi-high"
        />
        <StatTile
          label="Medium"
          value={unavailable ? null : medium}
          icon={SEVERITY_STATUS.medium.icon}
          positiveIntent="warn"
          href={severityHref?.("medium")}
          caption={errorCaption}
          loading={loading}
          testId="alerts-kpi-medium"
        />
        <StatTile
          label="Median time to resolve"
          value={unavailable || mttrMs === null ? null : fmtDuration(mttrMs)}
          intent="neutral"
          caption={unavailable ? errorCaption : mttrMs === null ? "Nothing resolved in the last 30 days" : "Last 30 days"}
          loading={loading}
          testId="alerts-kpi-mttr"
        />
        <StatTile
          label="Events per minute"
          value={unavailable ? null : eventsPerMin.toFixed(1)}
          intent={!unavailable && eventsPerMin > 1 ? "warn" : "neutral"}
          loading={loading}
          caption={
            unavailable ? errorCaption : delta ? (
              <span
                className={cn(
                  "inline-flex items-center gap-1",
                  delta.intent === "warn" ? "text-status-warn-fg" : "text-status-ok-fg",
                )}
                title="Alerts in the last hour compared with the hour before"
              >
                {hourlyDelta > 0 ? (
                  <TrendingUp aria-hidden className="size-3" />
                ) : (
                  <TrendingDown aria-hidden className="size-3" />
                )}
                {delta.label}
              </span>
            ) : (
              "Last 5 minutes"
            )
          }
          testId="alerts-kpi-rate"
        />
      </StatGrid>
    </div>
  )
}
