"use client"

/**
 * AlertListRow — the one flat alert row (UX overhaul §5, W3-T5; adopted at
 * workspace scope in W6-T7).
 *
 *   [severity] [status]  Title                     agent · project · time
 *
 * - Severity and lifecycle status come from `StatusBadge` (one registry,
 *   colour always paired with an icon).
 * - The entity is an `EntityLink` (name first; the raw ID is in the
 *   tooltip). At workspace scope the project appears as its own column.
 * - Time is relative, with the precise timestamp in the tooltip.
 *
 * The row accepts the minimal shape both alert APIs share, so the
 * project `Alert` and the workspace `AlertRow` fit without adapters.
 */

import * as React from "react"
import Link from "next/link"

import { EntityLink } from "@/components/entity-link"
import { StatusBadge } from "@/components/ui/status-badge"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { humanizeEventType } from "@/lib/humanize"
import { cn } from "@/lib/utils"
import type { AlertsScope } from "./alerts-toolbar"

export interface AlertListRowAlert {
  alert_id: string
  severity: string
  title: string
  /** Lifecycle status; defaults to "open". */
  status?: string | null
  /** Legacy binary flag; `true` reads as resolved when `status` is absent. */
  acked?: boolean
  alert_type?: string
  agent_id?: string | null
  device_id?: string | null
  project_id?: string | null
  /** Creation / first-seen time. */
  ts?: string
  first_seen_at?: string | null
  last_seen_at?: string | null
  occurrence_count?: number
}

export interface AlertListRowProps {
  alert: AlertListRowAlert
  scope: AlertsScope
  /** Destination for the title (alert detail). Omit to render a plain title. */
  href?: string
  /** Click handler for surfaces that open a drawer instead of navigating. */
  onSelect?: () => void
  selected?: boolean
  /** Human names for the entity columns, when known. */
  agentName?: string | null
  deviceName?: string | null
  projectName?: string | null
  agentHref?: string
  deviceHref?: string
  projectHref?: string
  className?: string
  /** Defaults to `alert-row-<alert_id>`. */
  testId?: string
}

function alertTime(alert: AlertListRowAlert): string | null {
  return alert.last_seen_at ?? alert.ts ?? alert.first_seen_at ?? null
}

export function AlertListRow({
  alert,
  scope,
  href,
  onSelect,
  selected = false,
  agentName,
  deviceName,
  projectName,
  agentHref,
  deviceHref,
  projectHref,
  className,
  testId,
}: AlertListRowProps) {
  const status = alert.status ?? (alert.acked ? "resolved" : "open")
  const resolved = status === "resolved" || status === "false_positive" || status === "suppressed"
  const when = alertTime(alert)
  const occurrences = alert.occurrence_count ?? 1
  const interactive = Boolean(onSelect)

  const title = href ? (
    <Link
      href={href}
      className="truncate font-sans text-body font-medium text-foreground underline-offset-4 hover:underline"
      onClick={(e) => e.stopPropagation()}
    >
      {alert.title}
    </Link>
  ) : (
    <span className="truncate font-sans text-body font-medium text-foreground">{alert.title}</span>
  )

  return (
    <div
      data-testid={testId ?? `alert-row-${alert.alert_id}`}
      data-alert-id={alert.alert_id}
      data-selected={selected || undefined}
      role={interactive ? "button" : undefined}
      tabIndex={interactive ? 0 : undefined}
      onClick={onSelect}
      onKeyDown={
        interactive
          ? (e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault()
                onSelect?.()
              }
            }
          : undefined
      }
      className={cn(
        "grid min-w-0 items-center gap-x-3 gap-y-1 px-4 py-2.5",
        "grid-cols-[auto_minmax(0,1fr)_auto]",
        interactive && "cursor-pointer transition-colors hover:bg-surface-2/60",
        selected && "bg-surface-2",
        resolved && "opacity-70",
        className,
      )}
    >
      <div className="flex shrink-0 items-center gap-1.5">
        <StatusBadge domain="severity" value={alert.severity} size="sm" />
        {status !== "open" && <StatusBadge domain="alert_status" value={status} size="sm" variant="dot" />}
      </div>

      <div className="flex min-w-0 items-center gap-2">
        {title}
        {occurrences > 1 && (
          <span
            className="shrink-0 rounded bg-surface-2 px-1.5 py-0.5 font-sans text-eyebrow tabular-nums text-fg-secondary"
            title={`Fired ${occurrences} times`}
          >
            ×{occurrences}
          </span>
        )}
      </div>

      <span
        className="shrink-0 font-sans text-meta tabular-nums text-fg-tertiary"
        title={when ? fmtDateTime(when) : undefined}
      >
        {when ? fmtRelative(when) : "—"}
      </span>

      <div className="col-start-2 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 font-sans text-meta text-fg-secondary">
        {alert.alert_type && <span className="truncate">{humanizeEventType(alert.alert_type)}</span>}
        {alert.agent_id && (
          <EntityLink kind="agent" id={alert.agent_id} name={agentName} href={agentHref} className="text-meta" />
        )}
        {alert.device_id && (
          <EntityLink kind="device" id={alert.device_id} name={deviceName} href={deviceHref} className="text-meta" />
        )}
        {scope === "workspace" && alert.project_id && (
          <EntityLink
            kind="project"
            id={alert.project_id}
            name={projectName}
            href={projectHref}
            className="text-meta"
            testId="alert-row-project"
          />
        )}
      </div>
    </div>
  )
}
