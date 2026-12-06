"use client"
/**
 * FiringHeader — title + severity/status pills + key facts.
 *
 * Renders above the four-tab pane on the firing-detail page. Reuses the
 * severity tokens shared with the alerts list (`severity-styles.ts`) so a
 * Critical pill matches between the list row and the detail header.
 */
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { ProjectFiringDetail } from "@/lib/types"

import {
  SEVERITY_CLASSES,
  SEVERITY_LABELS,
  STATUS_CLASSES,
  STATUS_LABELS,
} from "@/components/alerts/severity-styles"

export interface FiringHeaderProps {
  firing: ProjectFiringDetail
}

export function FiringHeader({ firing }: FiringHeaderProps) {
  return (
    <header
      data-testid="firing-header"
      data-severity={firing.severity}
      data-status={firing.status}
      className="flex flex-col gap-3 border-b border-border pb-4"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span
          data-testid="firing-header-severity"
          className={cn(
            "inline-flex items-center rounded px-2 py-0.5 text-xs font-medium",
            SEVERITY_CLASSES[firing.severity],
          )}
        >
          {SEVERITY_LABELS[firing.severity]}
        </span>
        <span
          data-testid="firing-header-status"
          className={cn(
            "inline-flex items-center rounded px-2 py-0.5 text-xs font-medium",
            STATUS_CLASSES[firing.status],
          )}
        >
          {STATUS_LABELS[firing.status]}
        </span>
        {firing.incident_id && (
          <span
            data-testid="firing-header-incident"
            className="inline-flex items-center rounded bg-muted/40 px-2 py-0.5 font-mono text-xs text-muted-foreground"
          >
            incident:{firing.incident_id}
          </span>
        )}
      </div>

      <h1
        data-testid="firing-header-title"
        className="text-2xl font-semibold text-foreground"
      >
        {firing.rule_name}
      </h1>

      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs uppercase tracking-wide text-muted-foreground">
            Dedup key
          </dt>
          <dd
            data-testid="firing-header-dedup-key"
            className="truncate font-mono text-xs text-foreground"
          >
            {firing.dedup_key}
          </dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs uppercase tracking-wide text-muted-foreground">
            Occurrences
          </dt>
          <dd
            data-testid="firing-header-occurrence-count"
            className="tabular-nums text-foreground"
          >
            {firing.occurrence_count}
          </dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs uppercase tracking-wide text-muted-foreground">
            First seen
          </dt>
          <dd
            data-testid="firing-header-first-seen"
            className="text-foreground"
            title={fmtDateTime(firing.first_seen_at)}
          >
            {fmtRelative(firing.first_seen_at)}
          </dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs uppercase tracking-wide text-muted-foreground">
            Last seen
          </dt>
          <dd
            data-testid="firing-header-last-seen"
            className="text-foreground"
            title={fmtDateTime(firing.last_seen_at)}
          >
            {fmtRelative(firing.last_seen_at)}
          </dd>
        </div>
        {firing.device_id && (
          <div className="flex flex-col gap-0.5 sm:col-span-2">
            <dt className="text-xs uppercase tracking-wide text-muted-foreground">
              Device
            </dt>
            <dd
              data-testid="firing-header-device"
              className="truncate font-mono text-xs text-foreground"
            >
              {firing.device_id}
            </dd>
          </div>
        )}
      </dl>
    </header>
  )
}
