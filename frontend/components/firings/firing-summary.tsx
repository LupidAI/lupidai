"use client"
/**
 * FiringSummary — at-a-glance metadata row for the firing triage wall.
 *
 * Phase 4.5 Task 4.5.1 (additive). Sits ABOVE the existing 4-tab pane
 * (Timeline / Causality / Audit / Notes) on the firing-detail page.
 * Shares severity tokens with `firing-header.tsx` so a Critical chip
 * matches across surfaces.
 *
 * The component is intentionally pure — no data fetch, no SWR. The
 * `firing` payload already arrives via the parent `useQuery` in
 * `alerts/[firing_id]/page.tsx`, and re-fetching here would create
 * duplicate work.
 */
import { cn } from "@/lib/utils"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { SEVERITY_CLASSES, SEVERITY_LABELS } from "@/components/alerts/severity-styles"
import type { ProjectFiringDetail } from "@/lib/types"

export interface FiringSummaryProps {
  /** The triage-wall is mounted from the firing detail page; the parent's
   *  `useQuery` already has the `ProjectFiringDetail` payload — we read
   *  from that shape directly rather than re-fetching. */
  firing: ProjectFiringDetail
}

/**
 * Best-effort distinct-device count derived from the single firing
 * payload. The full per-device breakdown lives in
 * `DevicesAffectedExcerpt`, which queries `api.activity.list` with the
 * firing's `contributing_event_ids`. Here we expose 1 / 0 so the at-a-
 * glance row always has a number to render.
 */
function distinctDeviceCount(firing: ProjectFiringDetail): number {
  return firing.device_id ? 1 : 0
}

export function FiringSummary({ firing }: FiringSummaryProps) {
  const severity = firing.severity
  const deviceCount = distinctDeviceCount(firing)
  return (
    <section
      data-testid="firing-summary"
      data-severity={severity}
      className="flex flex-wrap items-center gap-4 rounded-md border border-border bg-card px-4 py-3"
    >
      <div className="flex min-w-0 items-center gap-2">
        <span
          data-testid="firing-summary-severity"
          className={cn(
            "inline-flex items-center rounded px-2 py-0.5 text-xs font-medium",
            SEVERITY_CLASSES[severity],
          )}
        >
          {SEVERITY_LABELS[severity]}
        </span>
        <span
          data-testid="firing-summary-rule-name"
          className="truncate text-sm font-medium text-foreground"
          title={firing.rule_name}
        >
          {firing.rule_name}
        </span>
      </div>

      <dl
        data-testid="firing-summary-window"
        className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground"
      >
        <div className="flex items-center gap-1">
          <dt className="uppercase tracking-wide">First</dt>
          <dd
            className="font-medium text-foreground"
            title={fmtDateTime(firing.first_seen_at)}
          >
            {fmtRelative(firing.first_seen_at)}
          </dd>
        </div>
        <div className="flex items-center gap-1">
          <dt className="uppercase tracking-wide">Last</dt>
          <dd
            className="font-medium text-foreground"
            title={fmtDateTime(firing.last_seen_at)}
          >
            {fmtRelative(firing.last_seen_at)}
          </dd>
        </div>
        <div className="flex items-center gap-1">
          <dt className="uppercase tracking-wide">Events</dt>
          <dd
            data-testid="firing-summary-occurrences"
            className="font-medium tabular-nums text-foreground"
          >
            {firing.occurrence_count}
          </dd>
        </div>
        <div className="flex items-center gap-1">
          <dt className="uppercase tracking-wide">Devices</dt>
          <dd
            data-testid="firing-summary-device-count"
            className="font-medium tabular-nums text-foreground"
          >
            {deviceCount}
          </dd>
        </div>
      </dl>
    </section>
  )
}
