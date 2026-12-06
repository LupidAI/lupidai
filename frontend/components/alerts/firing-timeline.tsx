"use client"
/**
 * FiringTimeline — Timeline tab body on the firing detail page.
 *
 * For v1 the source data is the FiringDetail `contributing_event_ids`
 * array. A future change will replace this feed with the device-timeline
 * endpoint backing the same primitive.
 *
 * The audit detail route is the project-scoped audit page at
 * `/workspaces/:ws/projects/:p/audit?event=<event_id>` — clicking the
 * row deep-links operators to the audit-shell selection (the audit page
 * does not have a per-event subpath today, so we use a query param that
 * the audit-shell consumes via its existing URL flow).
 */
import { useMemo } from "react"

import {
  MergedEventTimeline,
  type MergedEventItem,
} from "@/components/observability/merged-event-timeline"
import type { ProjectFiringDetail } from "@/lib/types"

export interface FiringTimelineProps {
  workspaceId: string
  projectId: string
  firing: ProjectFiringDetail
}

/** Truncate an id for display — keeps the row width predictable. */
function shortId(id: string): string {
  if (id.length <= 12) return id
  return `${id.slice(0, 8)}…${id.slice(-4)}`
}

export function FiringTimeline({ workspaceId, projectId, firing }: FiringTimelineProps) {
  const items: MergedEventItem[] = useMemo(() => {
    const auditBase = `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(projectId)}/audit`
    // The Rust API returns contributing_event_ids in chronological
    // order; we render them most-recent-first to match the alerts list.
    // Caller (us) owns sort — the primitive renders as-given.
    return [...firing.contributing_event_ids]
      .slice()
      .reverse()
      .map((eventId) => ({
        id: eventId,
        // We don't have per-event timestamps in the FiringDetail payload
        // (it returns the id list only). Approximate with last_seen_at
        // so fmtRelative renders something meaningful; a future change
        // will swap to real timestamps from the device-timeline endpoint.
        ts: firing.last_seen_at,
        kind: "audit" as const,
        title: `audit event ${shortId(eventId)}`,
        subtitle: "contributing event",
        href: `${auditBase}?event=${encodeURIComponent(eventId)}`,
      }))
  }, [firing.contributing_event_ids, firing.last_seen_at, workspaceId, projectId])

  return (
    <div data-testid="firing-timeline" className="flex flex-col gap-2">
      <MergedEventTimeline
        items={items}
        emptyHint="No contributing audit events recorded yet."
        data-testid="firing-timeline-list"
      />
    </div>
  )
}
