"use client"
/**
 * FiringTriageWall — Phase 4.5 Task 4.5.1 composition.
 *
 * Renders the four-pane triage surface above the existing firing-detail
 * tab structure (ADDITIVE):
 *
 *   ┌────────────────────────── FiringSummary ──────────────────────────┐
 *   ├──────────── EventExplorer ───────────┬── DevicesAffectedExcerpt ──┤
 *   │  (pinned to contributing_event_ids)  │   (top-N device tally)     │
 *   └──────────────────────── FiringActions ────────────────────────────┘
 *
 * The wall is positioned ABOVE the current `<Tabs>` block (Timeline /
 * Causality / Audit / Notes); the tabs themselves are unchanged.
 *
 * Both the contributing-events `EventExplorer` and `DevicesAffectedExcerpt` consume the
 * firing's `contributing_event_ids` — capped at 200 to mirror the
 * server-side cap — so the right-hand and left-hand panels stay aligned
 * to the same evidence set.
 */
import type { ProjectFiringDetail } from "@/lib/types"
import { EventExplorer } from "@/components/events/event-explorer"
import type { EventsScope } from "@/lib/events"

import { DevicesAffectedExcerpt } from "./devices-affected-excerpt"
import { FiringActions } from "./firing-actions"
import { FiringSummary } from "./firing-summary"

const EVENT_ID_CAP = 200

export interface FiringTriageWallProps {
  workspaceSlug: string
  projectId: string
  firing: ProjectFiringDetail
  /** R12c — where the contributing events are read (UUID ids). */
  eventsScope: EventsScope
}

export function FiringTriageWall({
  workspaceSlug,
  projectId,
  firing,
  eventsScope,
}: FiringTriageWallProps) {
  const contributingEventIds = (firing.contributing_event_ids ?? []).slice(
    0,
    EVENT_ID_CAP,
  )

  return (
    <section
      data-testid="firing-triage-wall"
      className="mb-6 grid grid-rows-[auto_1fr_auto] gap-3"
    >
      <FiringSummary firing={firing} />

      <div className="grid min-h-[300px] grid-cols-1 gap-3 md:grid-cols-2">
        {contributingEventIds.length > 0 ? (
          // R12c: the shared explorer pinned to exactly the events that
          // fired this alert (server-side `event_id=` filter), every plane.
          <EventExplorer
            scope={eventsScope}
            initialFilters={{ range: "all" }}
            forcedFilters={{ eventIds: contributingEventIds }}
            liveDefault={false}
            title="Contributing events"
            testId="firing-contributing-events"
          />
        ) : (
          <p
            data-testid="firing-contributing-events-empty"
            className="rounded-md border border-dashed border-border p-6 text-center text-meta text-muted-foreground"
          >
            This alert recorded no contributing events.
          </p>
        )}
        <DevicesAffectedExcerpt
          firing={firing}
          workspaceId={workspaceSlug}
          projectId={projectId}
        />
      </div>

      <FiringActions
        firing={firing}
        workspaceId={workspaceSlug}
        projectId={projectId}
      />
    </section>
  )
}
