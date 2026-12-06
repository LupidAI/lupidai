/**
 * Revision list segmentation (W4-T4, UX-43).
 *
 * Replaces the old twelve-dot state legend with four segmented tabs that
 * answer "what needs me / what is moving / what is enforced / what is
 * done":
 *
 *   Needs approval (n) | In progress | Live | History
 *
 * The full 15-state vocabulary stays reachable through the secondary state
 * Select on the page; this module owns the grouping so the page, the Select
 * and the tests agree on which state belongs to which tab.
 */

"use client"

import { cn } from "@/lib/utils"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { statusFor } from "@/lib/status"
import type { RevisionStateName } from "./state-chip"

export type RevisionTabValue = "needs_approval" | "in_progress" | "live" | "history"

export const REVISION_TAB_ORDER: ReadonlyArray<RevisionTabValue> = [
  "needs_approval",
  "in_progress",
  "live",
  "history",
]

export const REVISION_TAB_LABELS: Record<RevisionTabValue, string> = {
  needs_approval: "Needs approval",
  in_progress: "In progress",
  live: "Live",
  history: "History",
}

/** States shown under each tab, in display order. */
export const REVISION_TAB_STATES: Record<RevisionTabValue, ReadonlyArray<RevisionStateName>> = {
  needs_approval: ["awaiting_approval"],
  in_progress: ["proposed", "validating", "simulating", "approved", "applied", "rolling_out"],
  live: ["live"],
  history: [
    "superseded",
    "expired",
    "cancelled",
    "rejected",
    "rolled_back",
    "emergency_rolled_back",
    "invalid",
  ],
}

/**
 * Which tab a revision belongs to. `isLive === false` on a `live` row means
 * it was superseded by a newer live revision, so it files under History —
 * the same truth rule the State column applies.
 */
export function revisionTab(state: string, isLive?: boolean): RevisionTabValue {
  if (state === "live") return isLive === false ? "history" : "live"
  for (const tab of REVISION_TAB_ORDER) {
    if ((REVISION_TAB_STATES[tab] as ReadonlyArray<string>).includes(state)) return tab
  }
  // Forward-compat: an unknown state is "moving", never silently dropped.
  return "in_progress"
}

/** Human label for a state value — never the raw enum (uses the status registry). */
export function revisionStateLabel(state: string): string {
  return statusFor("revision_state", state).label
}

export interface RevisionStateTabsProps {
  value: RevisionTabValue
  onValueChange: (next: RevisionTabValue) => void
  counts: Record<RevisionTabValue, number>
  /** While loading the Needs-approval count is unknown; render no number. */
  loading?: boolean
  className?: string
}

export function RevisionStateTabs({
  value,
  onValueChange,
  counts,
  loading = false,
  className,
}: RevisionStateTabsProps) {
  return (
    <div
      // Kept for compatibility with the old legend hook; the tabs are the legend now.
      data-testid="revisions-state-legend"
      className={cn("flex flex-wrap items-center", className)}
    >
      <Tabs
        value={value}
        onValueChange={(v) => onValueChange(v as RevisionTabValue)}
        className="gap-0"
      >
        <TabsList aria-label="Revision groups" data-testid="revisions-state-tabs">
          {REVISION_TAB_ORDER.map((tab) => {
            const n = counts[tab]
            const showCount = tab === "needs_approval" && !loading
            return (
              <TabsTrigger
                key={tab}
                value={tab}
                className="px-3"
                data-testid={`revisions-tab-${tab}`}
              >
                {REVISION_TAB_LABELS[tab]}
                {showCount && (
                  <span
                    className={cn(
                      "ml-1 inline-flex min-w-5 items-center justify-center rounded-full px-1.5 text-[11px] font-semibold tabular-nums",
                      n > 0
                        ? "bg-[var(--status-warn-bg)] text-[var(--status-warn-fg)]"
                        : "bg-surface-2 text-fg-tertiary",
                    )}
                    data-testid="revisions-tab-needs-approval-count"
                  >
                    {n}
                  </span>
                )}
              </TabsTrigger>
            )
          })}
        </TabsList>
      </Tabs>
    </div>
  )
}

/**
 * @deprecated The dot legend was replaced by `RevisionStateTabs`. Kept as a
 * named export so any stale import keeps compiling; renders nothing.
 */
export function StateLegend(_props: { className?: string }) {
  void _props
  return null
}
