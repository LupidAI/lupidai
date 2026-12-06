"use client"
/**
 * AlertsSeverityFacet — severity facet picker for the project alerts list.
 *
 * Renders a tab strip with `all` + the three severity buckets
 * (`critical | warning | info`), each annotated with a count from the
 * currently-loaded firings. Clicking a tab calls `onSelect`; the parent
 * owns the selected state and URL persistence.
 *
 * Tokens follow the Tailwind palette (this list lives outside
 * `[data-audit-console]` so the `--ac-*` audit tokens don't apply):
 *   - Critical: rose-500/15 bg, rose-700/300 text
 *   - Warning:  amber-500/15 bg, amber-700/300 text
 *   - Info:     sky-500/15  bg, sky-700/300  text
 *
 * Three-map symmetric pattern (mirrors `device-state-chip` STATE_CLASSES)
 * so labels, counts, and palette stay co-located.
 */
import { cn } from "@/lib/utils"
import type { AlertSeverity } from "@/lib/types"

export type SeverityFilter = "all" | AlertSeverity

export const SEVERITY_FILTERS: ReadonlyArray<SeverityFilter> = [
  "all",
  "critical",
  "warning",
  "info",
] as const

const FILTER_LABEL: Record<SeverityFilter, string> = {
  all: "All",
  critical: "Critical",
  warning: "Warning",
  info: "Info",
}

const FILTER_CLASSES: Record<SeverityFilter, string> = {
  all: "bg-muted/40 text-foreground hover:bg-muted/60",
  critical:
    "bg-red-500/15 text-red-700 dark:text-red-300 hover:bg-red-500/25",
  warning:
    "bg-orange-500/15 text-orange-700 dark:text-orange-300 hover:bg-orange-500/25",
  info: "bg-sky-500/15 text-sky-700 dark:text-sky-300 hover:bg-sky-500/25",
}

const FILTER_ACTIVE_CLASSES: Record<SeverityFilter, string> = {
  all: "ring-2 ring-foreground/40",
  critical: "ring-2 ring-red-500/60",
  warning: "ring-2 ring-orange-500/60",
  info: "ring-2 ring-sky-500/60",
}

export interface AlertsSeverityFacetProps {
  /** Currently-selected facet. `"all"` shows every firing. */
  selected: SeverityFilter
  /** Per-severity counts of the *currently-loaded* firings. */
  counts: Record<AlertSeverity, number>
  onSelect: (next: SeverityFilter) => void
}

export function AlertsSeverityFacet({
  selected,
  counts,
  onSelect,
}: AlertsSeverityFacetProps) {
  const totalAll = counts.critical + counts.warning + counts.info
  return (
    <div
      role="tablist"
      aria-label="Filter alerts by severity"
      data-testid="alerts-severity-facet"
      className="inline-flex gap-2"
    >
      {SEVERITY_FILTERS.map((sev) => {
        const isActive = selected === sev
        const count = sev === "all" ? totalAll : counts[sev]
        return (
          <button
            key={sev}
            type="button"
            role="tab"
            aria-selected={isActive}
            data-testid={`alerts-severity-facet-${sev}`}
            data-active={isActive ? "true" : "false"}
            onClick={() => onSelect(sev)}
            className={cn(
              "inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
              FILTER_CLASSES[sev],
              isActive && FILTER_ACTIVE_CLASSES[sev],
            )}
          >
            <span>{FILTER_LABEL[sev]}</span>
            <span
              data-testid={`alerts-severity-facet-${sev}-count`}
              className="rounded-sm bg-background/60 px-1.5 py-0.5 text-xs tabular-nums"
            >
              {count}
            </span>
          </button>
        )
      })}
    </div>
  )
}
