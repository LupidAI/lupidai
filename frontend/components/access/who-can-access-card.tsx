"use client"

/**
 * Source filter — "who can access this, and how?" (UX-52).
 *
 * This file used to hold the `WhoCanAccessCard` sidebar: three % bars
 * (direct / via groups / cascaded) plus a "Cascade is on" sub-card, which
 * repeated what the members table and the cascade banner already said. The
 * breakdown now lives where it is useful: as the Source filter above the
 * members table (and the access-provenance table), one segment per source
 * with its count. Selecting a segment filters the table.
 *
 * Test-ids moved with the element: the group carries `who-can-access`
 * (overridable) and each segment `<testId>-direct|group|cascade`, so the
 * existing e2e assertions ("the breakdown renders") still hold.
 *
 * Vocabulary (§4 glossary): Direct · Group · Inherited. "Inherited" is
 * the UI word for the backend's `cascade` source.
 */

import { cn } from "@/lib/utils"

export type SourceFilterValue = "all" | "direct" | "group" | "inherited"

export interface SourceCounts {
  direct: number
  group: number
  inherited: number
}

interface SourceFilterProps {
  value: SourceFilterValue
  onChange: (value: SourceFilterValue) => void
  counts: SourceCounts
  /**
   * Count shown on the All segment. Defaults to direct + group + inherited,
   * which is right when every row has exactly one source (Access
   * provenance). Callers whose Inherited count also includes grants folded
   * into Direct/Group rows pass their row count so All matches the rows it
   * shows.
   */
  total?: number
  /** Accessible name of the group. */
  label?: string
  testId?: string
  className?: string
}

const SEGMENTS: {
  value: SourceFilterValue
  label: string
  /** Test-id suffix; `cascade` is kept for the inherited segment. */
  suffix: string
}[] = [
  { value: "all", label: "All", suffix: "all" },
  { value: "direct", label: "Direct", suffix: "direct" },
  { value: "group", label: "Group", suffix: "group" },
  { value: "inherited", label: "Inherited", suffix: "cascade" },
]

export function SourceFilter({
  value,
  onChange,
  counts,
  total: totalProp,
  label = "Filter by source",
  testId = "who-can-access",
  className,
}: SourceFilterProps) {
  const total = totalProp ?? counts.direct + counts.group + counts.inherited
  const countFor = (v: SourceFilterValue): number =>
    v === "all" ? total : counts[v]

  return (
    <div
      role="group"
      aria-label={label}
      data-testid={testId}
      className={cn(
        "inline-flex h-8 items-center gap-0.5 rounded-lg border border-border bg-surface-2 p-0.5",
        className,
      )}
    >
      {SEGMENTS.map((s) => {
        const active = value === s.value
        const n = countFor(s.value)
        return (
          <button
            key={s.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(s.value)}
            data-testid={`${testId}-${s.suffix}`}
            data-count={n}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-meta font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50",
              active
                ? "bg-background text-foreground shadow-xs"
                : "text-fg-secondary hover:text-foreground",
            )}
          >
            {s.label}
            <span
              className={cn(
                "tabular-nums",
                active ? "text-fg-secondary" : "text-fg-tertiary",
              )}
            >
              {n}
            </span>
          </button>
        )
      })}
    </div>
  )
}
