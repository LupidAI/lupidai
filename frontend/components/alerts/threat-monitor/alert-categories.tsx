"use client"

/**
 * AlertCategories — one tile per category (containment, policy
 * enforcement, …) over the selected window: distinct alerts, a 24-bucket
 * sparkline and a severity split. Click a tile to filter the grouped
 * list; click again to clear.
 *
 * The eight tiles always share a row evenly — 8 across when the card is
 * wide enough (container query, so the docked sidebar is accounted for),
 * 4+4 on narrower cards and 2 per row on phones — so "Other" never wraps
 * alone. Names wrap to a second line instead of truncating.
 *
 * Colour means status: a tile with nothing in it is neutral; a tile with
 * alerts takes the colour of its worst severity. Until the query has
 * answered (loading / error) a tile claims nothing: "—" instead of a
 * count, neutral sparkline and split bar, no severity breakdown.
 */

import { useEffect, useMemo, useState } from "react"
import { X } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import type { AlertsWindowSpec } from "@/components/alerts/alerts-toolbar"
import { fmtCompact } from "@/lib/format"
import { INTENT_STYLES } from "@/lib/status"
import type { Alert } from "@/lib/types"
import { cn } from "@/lib/utils"

import {
  ALERT_CATEGORIES,
  SEVERITY_MARK,
  categoryById,
  categoryFor,
  occurrences,
  severityIntent,
  severityTextClass,
  tint,
  worstSeverity,
  type AlertCategoryId,
  type AlertsDataState,
  type SeverityCounts,
} from "./model"

export interface AlertCategoriesProps {
  alerts: readonly Alert[]
  window: AlertsWindowSpec
  selected: AlertCategoryId | null
  onSelect: (id: AlertCategoryId | null) => void
  /** Query state: skeleton tiles while loading, "—" (not "No alerts") on error. */
  dataState?: AlertsDataState
}

interface CategoryCell extends SeverityCounts {
  alerts: number
  spark: number[]
}

export function AlertCategories({ alerts, window, selected, onSelect, dataState = "ready" }: AlertCategoriesProps) {
  const ready = dataState === "ready"
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 60_000)
    return () => clearInterval(id)
  }, [])

  const stats = useMemo(() => {
    const m = new Map<AlertCategoryId, CategoryCell>()
    for (const c of ALERT_CATEGORIES) {
      m.set(c.id, { critical: 0, warning: 0, info: 0, alerts: 0, spark: Array.from({ length: 24 }, () => 0) })
    }
    const cutoff = now - window.ms
    for (const a of alerts) {
      // Window on recency (last occurrence), not `a.ts` (first-seen): a
      // still-active deduping alert whose first occurrence is just outside
      // the window must still count here, matching the grouped list.
      const t = new Date(a.last_seen_at ?? a.ts).getTime()
      if (t < cutoff) continue
      const cell = m.get(categoryFor(a.alert_type, a.detail).id)
      if (!cell) continue
      const occ = occurrences(a)
      cell[a.severity] += occ
      cell.alerts += 1
      const ageBucket = Math.min(23, Math.floor((now - t) / (window.ms / 24)))
      cell.spark[23 - ageBucket] += occ
    }
    return m
  }, [alerts, now, window])

  const totalEvents = useMemo(() => {
    let total = 0
    for (const cell of stats.values()) total += cell.critical + cell.warning + cell.info
    return total
  }, [stats])

  return (
    <SectionCard
      title="Alert categories"
      description="Pick a category to narrow the grouped alerts below."
      meta={
        <span className="font-sans text-meta tabular-nums text-fg-tertiary">
          {ready
            ? `${fmtCompact(totalEvents)} ${totalEvents === 1 ? "event" : "events"} in the ${window.caption}`
            : dataState === "loading"
              ? "Loading…"
              : "Unavailable"}
        </span>
      }
      actions={
        selected ? (
          <Button
            variant="outline"
            size="xs"
            onClick={() => onSelect(null)}
            aria-label="Clear category filter"
            data-testid="alert-categories-clear"
          >
            {categoryById(selected).name}
            <X aria-hidden />
          </Button>
        ) : undefined
      }
      contentClassName="p-0"
      testId="alert-categories"
    >
      {/* The wrapper is the container the column queries size against, so
          the strip divides by the card's width (sidebar docked or not),
          not the viewport. An element cannot query its own size. */}
      <div className="@container/categories">
      <div
        data-testid="vector-strip-grid"
        className="grid grid-cols-2 @xl/categories:grid-cols-4 @5xl/categories:grid-cols-8 -mb-px -mr-px"
        aria-busy={dataState === "loading" || undefined}
      >
        {dataState === "loading" &&
          ALERT_CATEGORIES.map((category) => (
            <div
              key={category.id}
              data-testid={`vector-tile-${category.id}-skeleton`}
              className="min-w-0 border-b border-r border-border/60 px-4 py-3"
            >
              <Skeleton className="h-3.5 w-24" />
              <Skeleton className="mt-3 h-5 w-10" />
              <Skeleton className="mt-3 h-[3px] w-full" />
            </div>
          ))}
        {dataState !== "loading" && ALERT_CATEGORIES.map((category) => {
          const cell = stats.get(category.id)
          if (!cell) return null
          const total = cell.critical + cell.warning + cell.info
          const worst = worstSeverity(cell)
          const intent = worst ? severityIntent(worst) : "neutral"
          const styles = INTENT_STYLES[intent]
          // Only a ready tile is allowed to carry a count or a colour; on
          // error the stale numbers (or a false 0) must not show.
          const coloured = ready && total > 0
          const isSelected = selected === category.id
          const isDimmed = selected !== null && !isSelected
          const sparkMax = Math.max(1, ...cell.spark)
          const alertsLabel = `${cell.alerts} ${cell.alerts === 1 ? "alert" : "alerts"}`
          // Counts are only claimed once the data has arrived.
          const countsLabel = ready
            ? `${alertsLabel}, ${total} ${total === 1 ? "event" : "events"} in the ${window.caption}`
            : "counts unavailable"
          return (
            <button
              key={category.id}
              type="button"
              data-testid={`vector-tile-${category.id}`}
              onClick={() => onSelect(isSelected ? null : category.id)}
              aria-pressed={isSelected}
              aria-label={`${category.name}: ${countsLabel}`}
              title={`${category.description}.\n${ready ? `${alertsLabel} · ${total} ${total === 1 ? "event" : "events"} in the ${window.caption}` : "Counts unavailable"}.`}
              className={cn(
                "min-w-0 cursor-pointer border-b border-r border-border/60 px-4 py-3 text-left transition-colors",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/50",
                isSelected ? "bg-surface-2" : "hover:bg-surface-2/60",
                isDimmed && "opacity-60 hover:opacity-90",
              )}
            >
              {/* Inline flow (not flex) so the name wraps to a second line at
                  word boundaries; two lines are reserved so the counts stay
                  on one baseline across a row. */}
              <div className="mb-1.5 min-h-[2lh] min-w-0 leading-snug">
                <span
                  className="font-sans text-meta font-medium text-foreground"
                  data-testid={`vector-tile-${category.id}-name`}
                >
                  {category.name}
                </span>
              </div>
              <div className="mb-1.5 flex h-7 items-end gap-2">
                <span
                  className={cn(
                    "shrink-0 font-display text-[19px] font-semibold leading-none tabular-nums",
                    coloured ? styles.fg : "text-fg-secondary",
                  )}
                  data-testid={`vector-tile-${category.id}-count`}
                >
                  {ready ? fmtCompact(cell.alerts) : "—"}
                </span>
                <div className="flex h-5 min-w-0 flex-1 items-end gap-px" aria-hidden>
                  {cell.spark.map((v, i) => (
                    <div
                      key={i}
                      className={cn("flex-1", coloured ? styles.dot : "bg-fg-tertiary")}
                      style={{
                        height: coloured ? `${Math.max(8, (v / sparkMax) * 100)}%` : "10%",
                        opacity: coloured ? 0.45 + (v / sparkMax) * 0.5 : 0.15,
                      }}
                    />
                  ))}
                </div>
              </div>
              {/* Severity split. Critical and high share the registry's
                  danger hue (both are "High"-or-worse in lib/status); high
                  is a lighter tint of it, not amber — amber is Medium. */}
              <div className="flex h-[3px] overflow-hidden rounded-full bg-border/60" aria-hidden>
                {coloured && cell.critical > 0 && (
                  <div style={{ flexGrow: cell.critical, backgroundColor: SEVERITY_MARK.critical }} />
                )}
                {coloured && cell.warning > 0 && (
                  <div style={{ flexGrow: cell.warning, backgroundColor: tint(SEVERITY_MARK.warning, 60) }} />
                )}
                {coloured && cell.info > 0 && (
                  <div style={{ flexGrow: cell.info, backgroundColor: SEVERITY_MARK.info }} />
                )}
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-x-2 font-sans text-eyebrow tabular-nums text-fg-tertiary">
                {coloured && cell.critical > 0 && <span className={severityTextClass("critical")}>{cell.critical} critical</span>}
                {coloured && cell.warning > 0 && <span className={severityTextClass("warning")}>{cell.warning} high</span>}
                {coloured && cell.info > 0 && <span className={severityTextClass("info")}>{cell.info} info</span>}
                {coloured ? (
                  <span>
                    · {fmtCompact(total)} {total === 1 ? "event" : "events"}
                  </span>
                ) : (
                  <span>{ready ? "No alerts" : "—"}</span>
                )}
              </div>
            </button>
          )
        })}
      </div>
      </div>
    </SectionCard>
  )
}
