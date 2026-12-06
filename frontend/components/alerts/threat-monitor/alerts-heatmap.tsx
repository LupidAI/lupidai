"use client"

/**
 * AlertsHeatmap — "When alerts happen": a 7-day × 24-hour grid of alert
 * density over the last 30 days (day of week × hour of day), so the
 * weekly rhythm shows even when each day has only a few events. Cell
 * colour is the worst severity in the cell; intensity is density.
 */

import { useEffect, useMemo, useState } from "react"

import { EmptyState } from "@/components/empty-state"
import { SectionCard } from "@/components/section-card"
import { Skeleton } from "@/components/ui/skeleton"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { Alert } from "@/lib/types"
import { cn } from "@/lib/utils"

import {
  SEVERITY_MARK,
  occurrences,
  tint,
  worstSeverity,
  type AlertsDataState,
  type SeverityCounts,
} from "./model"

const HEATMAP_WINDOW_MS = 30 * 24 * 3_600_000
const DAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const

function pad(n: number): string {
  return n < 10 ? `0${n}` : `${n}`
}

function cellSummary(c: SeverityCounts): string {
  const total = c.critical + c.warning + c.info
  if (total === 0) return "No alerts"
  const parts: string[] = []
  if (c.critical) parts.push(`${c.critical} critical`)
  if (c.warning) parts.push(`${c.warning} high`)
  if (c.info) parts.push(`${c.info} info`)
  return `${total} ${total === 1 ? "event" : "events"} · ${parts.join(" · ")}`
}

export function AlertsHeatmap({
  alerts,
  dataState = "ready",
}: {
  alerts: readonly Alert[]
  /** Query state: skeleton grid while loading, neutral notice on error. */
  dataState?: AlertsDataState
}) {
  const [hovered, setHovered] = useState<{ d: number; h: number } | null>(null)
  // 60s "now" tick so the window cutoff is a memo input, not an impure
  // `Date.now()` call during render.
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 60_000)
    return () => clearInterval(id)
  }, [])

  const { grid, max, totalEvents } = useMemo(() => {
    const cells: SeverityCounts[][] = []
    for (let d = 0; d < 7; d++) {
      const row: SeverityCounts[] = []
      for (let h = 0; h < 24; h++) row.push({ critical: 0, warning: 0, info: 0 })
      cells.push(row)
    }
    const cutoff = now - HEATMAP_WINDOW_MS
    let max = 1
    let total = 0
    for (const a of alerts) {
      const t = new Date(a.ts).getTime()
      if (t < cutoff) continue
      const date = new Date(t)
      const cell = cells[date.getDay()][date.getHours()]
      const occ = occurrences(a)
      cell[a.severity] += occ
      total += occ
      const cellTotal = cell.critical + cell.warning + cell.info
      if (cellTotal > max) max = cellTotal
    }
    return { grid: cells, max, totalEvents: total }
  }, [alerts, now])

  const hoveredCell = hovered ? grid[hovered.d][hovered.h] : null

  return (
    <SectionCard
      title="When alerts happen"
      description="Last 30 days, by day of the week and hour of the day."
      meta={
        <span className="font-sans text-meta tabular-nums text-fg-tertiary" data-testid="alerts-heatmap-meta">
          {hovered && hoveredCell ? (
            <>
              <span className="text-foreground">
                {DAY_LABELS[hovered.d]} {pad(hovered.h)}:00
              </span>{" "}
              — {cellSummary(hoveredCell)}
            </>
          ) : dataState === "ready" ? (
            `${totalEvents} ${totalEvents === 1 ? "event" : "events"}`
          ) : dataState === "loading" ? (
            "Loading…"
          ) : (
            "Unavailable"
          )}
        </span>
      }
      testId="alerts-heatmap"
    >
      {dataState === "loading" ? (
        <div className="flex items-stretch gap-2" aria-busy data-testid="alerts-heatmap-skeleton">
          <div className="flex flex-col gap-[2px] pr-1 font-sans text-eyebrow text-fg-secondary">
            {DAY_LABELS.map((d) => (
              <div key={d} className="flex h-5 items-center justify-end leading-none">
                {d}
              </div>
            ))}
          </div>
          <div className="flex min-w-0 flex-1 flex-col gap-[2px]">
            {DAY_LABELS.map((d) => (
              <Skeleton key={d} className="h-5 w-full rounded-[2px]" />
            ))}
          </div>
        </div>
      ) : dataState === "error" ? (
        <EmptyState
          variant="inline"
          tone="neutral"
          icon={ENTITY_ICONS.alert}
          title="Alerts unavailable"
          description="The last 30 days can't be shown until the alerts load. Retry from the error above."
          testId="alerts-heatmap-unavailable"
        />
      ) : totalEvents === 0 ? (
        <EmptyState
          variant="inline"
          tone={alerts.length === 0 ? "success" : "neutral"}
          icon={ENTITY_ICONS.alert}
          title={alerts.length === 0 ? "No alerts in the last 30 days" : "No alerts in this window"}
          description={
            alerts.length === 0
              ? "When alerts arrive, this grid shows which days and hours they cluster in."
              : `${alerts.length} ${alerts.length === 1 ? "alert is" : "alerts are"} older than 30 days.`
          }
          testId="alerts-heatmap-empty"
        />
      ) : (
        <div className="flex items-stretch gap-2">
          <div className="flex flex-col gap-[2px] pr-1 font-sans text-eyebrow text-fg-secondary">
            {DAY_LABELS.map((d) => (
              <div key={d} className="flex h-5 items-center justify-end leading-none">
                {d}
              </div>
            ))}
          </div>
          <div className="min-w-0 flex-1">
            <div
              className="grid gap-[2px]"
              style={{ gridTemplateColumns: "repeat(24, minmax(0, 1fr))" }}
              onMouseLeave={() => setHovered(null)}
              data-testid="alerts-heatmap-grid"
            >
              {grid.map((row, d) =>
                row.map((cell, h) => {
                  const total = cell.critical + cell.warning + cell.info
                  const intensity = max > 0 ? Math.min(1, total / max) : 0
                  const worst = worstSeverity(cell)
                  // Critical and high share the registry's danger hue; a
                  // high-only cell is a lighter tint of it, never amber.
                  const mark = worst ? (worst === "warning" ? tint(SEVERITY_MARK.warning, 70) : SEVERITY_MARK[worst]) : null
                  const isHover = hovered?.d === d && hovered.h === h
                  return (
                    <div
                      key={`${d}-${h}`}
                      className={cn("h-5 rounded-[2px] transition-transform", mark ? "" : "bg-surface-2")}
                      title={`${DAY_LABELS[d]} ${pad(h)}:00 — ${cellSummary(cell)}`}
                      onMouseEnter={() => setHovered({ d, h })}
                      style={{
                        backgroundColor: mark ? tint(mark, 15 + intensity * 70) : undefined,
                        outline: isHover ? `1px solid ${mark ?? "var(--border)"}` : undefined,
                        outlineOffset: -1,
                        transform: isHover ? "scale(1.08)" : undefined,
                      }}
                    />
                  )
                }),
              )}
            </div>
            <div
              className="mt-1.5 grid gap-[2px] font-sans text-eyebrow text-fg-tertiary"
              style={{ gridTemplateColumns: "repeat(24, minmax(0, 1fr))" }}
              aria-hidden
            >
              {Array.from({ length: 24 }, (_, h) => (
                <div key={h} className="text-center leading-none">
                  {h % 6 === 0 ? `${pad(h)}:00` : ""}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </SectionCard>
  )
}
