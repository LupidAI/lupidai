"use client"

/**
 * SegmentedBar — a proportional horizontal bar plus a legend of counts.
 *
 * For "how is this population split" signals: devices by health, events by
 * outcome, alerts by severity. Each segment's width is its share of the
 * total; colour comes from its status intent. Zero segments are left out of
 * the bar (no hairline slivers) but stay in the legend, greyed, so the
 * categories are always visible.
 *
 * With `onSelect`, clicking a segment or a legend item calls
 * `onSelect(key)`, typically to apply a filter. Legend items are the
 * keyboard path (real buttons); the bar itself is `aria-hidden`.
 */

import { cn } from "@/lib/utils"
import type { ChartIntent } from "@/components/charts/sparkline"

export interface Segment {
  key: string
  label: string
  count: number
  intent: ChartIntent
}

interface SegmentedBarProps {
  segments: readonly Segment[]
  onSelect?: (key: string) => void
  /** Key of the segment that is currently applied as a filter. */
  selectedKey?: string | null
  /** Hide the legend (e.g. inside a dense table cell). Default shown. */
  showLegend?: boolean
  /** Accessible name for the whole bar, e.g. "Devices by health". */
  label?: string
  className?: string
  testId?: string
}

const SEGMENT_BG: Record<ChartIntent, string> = {
  ok: "bg-status-ok-fg",
  warn: "bg-status-warn-fg",
  danger: "bg-status-danger-fg",
  info: "bg-status-info-fg",
  neutral: "bg-status-neutral-fg",
  // Same rule as lib/status.ts and INTENT_COLOR_VARS: pending shares warn.
  pending: "bg-status-warn-fg",
}

function safeCount(n: number): number {
  return Number.isFinite(n) && n > 0 ? n : 0
}

function pct(count: number, total: number): string {
  if (total === 0) return "0%"
  const p = (count / total) * 100
  return `${p < 1 && p > 0 ? "<1" : Math.round(p)}%`
}

export function SegmentedBar({
  segments,
  onSelect,
  selectedKey = null,
  showLegend = true,
  label,
  className,
  testId = "segmented-bar",
}: SegmentedBarProps) {
  const total = segments.reduce((s, seg) => s + safeCount(seg.count), 0)
  const visible = segments.filter((seg) => safeCount(seg.count) > 0)

  return (
    <div
      className={cn("flex flex-col gap-2", className)}
      data-testid={testId}
      role="group"
      aria-label={label}
    >
      <div
        aria-hidden
        className="flex h-2 w-full gap-px overflow-hidden rounded-full bg-surface-2"
        data-testid={`${testId}-track`}
      >
        {visible.map((seg) => {
          const count = safeCount(seg.count)
          const dimmed = selectedKey != null && selectedKey !== seg.key
          const cls = cn(
            "h-full min-w-[3px] transition-opacity",
            SEGMENT_BG[seg.intent],
            dimmed && "opacity-40",
            onSelect && "cursor-pointer hover:opacity-80",
          )
          const style = { width: `${(count / total) * 100}%` }
          const title = `${seg.label}: ${count.toLocaleString("en-US")} (${pct(count, total)})`
          return onSelect ? (
            <button
              key={seg.key}
              type="button"
              tabIndex={-1}
              className={cls}
              style={style}
              title={title}
              data-testid={`${testId}-segment-${seg.key}`}
              onClick={() => onSelect(seg.key)}
            />
          ) : (
            <div
              key={seg.key}
              className={cls}
              style={style}
              title={title}
              data-testid={`${testId}-segment-${seg.key}`}
            />
          )
        })}
      </div>

      {showLegend && (
        <ul className="flex flex-wrap gap-x-4 gap-y-1">
          {segments.map((seg) => {
            const count = safeCount(seg.count)
            const zero = count === 0
            const selected = selectedKey === seg.key
            const content = (
              <>
                <span
                  aria-hidden
                  className={cn(
                    "size-2 shrink-0 rounded-full",
                    zero ? "bg-border" : SEGMENT_BG[seg.intent],
                  )}
                />
                <span className={zero ? "text-fg-tertiary" : "text-fg-secondary"}>
                  {seg.label}
                </span>
                <span
                  className={cn(
                    "font-medium tabular-nums",
                    zero ? "text-fg-tertiary" : "text-foreground",
                  )}
                >
                  {count.toLocaleString("en-US")}
                </span>
              </>
            )
            return (
              <li
                key={seg.key}
                data-testid={`${testId}-legend-${seg.key}`}
                data-zero={zero || undefined}
              >
                {onSelect ? (
                  <button
                    type="button"
                    disabled={zero}
                    aria-pressed={selected}
                    onClick={() => onSelect(seg.key)}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-sm font-sans text-meta outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-default",
                      !zero && "hover:underline",
                      selected && "underline",
                    )}
                  >
                    {content}
                  </button>
                ) : (
                  <span className="inline-flex items-center gap-1.5 font-sans text-meta">
                    {content}
                  </span>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}
