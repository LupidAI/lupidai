"use client"

/**
 * Sparkline — a 28px trend line for StatTiles and table cells.
 *
 * Recharts `AreaChart` with no axes, grid, tooltip or animation. Colour comes
 * from the status intent (`--status-*-fg`), never from a decorative palette,
 * so a green line means "healthy" and nothing else (Principle 3).
 *
 * The chart is `aria-hidden`; a sibling sr-only sentence ("Trend over 12
 * points: from 3 to 8, low 1, high 9") carries the same information.
 *
 * This file also owns the shared chart-colour plumbing used by the other
 * charts in this folder: `INTENT_COLOR_VARS` and `useCssColors()`. Recharts
 * writes `fill`/`stroke` as SVG attributes, so the hook resolves the CSS
 * variables to concrete colours (with light-theme fallbacks for the first
 * render and for tokens that are missing) and re-reads them when the theme
 * class on <html> flips.
 */

import { useEffect, useMemo, useState } from "react"
import { Area, AreaChart, ResponsiveContainer } from "recharts"

import { cn } from "@/lib/utils"

/**
 * Status intents a chart can be coloured by.
 *
 * `pending` (awaiting a human) uses the warn palette, the same rule as
 * `lib/status.ts`. A chart can't carry the registry's clock icon on a bar or
 * line, so charts that show pending next to warn keep them apart by label
 * (tooltip, legend, sr-only text), not by hue.
 */
export type ChartIntent = "ok" | "warn" | "danger" | "info" | "neutral" | "pending"

interface CssColorVar {
  /** CSS custom property, e.g. `--status-ok-fg`. */
  name: string
  /** Used before the effect has run and when the property is undefined. */
  fallback: string
}

/** Foreground (stroke / solid fill) colour per intent. */
export const INTENT_COLOR_VARS: Record<ChartIntent, CssColorVar> = {
  ok: { name: "--status-ok-fg", fallback: "#2F6B3A" },
  warn: { name: "--status-warn-fg", fallback: "#8A6100" },
  danger: { name: "--status-danger-fg", fallback: "#B42318" },
  info: { name: "--status-info-fg", fallback: "#25607F" },
  neutral: { name: "--status-neutral-fg", fallback: "#6E7073" },
  pending: { name: "--status-warn-fg", fallback: "#8A6100" },
}

function readColors<K extends string>(
  vars: Record<K, CssColorVar>,
): Record<K, string> {
  const out = {} as Record<K, string>
  const style =
    typeof document === "undefined"
      ? null
      : getComputedStyle(document.documentElement)
  for (const key of Object.keys(vars) as K[]) {
    const v = vars[key]
    const resolved = style?.getPropertyValue(v.name).trim()
    out[key] = resolved ? resolved : v.fallback
  }
  return out
}

function fallbacks<K extends string>(
  vars: Record<K, CssColorVar>,
): Record<K, string> {
  const out = {} as Record<K, string>
  for (const key of Object.keys(vars) as K[]) out[key] = vars[key].fallback
  return out
}

/**
 * Resolve a map of CSS colour variables to concrete colour strings.
 *
 * First render returns the fallbacks (SSR-safe, no null guard needed); after
 * mount the computed values replace them, and a MutationObserver on <html>
 * (`class`, `data-theme`, `style`) re-reads them on a light/dark flip.
 * `vars` must be referentially stable (a module constant).
 */
export function useCssColors<K extends string>(
  vars: Record<K, CssColorVar>,
): Record<K, string> {
  const [colors, setColors] = useState<Record<K, string>>(() => fallbacks(vars))

  useEffect(() => {
    if (typeof document === "undefined") return
    const update = () => setColors(readColors(vars))
    update()
    if (typeof MutationObserver === "undefined") return
    const observer = new MutationObserver(update)
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "data-theme", "style"],
    })
    return () => observer.disconnect()
  }, [vars])

  return colors
}

/** One-sentence screen-reader summary of a numeric series. */
export function summarizeTrend(data: readonly number[], label?: string): string {
  const finite = data.filter((n) => Number.isFinite(n))
  const prefix = label ? `${label} trend` : "Trend"
  if (finite.length === 0) return `${prefix}: no data`
  const first = finite[0]
  const last = finite[finite.length - 1]
  const low = Math.min(...finite)
  const high = Math.max(...finite)
  const points = `${finite.length} point${finite.length === 1 ? "" : "s"}`
  return `${prefix} over ${points}: from ${first} to ${last}, low ${low}, high ${high}`
}

interface SparklineProps {
  data: readonly number[]
  intent?: ChartIntent
  /** Pixel height; defaults to 28. */
  height?: number
  /** Names the series in the sr-only summary ("Blocked trend over …"). */
  label?: string
  className?: string
  testId?: string
}

export function Sparkline({
  data,
  intent = "neutral",
  height = 28,
  label,
  className,
  testId = "sparkline",
}: SparklineProps) {
  const colors = useCssColors(INTENT_COLOR_VARS)
  const color = colors[intent]
  const points = useMemo(
    () =>
      data
        .filter((n) => Number.isFinite(n))
        .map((value, i) => ({ i, value })),
    [data],
  )
  const summary = summarizeTrend(data, label)

  return (
    <div
      className={cn("relative w-full", className)}
      style={{ height }}
      data-testid={testId}
    >
      <span className="sr-only">{summary}</span>
      {points.length >= 2 && (
        <div aria-hidden className="absolute inset-0">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={points}
              margin={{ top: 2, right: 0, bottom: 2, left: 0 }}
            >
              <Area
                type="monotone"
                dataKey="value"
                stroke={color}
                strokeWidth={1.5}
                fill={color}
                fillOpacity={0.12}
                dot={false}
                activeDot={false}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}
