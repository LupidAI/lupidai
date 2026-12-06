"use client"

/**
 * Read the global --ac-chart-* design tokens at
 * runtime, return them as a plain string map suitable for Recharts /
 * hand-rolled SVG (both consume colors as string props, not CSS values).
 *
 * The hook returns `null` on the first render (the effect runs after
 * mount, so CSS variables haven't been read yet). Callers MUST guard
 * their chart render on `palette &&` — emitting a skeleton placeholder
 * for the one-frame gap is the standard pattern.
 *
 * Token tier (light + dark, defined in app/globals.css under :root /
 * .dark): names are by chart ROLE, not by color, so the palette can
 * be retuned per theme without touching consumers.
 *
 * TODO(theme): re-read the palette on theme change once --ac-chart-*
 * gets dark-mode-tuned values. Today the values are theme-identical,
 * so a single read at mount is correct. When that changes, add a
 * MutationObserver on document.documentElement#class (or wire to the
 * existing next-themes hook) to refresh the palette on flip.
 */

import { useEffect, useState } from "react"

const CHART_TOKENS = {
  critical: "--ac-chart-critical",
  warning: "--ac-chart-warning",
  amber: "--ac-chart-amber",
  info: "--ac-chart-info",
  healthy: "--ac-chart-healthy",
  cursor: "--ac-chart-cursor",
} as const

export type ChartPalette = Record<keyof typeof CHART_TOKENS, string>

export function useChartPalette(): ChartPalette | null {
  const [palette, setPalette] = useState<ChartPalette | null>(null)

  useEffect(() => {
    if (typeof document === "undefined") return
    const root = getComputedStyle(document.documentElement)
    const next = {} as ChartPalette
    for (const [key, varName] of Object.entries(CHART_TOKENS) as Array<
      [keyof ChartPalette, string]
    >) {
      next[key] = root.getPropertyValue(varName).trim()
    }
    setPalette(next)
  }, [])

  return palette
}
