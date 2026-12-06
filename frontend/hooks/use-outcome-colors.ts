"use client"

/**
 * Runtime-resolved --audit-outcome-{allow,deny,flag} colors for SVG/Canvas
 * charts. Recharts applies `fill`/`stroke` as SVG ATTRIBUTES, where `var(...)`
 * does NOT resolve — so charts can't use the CSS token directly and must read
 * the computed color. This mirrors useChartPalette() for the semantic
 * allow/deny/flag outcome tokens (which are theme-tuned in app/globals.css:
 * light #3A7045/#A83828/#9A7020, dark #4ADE80/#F87171/#F59E0B).
 *
 * Returns null on the first render (the effect runs after mount, before which
 * CSS vars aren't readable). Callers MUST guard their chart render on
 * `colors &&` — emitting the existing loading placeholder for the one-frame
 * gap is the standard pattern (see useChartPalette).
 */
import { useEffect, useState } from "react"

const OUTCOME_TOKENS = {
  allow: "--audit-outcome-allow",
  deny: "--audit-outcome-deny",
  flag: "--audit-outcome-flag",
} as const

export type OutcomeColors = Record<keyof typeof OUTCOME_TOKENS, string>

export function useOutcomeColors(): OutcomeColors | null {
  const [colors, setColors] = useState<OutcomeColors | null>(null)

  useEffect(() => {
    if (typeof document === "undefined") return
    const root = getComputedStyle(document.documentElement)
    const next = {} as OutcomeColors
    for (const [key, varName] of Object.entries(OUTCOME_TOKENS) as Array<
      [keyof OutcomeColors, string]
    >) {
      next[key] = root.getPropertyValue(varName).trim()
    }
    setColors(next)
  }, [])

  return colors
}
