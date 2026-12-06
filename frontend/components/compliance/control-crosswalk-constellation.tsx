"use client"

/**
 * Control Crosswalk Constellation — the radial chord chart in the
 * compliance dashboard's collapsible "Explore crosswalk" card.
 *
 *   - Outer ring: frameworks. Arc length = number of controls; the fill
 *     depth is the framework's compliance %.
 *   - Inner ring: the governance categories (equal slices) as solid status
 *     bands with the full name written on the band; a thin line just
 *     outside each band shows its coverage %.
 *   - Chords: which categories feed which framework's controls (thickness =
 *     controls satisfied).
 *
 * Colour (UX-59): every arc, chord end and hover readout uses the same
 * Met / Partial / Not met scale and status tokens as the framework matrix
 * (`compliance-status.ts`), so the chart can never disagree with the
 * matrix. Outer arcs use the framework's compliance % (exactly what the
 * matrix ring shows); inner arcs use the category's own status; a chord
 * fades from its category's colour to its framework's colour.
 *
 * Label contrast (W6P-T3): the category name sits on an opaque band, and
 * its ink (the `--foreground` or `--card` token) is picked per band from the band colour's
 * resolved luminance in the current theme, so every label meets WCAG AA
 * (≥ 4.5:1) on every arc colour in light and dark.
 *
 * SVG fills/strokes go through `style` because presentation attributes do
 * not resolve `var()`.
 */

import { useEffect, useMemo, useState, type KeyboardEvent, type MouseEvent } from "react"

import { INTENT_STYLES } from "@/lib/status"
import { cn } from "@/lib/utils"
import type { FrameworkMappingResponse, GovernanceScore } from "@/lib/types"

import {
  COMPLIANCE_LABEL,
  type ComplianceIntent,
  categoryIntent,
  pctIntent,
  statusVar,
} from "./compliance-status"
import { ComplianceScaleLegend } from "./framework-matrix"

interface ControlCrosswalkConstellationProps {
  score: GovernanceScore | undefined
  mapping: FrameworkMappingResponse | undefined
  loading?: boolean
  /** Fired when the operator clicks a framework arc. */
  onFrameworkSelect?: (frameworkId: string) => void
  /** Fired when the pointer enters / leaves a category arc. */
  onCategoryHover?: (categoryId: string | null) => void
  /** Fired when the operator clicks (or presses Enter on) a category arc. */
  onCategorySelect?: (categoryId: string) => void
  /** Highlights a category from outside (e.g. the score list). */
  highlightCategoryId?: string | null
  /**
   * The category the operator has selected (click / Enter), announced as the
   * pressed state of its arc. Unlike `highlightCategoryId` it ignores hover.
   */
  selectedCategoryId?: string | null
  /** Render the scale legend under the chart (default). Off when the page shows it beside the chart. */
  showLegend?: boolean
}

// SVG canvas — slightly wider than tall so the side labels have room.
const VBW = 720
const VBH = 640
const CX = VBW / 2
const CY = VBH / 2

const RING_OUTER_INNER = 218
const RING_OUTER_OUTER = 252
const RING_INNER_INNER = 144
const RING_INNER_OUTER = 184
/** Thin coverage line just outside each category band. */
const COVERAGE_INNER = RING_INNER_OUTER + 4
const COVERAGE_OUTER = RING_INNER_OUTER + 8
const CHORD_INNER_ANCHOR = RING_INNER_INNER
const CHORD_OUTER_ANCHOR = (RING_OUTER_INNER + RING_OUTER_OUTER) / 2
/** Radius of the category-name text path: the middle of the band. */
const CATEGORY_LABEL_R = (RING_INNER_INNER + RING_INNER_OUTER) / 2
/** Offset of each line from the band middle when a name wraps onto two lines. */
const CATEGORY_LABEL_LINE_OFFSET = 7.5
const CATEGORY_LABEL_MAX_FONT = 13
const CATEGORY_LABEL_MIN_FONT = 10
/** Average glyph advance of the UI sans, in ems (used to fit names on their arc). */
const GLYPH_EM = 0.56

/** Card-coloured outline behind chart text so it stays legible over chords. */
const HALO = { paintOrder: "stroke", stroke: "var(--card)", strokeWidth: 4, strokeLinejoin: "round" } as const

// Angular gap (radians) so adjacent slices read as discrete. ~2.6°.
const ARC_GAP_RAD = 0.045

// ── geometry helpers ──────────────────────────────────────────────────────────

function annulusArcPath(startRad: number, endRad: number, rInner: number, rOuter: number): string {
  const a0 = startRad + ARC_GAP_RAD / 2
  const a1 = endRad - ARC_GAP_RAD / 2
  const large = a1 - a0 > Math.PI ? 1 : 0
  const x0 = CX + rOuter * Math.cos(a0)
  const y0 = CY + rOuter * Math.sin(a0)
  const x1 = CX + rOuter * Math.cos(a1)
  const y1 = CY + rOuter * Math.sin(a1)
  const x2 = CX + rInner * Math.cos(a1)
  const y2 = CY + rInner * Math.sin(a1)
  const x3 = CX + rInner * Math.cos(a0)
  const y3 = CY + rInner * Math.sin(a0)
  return [
    `M ${x0.toFixed(2)} ${y0.toFixed(2)}`,
    `A ${rOuter} ${rOuter} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`,
    `L ${x2.toFixed(2)} ${y2.toFixed(2)}`,
    `A ${rInner} ${rInner} 0 ${large} 0 ${x3.toFixed(2)} ${y3.toFixed(2)}`,
    `Z`,
  ].join(" ")
}

function annulusFillPath(startRad: number, endRad: number, rInner: number, rOuter: number, fillPct: number): string {
  const clamped = Math.max(0, Math.min(100, fillPct))
  const fillR = rInner + ((rOuter - rInner) * clamped) / 100
  return annulusArcPath(startRad, endRad, rInner, fillR)
}

/** An angular sweep (from the slice start) covering `pct` of the slice. */
function coverageArcPath(startRad: number, endRad: number, rInner: number, rOuter: number, pct: number): string | null {
  const clamped = Math.max(0, Math.min(100, pct))
  if (clamped <= 0) return null
  const a0 = startRad + ARC_GAP_RAD / 2
  const full = endRad - ARC_GAP_RAD / 2
  const a1 = a0 + ((full - a0) * clamped) / 100
  // Re-use the annulus path with the gap already applied.
  return annulusArcPath(a0 - ARC_GAP_RAD / 2, a1 + ARC_GAP_RAD / 2, rInner, rOuter)
}

/**
 * A circular arc path for `<textPath>`. In the lower half the path runs
 * counter-clockwise so the label reads left-to-right, not upside down.
 */
export function labelArcPath(startRad: number, endRad: number, r: number): string {
  const mid = (startRad + endRad) / 2
  const normalized = ((mid % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2)
  const lowerHalf = normalized > 0 && normalized < Math.PI
  const [a0, a1] = lowerHalf ? [endRad, startRad] : [startRad, endRad]
  const sweep = lowerHalf ? 0 : 1
  const large = Math.abs(endRad - startRad) > Math.PI ? 1 : 0
  const x0 = CX + r * Math.cos(a0)
  const y0 = CY + r * Math.sin(a0)
  const x1 = CX + r * Math.cos(a1)
  const y1 = CY + r * Math.sin(a1)
  return `M ${x0.toFixed(2)} ${y0.toFixed(2)} A ${r} ${r} 0 ${large} ${sweep} ${x1.toFixed(2)} ${y1.toFixed(2)}`
}

/**
 * Cubic bezier with bundled pinch points so chords funnel through the
 * center smoothly. Pinch radius shrinks as angular distance grows so long
 * chords don't bow outward unnaturally.
 */
function bundledChordPath(theta1: number, theta2: number): string {
  const r1 = CHORD_INNER_ANCHOR
  const r2 = CHORD_OUTER_ANCHOR
  const x1 = CX + r1 * Math.cos(theta1)
  const y1 = CY + r1 * Math.sin(theta1)
  const x2 = CX + r2 * Math.cos(theta2)
  const y2 = CY + r2 * Math.sin(theta2)
  const dAng = Math.min(Math.abs(theta1 - theta2), Math.PI * 2 - Math.abs(theta1 - theta2))
  const pinch = Math.max(18, 48 - dAng * 16)
  const cp1x = CX + pinch * Math.cos(theta1)
  const cp1y = CY + pinch * Math.sin(theta1)
  const cp2x = CX + pinch * Math.cos(theta2)
  const cp2y = CY + pinch * Math.sin(theta2)
  return (
    `M ${x1.toFixed(2)} ${y1.toFixed(2)} ` +
    `C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ` +
    `${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ` +
    `${x2.toFixed(2)} ${y2.toFixed(2)}`
  )
}

// ── label contrast ────────────────────────────────────────────────────────────

/**
 * A band label is written in one of two theme tokens — the page text
 * (`--foreground`) or the card surface (`--card`) — whichever contrasts more
 * with the band. Light theme: deep status colours → the white card colour;
 * dark theme: bright status colours → the near-black card colour.
 */
export type LabelInk = "foreground" | "card"

export const LABEL_INK_VAR: Record<LabelInk, string> = {
  foreground: "var(--foreground)",
  card: "var(--card)",
}

const INTENTS: readonly ComplianceIntent[] = ["ok", "warn", "danger", "neutral"]

/** The live colours the ink choice needs (null where the browser can't resolve one). */
export interface ResolvedColors {
  status: Record<ComplianceIntent, string | null>
  foreground: string | null
  card: string | null
}

/** `#rgb`, `#rrggbb` or `rgb(r, g, b)` / `rgb(r g b)` → [r, g, b] (0–255). */
export function parseColor(value: string): [number, number, number] | null {
  const v = value.trim()
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(v)
  if (hex) {
    const h = hex[1].length === 3 ? hex[1].replace(/(.)/g, "$1$1") : hex[1]
    return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)) as [number, number, number]
  }
  const rgb = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i.exec(v)
  if (rgb) return [Number(rgb[1]), Number(rgb[2]), Number(rgb[3])]
  return null
}

/** WCAG 2.x relative luminance. */
export function relativeLuminance([r, g, b]: [number, number, number]): number {
  const lin = (c: number) => {
    const s = c / 255
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

/** WCAG contrast ratio between two colours (1–21). */
export function contrastRatio(a: string, b: string): number {
  const ca = parseColor(a)
  const cb = parseColor(b)
  if (!ca || !cb) return 1
  const la = relativeLuminance(ca)
  const lb = relativeLuminance(cb)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

/** `fg` painted at `alpha` over an opaque `bg`, as a hex colour (what the eye sees). */
export function blendOver(fg: string, bg: string, alpha: number): string {
  const f = parseColor(fg)
  const b = parseColor(bg)
  if (!f || !b) return fg
  const a = Math.max(0, Math.min(1, alpha))
  return (
    "#" +
    f
      .map((c, i) => Math.round(c * a + b[i] * (1 - a)))
      .map((c) => c.toString(16).padStart(2, "0"))
      .join("")
  )
}

/**
 * The ink with the higher contrast on `background`. Falls back to the page
 * text colour when any colour is unknown (no live CSS, e.g. first paint).
 */
export function pickLabelInk(
  background: string | null,
  inks: { foreground: string | null; card: string | null },
): LabelInk {
  if (!background || !inks.foreground || !inks.card) return "foreground"
  return contrastRatio(inks.foreground, background) >= contrastRatio(inks.card, background) ? "foreground" : "card"
}

function liveColor(styles: CSSStyleDeclaration, name: string): string | null {
  const v = styles.getPropertyValue(name).trim()
  return v && parseColor(v) ? v : null
}

const EMPTY_COLORS: ResolvedColors = {
  status: { ok: null, warn: null, danger: null, neutral: null },
  foreground: null,
  card: null,
}

function readResolvedColors(): ResolvedColors {
  if (typeof document === "undefined") return EMPTY_COLORS
  const styles = getComputedStyle(document.documentElement)
  const status = { ...EMPTY_COLORS.status }
  for (const intent of INTENTS) status[intent] = liveColor(styles, `--status-${intent}-fg`)
  return { status, foreground: liveColor(styles, "--foreground"), card: liveColor(styles, "--card") }
}

/**
 * The status / text / card colours as the browser resolves them right now,
 * re-read when the theme (or comfort mode) flips on `<html>`.
 */
function useResolvedColors(): ResolvedColors {
  const [colors, setColors] = useState<ResolvedColors>(readResolvedColors)
  useEffect(() => {
    const update = () => setColors(readResolvedColors())
    update()
    const observer = new MutationObserver(update)
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "style", "data-theme", "data-comfort"],
    })
    return () => observer.disconnect()
  }, [])
  return colors
}

/**
 * Fit a category name onto its band: one line when it fits at a readable
 * size, otherwise two balanced lines (split at a word boundary).
 */
export function fitCategoryLabel(label: string, arcLength: number): { lines: string[]; fontSize: number } {
  const sizeFor = (text: string) =>
    Math.min(CATEGORY_LABEL_MAX_FONT, arcLength / Math.max(1, text.length * GLYPH_EM))
  const single = sizeFor(label)
  const words = label.trim().split(/\s+/)
  if (single >= 12 || words.length < 2) {
    return { lines: [label], fontSize: Math.max(CATEGORY_LABEL_MIN_FONT, Math.min(single, CATEGORY_LABEL_MAX_FONT)) }
  }
  // Most balanced split.
  let best: [string, string] = [words[0], words.slice(1).join(" ")]
  for (let i = 1; i < words.length; i++) {
    const a = words.slice(0, i).join(" ")
    const b = words.slice(i).join(" ")
    if (Math.max(a.length, b.length) < Math.max(best[0].length, best[1].length)) best = [a, b]
  }
  const twoLine = Math.min(sizeFor(best[0]), sizeFor(best[1]), 12)
  return { lines: best, fontSize: Math.max(CATEGORY_LABEL_MIN_FONT, twoLine) }
}

// ── label helpers ─────────────────────────────────────────────────────────────

/**
 * Standard short forms for the outer ring (the ring is too tight for the
 * long names; the full name shows in the hover readout and the matrix).
 */
export function frameworkAbbreviation(name: string): string {
  const n = name.toUpperCase()
  if (n.startsWith("SOC 2")) return "SOC 2"
  if (n.startsWith("PCI")) return "PCI-DSS"
  if (n.startsWith("HIPAA")) return "HIPAA"
  if (n.startsWith("GDPR")) return "GDPR"
  if (n.startsWith("FEDRAMP")) return "FedRAMP"
  if (n.includes("NIST AI")) return "NIST AI RMF"
  if (n.includes("EU AI")) return "EU AI Act"
  if (n.startsWith("ISO/IEC 42001") || n.includes("ISO 42001")) return "ISO 42001"
  if (n.includes("OWASP")) return "OWASP LLM"
  if (n.startsWith("DORA")) return "DORA"
  return name.length > 12 ? name.slice(0, 11) + "…" : name
}

interface Slice {
  id: string
  label: string
  abbr: string
  start: number
  end: number
  mid: number
  fillPct: number
  intent: ComplianceIntent
}

interface Chord {
  fromCategoryId: string
  toFrameworkId: string
  theta1: number
  theta2: number
  weight: number
  fromIntent: ComplianceIntent
  toIntent: ComplianceIntent
}

type Hover =
  | { kind: "framework"; id: string; cx: number; cy: number }
  | { kind: "category"; id: string; cx: number; cy: number }

export function ControlCrosswalkConstellation({
  score,
  mapping,
  loading = false,
  onFrameworkSelect,
  onCategoryHover,
  onCategorySelect,
  highlightCategoryId = null,
  selectedCategoryId,
  showLegend = true,
}: ControlCrosswalkConstellationProps) {
  const [hover, setHover] = useState<Hover | null>(null)
  const resolvedColors = useResolvedColors()

  const { outerSlices, innerSlices, chords, maxChordWeight } = useMemo(() => {
    if (!score || !mapping) {
      return { outerSlices: [], innerSlices: [], chords: [], maxChordWeight: 1 }
    }
    const frameworks = mapping.frameworks ?? []
    const categories = score.categories ?? []

    const totalControls = frameworks.reduce((s, f) => s + (f.controls?.length ?? 0), 0)
    const outerInit = -Math.PI / 2
    const outerSlices: Slice[] = frameworks.reduce<Slice[]>((acc, f) => {
      const controls = f.controls ?? []
      const slice =
        totalControls > 0
          ? (controls.length / totalControls) * Math.PI * 2
          : (Math.PI * 2) / Math.max(frameworks.length, 1)
      const start = acc.length === 0 ? outerInit : acc[acc.length - 1].end
      const end = start + slice
      acc.push({
        id: f.framework_id,
        label: f.framework_name,
        abbr: frameworkAbbreviation(f.framework_name),
        start,
        end,
        mid: (start + end) / 2,
        fillPct: f.compliance_pct,
        intent: pctIntent(f.compliance_pct),
      })
      return acc
    }, [])

    const innerSliceSize = (Math.PI * 2) / Math.max(categories.length, 1)
    const innerInit = -Math.PI / 2
    const innerSlices: Slice[] = categories.reduce<Slice[]>((acc, c) => {
      const start = acc.length === 0 ? innerInit : acc[acc.length - 1].end
      const end = start + innerSliceSize
      acc.push({
        id: c.id,
        label: c.label,
        abbr: c.label,
        start,
        end,
        mid: (start + end) / 2,
        fillPct: c.coverage_pct,
        intent: categoryIntent(c.status, c.coverage_pct),
      })
      return acc
    }, [])

    const chords: Chord[] = []
    let maxWeight = 1
    for (const cat of innerSlices) {
      for (const fw of outerSlices) {
        const fwData = frameworks.find((f) => f.framework_id === fw.id)
        if (!fwData) continue
        const weight = (fwData.controls ?? []).filter((ctrl) =>
          (ctrl.mapped_categories ?? []).includes(cat.id),
        ).length
        if (weight === 0) continue
        if (weight > maxWeight) maxWeight = weight
        chords.push({
          fromCategoryId: cat.id,
          toFrameworkId: fw.id,
          theta1: cat.mid,
          theta2: fw.mid,
          weight,
          fromIntent: cat.intent,
          toIntent: fw.intent,
        })
      }
    }
    // Heavy chords render on top.
    chords.sort((a, b) => a.weight - b.weight)
    return { outerSlices, innerSlices, chords, maxChordWeight: maxWeight }
  }, [score, mapping])

  // Category names fitted to their band; a two-line name puts its first
  // line on the side the glyph tops face (outward on the top half, inward on
  // the bottom half, where the path runs reversed).
  const innerLabels = useMemo(
    () =>
      innerSlices.map((sl) => {
        const arcLength = Math.max(0, sl.end - sl.start - 2 * ARC_GAP_RAD) * CATEGORY_LABEL_R
        const fit = fitCategoryLabel(sl.label, arcLength)
        const norm = ((sl.mid % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2)
        const lowerHalf = norm > 0 && norm < Math.PI
        const firstOuter = lowerHalf ? -1 : 1
        const lines =
          fit.lines.length === 1
            ? [{ index: 0, text: fit.lines[0], r: CATEGORY_LABEL_R }]
            : fit.lines.map((text, index) => ({
                index,
                text,
                r: CATEGORY_LABEL_R + (index === 0 ? firstOuter : -firstOuter) * CATEGORY_LABEL_LINE_OFFSET,
              }))
        return { id: sl.id, start: sl.start, end: sl.end, fontSize: fit.fontSize, lines }
      }),
    [innerSlices],
  )

  if (loading) {
    return (
      <div
        className="mx-auto grid aspect-[5/4] w-full max-w-[760px] place-items-center rounded-lg border border-dashed border-border text-meta text-fg-tertiary"
        aria-label="Crosswalk loading"
      >
        Loading crosswalk…
      </div>
    )
  }

  if (!score || !mapping) return null

  // An external highlight (the score list) acts like a category hover.
  const active: { kind: "framework" | "category"; id: string } | null =
    hover ?? (highlightCategoryId ? { kind: "category", id: highlightCategoryId } : null)

  const chordOpacity = (c: Chord): number => {
    if (!active) return 0.35
    if (active.kind === "framework" && active.id === c.toFrameworkId) return 0.9
    if (active.kind === "category" && active.id === c.fromCategoryId) return 0.9
    return 0.05
  }

  const sliceOpacity = (s: Slice, ring: "outer" | "inner"): number => {
    if (!active) return 1
    if (
      (ring === "outer" && active.kind === "framework" && active.id === s.id) ||
      (ring === "inner" && active.kind === "category" && active.id === s.id)
    ) {
      return 1
    }
    return 0.35
  }

  const setHoverAt = (kind: Hover["kind"], id: string, e: MouseEvent<SVGGElement>) => {
    setHover({ kind, id, cx: e.nativeEvent.offsetX, cy: e.nativeEvent.offsetY })
    if (kind === "category") onCategoryHover?.(id)
  }
  const moveHover = (e: MouseEvent<SVGGElement>) =>
    setHover((h) => (h ? { ...h, cx: e.nativeEvent.offsetX, cy: e.nativeEvent.offsetY } : h))
  const clearHover = (kind: Hover["kind"]) => {
    setHover(null)
    if (kind === "category") onCategoryHover?.(null)
  }

  const guideRings = [0.25, 0.5, 0.75, 1.0] as const

  return (
    <div className="relative mx-auto w-full max-w-[760px] select-none" data-testid="compliance-crosswalk-chart">
      <svg
        viewBox={`0 0 ${VBW} ${VBH}`}
        className="aspect-[5/4] h-auto w-full text-foreground"
        // An img's children are presentational, so once the category arcs are
        // focusable buttons the chart must be a group for AT to reach them.
        role={onCategorySelect ? "group" : "img"}
        aria-label="Control crosswalk: which governance categories feed each framework's controls"
      >
        <defs>
          {chords.map((c, i) => {
            const x1 = CX + CHORD_INNER_ANCHOR * Math.cos(c.theta1)
            const y1 = CY + CHORD_INNER_ANCHOR * Math.sin(c.theta1)
            const x2 = CX + CHORD_OUTER_ANCHOR * Math.cos(c.theta2)
            const y2 = CY + CHORD_OUTER_ANCHOR * Math.sin(c.theta2)
            return (
              <linearGradient
                key={`grad-${i}`}
                id={`chord-grad-${i}`}
                gradientUnits="userSpaceOnUse"
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
              >
                <stop offset="0%" style={{ stopColor: statusVar(c.fromIntent), stopOpacity: 0.9 }} />
                <stop offset="100%" style={{ stopColor: statusVar(c.toIntent), stopOpacity: 0.9 }} />
              </linearGradient>
            )
          })}
          {innerLabels.flatMap((l) =>
            l.lines.map((line) => (
              <path
                key={`cat-label-path-${l.id}-${line.index}`}
                id={`crosswalk-cat-label-${l.id}-${line.index}`}
                d={labelArcPath(l.start + ARC_GAP_RAD, l.end - ARC_GAP_RAD, line.r)}
                fill="none"
              />
            )),
          )}
        </defs>

        {/* Faint guide circles at 25/50/75/100% of the outer radius. */}
        <g style={{ pointerEvents: "none" }}>
          {guideRings.map((g) => (
            <circle
              key={`guide-${g}`}
              cx={CX}
              cy={CY}
              r={RING_OUTER_OUTER * g}
              fill="none"
              stroke="currentColor"
              strokeOpacity={g === 1.0 ? 0.1 : 0.05}
              strokeWidth={g === 1.0 ? 1 : 0.5}
              strokeDasharray={g === 1.0 ? "0" : "2 4"}
            />
          ))}
        </g>

        {/* Chords first so the ring slices sit on top. */}
        <g>
          {chords.map((c, i) => {
            const widthPx = Math.max(0.8, Math.min(5.5, (c.weight / maxChordWeight) * 5.5))
            return (
              <path
                key={`chord-${c.fromCategoryId}-${c.toFrameworkId}-${i}`}
                data-testid={`crosswalk-chord-${c.fromCategoryId}-${c.toFrameworkId}`}
                d={bundledChordPath(c.theta1, c.theta2)}
                fill="none"
                stroke={`url(#chord-grad-${i})`}
                strokeWidth={widthPx}
                strokeLinecap="round"
                strokeOpacity={chordOpacity(c)}
                style={{ transition: "stroke-opacity 220ms ease-out" }}
              />
            )
          })}
        </g>

        {/* Outer ring — frameworks. */}
        <g>
          {outerSlices.map((s) => (
            <g
              key={`fw-${s.id}`}
              data-testid={`crosswalk-framework-${s.id}`}
              data-intent={s.intent}
              onMouseEnter={(e) => setHoverAt("framework", s.id, e)}
              onMouseMove={moveHover}
              onMouseLeave={() => clearHover("framework")}
              onClick={() => onFrameworkSelect?.(s.id)}
              style={{
                cursor: onFrameworkSelect ? "pointer" : "default",
                opacity: sliceOpacity(s, "outer"),
                transition: "opacity 220ms ease-out",
              }}
            >
              <title>{`${s.label}: ${Math.round(s.fillPct)}% (${COMPLIANCE_LABEL[s.intent]})`}</title>
              {/* Track tinted with the status colour, so even a 0% slice reads as "Not met". */}
              <path
                d={annulusArcPath(s.start, s.end, RING_OUTER_INNER, RING_OUTER_OUTER)}
                style={{ fill: statusVar(s.intent), fillOpacity: 0.16 }}
              />
              <path
                data-slot="arc-fill"
                d={annulusFillPath(s.start, s.end, RING_OUTER_INNER, RING_OUTER_OUTER, s.fillPct)}
                style={{ fill: statusVar(s.intent), fillOpacity: 0.85, transition: "fill 220ms ease-out" }}
              />
            </g>
          ))}
        </g>

        {/* Inner ring — governance categories: an opaque status band with the
            name written on it in a contrast-picked ink, plus a thin coverage
            line just outside the band. */}
        <g>
          {innerSlices.map((s) => {
            const label = innerLabels.find((l) => l.id === s.id)
            // Only the band fades when another slice is active; the label
            // stays opaque and its ink is picked against what the eye sees
            // (the faded band over the card), so it stays AA either way.
            const bandOpacity = sliceOpacity(s, "inner")
            const bandColor = resolvedColors.status[s.intent]
            const seen = bandColor && resolvedColors.card ? blendOver(bandColor, resolvedColors.card, bandOpacity) : null
            const ink = pickLabelInk(seen, resolvedColors)
            const coverage = coverageArcPath(s.start, s.end, COVERAGE_INNER, COVERAGE_OUTER, s.fillPct)
            const selectable = Boolean(onCategorySelect)
            return (
              <g
                key={`cat-${s.id}`}
                data-testid={`crosswalk-category-${s.id}`}
                data-intent={s.intent}
                onMouseEnter={(e) => setHoverAt("category", s.id, e)}
                onMouseMove={moveHover}
                onMouseLeave={() => clearHover("category")}
                onClick={() => onCategorySelect?.(s.id)}
                onKeyDown={(e: KeyboardEvent<SVGGElement>) => {
                  if (onCategorySelect && (e.key === "Enter" || e.key === " ")) {
                    e.preventDefault()
                    onCategorySelect(s.id)
                  }
                }}
                role={selectable ? "button" : undefined}
                tabIndex={selectable ? 0 : undefined}
                aria-pressed={selectable && selectedCategoryId !== undefined ? selectedCategoryId === s.id : undefined}
                aria-label={
                  selectable
                    ? `${s.label}: ${Math.round(s.fillPct)}% covered, ${COMPLIANCE_LABEL[s.intent]}. Show details.`
                    : undefined
                }
                className={selectable ? "outline-none focus-visible:[&_path[data-slot=focus-ring]]:stroke-ring" : undefined}
                style={{ cursor: selectable ? "pointer" : "default" }}
              >
                <title>{`${s.label}: ${Math.round(s.fillPct)}% covered (${COMPLIANCE_LABEL[s.intent]})`}</title>
                <g data-slot="band" style={{ opacity: bandOpacity, transition: "opacity 220ms ease-out" }}>
                  <path
                    data-slot="arc-fill"
                    d={annulusArcPath(s.start, s.end, RING_INNER_INNER, RING_INNER_OUTER)}
                    style={{ fill: statusVar(s.intent), transition: "fill 220ms ease-out" }}
                  />
                  {/* Coverage: faint track, then the covered share. */}
                  <path
                    d={annulusArcPath(s.start, s.end, COVERAGE_INNER, COVERAGE_OUTER)}
                    style={{ fill: "currentColor", fillOpacity: 0.12 }}
                  />
                  {coverage && (
                    <path data-slot="coverage" d={coverage} style={{ fill: statusVar(s.intent) }} />
                  )}
                </g>
                {/* Focus outline sits outside the band so it never fades with
                    it: a dimmed band would drop the ring below 3:1 (WCAG 1.4.11). */}
                {selectable && (
                  <path
                    data-slot="focus-ring"
                    aria-hidden
                    d={annulusArcPath(s.start, s.end, RING_INNER_INNER, RING_INNER_OUTER)}
                    fill="none"
                    stroke="none"
                    strokeWidth={2.5}
                    style={{ pointerEvents: "none" }}
                  />
                )}
                {label && (
                  <g data-slot="category-label" data-ink={ink} style={{ pointerEvents: "none" }}>
                    {label.lines.map((line) => (
                      <text
                        key={line.index}
                        fontSize={label.fontSize}
                        className="font-sans font-semibold"
                        style={{ fill: LABEL_INK_VAR[ink] }}
                      >
                        <textPath
                          href={`#crosswalk-cat-label-${s.id}-${line.index}`}
                          startOffset="50%"
                          textAnchor="middle"
                        >
                          {/* Baseline on the path, nudged down 0.35em so the glyphs centre on it. */}
                          <tspan dy="0.35em">{line.text}</tspan>
                        </textPath>
                      </text>
                    ))}
                  </g>
                )}
              </g>
            )
          })}
        </g>

        {/* Framework short names, past the outer edge; auto-flip in the
            bottom half so they never read upside down. */}
        <g style={{ pointerEvents: "none" }}>
          {outerSlices.map((s) => {
            const r = RING_OUTER_OUTER + 24
            const x = CX + r * Math.cos(s.mid)
            const y = CY + r * Math.sin(s.mid)
            const deg = (s.mid * 180) / Math.PI + 90
            const norm = ((deg % 360) + 360) % 360
            const flip = norm > 90 && norm < 270 ? 180 : 0
            return (
              <text
                key={`fw-label-${s.id}`}
                x={x}
                y={y}
                fontSize={13}
                textAnchor="middle"
                dominantBaseline="middle"
                transform={`rotate(${norm + flip}, ${x}, ${y})`}
                className="fill-foreground font-sans font-medium"
              >
                {s.abbr}
              </text>
            )
          })}
        </g>

        {/* Centre readout. */}
        <g style={{ pointerEvents: "none" }}>
          <text
            x={CX}
            y={CY - 52}
            fontSize={13}
            textAnchor="middle"
            dominantBaseline="middle"
            className="fill-fg-tertiary font-sans"
            style={HALO}
          >
            Governance score
          </text>
          <text
            x={CX}
            y={CY}
            fontSize={56}
            textAnchor="middle"
            dominantBaseline="middle"
            className="fill-foreground font-light tabular-nums"
            style={HALO}
          >
            {score.score}
          </text>
          <text
            x={CX}
            y={CY + 44}
            fontSize={13}
            textAnchor="middle"
            dominantBaseline="middle"
            className="fill-fg-secondary font-sans"
            style={HALO}
          >
            Grade {score.grade}
          </text>
        </g>
      </svg>

      {/* Cursor-following hover readout. */}
      {hover && (
        <div
          className="pointer-events-none absolute z-10"
          style={{
            left: `calc(${(hover.cx / VBW) * 100}% + 12px)`,
            top: `calc(${(hover.cy / VBH) * 100}% - 8px)`,
            transform: "translate(0, -100%)",
          }}
        >
          <HoverChip hover={hover} score={score} mapping={mapping} />
        </div>
      )}

      {showLegend && <CrosswalkLegend className="mt-3 px-2" />}
    </div>
  )
}

// ── legend ────────────────────────────────────────────────────────────────────

/** The crosswalk's colour scale and how to read it (beside or under the chart). */
export function CrosswalkLegend({ className }: { className?: string }) {
  return (
    <div className={cn("space-y-2", className)} data-testid="compliance-crosswalk-legend">
      <ComplianceScaleLegend />
      <ul className="space-y-1 text-meta text-fg-secondary">
        <li>
          <span className="font-medium text-foreground">Outer ring:</span> frameworks. Arc length is the number of
          controls; fill is compliance.
        </li>
        <li>
          <span className="font-medium text-foreground">Inner ring:</span> governance categories, coloured by status.
          The thin line outside each one is its coverage.
        </li>
        <li>
          <span className="font-medium text-foreground">Lines:</span> the controls each category helps satisfy
          (thicker = more).
        </li>
      </ul>
    </div>
  )
}

// ── hover chip ────────────────────────────────────────────────────────────────

function HoverChip({
  hover,
  score,
  mapping,
}: {
  hover: { kind: "framework" | "category"; id: string }
  score: GovernanceScore
  mapping: FrameworkMappingResponse
}) {
  let eyebrow = ""
  let title = ""
  let pct = 0
  let intent: ComplianceIntent = "neutral"
  let detail = ""
  if (hover.kind === "framework") {
    const fw = mapping.frameworks.find((f) => f.framework_id === hover.id)
    if (!fw) return null
    eyebrow = "Framework"
    title = fw.framework_name
    pct = fw.compliance_pct
    intent = pctIntent(fw.compliance_pct)
    detail = `${fw.controls.filter((c) => c.status === "pass").length}/${fw.controls.length} controls met`
  } else {
    const cat = score.categories.find((c) => c.id === hover.id)
    if (!cat) return null
    eyebrow = "Governance category"
    title = cat.label
    pct = cat.coverage_pct
    intent = categoryIntent(cat.status, cat.coverage_pct)
    detail = `${cat.score.toFixed(1)}/${cat.max_score} points`
  }
  return (
    <div className="min-w-[200px] rounded-md border border-border bg-popover px-3 py-2 text-meta shadow-lg">
      <div className="text-fg-tertiary">{eyebrow}</div>
      <div className="mt-0.5 text-body font-medium leading-tight text-foreground">{title}</div>
      <div className="mt-1.5 flex items-center justify-between gap-3">
        <span className={cn("inline-flex items-center gap-1 tabular-nums", INTENT_STYLES[intent].fg)}>
          <span aria-hidden className={cn("size-1.5 rounded-full", INTENT_STYLES[intent].dot)} />
          {pct.toFixed(0)}% · {COMPLIANCE_LABEL[intent]}
        </span>
        <span className="tabular-nums text-fg-secondary">{detail}</span>
      </div>
    </div>
  )
}
