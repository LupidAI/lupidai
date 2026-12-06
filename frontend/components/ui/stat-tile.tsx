"use client"

/**
 * StatTile — the one KPI tile (Principle 1: signal before text).
 *
 * Label (sans, `text-meta text-fg-secondary`) top-left, an entity icon in a
 * 32px tinted tile top-right, the value in `text-kpi font-display
 * tabular-nums`, then an optional delta pill, sparkline and caption.
 *
 * Colour means status (Principle 3). With `intent="auto"` (the default) a
 * value of 0 is neutral grey; a non-zero value takes `positiveIntent`
 * (default `warn`) or, when `thresholds` are given, warn/danger by threshold.
 * The resolved intent colours the value, the icon tile and a 3px left accent
 * bar. Neutral draws no accent.
 *
 * `value === null` renders "—" with the caption "No data yet". `href` turns
 * the whole tile into a link (with a focus ring) to the filtered view behind
 * the number. `loading` swaps the value for a skeleton and hides the caption.
 *
 * Status colours come from the `--status-{intent}-{fg,bg}` tokens defined in
 * app/globals.css.
 */

import Link from "next/link"
import type { LucideIcon } from "lucide-react"
import type { ReactNode } from "react"

import { Sparkline } from "@/components/charts/sparkline"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"

export type StatIntent = "ok" | "warn" | "danger" | "info" | "neutral"

export interface StatThresholds {
  /** Value at (or beyond) which the tile turns warn. */
  warn?: number
  /** Value at (or beyond) which the tile turns danger. */
  danger?: number
  /**
   * `above` (default): bigger is worse (errors, blocked counts).
   * `below`: smaller is worse (healthy %, coverage).
   */
  direction?: "above" | "below"
}

export interface StatDelta {
  label: string
  intent?: StatIntent
}

export interface StatTileProps {
  label: string
  value: number | string | null
  icon?: LucideIcon
  intent?: "auto" | StatIntent
  /** Intent for a non-zero value under `intent="auto"`. Default `warn`. */
  positiveIntent?: StatIntent
  thresholds?: StatThresholds
  delta?: string | StatDelta
  trend?: readonly number[]
  href?: string
  caption?: ReactNode
  loading?: boolean
  /** Full data-testid of the root. Defaults to `stat-tile`. */
  testId?: string
  className?: string
}

/** Literal class strings per intent (kept literal for the Tailwind scanner). */
export const STAT_INTENT_CLASSES: Record<
  StatIntent,
  { value: string; tile: string; accent: string; pill: string }
> = {
  ok: {
    value: "text-status-ok-fg",
    tile: "bg-status-ok-bg text-status-ok-fg",
    accent: "bg-status-ok-fg",
    pill: "bg-status-ok-bg text-status-ok-fg",
  },
  warn: {
    value: "text-status-warn-fg",
    tile: "bg-status-warn-bg text-status-warn-fg",
    accent: "bg-status-warn-fg",
    pill: "bg-status-warn-bg text-status-warn-fg",
  },
  danger: {
    value: "text-status-danger-fg",
    tile: "bg-status-danger-bg text-status-danger-fg",
    accent: "bg-status-danger-fg",
    pill: "bg-status-danger-bg text-status-danger-fg",
  },
  info: {
    value: "text-status-info-fg",
    tile: "bg-status-info-bg text-status-info-fg",
    accent: "bg-status-info-fg",
    pill: "bg-status-info-bg text-status-info-fg",
  },
  neutral: {
    value: "text-foreground",
    tile: "bg-surface-2 text-fg-secondary",
    accent: "bg-transparent",
    pill: "bg-surface-2 text-fg-secondary",
  },
}

/**
 * `num / den`, or `null` when the ratio is undefined (den is 0, or either
 * side is not a finite number). Use it for every "x of y" percentage so a
 * fresh tenant never renders NaN% or 100%-of-nothing.
 */
export function safeRatio(
  num: number | null | undefined,
  den: number | null | undefined,
): number | null {
  if (num == null || den == null) return null
  if (!Number.isFinite(num) || !Number.isFinite(den) || den === 0) return null
  return num / den
}

export interface FormattedQuota {
  /** "3 of 10", or "Unlimited" when there is no limit. */
  text: string
  /** Fill ratio for a quota bar (0…1, capped); `null` means draw no bar. */
  ratio: number | null
  unlimited: boolean
  /** `used` is above `limit`. */
  over: boolean
}

function formatCount(n: number): string {
  return n.toLocaleString("en-US")
}

/**
 * Format a usage-vs-limit pair. A missing, non-finite or negative limit is
 * "Unlimited" with no bar (never "3 of null" or a 0%-full bar).
 */
export function formatQuota(
  used: number | null | undefined,
  limit: number | null | undefined,
): FormattedQuota {
  const u = used != null && Number.isFinite(used) ? Math.max(0, used) : 0
  if (limit == null || !Number.isFinite(limit) || limit < 0) {
    return { text: "Unlimited", ratio: null, unlimited: true, over: false }
  }
  const ratio = safeRatio(u, limit)
  return {
    text: `${formatCount(u)} of ${formatCount(limit)}`,
    ratio: ratio == null ? null : Math.min(1, ratio),
    unlimited: false,
    over: u > limit,
  }
}

/** Parse a numeric value out of a number or a numeric-looking string ("12", "1,204", "37%"). */
function numericValue(value: number | string | null): number | null {
  if (value == null) return null
  if (typeof value === "number") return Number.isFinite(value) ? value : null
  const cleaned = value.replace(/,/g, "").trim()
  if (!/^-?\d+(\.\d+)?%?$/.test(cleaned)) return null
  const n = Number.parseFloat(cleaned)
  return Number.isFinite(n) ? n : null
}

function byThresholds(n: number, t: StatThresholds): StatIntent {
  const below = t.direction === "below"
  const hit = (limit: number | undefined) =>
    limit != null && (below ? n <= limit : n >= limit)
  if (hit(t.danger)) return "danger"
  if (hit(t.warn)) return "warn"
  return "neutral"
}

/** Resolve the tile's intent (exported for tests and for callers that colour adjacent UI). */
export function resolveStatIntent({
  value,
  intent = "auto",
  positiveIntent = "warn",
  thresholds,
}: Pick<StatTileProps, "value" | "intent" | "positiveIntent" | "thresholds">): StatIntent {
  if (intent !== "auto") return intent
  const n = numericValue(value)
  if (n == null) return "neutral"
  if (thresholds) return byThresholds(n, thresholds)
  return n === 0 ? "neutral" : positiveIntent
}

function displayValue(value: number | string | null): string {
  if (value == null) return "—"
  if (typeof value === "number") {
    return Number.isFinite(value) ? formatCount(value) : "—"
  }
  return value
}

export function StatTile({
  label,
  value,
  icon: Icon,
  intent = "auto",
  positiveIntent = "warn",
  thresholds,
  delta,
  trend,
  href,
  caption,
  loading = false,
  testId = "stat-tile",
  className,
}: StatTileProps) {
  const resolved = resolveStatIntent({ value, intent, positiveIntent, thresholds })
  const styles = STAT_INTENT_CLASSES[resolved]
  const isEmpty = value == null
  const isZero = numericValue(value) === 0
  const deltaObj: StatDelta | null =
    delta == null ? null : typeof delta === "string" ? { label: delta } : delta
  const shownCaption = isEmpty ? (caption ?? "No data yet") : caption

  const body = (
    <>
      <span
        aria-hidden
        data-slot="stat-accent"
        className={cn("absolute inset-y-0 left-0 w-[3px]", styles.accent)}
      />
      <div className="flex items-start justify-between gap-2">
        <span className="font-sans text-meta font-medium text-fg-secondary">
          {label}
        </span>
        {Icon && (
          <span
            aria-hidden
            className={cn(
              "inline-flex size-8 shrink-0 items-center justify-center rounded-md",
              styles.tile,
            )}
          >
            <Icon className="size-4" />
          </span>
        )}
      </div>
      <div className="flex items-end justify-between gap-2">
        {loading ? (
          <Skeleton
            className="h-[33px] w-16"
            data-testid={`${testId}-skeleton`}
          />
        ) : (
          <span
            data-slot="stat-value"
            data-intent={resolved}
            className={cn(
              "font-display text-kpi font-semibold tabular-nums",
              isEmpty || (resolved === "neutral" && isZero)
                ? "text-fg-secondary"
                : styles.value,
            )}
          >
            {displayValue(value)}
          </span>
        )}
        {deltaObj && !loading && (
          <span
            className={cn(
              "mb-1 inline-flex h-5 items-center rounded-full px-2 font-sans text-meta font-medium",
              STAT_INTENT_CLASSES[deltaObj.intent ?? "neutral"].pill,
            )}
          >
            {deltaObj.label}
          </span>
        )}
      </div>
      {trend && trend.length >= 2 && !loading && (
        <Sparkline data={trend} intent={resolved} label={label} />
      )}
      {shownCaption != null && !loading && (
        <div className="font-sans text-meta text-fg-tertiary">{shownCaption}</div>
      )}
    </>
  )

  const rootClass = cn(
    "relative flex h-full flex-col gap-2 overflow-hidden rounded-lg border border-border bg-card p-4 text-card-foreground shadow-card",
    className,
  )

  if (href) {
    return (
      <Link
        href={href}
        data-testid={testId}
        data-intent={resolved}
        aria-busy={loading || undefined}
        className={cn(
          rootClass,
          "outline-none transition-colors hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
        )}
      >
        {body}
      </Link>
    )
  }

  return (
    <div
      data-testid={testId}
      data-intent={resolved}
      aria-busy={loading || undefined}
      className={rootClass}
    >
      {body}
    </div>
  )
}
