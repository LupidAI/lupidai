"use client"

import * as React from "react"
import { cn } from "@/lib/utils"
import { INTENT_STYLES, intentClasses, type Intent } from "@/lib/status"

// Chip — status / count / label pill.
//
// UX overhaul (UX-01, UX-08): the label style is sans, sentence case,
// `text-meta font-medium`, in a rounded-full pill — no longer mono +
// uppercase + wide tracking (that made every surface read like a log).
// Colour comes from the status registry (`lib/status.ts`) so a Chip, a
// Badge and a StatusBadge with the same intent look identical.
//
// Tones (kept for every existing call site) map onto status intents:
//   ok       → ok       healthy, allowed, success
//   warn     → warn     degraded, attention-needed
//   danger   → danger   failed, denied, breached
//   info     → info     informational state
//   pending  → pending  awaiting a human (warn palette)
//   muted    → neutral  inactive, default (subdued)
//   neutral  → neutral  no tone
//
// `variant="code"` is for literal machine identifiers (IDs, hashes, slugs,
// versions): monospace, normal case, no tracking.
//
// Density controls vertical breathing; "compact" is the default for
// table cells / row markers, "comfortable" for inline section eyebrows.

export type ChipTone = "ok" | "warn" | "danger" | "info" | "muted" | "neutral" | "pending"
export type ChipDensity = "compact" | "comfortable"
export type ChipVariant = "default" | "code"

interface ChipProps extends React.HTMLAttributes<HTMLSpanElement> {
  /** Semantic tone — drives both border/background tint and foreground color. */
  tone?: ChipTone
  /** Vertical breathing — compact for tables, comfortable for inline sections. */
  density?: ChipDensity
  /** When true, prefixes a 6px tone-dot inside the chip body. */
  withDot?: boolean
  /** When true, renders as plain text (no border / fill). */
  ghost?: boolean
  /** `code` renders a literal identifier: mono, normal case. */
  variant?: ChipVariant
}

/** Status intent for a chip tone. */
export function chipToneIntent(tone: ChipTone): Intent {
  switch (tone) {
    case "muted":
      return "neutral"
    default:
      return tone
  }
}

const TONE_STYLES: Record<ChipTone, string> = {
  ok: intentClasses("ok"),
  warn: intentClasses("warn"),
  danger: intentClasses("danger"),
  info: intentClasses("info"),
  pending: intentClasses("pending"),
  // Subdued: neutral tokens on a transparent fill.
  muted: `border ${INTENT_STYLES.neutral.border} bg-transparent ${INTENT_STYLES.neutral.fg}`,
  // Neutral: a quiet card-coloured pill with full-strength text.
  neutral: `border ${INTENT_STYLES.neutral.border} bg-card text-foreground`,
}

const DOT_STYLES: Record<ChipTone, string> = {
  ok: INTENT_STYLES.ok.dot,
  warn: INTENT_STYLES.warn.dot,
  danger: INTENT_STYLES.danger.dot,
  info: INTENT_STYLES.info.dot,
  pending: INTENT_STYLES.pending.dot,
  muted: INTENT_STYLES.neutral.dot,
  neutral: INTENT_STYLES.neutral.dot,
}

const GHOST_TEXT: Record<ChipTone, string> = {
  ok: INTENT_STYLES.ok.fg,
  warn: INTENT_STYLES.warn.fg,
  danger: INTENT_STYLES.danger.fg,
  info: INTENT_STYLES.info.fg,
  pending: INTENT_STYLES.pending.fg,
  muted: INTENT_STYLES.neutral.fg,
  neutral: "text-foreground",
}

// Line-height lives here, AFTER `LABEL_STYLE` (`text-meta`): tailwind-merge
// treats `text-meta` as a font-size, and a font-size class drops any earlier
// `leading-*`. leading-4 + py-px + 1px border = 20px (h-5), matching Badge and
// StatusBadge sm; comfortable reaches 24px (h-6) via min-h-6.
const DENSITY_STYLES: Record<ChipDensity, string> = {
  compact: "min-h-5 px-2 py-px leading-4",
  comfortable: "min-h-6 px-2.5 py-0.5 leading-4",
}

const LABEL_STYLE: Record<ChipVariant, string> = {
  default: "font-sans text-meta font-medium normal-case tracking-normal",
  code: "font-mono text-meta font-normal normal-case tracking-normal",
}

export function Chip({
  tone = "neutral",
  density = "compact",
  withDot = false,
  ghost = false,
  variant = "default",
  className,
  children,
  ...rest
}: ChipProps) {
  if (ghost) {
    return (
      <span
        data-tone={tone}
        className={cn(
          "inline-flex items-center gap-1.5 tabular-nums",
          LABEL_STYLE[variant],
          GHOST_TEXT[tone],
          className,
        )}
        {...rest}
      >
        {withDot && <span aria-hidden className={cn("size-1.5 rounded-full shrink-0", DOT_STYLES[tone])} />}
        {children}
      </span>
    )
  }

  return (
    <span
      data-tone={tone}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full tabular-nums",
        LABEL_STYLE[variant],
        TONE_STYLES[tone],
        DENSITY_STYLES[density],
        className,
      )}
      {...rest}
    >
      {withDot && <span aria-hidden className={cn("size-1.5 rounded-full shrink-0", DOT_STYLES[tone])} />}
      {children}
    </span>
  )
}

// Convenience: count chip — just a tabular-nums number with the standard chip
// shell.  Most-frequent use case (`{n} active`, `{n} pending`).
export function CountChip({
  count,
  label,
  tone = "neutral",
  ...rest
}: { count: number | string; label?: React.ReactNode; tone?: ChipTone } & Omit<ChipProps, "children" | "tone">) {
  return (
    <Chip tone={tone} {...rest}>
      <span className="tabular-nums">{count}</span>
      {label && <span className="ml-1">{label}</span>}
    </Chip>
  )
}
