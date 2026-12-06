"use client"

import * as React from "react"

import { PageHeader, type PageHeaderIcon } from "@/components/page-header"
import { cn } from "@/lib/utils"

// PageOpener — legacy page-header API, now a thin wrapper over <PageHeader>
// (components/page-header.tsx). New pages should use PageHeader directly.
// Per Lupid Design Playbook §1: title carries one entity datum; eyebrow only when
// nesting is real. One entity icon (lib/entity-icons); no generic descriptions.

type Tone = "ok" | "warn" | "danger" | "neutral" | "muted"

type Meta =
  | { kind: "chip"; label: React.ReactNode; tone?: Tone; title?: string }
  | { kind: "ts"; label: React.ReactNode; title?: string }
  | { kind: "id"; label: React.ReactNode; title?: string }
  | { kind: "dot"; tone: Tone; label: React.ReactNode; title?: string }

// Status-token colours (W1-T1 `--status-*`); "muted" and "neutral" share the
// neutral intent.  Colour is always paired with a dot or a chip outline.
const toneChip: Record<Tone, string> = {
  ok:      "border-[color:var(--status-ok-border)] bg-[color:var(--status-ok-bg)] text-[color:var(--status-ok-fg)]",
  warn:    "border-[color:var(--status-warn-border)] bg-[color:var(--status-warn-bg)] text-[color:var(--status-warn-fg)]",
  danger:  "border-[color:var(--status-danger-border)] bg-[color:var(--status-danger-bg)] text-[color:var(--status-danger-fg)]",
  neutral: "border-border bg-surface-2 text-fg-secondary",
  muted:   "border-border bg-surface-2 text-fg-tertiary",
}

const toneDot: Record<Tone, string> = {
  ok:      "bg-[color:var(--status-ok-fg)]",
  warn:    "bg-[color:var(--status-warn-fg)]",
  danger:  "bg-[color:var(--status-danger-fg)]",
  neutral: "bg-fg-tertiary",
  muted:   "bg-fg-tertiary",
}

function MetaItem({ m }: { m: Meta }) {
  const pill = "inline-flex h-5 items-center gap-1.5 rounded-full border px-2 text-meta font-medium tabular-nums"
  if (m.kind === "chip") {
    return (
      <span className={cn(pill, toneChip[m.tone ?? "neutral"])} title={m.title}>
        {m.label}
      </span>
    )
  }
  if (m.kind === "id") {
    // Literal machine value: mono, normal case (Principle 7).
    return (
      <span className={cn(pill, toneChip.neutral, "font-mono font-normal")} title={m.title}>
        {m.label}
      </span>
    )
  }
  if (m.kind === "dot") {
    return (
      <span className="inline-flex items-center gap-1.5 text-meta text-fg-secondary" title={m.title}>
        <span className={cn("size-1.5 rounded-full", toneDot[m.tone])} aria-hidden />
        {m.label}
      </span>
    )
  }
  // ts
  return (
    <span className="text-meta tabular-nums text-fg-secondary" title={m.title}>
      {m.label}
    </span>
  )
}

export interface PageOpenerProps {
  /**
   * Breadcrumb-style eyebrow, joined with " · ".  Use only when nesting is
   * real; a single segment that restates the page name adds nothing.
   */
  eyebrow?: string[]
  /** The page name.  Plain string for stability. */
  title: React.ReactNode
  /**
   * Inline meta — chips, status dots, ids, timestamps.  Rendered next to
   * the title.  Keep to 1–3 items; this is the operator's at-a-glance state,
   * not a stat dump.
   */
  meta?: Meta[]
  /**
   * One short line of context.  Optional.  No marketing copy.  The page
   * itself documents what it does — this is for non-obvious system facts.
   */
  description?: React.ReactNode
  /** Right-side action cluster.  Buttons, dropdowns, refresh glyphs. */
  actions?: React.ReactNode
  /** One entity icon (lib/entity-icons). */
  icon?: PageHeaderIcon
  /** Root test-id forwarded to PageHeader (default `page-header`). */
  testId?: string
  className?: string
}

export function PageOpener({
  eyebrow,
  title,
  meta,
  description,
  actions,
  icon,
  testId,
  className,
}: PageOpenerProps) {
  const eyebrowText = eyebrow && eyebrow.length >= 1 ? eyebrow.join(" · ") : undefined
  const status =
    meta && meta.length > 0 ? meta.map((m, i) => <MetaItem key={i} m={m} />) : undefined
  return (
    <PageHeader
      icon={icon}
      eyebrow={eyebrowText}
      title={title}
      status={status}
      description={description}
      primaryAction={actions}
      testId={testId}
      className={className}
    />
  )
}
