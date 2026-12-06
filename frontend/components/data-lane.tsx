"use client"

import * as React from "react"
import { cn } from "@/lib/utils"

// DataLane — Card-replacement for grouped operator data.  Per Lupid
// Design Playbook §2 (Vercel/Tailscale precedent + Tufte data-ink
// applied to UI): a Card walls operator data with non-data ink that
// competes with the 30+ status chips an operator scans.  DataLane gives
// the same grouping signal with one hairline border + a mono "rail"
// label, no shadow, no rounded corners, no padding overhead.
//
// Use when the content is:
//   * a list / table / form section with a name (rail)
//   * not a thing the user can move, dismiss, or resize
//
// Keep <Card> for movable / dismissible / resizable content.

export interface DataLaneProps {
  /** Mono-uppercase rail label.  Acts like a section name without an h2. */
  rail?: React.ReactNode
  /**
   * Optional inline meta on the right side of the rail (counts, timestamps,
   * status chips).  Keeps the lane self-documenting.
   */
  meta?: React.ReactNode
  /** Optional one-line description — same register as PageOpener.description. */
  description?: React.ReactNode
  /** Lane body. */
  children?: React.ReactNode
  /** Inset the body — pass `false` for tables/lists that own their own padding. */
  inset?: boolean
  className?: string
  bodyClassName?: string
}

export function DataLane({
  rail,
  meta,
  description,
  children,
  inset = true,
  className,
  bodyClassName,
}: DataLaneProps) {
  const hasHeader = rail || meta || description
  return (
    <section
      className={cn(
        "border border-border bg-card",
        className
      )}
    >
      {hasHeader && (
        <header className="px-4 pt-3 pb-2 border-b border-border">
          <div className="flex items-baseline justify-between gap-3 flex-wrap">
            {rail && (
              <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
                {rail}
              </div>
            )}
            {meta && <div className="flex items-center gap-2">{meta}</div>}
          </div>
          {description && (
            <p className="text-meta text-fg-secondary mt-1 max-w-2xl">{description}</p>
          )}
        </header>
      )}
      <div className={cn(inset ? "p-4" : "", bodyClassName)}>{children}</div>
    </section>
  )
}

// Lane row — for two-column key/value lists inside a DataLane.  Renders
// as a hairline-separated row, mono key, plain value.  Use this when
// you'd otherwise reach for a stack of <Label>/<div> pairs.

export function LaneRow({
  k,
  children,
  className,
}: {
  k: React.ReactNode
  children: React.ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        "grid grid-cols-[140px_1fr] gap-3 py-2 text-body border-b border-border last:border-0",
        className
      )}
    >
      <div className="text-meta font-mono text-muted-foreground self-center">
        {k}
      </div>
      <div className="text-fg-secondary min-w-0">{children}</div>
    </div>
  )
}
