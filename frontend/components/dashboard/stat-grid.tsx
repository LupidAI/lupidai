"use client"

/**
 * Auto-fitting grid for `<StatTile>` / `<StatCard>`.
 *
 * Tiles are at least 200px wide and share the row equally, so a 3-, 4- or
 * 5-tile strip fills the width at every breakpoint without per-page
 * `grid-cols-*` overrides (a caller's `className` can still pin columns).
 */

import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

interface StatGridProps {
  children: ReactNode
  className?: string
  testId?: string
}

export function StatGrid({ children, className, testId = "stat-grid" }: StatGridProps) {
  return (
    <div
      data-testid={testId}
      className={cn(
        "grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-3",
        className,
      )}
    >
      {children}
    </div>
  )
}
