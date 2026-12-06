"use client"

/**
 * BulkActionBar — floats at the bottom of the viewport while one or more
 * groups are selected: Resolve (primary), Suppress and Clear.
 */

import { Ban, Check, Loader2, X } from "lucide-react"

import { Button } from "@/components/ui/button"

export interface BulkActionBarProps {
  count: number
  isPending: boolean
  onResolve: () => void
  onSuppress: () => void
  onClear: () => void
}

export function BulkActionBar({ count, isPending, onResolve, onSuppress, onClear }: BulkActionBarProps) {
  const noun = count === 1 ? "group" : "groups"
  return (
    <div
      role="region"
      aria-label="Bulk actions"
      data-testid="alerts-bulk-action-bar"
      className="fixed bottom-4 left-1/2 z-40 inline-flex -translate-x-1/2 items-center gap-3 rounded-lg border border-border bg-card px-4 py-2 shadow-card animate-in slide-in-from-bottom-2 duration-150"
    >
      <span className="font-sans text-meta tabular-nums text-foreground">
        {count} {noun} selected
      </span>
      <span className="h-4 w-px bg-border" aria-hidden />
      <Button variant="ghost" size="sm" onClick={onClear}>
        <X aria-hidden />
        Clear
      </Button>
      <Button variant="outline" size="sm" onClick={onSuppress} disabled={isPending} data-testid="alerts-bulk-suppress">
        <Ban aria-hidden />
        Suppress
      </Button>
      <Button size="sm" onClick={onResolve} disabled={isPending} data-testid="alerts-bulk-resolve">
        {isPending ? <Loader2 aria-hidden className="animate-spin" /> : <Check aria-hidden />}
        {isPending ? "Working…" : count === 1 ? "Resolve group" : "Resolve all"}
      </Button>
    </div>
  )
}
