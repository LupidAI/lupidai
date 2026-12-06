import { type ReactNode } from "react"
import { cn } from "@/lib/utils"
import { tierToVisual, type SignalTier } from "./sev-indicator"

// Compact, low-chrome stat tile used in the strip above signals lists.
// Tone-matches the SignalRow gutter color so the eye links the count
// to the row severity at a glance.
export function StatTile({
  tier,
  label,
  value,
  hint,
}: {
  tier: SignalTier
  label: string
  value: ReactNode
  hint?: ReactNode
}) {
  const v = tierToVisual(tier)
  return (
    <div className="rounded-md border border-border bg-card px-3 py-2.5 flex items-center gap-3">
      <span aria-hidden className={cn("size-2 rounded-full", v.dot)} />
      <div className="flex-1 min-w-0">
        <div className="text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
          {label}
        </div>
        <div className="text-xl font-semibold tabular-nums mt-0.5 truncate">
          {value}
        </div>
        {hint && (
          <div className="text-meta text-fg-secondary mt-0.5 truncate">
            {hint}
          </div>
        )}
      </div>
    </div>
  )
}

export function StatStrip({ children }: { children: ReactNode }) {
  return <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">{children}</div>
}
