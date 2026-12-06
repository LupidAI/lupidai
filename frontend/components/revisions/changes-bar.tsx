/**
 * Three-segment widened/narrowed/neutral bar.
 *
 * Each segment shows a colored dot + count; widened/narrowed/neutral map to
 * rose/emerald/muted via the Tailwind utilities the palette ladder
 * already remaps. A revision with no diff against parent (root row, or
 * rows lacking wire fields) renders `—`.
 */

import { cn } from "@/lib/utils"
import type { RevisionChangesSummary } from "@/lib/types"

export function ChangesBar({
  changes,
  className,
}: {
  changes: RevisionChangesSummary | null | undefined
  className?: string
}) {
  if (
    !changes ||
    (changes.widened === 0 && changes.narrowed === 0 && changes.neutral === 0)
  ) {
    return (
      <span className={cn("text-meta text-fg-secondary", className)}>
        —
      </span>
    )
  }
  return (
    <span
      className={cn(
        "inline-flex items-center gap-2 text-meta font-mono tabular-nums",
        className,
      )}
      title={`${changes.widened} widened · ${changes.narrowed} narrowed · ${changes.neutral} neutral`}
    >
      <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-300">
        <span aria-hidden className="inline-block size-1.5 rounded-full bg-rose-500" />
        {changes.widened}
      </span>
      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-300">
        <span aria-hidden className="inline-block size-1.5 rounded-full bg-emerald-500" />
        {changes.narrowed}
      </span>
      <span className="inline-flex items-center gap-1 text-muted-foreground">
        <span aria-hidden className="inline-block size-1.5 rounded-full bg-muted-foreground/60" />
        {changes.neutral}
      </span>
    </span>
  )
}
