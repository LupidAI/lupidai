/**
 * Task J (J-3) — readable line for a revision that switches the agent's
 * governance posture (`Revision.posture_change`): "Switches enforcement to
 * Observe — …" with a Widens chip, or "Switches to Enforce — …" with a
 * Narrows chip. Renders nothing for other revisions.
 */
"use client"

import { AccessChangeChip } from "@/components/revisions/access-change-chip"
import { cn } from "@/lib/utils"
import type { RevisionPostureChange } from "@/lib/types"

export function PostureChangeLine({
  change,
  showChip = true,
  testId = "revision-posture-change",
  className,
}: {
  change: RevisionPostureChange | null | undefined
  /** List rows already carry the chip in their own column. */
  showChip?: boolean
  testId?: string
  className?: string
}) {
  if (!change) return null
  return (
    <div
      data-testid={testId}
      data-to={change.to}
      data-classification={change.classification}
      className={cn("flex flex-wrap items-center gap-2 text-sm text-foreground", className)}
    >
      {showChip && (
        <AccessChangeChip value={change.classification} testId={`${testId}-chip`} />
      )}
      <span>{change.summary}</span>
    </div>
  )
}
