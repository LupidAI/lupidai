/**
 * DiffClassBadge — a compact, single-token classification of a revision's
 * blast-radius derived from its `ChangesSummary` bucket counts.
 *
 * The revision LIST row previously surfaced only the raw widened/narrowed/
 * neutral bar (and quorum/approver only on the detail page), so an operator
 * couldn't triage by change-class at a glance (finding F-23). The per-row diff
 * detail endpoint returns an authoritative `diff_class`, but the list payload
 * (`RevisionWire`) carries only the counts — so we classify from those, which
 * matches the backend's own widened/narrowed/inconclusive/noop semantics:
 *   - any widened → "widens" (rose — least-privilege regression)
 *   - narrowed only → "narrows" (emerald — tightening)
 *   - neutral only → "neutral"
 *   - all zero → "no-op"
 */

import { cn } from "@/lib/utils"
import type { RevisionChangesSummary, RevisionPostureChange } from "@/lib/types"

type DiffClass = "widens" | "narrows" | "neutral" | "noop"

function classify(
  changes: RevisionChangesSummary | null | undefined,
  postureChange?: RevisionPostureChange | null,
): DiffClass {
  // Task J (J-3): a posture switch always has a direction — never "No-op".
  if (postureChange) {
    if (postureChange.classification === "widens") return "widens"
    if (postureChange.classification === "narrows") return "narrows"
    return "neutral"
  }
  if (!changes) return "noop"
  if (changes.widened > 0) return "widens"
  if (changes.narrowed > 0) return "narrows"
  if (changes.neutral > 0) return "neutral"
  return "noop"
}

const CFG: Record<DiffClass, { label: string; className: string }> = {
  widens: {
    label: "Widens",
    className:
      "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300",
  },
  narrows: {
    label: "Narrows",
    className:
      "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300",
  },
  neutral: {
    label: "Neutral",
    className: "border-border bg-muted/40 text-muted-foreground",
  },
  noop: {
    label: "No-op",
    className: "border-border bg-muted/30 text-fg-secondary",
  },
}

export function DiffClassBadge({
  changes,
  postureChange,
  className,
}: {
  changes: RevisionChangesSummary | null | undefined
  /** Task J (J-3): the revision's posture switch, when it has one. */
  postureChange?: RevisionPostureChange | null
  className?: string
}) {
  const cfg = CFG[classify(changes, postureChange)]
  return (
    <span
      data-testid="revision-diff-class-badge"
      className={cn(
        "inline-flex items-center rounded-md border px-1.5 py-0.5 text-meta font-mono ",
        cfg.className,
        className,
      )}
    >
      {cfg.label}
    </span>
  )
}
