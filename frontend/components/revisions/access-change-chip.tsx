/**
 * Task I — "Widens access" / "Narrows access" chip for CedarPolicy
 * revisions (`Revision.access_change` / `CedarSemanticDiff.classification`).
 * Widening is red, narrowing green; anything the server could not classify
 * cleanly is amber, never green.
 */
"use client"

import { Chip, type ChipTone } from "@/components/chip"
import type { RevisionAccessChange } from "@/lib/types"

const STYLE: Record<RevisionAccessChange, { tone: ChipTone; label: string; title: string }> = {
  widens: {
    tone: "danger",
    label: "Widens access",
    title: "Adds permissions or removes a block — review carefully.",
  },
  narrows: {
    tone: "ok",
    label: "Narrows access",
    title: "Only removes permissions or adds blocks.",
  },
  mixed: {
    tone: "warn",
    label: "Mixed",
    title: "Both widens and narrows, or changes conditions whose effect cannot be derived.",
  },
  no_effect: {
    tone: "muted",
    label: "No effect",
    title: "Formatting / comments only — the effective policy is unchanged.",
  },
  unknown: {
    tone: "warn",
    label: "Not analysed",
    title: "The change could not be analysed — read the Cedar text.",
  },
}

export function AccessChangeChip({
  value,
  testId = "revision-access-change",
}: {
  value: RevisionAccessChange | null | undefined
  testId?: string
}) {
  if (!value) return null
  const s = STYLE[value] ?? STYLE.unknown
  return (
    <Chip tone={s.tone} withDot title={s.title} data-testid={testId} data-value={value}>
      {s.label}
    </Chip>
  )
}
