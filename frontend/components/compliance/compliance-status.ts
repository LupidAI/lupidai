/**
 * Compliance status scale — the one Met / Partial / Not met mapping used by
 * every compliance surface (framework matrix, crosswalk arcs, score gauge,
 * top gaps), so a colour means the same thing everywhere on the page
 * (UX plan §2 principle 3, UX-59 "arc colours contradict the matrix").
 *
 *   ≥ 80 %  → Met       (ok)
 *   ≥ 50 %  → Partial   (warn)
 *   <  50 % → Not met   (danger)
 *   n/a     → Not assessable (neutral)
 *
 * Colours come from the `--status-*` tokens (lib/status.ts INTENT_STYLES for
 * Tailwind classes; `statusVar()` for SVG fills/strokes, which must go through
 * `style` because presentation attributes don't resolve `var()`).
 */
import type { Intent } from "@/lib/status"

export type ComplianceIntent = Extract<Intent, "ok" | "warn" | "danger" | "neutral">

export const MET_THRESHOLD = 80
export const PARTIAL_THRESHOLD = 50

export const COMPLIANCE_LABEL: Record<ComplianceIntent, string> = {
  ok: "Met",
  warn: "Partial",
  danger: "Not met",
  neutral: "Not assessable",
}

/** Legend order, left to right. */
export const COMPLIANCE_SCALE: readonly { intent: ComplianceIntent; label: string; range: string }[] = [
  { intent: "ok", label: "Met", range: `${MET_THRESHOLD}%+` },
  { intent: "warn", label: "Partial", range: `${PARTIAL_THRESHOLD}–${MET_THRESHOLD - 1}%` },
  { intent: "danger", label: "Not met", range: `under ${PARTIAL_THRESHOLD}%` },
  { intent: "neutral", label: "Not assessable", range: "" },
]

/** A coverage / compliance percentage on the Met / Partial / Not met scale. */
export function pctIntent(pct: number | null | undefined): ComplianceIntent {
  if (pct === null || pct === undefined || !Number.isFinite(pct)) return "neutral"
  if (pct >= MET_THRESHOLD) return "ok"
  if (pct >= PARTIAL_THRESHOLD) return "warn"
  return "danger"
}

/** A framework control's status (`pass | partial | fail | not_assessable`). */
export function controlIntent(status: string | null | undefined): ComplianceIntent {
  switch ((status ?? "").toLowerCase()) {
    case "pass":
    case "met":
      return "ok"
    case "partial":
    case "warning":
      return "warn"
    case "fail":
    case "not_met":
      return "danger"
    default:
      return "neutral"
  }
}

/**
 * A governance category: the backend's own `status` wins (it already applies
 * the category's threshold); fall back to the coverage percentage.
 */
export function categoryIntent(status: string | null | undefined, coveragePct: number): ComplianceIntent {
  const fromStatus = controlIntent(status)
  return fromStatus === "neutral" ? pctIntent(coveragePct) : fromStatus
}

/** CSS colour for an intent, for SVG `style={{ fill | stroke | stopColor }}`. */
export function statusVar(intent: ComplianceIntent): string {
  return `var(--status-${intent}-fg)`
}
