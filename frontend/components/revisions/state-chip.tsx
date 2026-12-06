/**
 * Shared revision state chip.
 *
 * Fifteen-state vocabulary. Standard Tailwind utility names
 * (emerald/amber/sky/rose) are remapped to the Copper Forge ladder by
 * `frontend/app/globals.css` — do NOT use `bg-[#9A5E1A]` or invent
 * `bg-copper`.
 *
 * Five states animate the leading dot (`validating`, `simulating`,
 * `live`, `applied`, `rolling_out`): the chip dot pulses while the
 * revision is mid-lifecycle or actively serving traffic.
 *
 * Used by the list legend + table rows and the detail header.
 * `data-testid={`state-chip-${state}`}` lets Playwright suites target
 * every appearance.
 */

import { cn } from "@/lib/utils"

export type RevisionStateName =
  | "proposed"
  | "validating"
  | "simulating"
  | "awaiting_approval"
  | "approved"
  | "applied"
  | "live"
  | "superseded"
  | "rejected"
  | "rolled_back"
  | "expired"
  | "cancelled"
  | "rolling_out"
  | "invalid"
  | "emergency_rolled_back"

interface ToneClasses {
  label: string
  /** Wrapper chip classes (text/bg/border). */
  chip: string
  /** Leading-dot background. */
  dot: string
  /** Animate the dot (pulses). */
  pulse: boolean
}

export const STATE_META: Record<RevisionStateName, ToneClasses> = {
  proposed: {
    label: "Proposed",
    chip: "text-muted-foreground bg-muted/40 border border-border",
    dot: "bg-muted-foreground",
    pulse: false,
  },
  validating: {
    label: "Validating",
    chip: "text-amber-600 bg-amber-500/10 border border-amber-500/30 dark:text-amber-300",
    dot: "bg-amber-500",
    pulse: true,
  },
  simulating: {
    label: "Simulating",
    chip: "text-amber-600 bg-amber-500/10 border border-amber-500/30 dark:text-amber-300",
    dot: "bg-amber-500",
    pulse: true,
  },
  awaiting_approval: {
    label: "Awaiting approval",
    chip: "text-sky-600 bg-sky-500/10 border border-sky-500/30 dark:text-sky-300",
    dot: "bg-sky-500",
    pulse: false,
  },
  approved: {
    label: "Approved",
    chip: "text-emerald-600 bg-emerald-500/10 border border-emerald-500/30 dark:text-emerald-300",
    dot: "bg-emerald-500",
    pulse: false,
  },
  applied: {
    label: "Applied",
    chip: "text-emerald-600 bg-emerald-500/10 border border-emerald-500/30 dark:text-emerald-300",
    dot: "bg-emerald-500",
    pulse: true,
  },
  live: {
    label: "Live",
    chip: "text-emerald-600 bg-emerald-500/10 border border-emerald-500/30 dark:text-emerald-300",
    dot: "bg-emerald-500",
    pulse: true,
  },
  superseded: {
    label: "Superseded",
    chip: "text-fg-secondary bg-muted/30 border border-border",
    dot: "bg-muted-foreground/60",
    pulse: false,
  },
  rejected: {
    label: "Rejected",
    chip: "text-rose-600 bg-rose-500/10 border border-rose-500/30 dark:text-rose-300",
    dot: "bg-rose-500",
    pulse: false,
  },
  rolled_back: {
    label: "Rolled back",
    chip: "text-rose-600 bg-rose-500/10 border border-rose-500/30 dark:text-rose-300",
    dot: "bg-rose-500",
    pulse: false,
  },
  expired: {
    label: "Expired",
    chip: "text-fg-secondary bg-muted/30 border border-border",
    dot: "bg-muted-foreground/60",
    pulse: false,
  },
  cancelled: {
    label: "Cancelled",
    chip: "text-fg-secondary bg-muted/30 border border-border",
    dot: "bg-muted-foreground/60",
    pulse: false,
  },
  rolling_out: {
    label: "Applying",
    chip: "text-amber-600 bg-amber-500/10 border border-amber-500/30 dark:text-amber-300",
    dot: "bg-amber-500",
    pulse: true,
  },
  emergency_rolled_back: {
    label: "Emergency rolled back",
    chip: "text-rose-600 bg-rose-500/10 border border-rose-500/30 dark:text-rose-300",
    dot: "bg-rose-500",
    pulse: false,
  },
  invalid: {
    label: "Invalid",
    chip: "text-rose-600 bg-rose-500/10 border border-rose-500/30 dark:text-rose-300",
    dot: "bg-rose-500",
    pulse: false,
  },
}

/**
 * Render a single state chip. Unknown states (forward-compat) render
 * a neutral gray chip with the raw state name so the FE never crashes
 * on a new server-side state value.
 *
 * `isLive` is the load-bearing truth flag: a revision can carry
 * `state="live"` while `is_live=false` (it was superseded by a newer
 * live revision but its lifecycle state never transitioned). The column
 * must reflect the enforced reality, so when `isLive === false` we render
 * the chip as "Superseded" rather than a misleading green "Live".
 */
export function StateChip({
  state,
  size = "sm",
  className,
  isLive,
}: {
  state: string
  size?: "sm" | "lg"
  className?: string
  /** When provided and false, a `state="live"` chip is shown as "Superseded". */
  isLive?: boolean
}) {
  const effectiveState =
    state === "live" && isLive === false ? "superseded" : state
  const meta = (STATE_META as Record<string, ToneClasses | undefined>)[effectiveState]
  const fallback: ToneClasses = {
    label: effectiveState,
    chip: "text-muted-foreground bg-muted/40 border border-border",
    dot: "bg-muted-foreground",
    pulse: false,
  }
  const m = meta ?? fallback
  return (
    <span
      data-testid={`state-chip-${effectiveState}`}
      aria-label={m.label}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full font-medium whitespace-nowrap",
        size === "lg" ? "px-2.5 py-1 text-xs" : "px-2 py-0.5 text-meta",
        m.chip,
        className,
      )}
    >
      <span
        aria-hidden
        className={cn(
          "inline-block rounded-full",
          size === "lg" ? "size-1.5" : "size-1.5",
          m.dot,
          m.pulse && "animate-pulse",
        )}
      />
      {m.label}
    </span>
  )
}
