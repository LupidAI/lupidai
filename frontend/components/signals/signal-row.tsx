import { type ReactNode } from "react"
import { cn } from "@/lib/utils"
import { tierToVisual, type SignalTier } from "./sev-indicator"

// Generic dense-row container shared across endpoint signals lists.
// Replaces the per-page <tr> + <td> nest with a flex row that mirrors
// the SDK plane's audit / alerts row layout: 3-px tier gutter, hover
// affordance, optional "selected" state, click-to-detail interaction.
export function SignalRow({
  tier,
  selected,
  onClick,
  children,
  ariaLabel,
}: {
  tier: SignalTier
  selected?: boolean
  onClick?: () => void
  children: ReactNode
  ariaLabel?: string
}) {
  const v = tierToVisual(tier)
  const interactive = !!onClick
  return (
    <div
      role={interactive ? "button" : undefined}
      tabIndex={interactive ? 0 : undefined}
      aria-label={ariaLabel}
      onClick={onClick}
      onKeyDown={interactive
        ? (e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault()
              onClick?.()
            }
          }
        : undefined}
      className={cn(
        "group relative flex items-center gap-3 pl-3 pr-3 py-2 border-b border-border/30",
        "transition-colors duration-100",
        interactive && "cursor-pointer",
        selected
          ? "bg-muted/40"
          : tier === "alert"
            ? "hover:bg-rose-50/40 dark:hover:bg-white/[0.025]"
            : tier === "warn"
              ? "hover:bg-amber-50/30 dark:hover:bg-white/[0.025]"
              : "hover:bg-muted/20 dark:hover:bg-white/[0.025]",
      )}
    >
      <span
        aria-hidden
        className={cn(
          "absolute left-0 top-0 bottom-0 w-[3px]",
          v.dot,
        )}
      />
      {children}
    </div>
  )
}
