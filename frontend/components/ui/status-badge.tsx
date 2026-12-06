import * as React from "react"

import { cn } from "@/lib/utils"
import {
  INTENT_ICONS,
  INTENT_STYLES,
  intentClasses,
  normalizeSeverity,
  sentenceCase,
  statusFor,
  type Intent,
  type StatusDomain,
} from "@/lib/status"
import type { LucideIcon } from "lucide-react"

// StatusBadge — the one way to render a status (UX overhaul §5, principle 3).
//
// Colour always comes with an icon or a dot, the label is sans + sentence
// case, and the palette is the `--status-*` token set via `lib/status.ts`.
//
//   <StatusBadge domain="device_state" value={device.state} />
//   <StatusBadge domain="severity" value="crit" />            // solid, "Critical"
//   <StatusBadge intent="warn" label="3 silent" variant="dot" />
//
// Variants:
//   soft  (default) tinted fill + border + icon
//   solid           filled; honoured for danger / warn / pending only, other
//                   intents fall back to soft (solid green would shout)
//   dot             no fill: a coloured dot + label, for dense tables

export type StatusBadgeVariant = "soft" | "solid" | "dot"
export type StatusBadgeSize = "sm" | "md"

export interface StatusBadgeProps
  extends Omit<React.HTMLAttributes<HTMLSpanElement>, "children"> {
  /** Status domain; with `value`, resolves intent + label + icon via `statusFor`. */
  domain?: StatusDomain
  /** Raw value in `domain` (e.g. "would_block", "stale_policy"). */
  value?: string | null
  /** Explicit intent; overrides the domain lookup. */
  intent?: Intent
  /** Explicit label; overrides the domain lookup. */
  label?: React.ReactNode
  /** Explicit icon; overrides the domain lookup. `null` hides it. */
  icon?: LucideIcon | null
  variant?: StatusBadgeVariant
  size?: StatusBadgeSize
  /** Forwarded as `data-testid`. */
  testId?: string
  "data-testid"?: string
}

const SOLID_INTENTS: ReadonlySet<Intent> = new Set<Intent>(["danger", "warn", "pending"])

const SIZE_STYLES: Record<StatusBadgeSize, string> = {
  sm: "h-5 px-2 gap-1",
  md: "h-6 px-2.5 gap-1.5",
}

export function StatusBadge({
  domain,
  value,
  intent: intentProp,
  label: labelProp,
  icon: iconProp,
  variant: variantProp,
  size = "sm",
  testId,
  "data-testid": dataTestId,
  className,
  title,
  ...rest
}: StatusBadgeProps) {
  const resolved = domain
    ? statusFor(domain, value)
    : value !== undefined && value !== null && value !== ""
      ? { intent: "neutral" as Intent, label: sentenceCase(value), icon: INTENT_ICONS.neutral }
      : null

  const intent: Intent = intentProp ?? resolved?.intent ?? "neutral"
  const label: React.ReactNode = labelProp ?? resolved?.label ?? "Unknown"
  // An explicit intent that disagrees with the lookup gets that intent's icon.
  const lookedUpIcon = resolved && resolved.intent === intent ? resolved.icon : INTENT_ICONS[intent]
  const Icon: LucideIcon | null = iconProp === null ? null : (iconProp ?? lookedUpIcon)

  // Critical severity is the one status that is solid by default.
  const autoSolid = domain === "severity" && normalizeSeverity(value) === "critical"
  const requested: StatusBadgeVariant = variantProp ?? (autoSolid ? "solid" : "soft")
  const variant: StatusBadgeVariant =
    requested === "solid" && !SOLID_INTENTS.has(intent) ? "soft" : requested

  const styles = INTENT_STYLES[intent]
  const surface =
    variant === "dot"
      ? "border border-transparent bg-transparent px-0 text-foreground"
      : intentClasses(intent, variant === "solid" ? "solid" : "soft")

  return (
    <span
      data-slot="status-badge"
      data-intent={intent}
      data-variant={variant}
      data-testid={testId ?? dataTestId}
      data-value={value ?? undefined}
      // No default tooltip: the raw enum stays in `data-value` only (§2 principle 8).
      title={title}
      className={cn(
        "inline-flex w-fit shrink-0 items-center whitespace-nowrap rounded-full font-sans text-meta font-medium normal-case leading-4 tracking-normal",
        SIZE_STYLES[size],
        surface,
        className,
      )}
      {...rest}
    >
      {variant === "dot" || !Icon ? (
        <span aria-hidden className={cn("size-1.5 shrink-0 rounded-full", styles.dot)} />
      ) : (
        <Icon aria-hidden className="size-3.5 shrink-0" strokeWidth={2} />
      )}
      <span className="truncate">{label}</span>
    </span>
  )
}
