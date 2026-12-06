import { cn } from "@/lib/utils"

// Tier vocabulary shared across endpoint signals pages. Maps to the SDK
// alerts plane's critical/warning/info but uses the endpoint vocabulary
// the backend already writes: "alert" | "warn" | "info".
export type SignalTier = "alert" | "warn" | "info"

const TIER_VISUAL: Record<SignalTier, { short: string; dot: string; text: string }> = {
  alert: {
    short: "ALRT",
    dot: "bg-rose-500",
    text: "text-rose-600 dark:text-rose-400",
  },
  warn: {
    short: "WARN",
    dot: "bg-amber-400",
    text: "text-amber-600 dark:text-amber-400",
  },
  info: {
    short: "INFO",
    dot: "bg-zinc-400 dark:bg-zinc-600",
    text: "text-muted-foreground",
  },
}

export function SevIndicator({
  tier,
  width = "4.25rem",
}: {
  tier: SignalTier
  width?: string
}) {
  const v = TIER_VISUAL[tier]
  return (
    <div
      className="flex items-center gap-1.5 shrink-0"
      style={{ width }}
    >
      <span
        className={cn(
          "rounded-full shrink-0",
          tier === "alert" ? "h-2.5 w-2.5"
            : tier === "warn" ? "h-2 w-2"
            : "h-1.5 w-1.5 opacity-60",
          v.dot,
        )}
      />
      <span className={cn("text-body font-mono font-bold tracking-mono", v.text)}>
        {v.short}
      </span>
    </div>
  )
}

export function tierToVisual(tier: SignalTier) {
  return TIER_VISUAL[tier]
}

// Endpoint severity strings can come from two sources:
//   - typed audit log: "info" | "warn" | "alert"
//   - DLP-derived: "low" | "medium" | "high" | "critical"
// Collapse both into our 3-tier model.
export function classifyTier(severity: string): SignalTier {
  const s = severity.toLowerCase()
  if (s === "alert" || s === "critical" || s === "high") return "alert"
  if (s === "warn" || s === "warning" || s === "medium") return "warn"
  return "info"
}
