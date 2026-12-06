"use client"

/**
 * UserFilterStrip — trust filter chips + date-range presets + a static agent
 * chip for the /users page. Keeps the filter surface flat (no nested popovers)
 * so the heatmap below stays the visual focus.
 *
 * The agent is fixed by project context (one project = one agent), so the
 * strip renders a read-only chip rather than a picker — it does NOT fetch the
 * agent list.
 */

import { AgentChip } from "@/components/agent-chip"
import { cn } from "@/lib/utils"
import type { UserTrust } from "@/lib/types"

type TrustOption = UserTrust | "all"
type TierOption = string | "all"

const TRUST_OPTIONS: { value: TrustOption; label: string }[] = [
  { value: "all",       label: "All" },
  { value: "trusted",   label: "Trusted" },
  { value: "verified",  label: "Verified" },
  { value: "service",   label: "Service" },
  { value: "anonymous", label: "Anonymous" },
]

const RANGE_PRESETS: { value: 7 | 14 | 30 | 90; label: string }[] = [
  { value: 7,  label: "7d" },
  { value: 14, label: "14d" },
  { value: 30, label: "30d" },
  { value: 90, label: "90d" },
]

export interface DateRange {
  /** Inclusive lower bound. */
  from: Date
  /** Inclusive upper bound. */
  to: Date
}

interface Props {
  /** Fixed project agent id (one project = one agent). */
  agentId: string
  /** Display name for the fixed agent; falls back to the short id. */
  agentName?: string
  trust: TrustOption
  onTrustChange: (t: TrustOption) => void
  /**
   * Tenant-defined tier values observed in the current user set. The strip
   * renders one chip per value (plus "All"). Omitted/empty → the tier filter
   * row is hidden (no tiers to filter on).
   */
  tierOptions?: string[]
  tier?: TierOption
  onTierChange?: (t: TierOption) => void
  rangeDays: 7 | 14 | 30 | 90
  onRangeChange: (days: 7 | 14 | 30 | 90) => void
}

export function UserFilterStrip({
  agentId, agentName, trust, onTrustChange,
  tierOptions = [], tier = "all", onTierChange,
  rangeDays, onRangeChange,
}: Props) {
  return (
    <div
      className="bg-card border border-border rounded-md p-3 flex flex-wrap items-center gap-3"
      data-testid="user-filter-strip"
    >
      <div className="flex items-center gap-2">
        <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Agent</span>
        <AgentChip
          agentId={agentId}
          agentName={agentName}
          data-testid="user-filter-agent-chip"
        />
      </div>

      <div className="flex items-center gap-2">
        <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Trust</span>
        <div className="flex gap-1" role="group" aria-label="Filter by trust level">
          {TRUST_OPTIONS.map(opt => (
            <button
              key={opt.value}
              type="button"
              onClick={() => onTrustChange(opt.value)}
              data-testid={`trust-filter-${opt.value}`}
              aria-pressed={trust === opt.value}
              className={cn(
                "px-2.5 py-1 text-meta font-medium rounded border transition-colors",
                trust === opt.value
                  ? "border-foreground bg-muted/40 text-foreground"
                  : "border-border text-muted-foreground hover:text-foreground hover:border-border/70",
              )}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {tierOptions.length > 0 && onTierChange && (
        <div className="flex items-center gap-2">
          <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Tier</span>
          <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by tier">
            {(["all", ...tierOptions] as TierOption[]).map(opt => (
              <button
                key={opt}
                type="button"
                onClick={() => onTierChange(opt)}
                data-testid={`tier-filter-${opt}`}
                aria-pressed={tier === opt}
                className={cn(
                  "px-2.5 py-1 text-meta font-medium rounded border transition-colors",
                  tier === opt
                    ? "border-foreground bg-muted/40 text-foreground"
                    : "border-border text-muted-foreground hover:text-foreground hover:border-border/70",
                )}
              >
                {opt === "all" ? "All" : opt}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="flex items-center gap-2">
        <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Range</span>
        <div className="flex gap-1" role="group" aria-label="Filter by date range">
          {RANGE_PRESETS.map(opt => (
            <button
              key={opt.value}
              type="button"
              onClick={() => onRangeChange(opt.value)}
              data-testid={`range-filter-${opt.value}`}
              aria-pressed={rangeDays === opt.value}
              className={cn(
                "px-2.5 py-1 text-meta font-medium rounded border transition-colors tabular-nums",
                rangeDays === opt.value
                  ? "border-foreground bg-muted/40 text-foreground"
                  : "border-border text-muted-foreground hover:text-foreground hover:border-border/70",
              )}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>
    </div>
  )
}
