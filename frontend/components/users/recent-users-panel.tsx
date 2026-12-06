"use client"

/**
 * RecentUsersPanel — last-seen-descending table. Tabular alternative to
 * the cohort heatmap for operators who prefer to scan a list.
 */

import { useMemo } from "react"
import { EmptyState } from "@/components/empty-state"
import { TierChip } from "@/components/users/tier-chip"
import { HourlyLagBadge } from "@/components/users/hourly-lag-badge"
import { cn } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"
import type { AgentUser, UserTrust } from "@/lib/types"

interface Props {
  users: AgentUser[]
  trustFilter: UserTrust | "all"
  /** Tenant-defined tier value to filter on, or "all". */
  tierFilter?: string | "all"
  onUserClick: (user: AgentUser) => void
  isLoading?: boolean
}

function trustBadgeClass(trust: UserTrust | null | undefined): string {
  switch (trust) {
    case "trusted":   return "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30"
    case "verified":  return "bg-sky-500/10 text-sky-700 dark:text-sky-400 border-sky-500/30"
    case "service":   return "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30"
    case "anonymous": return "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/30"
    default:          return "bg-muted/40 text-muted-foreground border-border"
  }
}

export function RecentUsersPanel({ users, trustFilter, tierFilter = "all", onUserClick, isLoading }: Props) {
  const filtered = useMemo(() => {
    const list = users.filter(u => {
      if (trustFilter !== "all" && u.user_trust !== trustFilter) return false
      if (tierFilter !== "all" && (u.tier ?? null) !== tierFilter) return false
      return true
    })
    // Defensive sort — backend already returns last_seen DESC, but a
    // client-side filter on a sparse trust/tier set shouldn't drift order.
    return [...list].sort((a, b) => Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at))
  }, [users, trustFilter, tierFilter])

  return (
    <div className="bg-card border border-border rounded-md p-4 space-y-3" data-testid="recent-users-panel">
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-2 text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          Recent users
          <HourlyLagBadge />
        </span>
        <span className="text-meta tabular-nums text-muted-foreground">
          {filtered.length} of {users.length}
        </span>
      </div>
      {isLoading ? (
        <div className="space-y-2">
          {[...Array(5)].map((_, i) => (
            <div key={i} className="h-8 bg-muted/30 rounded animate-pulse" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No users"
          description="No users to show in the current range and filter."
          eyebrow="empty"
        />
      ) : (
        <div className="space-y-1" role="list">
          {filtered.slice(0, 20).map(u => (
            <button
              key={u.agent_user_id}
              type="button"
              onClick={() => onUserClick(u)}
              data-testid="recent-user-row"
              role="listitem"
              className={cn(
                "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded text-left",
                "hover:bg-muted/30 transition-colors",
              )}
            >
              <div className="min-w-0 flex items-center gap-2">
                <span className={cn(
                  "shrink-0 inline-block px-1.5 py-0.5 text-eyebrow uppercase tracking-[0.04em] border rounded",
                  trustBadgeClass(u.user_trust),
                )}>
                  {u.user_trust ?? "unknown"}
                </span>
                <TierChip tier={u.tier} source={u.tier_source} />
                <span className="truncate text-body text-fg-secondary">
                  {u.display_name ?? u.canonical_user_id}
                </span>
              </div>
              <span className="text-meta text-muted-foreground tabular-nums shrink-0">
                {fmtRelative(u.last_seen_at)}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
