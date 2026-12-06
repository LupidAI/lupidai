"use client"

/**
 * ActiveUserGrid — card grid of canonical users active in the last 5
 * minutes. Auto-refreshes every 30 s (matches the established dashboard
 * cadence at `frontend/app/(dashboard)/agents/[id]/page.tsx:339`).
 *
 * "Active" is derived client-side from `last_seen_at` against the wall
 * clock — the backend doesn't expose a presence flag today, so this is the
 * cheapest correct approximation. When the analytics window is short
 * enough (≤30 days) we read `data.users` from the analytics response;
 * otherwise we fall back to the per-agent users endpoint.
 */

import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { EmptyState } from "@/components/empty-state"
import { Skeleton } from "@/components/ui/skeleton"
import { HourlyLagBadge } from "@/components/users/hourly-lag-badge"
import type { AgentUser } from "@/lib/types"

const ACTIVE_THRESHOLD_MS = 5 * 60 * 1000 // 5 minutes

interface Props {
  wsId: string
  pId: string
  agentId: string | null
  onUserClick: (user: AgentUser) => void
}

export function ActiveUserGrid({ wsId, pId, agentId, onUserClick }: Props) {
  const { data, isLoading } = useQuery({
    queryKey: ["agent-users", wsId, pId, agentId],
    queryFn: () => api.agents.users(wsId, pId, agentId!, { limit: 50 }),
    enabled: !!agentId,
    refetchInterval: 30_000,
  })

  // `Date.now()` is impure during render, so we read it in an effect and
  // re-tick every 30 s (matching the refetch cadence). Filter uses this
  // captured timestamp so memo derivation stays pure.
  const [now, setNow] = useState<number>(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 30_000)
    return () => clearInterval(id)
  }, [])

  const activeUsers = useMemo(() => {
    if (!data?.users) return []
    return data.users.filter(u => {
      const t = Date.parse(u.last_seen_at)
      return Number.isFinite(t) && now - t <= ACTIVE_THRESHOLD_MS
    })
  }, [data, now])

  if (!agentId) {
    return (
      <div className="bg-card border border-border rounded-md p-4" data-testid="active-user-grid-no-agent">
        <EmptyState
          title="Pick an agent"
          description="Select an agent above to see who is active right now."
          eyebrow="active now"
        />
      </div>
    )
  }

  if (isLoading) {
    return (
      <div className="bg-card border border-border rounded-md p-4 space-y-2" data-testid="active-user-grid-loading">
        <Skeleton className="h-4 w-24" />
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
          {[...Array(6)].map((_, i) => <Skeleton key={i} className="h-14" />)}
        </div>
      </div>
    )
  }

  return (
    <div className="bg-card border border-border rounded-md p-4 space-y-3" data-testid="active-user-grid">
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-2 text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          Active now
          <HourlyLagBadge />
        </span>
        <span className="text-meta tabular-nums text-muted-foreground">
          {activeUsers.length} active
        </span>
      </div>
      {activeUsers.length === 0 ? (
        <EmptyState
          title="No users active"
          description="No identified users have made a request in the last 5 minutes."
          eyebrow="quiet window"
        />
      ) : (
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
          {activeUsers.map(u => (
            <button
              key={u.agent_user_id}
              type="button"
              onClick={() => onUserClick(u)}
              data-testid="active-user-card"
              className={cn(
                "p-2 rounded border border-border bg-background text-left",
                "hover:border-border/70 hover:bg-muted/30 transition-colors",
              )}
            >
              <div className="flex items-center gap-2">
                <span className="relative inline-flex size-2 shrink-0" aria-hidden>
                  <span className="animate-ping absolute inline-flex size-full rounded-full bg-emerald-500 opacity-50" />
                  <span className="relative inline-flex rounded-full size-2 bg-emerald-500" />
                </span>
                <span className="truncate text-body text-fg-secondary">
                  {u.display_name ?? u.canonical_user_id}
                </span>
              </div>
              <div className="text-meta text-muted-foreground tabular-nums mt-0.5">
                {u.total_requests.toLocaleString()} req
              </div>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
