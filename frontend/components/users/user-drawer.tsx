"use client"

/**
 * UserDrawer — right-side `Sheet` (Base UI; auto body-scroll-lock — do NOT
 * add manual `document.body.style.overflow`). Fetches the single-user
 * endpoint (`/users/:agent_user_id`) when opened so we get `previous_ip`,
 * which the per-agent list endpoint omits. Session timeline pulls from
 * `/users/:agent_user_id/sessions`.
 *
 * Mode:
 *   - `drawer` (default): opens as a right sheet, controlled by `agentUserId`.
 *   - `page`: renders inline content (no sheet chrome) for the
 *     `/users/[id]` thin route.
 */

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { EmptyState } from "@/components/empty-state"
import { TierChip } from "@/components/users/tier-chip"
import { UserActivitySection } from "@/components/users/user-activity-section"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import type { AgentUser, Session, UserAlias, UserTrust } from "@/lib/types"

type DrawerMode = "drawer" | "page"

interface Props {
  /**
   * Project-scoped user lookup. Required for the
   * `/workspaces/{ws}/projects/{p}/users/{id}` endpoint.
   */
  wsId: string
  pId: string
  agentUserId: string | null
  onClose?: () => void
  /** "drawer" wraps in a Sheet; "page" renders inline for `/users/[id]`. */
  mode?: DrawerMode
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

function ProfileCard({ user }: { user: AgentUser }) {
  return (
    <div className="space-y-3" data-testid="user-drawer-profile">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="text-base font-semibold text-foreground truncate">
            {user.display_name ?? user.canonical_user_id}
          </div>
          <div className="text-meta font-mono text-muted-foreground truncate">
            {user.canonical_user_id}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <span className={cn(
            "inline-block px-2 py-0.5 text-eyebrow uppercase tracking-[0.04em] border rounded",
            trustBadgeClass(user.user_trust),
          )}>
            {user.user_trust ?? "unknown"}
          </span>
          <TierChip tier={user.tier} source={user.tier_source} className="px-2" />
        </div>
      </div>

      <div className="grid grid-cols-3 gap-2 text-body">
        <div className="bg-muted/30 rounded p-2">
          <div className="text-eyebrow text-muted-foreground uppercase tracking-[0.04em]">Sessions</div>
          <div className="text-base font-semibold tabular-nums">{user.total_sessions.toLocaleString()}</div>
        </div>
        <div className="bg-muted/30 rounded p-2">
          <div className="text-eyebrow text-muted-foreground uppercase tracking-[0.04em]">Requests</div>
          <div className="text-base font-semibold tabular-nums">{user.total_requests.toLocaleString()}</div>
        </div>
        <div className="bg-muted/30 rounded p-2">
          <div className="text-eyebrow text-muted-foreground uppercase tracking-[0.04em]">Tools</div>
          <div className="text-base font-semibold tabular-nums">{user.total_tool_calls.toLocaleString()}</div>
        </div>
      </div>

      <div className="text-body space-y-1">
        <div className="flex justify-between">
          <span className="text-muted-foreground">First seen</span>
          <span className="tabular-nums">{fmtDateTime(user.first_seen_at)}</span>
        </div>
        <div className="flex justify-between">
          <span className="text-muted-foreground">Last seen</span>
          <span className="tabular-nums">{fmtRelative(user.last_seen_at)}</span>
        </div>
      </div>

      {/* IP-change panel — surfaces the previous_ip field which only the
          single-user GET emits. ip_change_count is the all-time counter. */}
      <div className="border border-border rounded p-2 space-y-1">
        <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          IP history · {user.ip_change_count.toLocaleString()} change{user.ip_change_count === 1 ? "" : "s"}
        </div>
        <div className="flex items-center justify-between text-body">
          <span className="text-muted-foreground">Current</span>
          <span className="font-mono tabular-nums">{user.current_ip ?? "—"}</span>
        </div>
        <div className="flex items-center justify-between text-body">
          <span className="text-muted-foreground">Previous</span>
          <span className="font-mono tabular-nums">{user.previous_ip ?? "—"}</span>
        </div>
      </div>
    </div>
  )
}

function SessionTimeline({ sessions }: { sessions: Session[] }) {
  if (sessions.length === 0) {
    return (
      <EmptyState
        title="No sessions"
        description="This user has no recorded sessions yet."
        eyebrow="timeline"
      />
    )
  }
  return (
    <div className="space-y-1" data-testid="user-drawer-sessions">
      {sessions.slice(0, 20).map(s => (
        <div
          key={s.session_id}
          className="flex items-center justify-between text-body py-1.5 px-2 hover:bg-muted/30 rounded"
        >
          <div className="min-w-0 flex items-center gap-2">
            <span className={cn(
              "size-2 rounded-full shrink-0",
              s.status === "active" ? "bg-emerald-500" : "bg-zinc-400",
            )} aria-hidden />
            <span className="font-mono text-meta tabular-nums truncate">
              {s.session_id.slice(0, 8)}…
            </span>
          </div>
          <div className="text-meta text-muted-foreground tabular-nums shrink-0">
            {fmtRelative(s.started_at)}
          </div>
        </div>
      ))}
    </div>
  )
}

/** Pull a non-empty string off the JSONB `merged_from` bag. */
function mergedFromReason(
  merged: Record<string, unknown> | null | undefined,
): string | undefined {
  if (!merged) return undefined
  const v = merged["reason"]
  return typeof v === "string" && v.length > 0 ? v : undefined
}

/**
 * SUC-UI-3b — the operator's "which wire-ids are the SAME human" view. Renders
 * only when this canonical user actually subsumed something: at least one alias
 * edge OR a non-empty `merged_from` provenance. Otherwise returns null (no
 * empty card).
 */
function MergedIdentities({
  aliases,
  mergedFrom,
}: {
  aliases: UserAlias[] | undefined
  mergedFrom: Record<string, unknown> | null | undefined
}) {
  const rows = aliases ?? []
  const reason = mergedFromReason(mergedFrom)
  const hasMergedFrom =
    !!mergedFrom && Object.keys(mergedFrom).length > 0
  if (rows.length === 0 && !hasMergedFrom) return null

  return (
    <div data-testid="user-drawer-merged">
      <div className="flex items-center justify-between mb-2">
        <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          Merged identities
        </span>
        {reason && (
          <span
            data-testid="user-drawer-merged-note"
            className="text-meta text-fg-secondary"
          >
            merged by backfill
          </span>
        )}
      </div>
      {rows.length > 0 ? (
        <div className="space-y-1">
          {rows.map((a) => (
            <div
              key={a.alias_user_id}
              data-testid={`user-drawer-alias-${a.alias_user_id}`}
              className="flex items-center justify-between gap-2 py-1.5 px-2 hover:bg-muted/30 rounded"
            >
              <span className="min-w-0 flex items-center gap-2">
                <span className="font-mono text-meta text-fg-secondary truncate">
                  {a.alias_user_id}
                </span>
                <span className="shrink-0 inline-flex items-center rounded-full border border-border bg-muted/30 px-1.5 py-0 text-meta font-medium uppercase tracking-mono text-muted-foreground">
                  {a.source}
                </span>
              </span>
              <span
                className="text-meta text-muted-foreground tabular-nums shrink-0"
                title={fmtDateTime(a.first_seen_at)}
              >
                {fmtRelative(a.first_seen_at)}
              </span>
            </div>
          ))}
        </div>
      ) : (
        // A `merged_from` with no surviving alias edges — still worth noting
        // that the operator's canonicalization collapsed this identity.
        <p className="text-meta text-fg-secondary px-2 py-1.5">
          Canonicalized from other wire-ids
          {reason ? ` (${reason})` : ""}.
        </p>
      )}
    </div>
  )
}

function DrawerBody({ wsId, pId, agentUserId }: { wsId: string; pId: string; agentUserId: string }) {
  const { data: user, isLoading: userLoading, error } = useQuery({
    queryKey: ["user", wsId, pId, agentUserId],
    queryFn: () => api.users.get(wsId, pId, agentUserId),
  })
  const { data: sessionsData, isLoading: sessionsLoading } = useQuery({
    queryKey: ["user-sessions", wsId, pId, agentUserId],
    queryFn: () => api.users.sessions(wsId, pId, agentUserId, { limit: 50 }),
  })

  if (userLoading) {
    return (
      <div className="space-y-3" data-testid="user-drawer-loading">
        <Skeleton className="h-6 w-2/3" />
        <Skeleton className="h-20 w-full" />
        <Skeleton className="h-32 w-full" />
      </div>
    )
  }
  if (error) {
    // Distinguish backend failure ("500", network) from "this user does not
    // exist". Conflating the two hides bool-decode regressions in the
    // /users/:id route (e.g. `is_anonymous` in `users.rs`).
    return (
      <EmptyState
        title="Failed to load user"
        description={(error as Error)?.message ?? "Backend request failed."}
        eyebrow="error"
      />
    )
  }
  if (!user) {
    return (
      <EmptyState
        title="User not found"
        description="No user exists with this id, or you do not have access to it."
        eyebrow="error"
      />
    )
  }

  return (
    <div className="space-y-4">
      <ProfileCard user={user} />
      <div>
        <div className="flex items-center justify-between mb-2">
          <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            Recent sessions
          </span>
          <div className="flex items-center gap-3">
            {/* SUC-UI-1b: pivot into the audit log pre-filtered by this
                canonical user. Base-relative (workspace/project scoped). The
                audit `agent_user_id` column is the deterministic uuid5 (what
                ingest stamps), NOT the raw `canonical_user_id` string — so we
                pass `agentUserId` (the uuid5 the drawer is keyed on). Passing
                canonical_user_id here matches ZERO audit rows. (Verified live
                against ClickHouse: audit_events.agent_user_id = uuid5.) */}
            <Link
              href={`/workspaces/${wsId}/projects/${pId}/audit?agent_user_id=${encodeURIComponent(agentUserId)}`}
              className="text-meta text-muted-foreground hover:text-foreground underline"
              data-testid="user-drawer-view-audit"
            >
              View audit →
            </Link>
            <Link
              href={`/workspaces/${wsId}/projects/${pId}/sessions?user_id=${user.canonical_user_id}`}
              className="text-meta text-muted-foreground hover:text-foreground underline"
            >
              All sessions →
            </Link>
          </div>
        </div>
        {sessionsLoading ? (
          <div className="space-y-2">
            {[...Array(4)].map((_, i) => <Skeleton key={i} className="h-7" />)}
          </div>
        ) : (
          <SessionTimeline sessions={sessionsData?.sessions ?? []} />
        )}
      </div>
      <MergedIdentities aliases={user.aliases} mergedFrom={user.merged_from} />
      <UserActivitySection wsId={wsId} pId={pId} agentUserId={agentUserId} />
    </div>
  )
}

export function UserDrawer({ wsId, pId, agentUserId, onClose, mode = "drawer" }: Props) {
  if (mode === "page") {
    if (!agentUserId) return null
    return <DrawerBody wsId={wsId} pId={pId} agentUserId={agentUserId} />
  }

  const open = !!agentUserId
  return (
    <Sheet
      open={open}
      onOpenChange={(v) => {
        if (!v) onClose?.()
      }}
    >
      <SheetContent
        className="w-full sm:max-w-md overflow-y-auto p-4"
        data-testid="user-drawer"
      >
        <SheetHeader className="px-0 pb-2">
          <SheetTitle>User detail</SheetTitle>
          <SheetDescription>Canonical identity, recent sessions, and IP history.</SheetDescription>
        </SheetHeader>
        {agentUserId && <DrawerBody wsId={wsId} pId={pId} agentUserId={agentUserId} />}
      </SheetContent>
    </Sheet>
  )
}
