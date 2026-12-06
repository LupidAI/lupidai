"use client"

/**
 * Workspace nav badges (UX plan W2-T6, UX-31).
 *
 * Feeds the `badgeKey`s the workspace nav config declares
 * (`lib/nav/config.ts` → WORKSPACE_NAV):
 *
 *   - `approvals`     — pending tool-call approvals. Amber; red when the
 *                       oldest pending request is past half its approval
 *                       timeout (`context.hitl_timeout_secs`, stamped from
 *                       `require_hitl:timeout=…` advice — only when present).
 *   - `alerts`        — unacknowledged alerts. Red.
 *   - `drift`         — agents with tool drift + orphaned agents. Amber.
 *   - `silentDevices` — enrolled devices that stopped sending heartbeats. Amber.
 *
 * The old Members count is gone (§3b "Members badge removed").
 *
 * Each counter is its own query on the SAME key the destination page uses
 * (Approvals inbox, Shadow & drift board, posture), so the badge and the
 * page share one cache entry and a mutation that invalidates the page also
 * refreshes the badge. Shared-key queries keep the page's exact fetch (and
 * let errors reach the query state, so the page still shows its own error
 * state); the badge just reads 0 when there is no data. A counter whose RBAC
 * action the operator lacks is never fetched (no 403 polling) and reads 0.
 */

import { useMemo } from "react"
import { useQuery } from "@tanstack/react-query"

import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import type { Action } from "@/lib/actions"
import { api } from "@/lib/api"
import type { NavBadgeKey } from "@/lib/nav/types"
import type {
  HitlRequest,
  HitlResponse,
  MeEffectiveActionsResponse,
  WorkspacePosture,
} from "@/lib/types"

// ── Shared badge vocabulary (also used by use-project-badges-query) ─────────

/** Status intent of a badge (maps onto `lib/status.ts` intents). */
export type NavBadgeTone = "danger" | "warn" | "neutral"

export interface NavBadge {
  count: number
  tone: NavBadgeTone
}

/** Badge values per nav `badgeKey`. A key with no entry (or count 0) shows no badge. */
export type NavBadgeMap = Partial<Record<NavBadgeKey, NavBadge>>

/**
 * The badge for a nav item's `badgeKey`, or `null` when there is nothing to
 * show (no key, unknown key, or a zero count — Principle 3: a 0 is neutral
 * and is not rendered as an alarm).
 */
export function navBadgeFor(
  badges: { byKey?: NavBadgeMap } | null | undefined,
  key: NavBadgeKey | null | undefined,
): NavBadge | null {
  if (!key) return null
  const b = badges?.byKey?.[key]
  if (!b || !(b.count > 0)) return null
  return b
}

/** `{count, tone}` or nothing when the count is 0. */
export function badgeEntry(count: number, tone: NavBadgeTone): NavBadge | undefined {
  return count > 0 ? { count, tone } : undefined
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Only fetch for a real (UUID) id — never `""`, `"new"` or a slug. */
export function isScopeId(id: string | null | undefined): id is string {
  return typeof id === "string" && UUID_RE.test(id)
}

/** Seconds a pending approval has before it times out, when the advice set one. */
function approvalTimeoutSecs(r: HitlRequest): number | null {
  const raw = (r.context as Record<string, unknown> | null | undefined)?.hitl_timeout_secs
  return typeof raw === "number" && Number.isFinite(raw) && raw > 0 ? raw : null
}

/**
 * Whether the OLDEST pending request is past half its approval timeout.
 * `false` when the oldest request carries no timeout (nothing to judge by).
 */
export function oldestApprovalOverdue(pending: ReadonlyArray<HitlRequest>, now: number = Date.now()): boolean {
  let oldest: HitlRequest | null = null
  let oldestMs = Number.POSITIVE_INFINITY
  for (const r of pending) {
    const ms = Date.parse(r.created_at)
    if (Number.isNaN(ms)) continue
    if (ms < oldestMs) {
      oldestMs = ms
      oldest = r
    }
  }
  if (!oldest) return false
  const timeout = approvalTimeoutSecs(oldest)
  if (timeout === null) return false
  return now - oldestMs > (timeout * 1000) / 2
}

/** The `approvals` badge for a list of HITL requests. */
export function approvalsBadge(requests: ReadonlyArray<HitlRequest> | undefined): {
  pending: number
  overdue: boolean
  badge: NavBadge | undefined
} {
  const pending = (requests ?? []).filter((r) => r.status === "pending")
  const overdue = oldestApprovalOverdue(pending)
  return {
    pending: pending.length,
    overdue,
    badge: badgeEntry(pending.length, overdue ? "danger" : "warn"),
  }
}

// ── RBAC gating ──────────────────────────────────────────────────────────────

function isLikelyDeny(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return /\b(403|404|Forbidden|Not Found|Access denied)\b/i.test(msg)
}

/**
 * Effective RBAC actions at a scope, sharing `useEffectiveActions`' query
 * key and result shape (so the cache is shared), but disabled until `id` is
 * a real scope id. `undefined` = loading / no scope.
 */
export function useScopeActions(
  kind: "workspace" | "project",
  id: string | null | undefined,
): Set<Action> | undefined {
  const enabled = isScopeId(id)
  const q = useQuery<MeEffectiveActionsResponse>({
    queryKey: ["me", "effective-actions", kind, id ?? ""],
    queryFn: async ({ signal }) => {
      try {
        return await api.me.effectiveActions({ kind, id: id as string }, { signal })
      } catch (err) {
        // Mirrors useEffectiveActions: a non-resolvable scope is a deny, not an error.
        if (isLikelyDeny(err)) {
          return {
            tenant_id: "",
            actions: [],
            role: null,
            expires_at: null,
            computed_at: new Date().toISOString(),
          }
        }
        throw err
      }
    },
    enabled,
    staleTime: 30_000,
    gcTime: 5 * 60_000,
    refetchOnWindowFocus: false,
  })
  const actions = q.data?.actions
  return useMemo(
    () => (actions ? new Set<Action>(actions) : undefined),
    [actions],
  )
}

// ── Workspace badges ─────────────────────────────────────────────────────────

export interface WorkspaceBadges {
  /** Pending tool-call approvals in the workspace. */
  approvalsPending: number
  /** The oldest pending approval is past half its timeout (badge turns red). */
  approvalsOverdue: boolean
  /** Unacknowledged alerts across the workspace. */
  alertsUnacked: number
  /** Agents with tool drift + orphaned agents. */
  drift: number
  /** Enrolled devices that stopped sending heartbeats. */
  silentDevices: number
  /** Per nav `badgeKey`, ready to render. */
  byKey: NavBadgeMap
}

/** Shared with `app/(dashboard)/workspaces/[ws]/orphans/page.tsx`. */
const ORPHAN_THRESHOLD_DAYS = 30
const POLL_MS = 30_000
const STALE_MS = 15_000

/** A badge-only fetch that resolves to `null` on any error (badges never surface errors). */
export async function orNull<T>(p: Promise<T>): Promise<T | null> {
  try {
    return await p
  } catch {
    return null
  }
}

export function useWorkspaceBadgesQuery(workspaceId: string | null | undefined) {
  const ws = isScopeId(workspaceId) ? workspaceId : ""
  const actions = useScopeActions("workspace", ws)
  // Only fetch a counter once RBAC resolves AND grants its read.
  const can = (a: Action) => ws !== "" && actions !== undefined && actions.has(a)

  // Same key + fetch as the workspace Approvals inbox.
  const hitlQ = useQuery<HitlResponse>({
    queryKey: ["approvals-hitl", ws],
    queryFn: () => api.workspaces.hitl.list(ws),
    enabled: can("WorkspaceHitlView"),
    // Shared with the Approvals page; every widget observer of this key is
    // local so a 403 never takes over a page (R18).
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  const alertsQ = useQuery({
    queryKey: ["workspace-badges", ws, "alerts-unacked"],
    queryFn: () => orNull(api.workspaces.alerts.list(ws, { acked: false, limit: 1 })),
    enabled: can("WorkspaceAlertsView"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  // Same key + fetch as the Shadow & drift board.
  const driftQ = useQuery({
    queryKey: ["workspaces", ws, "drift-summary"],
    queryFn: () => api.workspaces.declaredToolsDriftSummary(ws),
    enabled: can("WorkspaceAuditRead"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
    retry: false,
  })

  // Same key + fetch as the Orphaned agents tab.
  const orphansQ = useQuery({
    queryKey: ["orphans", ws, { threshold_days: ORPHAN_THRESHOLD_DAYS }],
    queryFn: () => api.orphans.list(ws, ORPHAN_THRESHOLD_DAYS),
    enabled: can("WorkspaceRead"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  // Same key + fetch as the posture dashboard / device header.
  const postureQ = useQuery<WorkspacePosture>({
    queryKey: ["workspace", ws, "posture"],
    queryFn: () => api.workspaces.getPosture(ws),
    enabled: can("WorkspaceAuditRead"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
    retry: false,
  })

  const data = useMemo<WorkspaceBadges>(() => {
    const approvals = approvalsBadge(hitlQ.data?.requests)
    const alertsUnacked = alertsQ.data?.unacked_count ?? 0
    const drift =
      (driftQ.data?.total_agents_with_drift ?? 0) + (orphansQ.data?.total ?? 0)
    const silentDevices = postureQ.data?.stat_band?.silent_devices ?? 0
    return {
      approvalsPending: approvals.pending,
      approvalsOverdue: approvals.overdue,
      alertsUnacked,
      drift,
      silentDevices,
      byKey: {
        approvals: approvals.badge,
        alerts: badgeEntry(alertsUnacked, "danger"),
        drift: badgeEntry(drift, "warn"),
        silentDevices: badgeEntry(silentDevices, "warn"),
      },
    }
  }, [hitlQ.data, alertsQ.data, driftQ.data, orphansQ.data, postureQ.data])

  const isLoading =
    hitlQ.isLoading || alertsQ.isLoading || driftQ.isLoading || orphansQ.isLoading || postureQ.isLoading

  return { data, isLoading }
}
