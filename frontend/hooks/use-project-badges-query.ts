"use client"

/**
 * Project nav badges (UX plan W2-T6, UX-31).
 *
 * Feeds the `badgeKey`s the project nav config declares
 * (`lib/nav/config.ts` → PROJECT_NAV):
 *
 *   - `approvals`        — pending tool-call approvals. Amber; red when the
 *                          oldest is past half its timeout (when the advice set one).
 *   - `alerts`           — unacknowledged alerts. Red.
 *   - `silentDevices`    — devices with no heartbeat for 30+ minutes
 *                          (endpoint projects only; same rule as the Devices
 *                          page's "Silent" chip). Amber.
 *   - `revisionsPending` — change reviews awaiting sign-off. Amber.
 *
 * Each counter is its own query, on the key its destination page uses where
 * one exists (HITL queue, device list, Approvals inbox), so the badge and the
 * page share one cache entry. A counter is only fetched when the project's
 * kind, add-ons and the operator's RBAC actions allow its destination (no
 * 403 polling, no fetch for a turned-off add-on); otherwise it reads 0. A
 * badge never surfaces an error.
 *
 * Zero-filling is right for a nav badge (no badge = nothing to do) but wrong
 * for a KPI tile, so the hook also says whether the approvals / alerts
 * counts are actually known (`known`), still resolving (`countsLoading`:
 * RBAC actions, add-on state or the count itself in flight) or withheld
 * because the operator lacks the view action (`denied`). A tile must render
 * `null` unless the count is known (FR-T5).
 *
 * The project record and its effective add-ons are read on the project
 * layout's own keys, so this is a cache hit inside a project.
 */

import { useCallback, useMemo, useSyncExternalStore } from "react"
import { useQuery, useQueryClient, type QueryKey, type QueryStatus } from "@tanstack/react-query"

import { resolveDeviceState } from "@/components/devices/device-state-chip"
import type { Action } from "@/lib/actions"
import { api } from "@/lib/api"
import { hitlKeys } from "@/lib/query-keys"
import type { Device, ProjectKind } from "@/lib/types"

import {
  approvalsBadge,
  badgeEntry,
  isScopeId,
  orNull,
  useScopeActions,
  type NavBadgeMap,
} from "./use-workspace-badges-query"

export interface ProjectBadges {
  /** Pending tool-call approvals in the project. */
  approvalsPending: number
  /** The oldest pending approval is past half its timeout (badge turns red). */
  approvalsOverdue: boolean
  /** Unacknowledged alerts in the project. */
  alertsUnacked: number
  /** Devices that stopped sending heartbeats (endpoint projects; else 0). */
  silentDevices: number
  /** Change reviews (revisions) awaiting sign-off for this project. */
  revisionsPending: number
  /** Per nav `badgeKey`, ready to render. */
  byKey: NavBadgeMap
}

/** Per tile-backed counter: approvals and alerts. */
export interface ProjectCountFlags {
  approvals: boolean
  alerts: boolean
}

export interface ProjectBadgesOptions {
  /** Project kind, when the caller already has it (else read from the cache). */
  kind?: ProjectKind | null
}

const POLL_MS = 30_000
const STALE_MS = 15_000

/** Devices with no heartbeat for 30+ minutes (the Devices page's "Silent" chip). */
export function countSilentDevices(devices: ReadonlyArray<Device> | undefined, now: Date = new Date()): number {
  let n = 0
  for (const d of devices ?? []) {
    const state = resolveDeviceState(
      {
        lastHeartbeatAt: d.last_heartbeat_at,
        policyVersion: d.policy_version || null,
        policyAppliedAt: d.policy_applied_at ?? null,
        launcherVersion: d.launcher_version ?? null,
        workspaceLatestVersion: null,
        status: d.status,
      },
      now,
    )
    if (state === "silent") n += 1
  }
  return n
}

/**
 * Status of a cache entry another hook owns, observed without attaching a
 * query observer (a `skipToken` observer would overwrite the owner's
 * `queryFn` on the shared query and break later invalidation refetches).
 * `undefined` until the owner has created the entry.
 */
function useCachedQueryStatus(queryKey: QueryKey): QueryStatus | undefined {
  const qc = useQueryClient()
  const cache = qc.getQueryCache()
  const subscribe = useCallback((onChange: () => void) => cache.subscribe(onChange), [cache])
  const read = () => qc.getQueryState(queryKey)?.status
  return useSyncExternalStore(subscribe, read, read)
}

/**
 * @param opts `{kind}`; a string / `null` third argument is the pre-W2
 *   `agentId` and is ignored (counts are project-wide now).
 */
export function useProjectBadgesQuery(
  wsId: string | null | undefined,
  projectId: string | null | undefined,
  opts?: ProjectBadgesOptions | string | null,
) {
  const ws = isScopeId(wsId) ? wsId : ""
  const p = ws && isScopeId(projectId) ? projectId : ""
  const kindOverride = opts && typeof opts === "object" ? opts.kind : undefined

  // Same keys + fetches as the project layout (cache hits inside a project).
  const projectQ = useQuery({
    queryKey: ["projects", ws, p],
    queryFn: () => api.projects.get(ws, p),
    enabled: p !== "" && !kindOverride,
    staleTime: 60_000,
  })
  const addonsQ = useQuery({
    queryKey: ["project", p, "addons", "effective"],
    queryFn: () => api.addons.getEffective(p),
    enabled: p !== "",
    staleTime: 60_000,
  })

  const kind: ProjectKind | null = kindOverride ?? (projectQ.data ? projectQ.data.kind ?? "agent" : null)
  const actions = useScopeActions("project", p)
  const can = (a: Action) => p !== "" && actions !== undefined && actions.has(a)
  // RBAC actions still resolving (a failed lookup is not "pending" forever).
  const actionsStatus = useCachedQueryStatus(["me", "effective-actions", "project", p])
  const actionsPending = p !== "" && actions === undefined && actionsStatus !== "error"
  const denied = (a: Action) => p !== "" && actions !== undefined && !actions.has(a)
  // Add-on gate: only fetch once the add-on state is known to be on.
  const addonOn = (id: string) => addonsQ.data?.addons?.[id]?.enabled === true

  // Same key + fetch as the project Approvals (HITL) queue.
  const hitlQ = useQuery({
    queryKey: hitlKeys.list(ws, p),
    queryFn: () => api.hitl.list(ws, p),
    enabled: can("ProjectHitlView") && addonOn("addon.policy.hitl"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  // Nested under the alerts pages' invalidation prefix (`["project", p, "alerts"]`)
  // so acknowledging an alert refreshes the badge.
  const alertsQ = useQuery({
    queryKey: ["project", p, "alerts", "unacked-badge"],
    queryFn: () => orNull(api.alerts.list(ws, p, { acked: false, limit: 1 })),
    enabled: can("ProjectAlertsView") && addonOn("addon.detection.alerts"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  // Same key + fetch as the Devices list / health tab.
  const devicesQ = useQuery({
    queryKey: ["devices", "list", "project", p],
    queryFn: () => api.devices.list({ workspace_id: ws, project_id: p }),
    enabled: kind === "endpoint" && can("ProjectRead"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  // Same key + fetch as the workspace Approvals inbox (tenant-wide pending
  // list, filtered to this project below).
  const revisionsQ = useQuery({
    queryKey: ["approvals-revisions", ws],
    queryFn: () => api.revisions.listPending({ limit: 200 }),
    enabled: can("ProjectRevisionRead"),
    refetchInterval: POLL_MS,
    staleTime: STALE_MS,
  })

  const data = useMemo<ProjectBadges>(() => {
    // The queue shows the project's requests plus legacy untagged ones.
    const approvals = approvalsBadge(
      hitlQ.data?.requests?.filter((r) => !r.project_id || r.project_id === p),
    )
    const alertsUnacked = alertsQ.data?.unacked_count ?? alertsQ.data?.total ?? 0
    const silentDevices = kind === "endpoint" ? countSilentDevices(devicesQ.data?.devices) : 0
    const revisionsPending = Array.isArray(revisionsQ.data)
      ? revisionsQ.data.filter((r) => r.project_id === p).length
      : 0
    return {
      approvalsPending: approvals.pending,
      approvalsOverdue: approvals.overdue,
      alertsUnacked,
      silentDevices,
      revisionsPending,
      byKey: {
        approvals: approvals.badge,
        alerts: badgeEntry(alertsUnacked, "danger"),
        silentDevices: badgeEntry(silentDevices, "warn"),
        revisionsPending: badgeEntry(revisionsPending, "warn"),
      },
    }
  }, [hitlQ.data, alertsQ.data, devicesQ.data, revisionsQ.data, kind, p])

  const isLoading =
    hitlQ.isLoading || alertsQ.isLoading || devicesQ.isLoading || revisionsQ.isLoading

  // `data` zero-fills (nav badges); these say which counts a KPI may show.
  // A disabled query reports isLoading=false, so the gates that keep it
  // disabled (actions, add-on state) count as loading while they resolve.
  const known: ProjectCountFlags = {
    approvals: hitlQ.isSuccess,
    // The alerts fetch swallows errors into `null` (badge stays quiet).
    alerts: alertsQ.isSuccess && alertsQ.data != null,
  }
  const countsLoading: ProjectCountFlags = {
    approvals: actionsPending || addonsQ.isLoading || hitlQ.isLoading,
    alerts: actionsPending || addonsQ.isLoading || alertsQ.isLoading,
  }
  const deniedFlags: ProjectCountFlags = {
    approvals: denied("ProjectHitlView"),
    alerts: denied("ProjectAlertsView"),
  }

  return { data, isLoading, known, countsLoading, denied: deniedFlags }
}
