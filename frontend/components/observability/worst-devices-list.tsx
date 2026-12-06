"use client"

/**
 * Phase 1 Task 1.1 — generic worst-devices list (lagging + leading variants).
 *
 * Extracted from `worst-devices-widget.tsx` so the workspace overview can
 * render two complementary leaderboards side-by-side:
 *
 *  - `variant="lagging"` — devices ranked by recent firing count. Reuses
 *    the legacy `rollup(posture.hot_firings)` selector (top-N by firing
 *    count, tie-broken by `last_seen_at` DESC, excludes SDK-plane firings
 *    where `device_id === null`).
 *
 *  - `variant="leading"` — devices ranked by a leading-indicator score
 *    `score = 0.4·deny + 0.3·drift + 0.2·posture + 0.1·firing` (D8 in the
 *    spec). Inputs come from `posture.devices_health` (Phase 2). Each row
 *    surfaces a single-word `reason` chip — the term with the highest
 *    contribution to the score.
 *
 * Normalisation:
 *  - `deny_rate_24h` is already in [0,1]; we clamp defensively.
 *  - `heartbeat_lag_minutes` is clamped at 60 then divided by 60.
 *  - `posture_state` maps `{ healthy: 0, degraded: 1, quiet: 2 } / 2`
 *    so its contribution stays in [0,1].
 *  - `firing_count_24h` is clamped at 10 then divided by 10.
 *
 * Until Phase 2 lands the backend extension, `posture.devices_health`
 * will be `undefined` — the leading variant intentionally renders its
 * empty state in that case (see plan §1.1 step 6).
 */
import Link from "next/link"

import type {
  DeviceHealthRow,
  FiringSummary,
  WorkspacePosture,
} from "@/lib/types"
import { fmtRelative } from "@/lib/format"
import { sentenceCase, statusFor, type Intent } from "@/lib/status"
import { cn } from "@/lib/utils"
import { StatusBadge } from "@/components/ui/status-badge"

// Leading-score weights (D8 — locked).
const W_DENY = 0.4
const W_DRIFT = 0.3
const W_POSTURE = 0.2
const W_FIRE = 0.1

// Normalisation caps.
const LAG_CAP_MIN = 60
const FIRE_CAP = 10

const POSTURE_WEIGHT: Record<DeviceHealthRow["posture_state"], number> = {
  healthy: 0,
  degraded: 1,
  quiet: 2,
}

export interface LaggingRow {
  device_id: string
  project_id: string
  firing_count: number
  critical_count: number
  last_seen_at: string
}

export type LeadingReason = "deny" | "drift" | "posture" | "firing"

export interface LeadingRow extends DeviceHealthRow {
  score: number
  reason: LeadingReason
}

function rollup(firings: FiringSummary[]): LaggingRow[] {
  const byDevice = new Map<string, LaggingRow>()
  for (const f of firings) {
    if (f.device_id === null) continue
    const existing = byDevice.get(f.device_id)
    const isCritical = f.severity === "critical"
    if (existing) {
      existing.firing_count += 1
      if (isCritical) existing.critical_count += 1
      if (f.last_seen_at > existing.last_seen_at) {
        existing.last_seen_at = f.last_seen_at
      }
    } else {
      byDevice.set(f.device_id, {
        device_id: f.device_id,
        project_id: f.project_id,
        firing_count: 1,
        critical_count: isCritical ? 1 : 0,
        last_seen_at: f.last_seen_at,
      })
    }
  }
  return Array.from(byDevice.values()).sort((a, b) => {
    if (b.firing_count !== a.firing_count) {
      return b.firing_count - a.firing_count
    }
    return b.last_seen_at.localeCompare(a.last_seen_at)
  })
}

export function selectLagging(
  posture: WorkspacePosture,
  limit: number,
): LaggingRow[] {
  return rollup(posture.hot_firings).slice(0, limit)
}

export function selectLeading(
  posture: WorkspacePosture,
  limit: number,
): LeadingRow[] {
  const rows = posture.devices_health ?? []
  const scored: LeadingRow[] = rows.map((d) => {
    // Sanitise potentially-NaN numeric inputs before any Math.min/max clamp.
    // `Number.isFinite` rejects NaN (and ±Infinity); `??` would only catch
    // null/undefined and let a NaN payload poison the score → unstable sort.
    const denyRaw = Number.isFinite(d.deny_rate_24h) ? d.deny_rate_24h : 0
    const lagRaw = Number.isFinite(d.heartbeat_lag_minutes)
      ? d.heartbeat_lag_minutes
      : 0
    const fireRaw = Number.isFinite(d.firing_count_24h)
      ? d.firing_count_24h
      : 0
    const denyN = Math.max(0, Math.min(denyRaw, 1))
    const driftN = Math.min(Math.max(lagRaw, 0), LAG_CAP_MIN) / LAG_CAP_MIN
    const postureW = POSTURE_WEIGHT[d.posture_state] / 2
    const fireN = Math.min(Math.max(fireRaw, 0), FIRE_CAP) / FIRE_CAP

    const contributions: Array<{ k: LeadingReason; v: number }> = [
      { k: "deny", v: W_DENY * denyN },
      { k: "drift", v: W_DRIFT * driftN },
      { k: "posture", v: W_POSTURE * postureW },
      { k: "firing", v: W_FIRE * fireN },
    ]
    contributions.sort((a, b) => b.v - a.v)
    const score =
      contributions[0].v + contributions[1].v + contributions[2].v + contributions[3].v

    return { ...d, score, reason: contributions[0].k }
  })
  scored.sort((a, b) => b.score - a.score)
  return scored.slice(0, limit)
}

/**
 * Names, not ids (UX plan §2): the device's hostname when known, else the
 * first 8 characters of the id — never the full UUID.
 */
export function deviceLabel(id: string, hostnames: ReadonlyMap<string, string>): string {
  const host = hostnames.get(id)?.trim()
  if (host) return host
  return id.length > 8 ? `${id.slice(0, 8)}…` : id
}

/**
 * The sentence-case chip for a leading row's dominant term (no raw enums,
 * no uppercase). `deny` reuses the shared outcome vocabulary ("Blocked");
 * `drift` here is heartbeat lag, not engine-version drift, so it gets its
 * own label rather than `device_state`'s "Outdated engine".
 */
export function reasonStatus(row: Pick<LeadingRow, "reason" | "posture_state">): {
  intent: Intent
  label: string
} {
  switch (row.reason) {
    case "deny": {
      const s = statusFor("outcome", "deny")
      return { intent: s.intent, label: s.label }
    }
    case "drift":
      return { intent: "warn", label: "Heartbeat lag" }
    case "posture":
      return { intent: "warn", label: sentenceCase(row.posture_state) }
    case "firing":
      return { intent: "danger", label: "Alerts firing" }
  }
}

const EMPTY_HOSTNAMES: ReadonlyMap<string, string> = new Map()

export interface WorstDevicesListProps {
  variant: "lagging" | "leading"
  workspaceId: string
  posture: WorkspacePosture
  limit?: number
  /** device_id → hostname; unknown devices fall back to a short id. */
  hostnames?: ReadonlyMap<string, string>
}

export function WorstDevicesList({
  variant,
  workspaceId,
  posture,
  limit = 10,
  hostnames = EMPTY_HOSTNAMES,
}: WorstDevicesListProps) {
  if (variant === "lagging") {
    const rows = selectLagging(posture, limit)
    if (rows.length === 0) {
      return (
        <p
          className="py-3 text-xs text-muted-foreground"
          data-testid="worst-devices-list-empty"
        >
          No device alerts in this workspace.
        </p>
      )
    }
    return (
      <ul
        data-testid="worst-devices-list-lagging"
        className="flex flex-col divide-y divide-border/30"
      >
        {rows.map((row) => (
          <li key={row.device_id}>
            <Link
              href={`/workspaces/${workspaceId}/projects/${row.project_id}/devices?focus=${encodeURIComponent(row.device_id)}`}
              data-testid={`worst-devices-list-row-${row.device_id}`}
              className={cn(
                "flex items-center gap-3 py-2 text-sm",
                "hover:bg-accent/30 -mx-2 px-2 rounded transition-colors",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
              )}
            >
              <span
                className="min-w-0 flex-1 truncate text-xs text-foreground"
                title={row.device_id}
                data-testid={`worst-devices-list-name-${row.device_id}`}
              >
                {deviceLabel(row.device_id, hostnames)}
              </span>
              {row.critical_count > 0 && (
                <span className="shrink-0 rounded bg-red-500/15 px-1.5 py-0.5 text-xs font-medium text-red-700 dark:text-red-300">
                  {row.critical_count} crit
                </span>
              )}
              <span className="shrink-0 tabular-nums text-sm font-semibold text-foreground">
                {row.firing_count}
              </span>
              <span className="hidden shrink-0 text-xs tabular-nums text-muted-foreground sm:inline">
                {fmtRelative(row.last_seen_at)}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    )
  }

  const rows = selectLeading(posture, limit)
  if (rows.length === 0) {
    return (
      <p
        className="py-3 text-xs text-muted-foreground"
        data-testid="worst-devices-list-empty"
      >
        No leading signals in this workspace.
      </p>
    )
  }

  return (
    <ul
      data-testid="worst-devices-list-leading"
      className="flex flex-col divide-y divide-border/30"
    >
      {rows.map((row) => (
        <li key={row.device_id}>
          <Link
            href={`/workspaces/${workspaceId}/projects/${row.project_id}/devices?focus=${encodeURIComponent(row.device_id)}`}
            data-testid={`worst-devices-list-row-${row.device_id}`}
            className={cn(
              "flex items-center gap-3 py-2 text-sm",
              "hover:bg-accent/30 -mx-2 px-2 rounded transition-colors",
              "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
            )}
          >
            <span
              className="min-w-0 flex-1 truncate text-xs text-foreground"
              title={row.device_id}
              data-testid={`worst-devices-list-name-${row.device_id}`}
            >
              {deviceLabel(row.device_id, hostnames)}
            </span>
            <StatusBadge
              {...reasonStatus(row)}
              size="sm"
              className="shrink-0"
              data-reason={row.reason}
              testId={`worst-devices-list-reason-${row.device_id}`}
            />
            <span className="shrink-0 tabular-nums text-sm font-semibold text-foreground">
              {row.score.toFixed(2)}
            </span>
          </Link>
        </li>
      ))}
    </ul>
  )
}
