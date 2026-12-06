"use client"

/**
 * Phase 1 Task 1.1 — workspace "Worst Devices" widget.
 *
 * Thin two-column container that mounts both `WorstDevicesList` variants
 * side-by-side on the workspace overview:
 *  - left  → `variant="lagging"` ("Most alerts"): top-10 devices by
 *            recent alert count, sourced from `posture.hot_firings`.
 *  - right → `variant="leading"` ("Trending suspicious"): top-10 devices
 *            by the D8 leading-indicator score (deny / drift / posture
 *            / firing). Inputs come from `posture.devices_health`,
 *            populated in Phase 2 — until then the leading variant shows
 *            its empty state. That is intentional.
 *
 * The widget keeps its historical `{ workspaceId, firings }` props so
 * `posture-dashboard.tsx` can keep passing `view.hot_firings`. We
 * synthesise the minimum `WorkspacePosture` shape needed by the list
 * (the leading variant only ever reads `posture.devices_health`).
 */
import { AlertTriangle, Flame } from "lucide-react"

import { EYEBROW_CLASS } from "@/components/page-header"
import type { FiringSummary, WorkspacePosture } from "@/lib/types"

import { WorstDevicesList } from "./worst-devices-list"

export interface WorstDevicesWidgetProps {
  workspaceId: string
  firings: FiringSummary[]
}

export function WorstDevicesWidget({
  workspaceId,
  firings,
}: WorstDevicesWidgetProps) {
  // The leading variant reads `posture.devices_health` only. Until Phase 2
  // wires that up the field is absent and the leading panel renders its
  // empty state — handled inside `WorstDevicesList`.
  const posture: WorkspacePosture = {
    stat_band: {
      open_alerts_by_severity: {},
      silent_devices: 0,
      stale_policy_devices: 0,
      audit_anomalies_24h: 0,
    },
    projects: [],
    hot_firings: firings,
  }

  return (
    <section
      data-testid="worst-devices-widget"
      className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4"
    >
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2" data-testid="worst-devices-lagging-panel">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="flex items-center gap-1.5 text-sm font-semibold text-foreground">
              <Flame className="size-3.5 text-red-500" aria-hidden />
              Most alerts
            </h2>
            <span className={EYEBROW_CLASS}>By alert count</span>
          </div>
          <WorstDevicesList
            variant="lagging"
            workspaceId={workspaceId}
            posture={posture}
          />
        </div>

        <div className="flex flex-col gap-2" data-testid="worst-devices-leading-panel">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="flex items-center gap-1.5 text-sm font-semibold text-foreground">
              <AlertTriangle className="size-3.5 text-amber-500" aria-hidden />
              Trending suspicious
            </h2>
            <span className={EYEBROW_CLASS}>Leading score</span>
          </div>
          <WorstDevicesList
            variant="leading"
            workspaceId={workspaceId}
            posture={posture}
          />
        </div>
      </div>
    </section>
  )
}
