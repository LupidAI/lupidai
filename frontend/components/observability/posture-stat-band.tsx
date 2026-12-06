"use client"

/**
 * 4-cell posture stat band (UX overhaul W3-T1, item 7).
 *
 * Cells, each a `StatTile` with `intent="auto"` (0 is neutral grey, a
 * non-zero value takes the alarm colour) that links to the filtered view
 * that owns the concept:
 *   - Open alerts            → `alerts?status=open`
 *   - Silent devices         → `agents?status=silent`
 *   - Policy out of date     → `agents?status=stale_policy`
 *   - Audit anomalies · 24h  → `audit?event_type=chain_break` (the param
 *                              `filtersFromSearchParams` already parses)
 *
 * Test-ids are unchanged: `posture-stat-band` and `posture-stat-<id>`.
 */
import { AlertTriangle, Clock, ShieldAlert, WifiOff, type LucideIcon } from "lucide-react"

import type { PostureStatBand as PostureStatBandData } from "@/lib/types"
import type { StatIntent } from "@/components/ui/stat-tile"
import { StatTile } from "@/components/ui/stat-tile"
import { StatGrid } from "@/components/dashboard/stat-grid"

export interface PostureStatBandProps {
  workspaceId: string
  band: PostureStatBandData
}

export type PostureStatCellId =
  | "open_alerts"
  | "silent_devices"
  | "stale_policy"
  | "audit_anomalies"

interface Cell {
  id: PostureStatCellId
  label: string
  value: number
  icon: LucideIcon
  positiveIntent: StatIntent
  caption: string
  href: string
}

function sumAlerts(map: PostureStatBandData["open_alerts_by_severity"]): number {
  return Object.values(map).reduce<number>((acc, n) => acc + (n ?? 0), 0)
}

/** The band's cells with their deep links — exported for tests. */
export function postureStatCells(workspaceId: string, band: PostureStatBandData): Cell[] {
  const base = `/workspaces/${workspaceId}`
  return [
    {
      id: "open_alerts",
      label: "Open alerts",
      value: sumAlerts(band.open_alerts_by_severity),
      icon: AlertTriangle,
      positiveIntent: "danger",
      caption: "Across all severities",
      href: `${base}/alerts?status=open`,
    },
    {
      id: "silent_devices",
      label: "Silent devices",
      value: band.silent_devices,
      icon: WifiOff,
      positiveIntent: "warn",
      caption: "No heartbeat recently",
      href: `${base}/agents?status=silent`,
    },
    {
      id: "stale_policy",
      label: "Policy out of date",
      value: band.stale_policy_devices,
      icon: Clock,
      positiveIntent: "warn",
      caption: "Devices not on the latest policy",
      href: `${base}/agents?status=stale_policy`,
    },
    {
      id: "audit_anomalies",
      label: "Audit anomalies · 24h",
      value: band.audit_anomalies_24h,
      icon: ShieldAlert,
      positiveIntent: "danger",
      caption: "Audit chain breaks",
      href: `${base}/audit?event_type=chain_break`,
    },
  ]
}

export function PostureStatBand({ workspaceId, band }: PostureStatBandProps) {
  const cells = postureStatCells(workspaceId, band)
  return (
    <StatGrid testId="posture-stat-band" className="sm:grid-cols-2 lg:grid-cols-4">
      {cells.map((cell) => (
        <StatTile
          key={cell.id}
          label={cell.label}
          value={cell.value}
          icon={cell.icon}
          intent="auto"
          positiveIntent={cell.positiveIntent}
          caption={cell.caption}
          href={cell.href}
          testId={`posture-stat-${cell.id}`}
        />
      ))}
    </StatGrid>
  )
}
