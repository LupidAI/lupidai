"use client"
/**
 * RiskHeader — the risk lede at the top of the observability page.
 *
 *   - a band badge (Critical / High / Medium / Healthy) via StatusBadge
 *   - up to 4 non-zero count chips (devices / alerts / anomalies / approvals)
 *   - a band-change line computed from the SAME 24h series the sparkline
 *     draws (UX-23: the old copy said "no change in 24h" from
 *     `band_changed_at` alone while the sparkline visibly moved)
 *   - the 24h band sparkline
 *
 * Count keys mirror the actual backend JSON output emitted by
 * `crates/agentum-api/src/routes/observability_risk.rs`:
 *   shield  → broken_count, quiet_count
 *   alerts  → critical_count, high_count
 *   anomaly → new_capability_count
 *   hitl    → waiting_long_count
 */

import type { ReactElement } from "react"
import { Activity, Bell, Hourglass, ShieldOff, type LucideIcon } from "lucide-react"

import { StatusBadge } from "@/components/ui/status-badge"
import type { Intent } from "@/lib/status"
import { fmtRelative } from "@/lib/format"
import type { RiskBand, RiskSelf, SparklinePoint } from "@/lib/types"

const BAND: Record<RiskBand, { label: string; intent: Intent; solid: boolean; bar: string }> = {
  critical: { label: "Critical", intent: "danger", solid: true, bar: "bg-status-danger-fg" },
  high: { label: "High", intent: "danger", solid: false, bar: "bg-status-danger-fg/70" },
  medium: { label: "Medium", intent: "warn", solid: false, bar: "bg-status-warn-fg" },
  ok: { label: "Healthy", intent: "ok", solid: false, bar: "bg-status-ok-fg" },
}

const BAND_BORDER: Record<RiskBand, string> = {
  critical: "border-status-danger-border",
  high: "border-status-danger-border",
  medium: "border-status-warn-border",
  ok: "border-border",
}

interface Props {
  self: RiskSelf
}

export function RiskHeader({ self }: Props) {
  const band = BAND[self.band]
  const chips = buildChips(self)
  return (
    <div
      data-testid="risk-header"
      data-band={self.band}
      className={`rounded-lg border ${BAND_BORDER[self.band]} bg-card p-4 shadow-card`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <StatusBadge
            intent={band.intent}
            label={band.label}
            variant={band.solid ? "solid" : "soft"}
            size="md"
            testId="risk-band-pill"
          />
          <span data-testid="risk-band-changed" className="text-meta text-fg-secondary">
            {bandChangeText(self)}
          </span>
        </div>
        <div className="flex flex-wrap gap-2">{chips}</div>
      </div>
      <Sparkline points={self.sparkline_24h} />
    </div>
  )
}

function buildChips(self: RiskSelf): ReactElement[] {
  const out: ReactElement[] = []

  const s = self.breakdown.shield.counts
  const shieldTotal = (s.broken_count ?? 0) + (s.quiet_count ?? 0)
  if (shieldTotal > 0) {
    out.push(
      <Chip
        key="shield"
        testId="risk-chip-shield"
        icon={ShieldOff}
        count={shieldTotal}
        label={plural(shieldTotal, "device")}
        suffix="unhealthy"
      />,
    )
  }

  const a = self.breakdown.alerts.counts
  const alertsTotal = (a.critical_count ?? 0) + (a.high_count ?? 0)
  if (alertsTotal > 0) {
    out.push(
      <Chip
        key="alerts"
        testId="risk-chip-alerts"
        icon={Bell}
        count={alertsTotal}
        label={plural(alertsTotal, "alert")}
        suffix="high or critical"
      />,
    )
  }

  const an = self.breakdown.anomaly.counts
  const anomTotal = an.new_capability_count ?? 0
  if (anomTotal > 0) {
    out.push(
      <Chip
        key="anomaly"
        testId="risk-chip-anomaly"
        icon={Activity}
        count={anomTotal}
        label={anomTotal === 1 ? "anomaly" : "anomalies"}
      />,
    )
  }

  const h = self.breakdown.hitl.counts
  const hitlTotal = h.waiting_long_count ?? 0
  if (hitlTotal > 0) {
    out.push(
      <Chip
        key="hitl"
        testId="risk-chip-hitl"
        icon={Hourglass}
        count={hitlTotal}
        label={plural(hitlTotal, "approval")}
        suffix="waiting too long"
      />,
    )
  }

  return out
}

function plural(n: number, unit: string): string {
  return n === 1 ? unit : `${unit}s`
}

function Chip({
  testId,
  icon,
  count,
  label,
  suffix,
}: {
  testId: string
  icon: LucideIcon
  count: number
  label: string
  suffix?: string
}) {
  return (
    <StatusBadge
      intent="danger"
      icon={icon}
      testId={testId}
      label={
        <>
          <span className="tabular-nums">{count}</span> {label}
          {suffix && <span className="font-normal"> {suffix}</span>}
        </>
      }
    />
  )
}

/**
 * Number of band transitions in a 24h sparkline, and when the last one
 * happened. Exported for unit tests.
 */
export function sparklineTransitions(points: SparklinePoint[]): {
  count: number
  lastAt: string | null
} {
  let count = 0
  let lastAt: string | null = null
  for (let i = 1; i < points.length; i++) {
    if (points[i].band !== points[i - 1].band) {
      count += 1
      lastAt = points[i].ts
    }
  }
  return { count, lastAt }
}

/**
 * The band-change line, derived from the same series the sparkline draws
 * so the text can never contradict the chart. `band_changed_at` (the
 * server's precise timestamp) wins for "when"; the sparkline supplies "how
 * often" and backs the text up when the server timestamp is missing.
 * Exported for unit tests.
 */
export function bandChangeText(self: Pick<RiskSelf, "band_changed_at" | "sparkline_24h">): string {
  const { count, lastAt } = sparklineTransitions(self.sparkline_24h)
  const when = self.band_changed_at ?? lastAt
  if (count === 0 && !when) return "Risk band unchanged in the last 24h"
  if (count === 0 && when) return `Risk band changed ${fmtRelative(when)}`
  const times = count === 1 ? "once" : `${count} times`
  return when
    ? `Risk band changed ${times} in 24h, most recently ${fmtRelative(when)}`
    : `Risk band changed ${times} in 24h`
}

function Sparkline({ points }: { points: SparklinePoint[] }) {
  if (points.length === 0) {
    return (
      <div
        data-testid="risk-sparkline"
        className="mt-3 flex h-6 items-center justify-center rounded bg-surface-2"
      >
        <span className="text-meta text-fg-tertiary">No 24h history yet</span>
      </div>
    )
  }
  return (
    <div
      data-testid="risk-sparkline"
      role="img"
      aria-label={`Risk band over the last 24 hours, ${points.length} samples`}
      className="mt-3 flex h-6 overflow-hidden rounded"
    >
      {points.map((p, i) => (
        <span
          key={i}
          className={`${BAND[p.band].bar} flex-1`}
          title={`${BAND[p.band].label} at ${p.ts}`}
        />
      ))}
    </div>
  )
}
