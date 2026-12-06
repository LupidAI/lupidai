"use client"

/**
 * ShieldHealthTab — Task 4.1 of the risk-driven observability page.
 *
 * Renders composite shield states (broken / quiet) sourced from
 * `RiskSelf.breakdown.shield.counts`. When both counts are zero we
 * render a healthy fallback instead.
 *
 * Backend axis: `crates/agentum-api/src/routes/observability_risk.rs`
 * (`counts_to_breakdown`) emits only `broken_count` + `quiet_count` for
 * the shield axis. The plan's `offline_count` branch is a plan defect
 * and is intentionally omitted here.
 */
import type { ReactElement } from "react"
import type { RiskSelf } from "@/lib/types"

export function ShieldHealthTab({ self }: { self: RiskSelf }): ReactElement {
  const counts = self.breakdown.shield.counts
  const broken = counts.broken_count ?? 0
  const quiet = counts.quiet_count ?? 0

  if (broken + quiet === 0) {
    return (
      <div
        data-testid="shield-state-healthy"
        className="rounded-md border border-emerald-500/20 bg-emerald-500/10 p-4 text-sm text-emerald-300"
      >
        All shields healthy.
      </div>
    )
  }

  return (
    <div className="space-y-2">
      {broken > 0 && (
        <Row testId="shield-state-broken" tone="red" label="Broken" count={broken} />
      )}
      {quiet > 0 && (
        <Row testId="shield-state-quiet" tone="amber" label="Quiet" count={quiet} />
      )}
    </div>
  )
}

function Row({
  testId,
  tone,
  label,
  count,
}: {
  testId: string
  tone: "red" | "amber"
  label: string
  count: number
}): ReactElement {
  const cls =
    tone === "red"
      ? "border-l-4 border-red-600 bg-red-500/10 text-red-300"
      : "border-l-4 border-amber-400 bg-amber-500/10 text-amber-300"
  return (
    <div data-testid={testId} className={`${cls} rounded-md p-3 text-sm`}>
      <span className="font-medium">{label}:</span> <span>{count}</span>
    </div>
  )
}
