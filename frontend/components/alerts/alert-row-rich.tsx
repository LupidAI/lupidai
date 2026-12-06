"use client"
/**
 * Rich-row atoms for the project alerts list.
 *
 * Every component here is a pure display atom that takes the existing
 * `Alert` row from `api.alerts.list`.
 *
 * Atoms:
 *   - `<SevIndicator>` — colour-tinted dot + 4-letter severity tag,
 *     diminished + "ACKD" tag when the row is acked.
 *   - `<TypeCode>`     — 4-letter monospace code for `alert_type`.
 *     Custom-rule alerts render `RULE` on an indigo chip so the row's
 *     category axis matches the CUSTOM vector.
 *   - `<AlertSourceBadge>` — `rule` / `system` chip; tenant-rule chips
 *     deep-link to the originating alert rule.
 *   - `<StatusPill>`   — small status chip (only rendered for non-`open`
 *     statuses; keeps the row quiet during normal operation).
 *   - `<AgeMarker>`    — stale / overdue clock icon when an unacked row
 *     has sat too long for its severity tier.
 *
 * All atoms are pure: they own no data fetching. The only React state is
 * the 60s interval inside `<AgeMarker>` (auto-updates as the row ages).
 */
import { useEffect, useState } from "react"
import Link from "next/link"
import { Clock } from "lucide-react"

import { cn } from "@/lib/utils"
import type { Alert, AlertSeverity, AlertStatus } from "@/lib/types"
import {
  SEV,
  STATUS_CLASSES,
  STATUS_LABELS,
  atypeCode,
} from "@/components/alerts/severity-styles"

// ─── source detection ─────────────────────────────────────────────────

/**
 * Every fired alert carries a `source` marker in its `detail` JSON:
 * `"tenant_rule"` when a custom rule produced it, anything else (or
 * absent) is a built-in system rule.
 */
export type AlertSource = "tenant_rule" | "system"

export function alertSource(alert: Alert): AlertSource {
  const src = alert.detail?.source
  return src === "tenant_rule" ? "tenant_rule" : "system"
}

/** Originating rule_id for tenant-rule alerts (stamped into `detail`). */
export function alertRuleId(alert: Alert): string | null {
  const rid = alert.detail?.rule_id
  return typeof rid === "string" && rid !== "" ? rid : null
}

// ─── SevIndicator ─────────────────────────────────────────────────────

export function SevIndicator({
  severity,
  acked,
}: {
  severity: AlertSeverity
  acked: boolean
}): React.ReactElement {
  const s = SEV[severity]
  if (acked) {
    return (
      <span
        data-testid="sev-indicator-acked"
        className="inline-flex items-center gap-1.5 shrink-0"
      >
        <span className="h-1.5 w-1.5 rounded-full bg-muted-foreground/30 shrink-0" />
        <span className="text-xs font-mono text-fg-tertiary tracking-wider">
          ACKD
        </span>
      </span>
    )
  }
  return (
    <span
      data-testid={`sev-indicator-${severity}`}
      className="inline-flex items-center gap-1.5 shrink-0"
    >
      <span
        aria-hidden
        className={cn(
          "rounded-full shrink-0",
          severity === "critical"
            ? "h-2.5 w-2.5"
            : severity === "warning"
              ? "h-2 w-2"
              : "h-1.5 w-1.5 opacity-60",
          s.dot,
        )}
      />
      <span
        className={cn(
          "text-xs font-mono font-bold tracking-wider",
          s.badge,
        )}
      >
        {s.short}
      </span>
    </span>
  )
}

// ─── TypeCode ─────────────────────────────────────────────────────────

export function TypeCode({
  alertType,
  detail,
}: {
  alertType: string
  detail?: Record<string, unknown>
}): React.ReactElement {
  if (detail?.source === "tenant_rule") {
    return (
      <span
        data-testid="alert-type-rule"
        title="Produced by a custom alert rule"
        className={cn(
          "shrink-0 inline-flex items-center justify-center px-1.5 py-0.5 rounded-sm",
          "text-xs font-mono w-[3rem]",
          "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400",
          "border border-indigo-500/30",
        )}
      >
        RULE
      </span>
    )
  }
  return (
    <span
      data-testid={`alert-type-${alertType}`}
      className="shrink-0 inline-flex items-center text-xs font-mono tracking-wider w-[3rem] tabular-nums text-muted-foreground"
      title={alertType}
    >
      {atypeCode(alertType)}
    </span>
  )
}

// ─── AlertSourceBadge ─────────────────────────────────────────────────

export function AlertSourceBadge({
  alert,
}: {
  alert: Alert
}): React.ReactElement {
  const src = alertSource(alert)
  const ruleId = src === "tenant_rule" ? alertRuleId(alert) : null
  const cls = cn(
    "shrink-0 inline-flex items-center px-1.5 py-0.5 rounded-sm text-xs font-mono ",
    src === "tenant_rule"
      ? "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400"
      : "bg-zinc-500/10 text-zinc-600 dark:text-zinc-400",
  )
  const title =
    src === "tenant_rule"
      ? ruleId
        ? "Produced by a custom alert rule — view rule"
        : "Produced by a custom alert rule"
      : "Produced by a built-in system rule"
  if (ruleId) {
    return (
      <Link
        href={`/alert-rules/${encodeURIComponent(ruleId)}`}
        data-testid={`alert-source-${src}`}
        className={cn(cls, "hover:underline")}
        title={title}
        onClick={(e) => e.stopPropagation()}
      >
        rule
      </Link>
    )
  }
  return (
    <span data-testid={`alert-source-${src}`} className={cls} title={title}>
      {src === "tenant_rule" ? "rule" : "system"}
    </span>
  )
}

// ─── StatusPill ───────────────────────────────────────────────────────

export function StatusPill({
  status,
}: {
  status: AlertStatus
}): React.ReactElement {
  return (
    <span
      data-testid={`status-pill-${status}`}
      className={cn(
        "shrink-0 inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium",
        STATUS_CLASSES[status],
      )}
    >
      {STATUS_LABELS[status]}
    </span>
  )
}

// ─── AgeMarker ────────────────────────────────────────────────────────

/**
 * Stale / overdue clock indicator. Renders nothing while the row's age
 * sits inside the severity tier's healthy band; switches to amber once
 * the row crosses the `stale` threshold and rose once it crosses
 * `overdue`. Tier thresholds:
 *   - critical: stale 30 min, overdue 2 hr
 *   - warning + info: stale 2 hr, overdue 8 hr
 *
 * Re-evaluates on a 60s interval so the marker appears without a
 * navigation.
 */
export function AgeMarker({
  ts,
  severity,
  acked,
}: {
  ts: string
  severity: AlertSeverity
  acked: boolean
}): React.ReactElement | null {
  const [ageMs, setAgeMs] = useState(() => Date.now() - new Date(ts).getTime())
  useEffect(() => {
    const id = setInterval(
      () => setAgeMs(Date.now() - new Date(ts).getTime()),
      60_000,
    )
    return () => clearInterval(id)
  }, [ts])

  if (acked) return null
  const staleAt = severity === "critical" ? 30 * 60_000 : 2 * 3_600_000
  const overdueAt = severity === "critical" ? 2 * 3_600_000 : 8 * 3_600_000
  if (ageMs < staleAt) return null

  const h = Math.floor(ageMs / 3_600_000)
  const m = Math.floor((ageMs % 3_600_000) / 60_000)
  const ageLabel = h >= 1 ? `${h}h` : `${m}m`
  const isOverdue = ageMs >= overdueAt

  return (
    <span
      data-testid={`age-marker-${isOverdue ? "overdue" : "stale"}`}
      className={cn(
        "inline-flex items-center gap-0.5 text-xs font-mono shrink-0 tabular-nums",
        isOverdue ? "text-rose-500/60" : "text-amber-500/50",
      )}
      title={isOverdue ? "Overdue" : "Stale"}
    >
      <Clock className="h-3 w-3" aria-hidden />
      {ageLabel}
    </span>
  )
}
