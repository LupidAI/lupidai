/**
 * Detection Pressure Field: real-data layer.
 *
 * Pure helpers (no React, no `any`) that turn the alert-rule + audit
 * surface into the series the pressure field renders. The single most
 * important job here is reconciling the backtest contract: the TS type
 * `AlertRuleBacktestResponse` claims `{ sparkline: {hour,value}[] }` but
 * the backend actually emits `{ hourly_sparkline: {hour,events}[],
 * sample_windows, observed, threshold, ... }`. Reading the typed
 * accessor is a silent data-loss path (it is `undefined` at runtime), so
 * everything goes through `parseBacktest()` which reads the real keys
 * from `unknown` and tolerates either shape.
 */

import type { AlertRule, TimelineBucket } from "@/lib/types"

export type PressureRange = "24h" | "7d" | "30d"

export interface RangeWindow {
  from: string
  to: string
  /** Bucket for the tenant audit-timeline backbone (coarse). */
  bucket: "hour" | "day"
  /** Human label for the range pill / brief. */
  label: string
  /** Window length in ms (for x-axis scaling). */
  spanMs: number
}

const DAY_MS = 86_400_000

/** RFC3339 [from,to] + backbone bucket for a range selection. */
export function rangeWindow(range: PressureRange, now = Date.now()): RangeWindow {
  const span =
    range === "24h" ? DAY_MS : range === "7d" ? 7 * DAY_MS : 30 * DAY_MS
  return {
    from: new Date(now - span).toISOString(),
    to: new Date(now).toISOString(),
    bucket: range === "24h" ? "hour" : "day",
    label: range === "24h" ? "last 24h" : range === "7d" ? "last 7d" : "last 30d",
    spanMs: span,
  }
}

export interface SeriesPoint {
  /** epoch ms */
  t: number
  /** primary value (events) */
  v: number
  /** secondary value (denies), backbone only */
  d?: number
}

/** Tenant audit-timeline buckets → sorted points. Robust to bad rows. */
export function backboneSeries(buckets: TimelineBucket[]): SeriesPoint[] {
  const out: SeriesPoint[] = []
  for (const b of buckets) {
    const t = Date.parse(b.ts)
    if (!Number.isFinite(t)) continue
    out.push({
      t,
      v: Math.max(0, Number(b.events) || 0),
      d: Math.max(0, Number(b.denies) || 0),
    })
  }
  return out.sort((a, b) => a.t - b.t)
}

/** Normalised, type-safe view of a backtest regardless of wire shape. */
export interface BacktestView {
  points: SeriesPoint[]
  threshold: number
  observed: number
  wouldFire: boolean
  wouldFireCount: number
  /** epoch-ms of hourly buckets already over threshold ("hot"). */
  hotHours: number[]
  /** True when the window produced no audit activity at all. */
  empty: boolean
}

interface RawSparkPoint {
  hour?: unknown
  events?: unknown
  value?: unknown
}

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null
}

/** Parse a backend `hour` string ("2026-05-17 14:00:00" or RFC3339). */
function parseHour(h: unknown): number {
  if (typeof h !== "string") return NaN
  // ClickHouse emits "YYYY-MM-DD HH:MM:SS" (UTC, no tz) — make it ISO.
  const iso = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(h)
    ? h.replace(" ", "T") + "Z"
    : h
  return Date.parse(iso)
}

/**
 * Reconcile the backtest response. Reads the REAL backend keys
 * (`hourly_sparkline` w/ `events`, `sample_windows`, `observed`,
 * `threshold`) and falls back to the (incorrectly) typed
 * `sparkline`/`value` shape if that is all that is present. Returns
 * `null` only when the payload is unusable.
 */
export function parseBacktest(
  raw: unknown,
  fallbackThreshold: number,
): BacktestView | null {
  if (!isRecord(raw)) return null

  const sparkRaw =
    (Array.isArray(raw.hourly_sparkline) && raw.hourly_sparkline) ||
    (Array.isArray(raw.sparkline) && raw.sparkline) ||
    []

  const points: SeriesPoint[] = []
  for (const p of sparkRaw as RawSparkPoint[]) {
    const t = parseHour(p.hour)
    const v =
      typeof p.events === "number"
        ? p.events
        : typeof p.value === "number"
          ? p.value
          : Number(p.events ?? p.value)
    if (Number.isFinite(t) && Number.isFinite(v)) {
      points.push({ t, v: Math.max(0, v) })
    }
  }
  points.sort((a, b) => a.t - b.t)

  const threshold =
    typeof raw.threshold === "number" && Number.isFinite(raw.threshold)
      ? raw.threshold
      : fallbackThreshold

  const observed =
    typeof raw.observed === "number" && Number.isFinite(raw.observed)
      ? raw.observed
      : points.reduce((m, p) => Math.max(m, p.v), 0)

  const sampleWindows = Array.isArray(raw.sample_windows)
    ? (raw.sample_windows as RawSparkPoint[])
    : []
  const hotFromSamples = sampleWindows
    .map((s) => parseHour(s.hour))
    .filter((t) => Number.isFinite(t))
  const hotHours =
    hotFromSamples.length > 0
      ? hotFromSamples
      : points.filter((p) => p.v >= threshold).map((p) => p.t)

  return {
    points,
    threshold,
    observed,
    wouldFire:
      typeof raw.would_fire === "boolean"
        ? raw.would_fire
        : observed >= threshold,
    wouldFireCount:
      typeof raw.would_fire_count === "number"
        ? raw.would_fire_count
        : hotHours.length,
    hotHours,
    empty: points.length === 0,
  }
}

/** Classify a fetch error so the UI can fall back honestly. */
export function backtestUnavailableReason(err: unknown): string {
  const msg =
    err instanceof Error ? err.message : typeof err === "string" ? err : ""
  if (/clickhouse/i.test(msg)) {
    return "Temporal backtest needs the ClickHouse audit store (not configured)."
  }
  if (/4\d\d/.test(msg) || /invalid/i.test(msg)) {
    return `Backtest unavailable — ${msg || "rejected by the engine"}.`
  }
  return msg ? `Backtest unavailable — ${msg}.` : "Backtest unavailable."
}

const SENSITIVITY_LABEL = (r: AlertRule): string =>
  `${r.metric}${r.metric_arg ? `(${r.metric_arg})` : ""} ≥ ${r.threshold} / ${
    r.window_secs
  }s`

/**
 * A plain-English operator brief for a rule — the groups-page
 * `buildSectionLead` pattern. `view` is the parsed backtest when the
 * lane is expanded; otherwise the brief is built from the always-present
 * `firings` rollup + static fields only (no extra call).
 */
export function buildOperatorBrief(
  rule: AlertRule,
  range: RangeWindow,
  view: BacktestView | null,
): string {
  const sev = rule.action.severity
  const state = rule.enabled ? "enabled" : "disabled"
  const f = rule.firings
  const firedClause =
    f && f.count > 0
      ? `fired ${f.count}× (${f.total_occurrences} occurrences${
          f.open_count > 0 ? `, ${f.open_count} open` : ""
        })`
      : "never alerted"

  if (view && !view.empty) {
    const fireWin = view.hotHours.length
    return (
      `${rule.name} — ${sev}, ${state}. Observed peak ${Math.round(
        view.observed,
      )} vs ${SENSITIVITY_LABEL(rule)}; ` +
      (view.wouldFire
        ? `would fire in ${fireWin} window${fireWin === 1 ? "" : "s"} over the ${range.label}`
        : `stayed under threshold across the ${range.label}`) +
      `; ${firedClause}.`
    )
  }
  if (view && view.empty) {
    return `${rule.name} — ${sev}, ${state}. No audit activity in the ${range.label}; ${firedClause}.`
  }
  return `${rule.name} — ${sev}, ${state}. ${SENSITIVITY_LABEL(
    rule,
  )} over ${rule.plane}; ${firedClause}.`
}

/** Aggregate stats for the hero band (derived, never from data.total). */
export function ruleStats(rules: AlertRule[]) {
  const enabled = rules.filter((r) => r.enabled).length
  const fired = rules.filter((r) => (r.firings?.count ?? 0) > 0).length
  const open = rules.reduce((a, r) => a + (r.firings?.open_count ?? 0), 0)
  const critical = rules.filter(
    (r) => r.action.severity === "critical",
  ).length
  return {
    total: rules.length,
    enabled,
    disabled: rules.length - enabled,
    fired,
    open,
    critical,
  }
}

/**
 * Mirror of the Rust `resolve_plane` so the builder can warn LIVE
 * (while authoring) that a `plane: auto` rule will be
 * polled, not real-time. The server's `resolved_plane` is authoritative
 * for fetched rules; this powers the create/draft case. `exact` is not
 * exposed in the builder UI (defaults false), so the only auto→scheduled
 * triggers reachable here are window > 1h and a non-empty group_by.
 */
export interface PlaneResolution {
  plane: "streaming" | "scheduled"
  /** Effective scheduled poll cadence; null when streaming. */
  intervalSecs: number | null
}

export function resolvePlaneClient(d: {
  plane?: string | null
  window_secs: number
  group_by?: string | null
  schedule_secs?: number | null
}): PlaneResolution {
  if (d.plane === "streaming") return { plane: "streaming", intervalSecs: null }
  const scheduled =
    d.plane === "scheduled" ||
    d.window_secs > 3600 ||
    !!(d.group_by && d.group_by.trim() !== "")
  if (!scheduled) return { plane: "streaming", intervalSecs: null }
  const base =
    d.schedule_secs && d.schedule_secs > 0 ? d.schedule_secs : d.window_secs
  return {
    plane: "scheduled",
    intervalSecs: Math.min(86_400, Math.max(30, Math.round(base))),
  }
}

/** Human cadence: 90→"90s", 300→"5m", 7200→"2h". */
export function humanInterval(secs: number): string {
  if (secs % 3600 === 0) return `${secs / 3600}h`
  if (secs % 60 === 0) return `${secs / 60}m`
  return `${secs}s`
}
