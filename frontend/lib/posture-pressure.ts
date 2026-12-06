/**
 * posture-pressure
 *
 * Pure-fn aggregator that turns the dashboard's existing query responses
 * into a per-bucket "posture pressure" timeline + the discrete event
 * markers that ride on top of it.
 *
 *   pressure(t) =
 *     decisions(t)     × 0.20
 *   + denies(t)        × 0.45
 *   + criticalAlerts(t)× 6.0
 *   + warningAlerts(t) × 2.0
 *   + hitlEvents(t)    × 1.0
 *
 * Higher = worse.  The Pressure Atlas plots this as an altitude profile.
 */

import type { AuditEvent, Alert, HitlRequest, LeaseRecord } from "./types"

export interface PressureBucket {
  /** Bucket start (ms). */
  ts: number
  pressure: number
  decisions: number
  denies: number
  /** Stacked area split: allows + denies = decisions. */
  allows: number
  alertCritical: number
  alertWarning: number
  alertInfo: number
  hitl: number
  vault: number
}

export type PressureMarkerKind =
  | "alert-critical" | "alert-warning" | "alert-info"
  | "hitl" | "vault"

export interface PressureMarker {
  ts: number
  kind: PressureMarkerKind
  agentId?: string
  title: string
  href: string
}

export interface PressureSeries {
  fromMs: number
  toMs: number
  bucketMs: number
  buckets: PressureBucket[]
  markers: PressureMarker[]
  /** Peak pressure (used by renderer for normalisation). */
  peakPressure: number
  /** Peak decision count (for stacked-area normalisation). */
  peakDecisions: number
  /** Counts (for hover summary). */
  totals: {
    decisions: number
    denies: number
    allows: number
    alertCritical: number
    alertWarning: number
    alertInfo: number
    hitl: number
    vault: number
  }
}

export interface PressureInput {
  audit: AuditEvent[]
  alerts: Alert[]
  hitl: HitlRequest[]
  vault: LeaseRecord[]
  windowHours: number
}

const BUCKETS_TARGET = 144 // ~144 buckets per window — wide enough to read

export function buildPressureSeries(input: PressureInput): PressureSeries {
  const now = Date.now()
  const fromMs = now - input.windowHours * 60 * 60 * 1000
  const toMs = now
  const bucketMs = pickBucketMs(input.windowHours)
  const bucketCount = Math.max(1, Math.ceil((toMs - fromMs) / bucketMs))

  const buckets: PressureBucket[] = []
  for (let i = 0; i < bucketCount; i++) {
    buckets.push({
      ts: fromMs + i * bucketMs,
      pressure: 0,
      decisions: 0, denies: 0, allows: 0,
      alertCritical: 0, alertWarning: 0, alertInfo: 0,
      hitl: 0, vault: 0,
    })
  }
  const markers: PressureMarker[] = []
  const idxFor = (tsMs: number): number =>
    Math.min(bucketCount - 1, Math.max(0, Math.floor((tsMs - fromMs) / bucketMs)))

  // Audit
  for (const e of input.audit) {
    const ts = parseTs(e.ts)
    if (ts == null || ts < fromMs || ts > toMs) continue
    const b = buckets[idxFor(ts)]
    b.decisions++
    if (isDeny(e.outcome)) b.denies++
    else b.allows++
  }

  // Alerts
  for (const a of input.alerts) {
    const ts = parseTs(a.ts)
    if (ts == null || ts < fromMs || ts > toMs) continue
    const b = buckets[idxFor(ts)]
    if (a.severity === "critical")      b.alertCritical++
    else if (a.severity === "warning")  b.alertWarning++
    else                                b.alertInfo++
    markers.push({
      ts,
      kind: a.severity === "critical" ? "alert-critical"
           : a.severity === "warning" ? "alert-warning"
           : "alert-info",
      agentId: a.agent_id,
      title: a.title || a.alert_type,
      href: "/alerts",
    })
  }

  // HITL — only pending
  for (const h of input.hitl) {
    if (h.status !== "pending") continue
    const ts = parseTs(h.created_at)
    if (ts == null || ts < fromMs || ts > toMs) continue
    const b = buckets[idxFor(ts)]
    b.hitl++
    markers.push({
      ts, kind: "hitl",
      agentId: h.agent_id,
      title: `HITL · ${h.action}`,
      href: "/hitl",
    })
  }

  // Vault — active leases issued in window
  for (const v of input.vault) {
    if (v.status !== "active") continue
    const ts = parseTs(v.issued_at)
    if (ts == null || ts < fromMs || ts > toMs) continue
    const b = buckets[idxFor(ts)]
    b.vault++
    markers.push({
      ts, kind: "vault",
      agentId: v.agent_id,
      title: `Lease · ${v.cred_type}`,
      href: "/vault",
    })
  }

  // Compose pressure per bucket.
  let peakPressure = 0
  let peakDecisions = 0
  const totals = {
    decisions: 0, denies: 0, allows: 0,
    alertCritical: 0, alertWarning: 0, alertInfo: 0,
    hitl: 0, vault: 0,
  }
  for (const b of buckets) {
    b.pressure =
      b.decisions     * 0.20 +
      b.denies        * 0.45 +
      b.alertCritical * 6.0  +
      b.alertWarning  * 2.0  +
      b.hitl          * 1.0
    if (b.pressure > peakPressure)   peakPressure = b.pressure
    if (b.decisions > peakDecisions) peakDecisions = b.decisions
    totals.decisions += b.decisions
    totals.denies    += b.denies
    totals.allows    += b.allows
    totals.alertCritical += b.alertCritical
    totals.alertWarning  += b.alertWarning
    totals.alertInfo     += b.alertInfo
    totals.hitl    += b.hitl
    totals.vault   += b.vault
  }

  markers.sort((a, b) => a.ts - b.ts)

  return {
    fromMs, toMs, bucketMs,
    buckets, markers,
    peakPressure: peakPressure || 1,
    peakDecisions: peakDecisions || 1,
    totals,
  }
}

function pickBucketMs(hours: number): number {
  if (hours <= 12)  return Math.round(hours * 60 / BUCKETS_TARGET) * 60 * 1000   // ~5min
  if (hours <= 24)  return 10 * 60 * 1000
  if (hours <= 168) return 60 * 60 * 1000
  return 4 * 60 * 60 * 1000
}

function parseTs(s: string | null | undefined): number | null {
  if (!s) return null
  const t = Date.parse(s)
  return Number.isFinite(t) ? t : null
}

function isDeny(outcome: string | null | undefined): boolean {
  if (!outcome) return false
  const o = outcome.toLowerCase()
  return o === "deny" || o === "denied" || o === "blocked" || o === "block"
}
