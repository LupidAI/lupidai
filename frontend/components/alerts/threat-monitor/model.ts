/**
 * Project alerts page — shared model (W3-T5 split of the former
 * 3,700-line page). Pure helpers: alert origin, categories, grouping
 * ("signatures": one row per dedup key), windows and rate metrics.
 *
 * No React here so the page, the sections and the tests can all import
 * it without a render.
 */

import type { Alert, AlertSeverity } from "@/lib/types"
import { INTENT_STYLES, SEVERITY_STATUS, normalizeSeverity, type Intent, type SeverityLevel } from "@/lib/status"

// ─── Origin ────────────────────────────────────────────────────────────
//
// Every fired alert carries a `source` marker in its `detail` JSON:
// "tenant_rule" when a custom alert rule produced it, anything else (or
// absent) is a built-in system rule. The backend stores it in
// `alerts.detail` (no dedicated column), so we read `alert.detail.source`.

export type AlertSource = "tenant_rule" | "system"

export function alertSource(alert: Alert): AlertSource {
  return alert.detail?.source === "tenant_rule" ? "tenant_rule" : "system"
}

export function isRuleSourced(alert: Alert): boolean {
  return alert.detail?.source === "tenant_rule"
}

/** The originating rule_id, stamped into `detail` for custom-rule alerts. */
export function alertRuleId(alert: Alert): string | null {
  const rid = alert.detail?.rule_id
  return typeof rid === "string" && rid !== "" ? rid : null
}

/** The alert's firing window: [first_seen, last_seen], falling back to `ts`. */
export function evidenceWindow(alert: Alert): { from: string; to: string } {
  return { from: alert.first_seen_at ?? alert.ts, to: alert.last_seen_at ?? alert.ts }
}

/** Project-scoped audit deep link for an agent over a window. */
export function auditDeepLink(
  wsId: string,
  pId: string,
  agentId: string | null,
  win: { from: string; to: string },
): string {
  const p = new URLSearchParams()
  if (agentId) p.set("agent", agentId)
  p.set("from", win.from)
  p.set("to", win.to)
  return `/workspaces/${wsId}/projects/${pId}/audit?${p.toString()}`
}

export function alertRuleHref(wsId: string, pId: string, ruleId: string): string {
  return `/workspaces/${wsId}/projects/${pId}/alert-rules/${encodeURIComponent(ruleId)}`
}

// ─── Severity ──────────────────────────────────────────────────────────

/** Backend severity → the one scale (`critical` / `high` / `info`). */
export function severityLevel(sev: AlertSeverity): SeverityLevel {
  return normalizeSeverity(sev) ?? "info"
}

export function severityIntent(sev: AlertSeverity): Intent {
  return SEVERITY_STATUS[severityLevel(sev)].intent
}

export const SEVERITY_RANK: Record<AlertSeverity, number> = { critical: 0, warning: 1, info: 2 }

/**
 * Loading / error / ready state of the alerts query, shared by every
 * section so none of them claims "all clear" before the data has arrived
 * (Principle 10: loading and unavailable are designed states, never a
 * false success).
 */
export type AlertsDataState = "loading" | "error" | "ready"

/**
 * Mark colour for charts (bars, sparklines, heatmap cells). Derived from
 * the one status registry (`lib/status.ts`, Principle 3): `warning` folds
 * onto "High", which carries the danger intent, so its marks are the same
 * red as its badges and counts — never the amber that the registry
 * reserves for Medium. Where critical and high meet in one chart the
 * high segment is drawn as a lighter tint of the same hue (see
 * `tint()`), not a different hue.
 */
const INTENT_MARK: Record<Intent, string> = {
  ok: "var(--status-ok-fg)",
  warn: "var(--status-warn-fg)",
  danger: "var(--status-danger-fg)",
  info: "var(--status-info-fg)",
  neutral: "var(--status-neutral-fg)",
  pending: "var(--status-warn-fg)",
}

export const SEVERITY_MARK: Record<AlertSeverity, string> = {
  critical: INTENT_MARK[SEVERITY_STATUS.critical.intent],
  warning: INTENT_MARK[SEVERITY_STATUS[severityLevel("warning")].intent],
  info: INTENT_MARK[SEVERITY_STATUS.info.intent],
}

/** Registry text colour class for a backend severity (pairs with `SEVERITY_MARK`). */
export function severityTextClass(sev: AlertSeverity): string {
  return INTENT_STYLES[severityIntent(sev)].fg
}

/** `color-mix` tint of a mark colour (works with `var(...)` colours). */
export function tint(color: string, pct: number): string {
  const p = Math.max(0, Math.min(100, Math.round(pct)))
  return `color-mix(in oklab, ${color} ${p}%, transparent)`
}

export interface SeverityCounts {
  critical: number
  warning: number
  info: number
}

export function worstSeverity(c: SeverityCounts): AlertSeverity | null {
  if (c.critical > 0) return "critical"
  if (c.warning > 0) return "warning"
  if (c.info > 0) return "info"
  return null
}

// ─── Categories ────────────────────────────────────────────────────────
//
// Agent-governance taxonomy covering the alert types this platform emits.
// Heuristic name-matching means new alert_types land in a sensible bucket
// without code changes; unknown types fall through to "Other".

export type AlertCategoryId =
  | "CUSTOM"
  | "CONTAIN"
  | "POLICY"
  | "INTRUSION"
  | "DATA"
  | "IDENTITY"
  | "BEHAVIOR"
  | "OTHER"

export interface AlertCategory {
  id: AlertCategoryId
  name: string
  /** One-line plain-language description for tooltips. */
  description: string
  /** Matched against the lowercased alert_type — first hit wins. */
  pattern: RegExp
}

export const ALERT_CATEGORIES: readonly AlertCategory[] = [
  // CUSTOM is source-driven (detail.source === "tenant_rule"), never
  // alert_type-pattern-driven — the unreachable pattern satisfies the type.
  { id: "CUSTOM", name: "Custom rule", description: "Raised by an alert rule you wrote", pattern: /(?!)/ },
  { id: "CONTAIN", name: "Containment", description: "Kill switches, quarantines, decommissions and revocations", pattern: /(kill|decommission|quarantine|suspend|terminate|disable|revoke)/ },
  { id: "POLICY", name: "Policy enforcement", description: "Denied or blocked actions and capability violations", pattern: /(deny|block|violation|capability|policy|enforcement|action)/ },
  { id: "INTRUSION", name: "Intrusion attempt", description: "Prompt injection, jailbreaks and shadow agents", pattern: /(injection|jailbreak|prompt|shadow|spoof|hijack)/ },
  { id: "DATA", name: "Data plane", description: "PII, secrets, redaction and exfiltration", pattern: /(pii|redact|exfil|leak|sensitive|secret|data)/ },
  { id: "IDENTITY", name: "Identity", description: "Authentication, credential and token problems", pattern: /(auth|credential|login|token|mfa|session)/ },
  { id: "BEHAVIOR", name: "Behavior", description: "Unexpected tools, sequences and delegation depth", pattern: /(tool|sequence|seq|delegation|chain|anomal|unusual|deviation)/ },
  { id: "OTHER", name: "Other", description: "Alert types that fit no other category", pattern: /.*/ },
]

const CATEGORY_BY_ID = new Map<AlertCategoryId, AlertCategory>(ALERT_CATEGORIES.map((c) => [c.id, c]))

export function isAlertCategoryId(value: string | null | undefined): value is AlertCategoryId {
  return value != null && CATEGORY_BY_ID.has(value as AlertCategoryId)
}

export function categoryById(id: AlertCategoryId): AlertCategory {
  return CATEGORY_BY_ID.get(id) ?? ALERT_CATEGORIES[ALERT_CATEGORIES.length - 1]
}

/**
 * Source-aware classification: a custom-rule alert gets the CUSTOM
 * category and is never substring-classified by its operator-chosen
 * alert_type. System alerts use the pattern heuristic.
 */
export function categoryFor(alertType: string, detail?: Record<string, unknown>): AlertCategory {
  if (detail?.source === "tenant_rule") return categoryById("CUSTOM")
  const t = (alertType ?? "").toLowerCase()
  for (const c of ALERT_CATEGORIES) {
    if (c.id === "OTHER" || c.id === "CUSTOM") continue
    if (c.pattern.test(t)) return c
  }
  return categoryById("OTHER")
}

// ─── Grouping ("signatures") ───────────────────────────────────────────
//
// Alerts are grouped by `dedup_key` (fallback: alert_type + agent + title).
// Each group is one row in "Grouped alerts". Grouping is client-side over
// the fetched window — there is no server endpoint for it.

export const GROUP_PAGE_SIZE = 25

/** Sparkline window for a group row: the last 24 hours in 1-hour buckets. */
export const GROUP_SPARK_WINDOW_MS = 24 * 3_600_000

export interface AlertGroup {
  key: string
  alert_type: string
  category: AlertCategory
  title: string
  agent_id?: string
  severity: AlertSeverity
  /** Occurrence-weighted event count. */
  count: number
  acked: boolean
  firstSeen: number
  lastSeen: number
  /** Last hour vs prior hour, as a percentage delta capped at ±999. */
  velocityPct: number
  spark: number[]
  representative: Alert
  /** Every alert merged into this group — needed for bulk actions. */
  alerts: Alert[]
}

export type GroupSort = "velocity" | "severity" | "count" | "recent"

export const GROUP_SORTS: readonly { key: GroupSort; label: string }[] = [
  { key: "velocity", label: "Trend" },
  { key: "severity", label: "Severity" },
  { key: "count", label: "Count" },
  { key: "recent", label: "Recent" },
]

export function isGroupSort(value: string | null | undefined): value is GroupSort {
  return value === "velocity" || value === "severity" || value === "count" || value === "recent"
}

export function groupKey(a: Alert): string {
  if (a.dedup_key) return a.dedup_key
  return `${a.alert_type}|${a.agent_id ?? ""}|${a.title}`
}

export function occurrences(a: Alert): number {
  return Math.max(1, a.occurrence_count ?? 1)
}

/** Last-hour rate vs prior-hour rate as a percentage delta capped at ±999. */
export function computeVelocity(alerts: readonly Alert[], now: number): number {
  let last = 0
  let prev = 0
  const HR = 3_600_000
  for (const a of alerts) {
    const age = now - new Date(a.ts).getTime()
    if (age < 0 || age >= 2 * HR) continue
    if (age < HR) last += occurrences(a)
    else prev += occurrences(a)
  }
  if (prev === 0 && last === 0) return 0
  if (prev === 0) return 999
  const pct = ((last - prev) / prev) * 100
  return Math.max(-999, Math.min(999, Math.round(pct)))
}

export function buildGroups(alerts: readonly Alert[], now: number): AlertGroup[] {
  const groups = new Map<string, Alert[]>()
  for (const a of alerts) {
    const k = groupKey(a)
    const arr = groups.get(k) ?? []
    arr.push(a)
    groups.set(k, arr)
  }
  const out: AlertGroup[] = []
  for (const [k, arr] of groups) {
    arr.sort((x, y) => Date.parse(y.ts) - Date.parse(x.ts))
    const rep = arr.reduce(
      (best, cur) => (SEVERITY_RANK[cur.severity] < SEVERITY_RANK[best.severity] ? cur : best),
      arr[0],
    )
    const count = arr.reduce((s, a) => s + occurrences(a), 0)
    const firstSeen = Math.min(...arr.map((a) => Date.parse(a.first_seen_at ?? a.ts)))
    const lastSeen = Math.max(...arr.map((a) => Date.parse(a.last_seen_at ?? a.ts)))
    const acked = arr.every((a) => a.acked)
    const spark = Array.from({ length: 24 }, () => 0)
    for (const a of arr) {
      const age = now - new Date(a.ts).getTime()
      if (age < 0 || age >= GROUP_SPARK_WINDOW_MS) continue
      const idx = 23 - Math.min(23, Math.floor(age / 3_600_000))
      spark[idx] += occurrences(a)
    }
    out.push({
      key: k,
      alert_type: rep.alert_type,
      category: categoryFor(rep.alert_type, rep.detail),
      title: rep.title,
      agent_id: rep.agent_id,
      severity: rep.severity,
      count,
      acked,
      firstSeen,
      lastSeen,
      velocityPct: computeVelocity(arr, now),
      spark,
      representative: rep,
      alerts: arr,
    })
  }
  return out
}

export interface GroupFilters {
  showResolved: boolean
  category: AlertCategoryId | null
  severity: "all" | SeverityLevel
  search: string
}

export function filterGroups(groups: readonly AlertGroup[], f: GroupFilters): AlertGroup[] {
  let arr = [...groups]
  if (!f.showResolved) arr = arr.filter((g) => !g.acked)
  if (f.category) arr = arr.filter((g) => g.category.id === f.category)
  if (f.severity !== "all") arr = arr.filter((g) => severityLevel(g.severity) === f.severity)
  const q = f.search.trim().toLowerCase()
  if (q) {
    arr = arr.filter(
      (g) =>
        g.title.toLowerCase().includes(q) ||
        g.alert_type.toLowerCase().includes(q) ||
        (g.agent_id ?? "").toLowerCase().includes(q),
    )
  }
  return arr
}

export function sortGroups(groups: readonly AlertGroup[], sort: GroupSort): AlertGroup[] {
  const arr = [...groups]
  if (sort === "velocity") arr.sort((a, b) => b.velocityPct - a.velocityPct)
  else if (sort === "severity")
    arr.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.count - a.count)
  else if (sort === "count") arr.sort((a, b) => b.count - a.count)
  else if (sort === "recent") arr.sort((a, b) => b.lastSeen - a.lastSeen)
  return arr
}

// ─── Rate metrics ──────────────────────────────────────────────────────

/** Median time to resolve over the last 30 days, in ms; null when nothing resolved. */
export function medianTimeToResolve(alerts: readonly Alert[], now: number): number | null {
  const cutoff = now - 30 * 24 * 3_600_000
  const durations: number[] = []
  for (const a of alerts) {
    if (!a.acked || !a.acked_at) continue
    const ts = new Date(a.ts).getTime()
    if (ts < cutoff) continue
    durations.push(new Date(a.acked_at).getTime() - ts)
  }
  if (durations.length === 0) return null
  durations.sort((a, b) => a - b)
  return durations[Math.floor(durations.length / 2)]
}

/** Alerts per minute over the last five minutes. */
export function eventsPerMinute(alerts: readonly Alert[], now: number): number {
  const FIVE_MIN = 5 * 60_000
  const inWindow = alerts.filter((a) => now - new Date(a.ts).getTime() <= FIVE_MIN).length
  return inWindow / 5
}

/** Net new alerts: last hour minus the hour before. */
export function hourlyDelta(alerts: readonly Alert[], now: number): number {
  const last = alerts.filter((a) => now - new Date(a.ts).getTime() < 3_600_000).length
  const prev = alerts.filter((a) => {
    const age = now - new Date(a.ts).getTime()
    return age >= 3_600_000 && age < 7_200_000
  }).length
  return last - prev
}

export function fmtDuration(ms: number | null): string {
  if (ms === null) return "—"
  if (ms < 60_000) return `${Math.round(ms / 1000)}s`
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)} min`
  if (ms < 86_400_000) return `${(ms / 3_600_000).toFixed(1)} h`
  return `${(ms / 86_400_000).toFixed(1)} d`
}

/** "12s" / "4m" / "2h" / "3d" age from a millisecond delta. */
export function ageLabel(ms: number): string {
  const sec = Math.floor(Math.max(0, ms) / 1000)
  if (sec < 60) return `${sec}s`
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min}m`
  const hr = Math.floor(min / 60)
  if (hr < 24) return `${hr}h`
  return `${Math.floor(hr / 24)}d`
}
