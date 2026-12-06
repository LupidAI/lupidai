/**
 * Status registry — the single source of truth for "what colour / label /
 * icon does this state get" across the console (UX overhaul §2 principle 3,
 * §5 contract, UX-08).
 *
 * Before this module the console carried ~46 local tone maps, four severity
 * vocabularies (critical/warning/info, crit/warn, high/medium/low, …) and a
 * green "Low" severity. Everything that renders a status should now go
 * through:
 *
 *   - `statusFor(domain, value)` → `{ intent, label, icon }`
 *   - `SEVERITY_LEVELS`, `normalizeSeverity()`, `severityRank()`
 *   - `countIntent(n, positive)` — a count of 0 is always neutral
 *   - `INTENT_STYLES` / `intentClasses()` — Tailwind classes built from the
 *     `--status-{intent}-{fg,bg,border}` tokens in `app/globals.css`.
 *
 * Rules baked in here (do not work around them at call sites):
 *   - Green (`ok`) means healthy / allowed only. No severity is ever `ok`.
 *   - Unknown values degrade to `neutral` with a sentence-cased label, never
 *     to a guessed colour.
 *   - `pending` (awaiting a human) reuses the warn palette but always carries
 *     the clock icon, so it reads differently from a warning.
 */
import {
  Ban,
  CircleCheck,
  CircleDashed,
  CircleSlash,
  CircleX,
  Clock,
  CloudOff,
  Eye,
  Flag,
  Info,
  OctagonAlert,
  PauseCircle,
  RefreshCw,
  Rocket,
  ShieldCheck,
  ShieldX,
  TriangleAlert,
  Undo2,
  VolumeX,
  WifiOff,
  type LucideIcon,
} from "lucide-react"

// ─── Intents ───────────────────────────────────────────────────────────

export type Intent = "ok" | "warn" | "danger" | "info" | "neutral" | "pending"

export const INTENTS: readonly Intent[] = ["ok", "warn", "danger", "info", "neutral", "pending"]

export interface StatusInfo {
  intent: Intent
  label: string
  icon: LucideIcon
}

/** Default icon per intent, used when a mapping doesn't name its own. */
export const INTENT_ICONS: Record<Intent, LucideIcon> = {
  ok: CircleCheck,
  warn: TriangleAlert,
  danger: CircleX,
  info: Info,
  neutral: CircleDashed,
  pending: Clock,
}

/**
 * Tailwind classes per intent, built from the status tokens.
 *
 * Each `var(--status-…)` carries a fallback to the (already theme-remapped)
 * Tailwind palette so a status still reads correctly if the token is ever
 * missing (e.g. a test environment, or a theme that predates the tokens).
 * The fallback hue names also keep the class string greppable by family.
 */
export interface IntentStyle {
  /** Foreground (text / icon) colour. */
  fg: string
  /** Soft tinted background. */
  bg: string
  /** Matching 1px border colour. */
  border: string
  /** Solid dot / bar fill. */
  dot: string
  /** Solid fill with inverse text (critical severity, urgent states). */
  solid: string
}

export const INTENT_STYLES: Record<Intent, IntentStyle> = {
  ok: {
    fg: "text-[color:var(--status-ok-fg,var(--color-emerald-600))]",
    bg: "bg-[color:var(--status-ok-bg,color-mix(in_oklab,var(--color-emerald-500)_12%,transparent))]",
    border: "border-[color:var(--status-ok-border,color-mix(in_oklab,var(--color-emerald-500)_30%,transparent))]",
    dot: "bg-[color:var(--status-ok-fg,var(--color-emerald-500))]",
    solid:
      "bg-[color:var(--status-ok-fg,var(--color-emerald-600))] text-[color:var(--status-ok-bg,white)] border-[color:var(--status-ok-fg,var(--color-emerald-600))]",
  },
  warn: {
    fg: "text-[color:var(--status-warn-fg,var(--color-amber-600))]",
    bg: "bg-[color:var(--status-warn-bg,color-mix(in_oklab,var(--color-amber-500)_12%,transparent))]",
    border: "border-[color:var(--status-warn-border,color-mix(in_oklab,var(--color-amber-500)_30%,transparent))]",
    dot: "bg-[color:var(--status-warn-fg,var(--color-amber-500))]",
    solid:
      "bg-[color:var(--status-warn-fg,var(--color-amber-600))] text-[color:var(--status-warn-bg,white)] border-[color:var(--status-warn-fg,var(--color-amber-600))]",
  },
  danger: {
    fg: "text-[color:var(--status-danger-fg,var(--color-rose-600))]",
    bg: "bg-[color:var(--status-danger-bg,color-mix(in_oklab,var(--color-rose-500)_12%,transparent))]",
    border: "border-[color:var(--status-danger-border,color-mix(in_oklab,var(--color-rose-500)_30%,transparent))]",
    dot: "bg-[color:var(--status-danger-fg,var(--color-rose-500))]",
    solid:
      "bg-[color:var(--status-danger-fg,var(--color-rose-600))] text-[color:var(--status-danger-bg,white)] border-[color:var(--status-danger-fg,var(--color-rose-600))]",
  },
  info: {
    fg: "text-[color:var(--status-info-fg,var(--color-sky-600))]",
    bg: "bg-[color:var(--status-info-bg,color-mix(in_oklab,var(--color-sky-500)_12%,transparent))]",
    border: "border-[color:var(--status-info-border,color-mix(in_oklab,var(--color-sky-500)_30%,transparent))]",
    dot: "bg-[color:var(--status-info-fg,var(--color-sky-500))]",
    solid:
      "bg-[color:var(--status-info-fg,var(--color-sky-600))] text-[color:var(--status-info-bg,white)] border-[color:var(--status-info-fg,var(--color-sky-600))]",
  },
  neutral: {
    fg: "text-[color:var(--status-neutral-fg,var(--color-muted-foreground))]",
    bg: "bg-[color:var(--status-neutral-bg,var(--color-muted))]",
    border: "border-[color:var(--status-neutral-border,var(--color-border))]",
    dot: "bg-[color:var(--status-neutral-fg,var(--color-muted-foreground))]",
    solid:
      "bg-[color:var(--status-neutral-fg,var(--color-muted-foreground))] text-[color:var(--status-neutral-bg,var(--color-background))] border-[color:var(--status-neutral-fg,var(--color-muted-foreground))]",
  },
  // Pending = awaiting a human. Shares the warn palette; the clock icon
  // (INTENT_ICONS.pending) is what tells it apart from a warning.
  pending: {
    fg: "text-[color:var(--status-warn-fg,var(--color-amber-600))]",
    bg: "bg-[color:var(--status-warn-bg,color-mix(in_oklab,var(--color-amber-500)_12%,transparent))]",
    border: "border-[color:var(--status-warn-border,color-mix(in_oklab,var(--color-amber-500)_30%,transparent))]",
    dot: "bg-[color:var(--status-warn-fg,var(--color-amber-500))]",
    solid:
      "bg-[color:var(--status-warn-fg,var(--color-amber-600))] text-[color:var(--status-warn-bg,white)] border-[color:var(--status-warn-fg,var(--color-amber-600))]",
  },
}

export type IntentVariant = "soft" | "solid" | "outline" | "text"

/** Classes for an intent rendered as a soft pill, solid pill, outline or bare text. */
export function intentClasses(intent: Intent, variant: IntentVariant = "soft"): string {
  const s = INTENT_STYLES[intent]
  switch (variant) {
    case "solid":
      return `border ${s.solid}`
    case "outline":
      return `border bg-transparent ${s.border} ${s.fg}`
    case "text":
      return s.fg
    case "soft":
    default:
      return `border ${s.bg} ${s.border} ${s.fg}`
  }
}

// ─── Helpers ───────────────────────────────────────────────────────────

/**
 * "would_block" → "Would block", "FALSE-POSITIVE" → "False positive".
 * Local on purpose: `lib/humanize.ts` (W1-T6) owns the public helper.
 */
export function sentenceCase(value: string): string {
  const words = value
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_\-.]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase()
  if (!words) return "Unknown"
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function key(value: string): string {
  return value.trim().toLowerCase().replace(/[\s\-]+/g, "_")
}

/**
 * A count rendered as a status: 0 (or missing) is always neutral, any
 * non-zero value takes `positive`. Use for "3 blocked", "0 silent", etc.
 */
export function countIntent(n: number | null | undefined, positive: Intent): Intent {
  if (n === null || n === undefined || !Number.isFinite(n) || n === 0) return "neutral"
  return positive
}

// ─── Severity ──────────────────────────────────────────────────────────

/** The one severity scale, most severe first. */
export const SEVERITY_LEVELS = ["critical", "high", "medium", "low", "info"] as const
export type SeverityLevel = (typeof SEVERITY_LEVELS)[number]

const SEVERITY_ALIASES: Record<string, SeverityLevel> = {
  critical: "critical",
  crit: "critical",
  fatal: "critical",
  emergency: "critical",
  high: "high",
  warning: "high",
  warn: "high",
  error: "high",
  severe: "high",
  medium: "medium",
  med: "medium",
  moderate: "medium",
  low: "low",
  minor: "low",
  info: "info",
  informational: "info",
  notice: "info",
  debug: "info",
}

/**
 * Fold every severity vocabulary the backends emit onto `SEVERITY_LEVELS`.
 * crit → critical; warn / warning → high; med → medium. Unknown → null.
 */
export function normalizeSeverity(value: string | null | undefined): SeverityLevel | null {
  if (value === null || value === undefined) return null
  return SEVERITY_ALIASES[key(value)] ?? null
}

/** critical = 4 … info = 0; unknown = -1. Sort descending for "worst first". */
export function severityRank(value: string | null | undefined): number {
  const level = normalizeSeverity(value)
  if (level === null) return -1
  return SEVERITY_LEVELS.length - 1 - SEVERITY_LEVELS.indexOf(level)
}

/** Severity → status. Never `ok`: low is neutral grey, not green. */
export const SEVERITY_STATUS: Record<SeverityLevel, StatusInfo> = {
  critical: { intent: "danger", label: "Critical", icon: OctagonAlert },
  high: { intent: "danger", label: "High", icon: TriangleAlert },
  medium: { intent: "warn", label: "Medium", icon: TriangleAlert },
  low: { intent: "neutral", label: "Low", icon: Info },
  info: { intent: "info", label: "Info", icon: Info },
}

// ─── Domains ───────────────────────────────────────────────────────────

export type StatusDomain =
  | "outcome"
  | "severity"
  | "device_state"
  | "session_state"
  | "lease_state"
  | "workspace_state"
  | "revision_state"
  | "alert_status"

export const STATUS_DOMAINS: readonly StatusDomain[] = [
  "outcome",
  "severity",
  "device_state",
  "session_state",
  "lease_state",
  "workspace_state",
  "revision_state",
  "alert_status",
]

type Entry = readonly [Intent, string, LucideIcon?]
type Table = Record<string, Entry>

const OUTCOME: Table = {
  allow: ["ok", "Allowed", ShieldCheck],
  allowed: ["ok", "Allowed", ShieldCheck],
  permit: ["ok", "Allowed", ShieldCheck],
  permitted: ["ok", "Allowed", ShieldCheck],
  approved: ["ok", "Approved"],
  success: ["ok", "Succeeded"],
  succeeded: ["ok", "Succeeded"],
  deny: ["danger", "Blocked", ShieldX],
  denied: ["danger", "Blocked", ShieldX],
  blocked: ["danger", "Blocked", ShieldX],
  block: ["danger", "Blocked", ShieldX],
  forbid: ["danger", "Blocked", ShieldX],
  forbidden: ["danger", "Blocked", ShieldX],
  rejected: ["danger", "Rejected"],
  failure: ["danger", "Failed"],
  failed: ["danger", "Failed"],
  error: ["danger", "Error"],
  observed: ["info", "Observed", Eye],
  observe: ["info", "Observed", Eye],
  would_block: ["warn", "Would block", Eye],
  would_deny: ["warn", "Would block", Eye],
  redacted: ["warn", "Redacted"],
  masked: ["warn", "Masked"],
  flag: ["warn", "Flagged", Flag],
  flagged: ["warn", "Flagged", Flag],
  gap: ["warn", "Gap"],
  pending: ["pending", "Awaiting approval"],
  held: ["pending", "Awaiting approval"],
  escalated: ["pending", "Awaiting approval"],
  require_hitl: ["pending", "Awaiting approval"],
}

/** Substring fallback for compound outcomes ("denied_by_policy", …). Order matters. */
const OUTCOME_CONTAINS: readonly (readonly [string, string])[] = [
  ["would_block", "would_block"],
  ["denied", "denied"],
  ["deny", "denied"],
  ["blocked", "blocked"],
  ["forbid", "forbid"],
  ["reject", "rejected"],
  ["fail", "failure"],
  ["error", "error"],
  ["pending", "pending"],
  ["escalat", "escalated"],
  ["redact", "redacted"],
  ["allowed", "allowed"],
  ["allow", "allowed"],
  ["approved", "approved"],
  ["success", "success"],
]

const DEVICE_STATE: Table = {
  active: ["ok", "Active"],
  online: ["ok", "Online"],
  healthy: ["ok", "Active"],
  silent: ["warn", "Silent", VolumeX],
  offline: ["danger", "Offline", WifiOff],
  disconnected: ["danger", "Offline", WifiOff],
  stale_policy: ["warn", "Policy out of date", RefreshCw],
  stale: ["warn", "Policy out of date", RefreshCw],
  version_drift: ["warn", "Outdated engine", CloudOff],
  drift: ["warn", "Outdated engine", CloudOff],
  never_seen: ["neutral", "Never connected", CircleDashed],
  revoked: ["danger", "Revoked", Ban],
}

const SESSION_STATE: Table = {
  active: ["ok", "Active"],
  pending: ["pending", "Starting"],
  idle: ["warn", "Idle", PauseCircle],
  ended: ["neutral", "Ended", CircleSlash],
  terminated: ["neutral", "Ended", CircleSlash],
  closed: ["neutral", "Ended", CircleSlash],
  expired: ["neutral", "Expired", Clock],
  revoked: ["danger", "Revoked", Ban],
}

const LEASE_STATE: Table = {
  active: ["ok", "Active"],
  pending: ["pending", "Awaiting approval"],
  released: ["neutral", "Released", CircleSlash],
  expired: ["neutral", "Expired", Clock],
  revoked: ["danger", "Revoked", Ban],
  rotated: ["neutral", "Rotated", RefreshCw],
}

const WORKSPACE_STATE: Table = {
  active: ["ok", "Active"],
  provisioning: ["info", "Provisioning"],
  frozen: ["warn", "Frozen", PauseCircle],
  suspended: ["danger", "Suspended", Ban],
  archived: ["neutral", "Archived", CircleSlash],
  deleted: ["neutral", "Deleted", CircleSlash],
}

const REVISION_STATE: Table = {
  draft: ["neutral", "Draft"],
  proposed: ["neutral", "Proposed"],
  validating: ["info", "Validating"],
  simulating: ["info", "Simulating"],
  awaiting_approval: ["pending", "Needs approval"],
  approved: ["info", "Approved", CircleCheck],
  applied: ["info", "Applied", CircleCheck],
  rolling_out: ["info", "Rolling out", Rocket],
  live: ["ok", "Live"],
  rejected: ["danger", "Rejected"],
  invalid: ["danger", "Invalid"],
  rolled_back: ["warn", "Rolled back", Undo2],
  emergency_rolled_back: ["danger", "Emergency rollback", Undo2],
  superseded: ["neutral", "Superseded", CircleSlash],
  expired: ["neutral", "Expired", Clock],
  cancelled: ["neutral", "Cancelled", CircleSlash],
  canceled: ["neutral", "Cancelled", CircleSlash],
}

const ALERT_STATUS: Table = {
  open: ["danger", "Open", OctagonAlert],
  firing: ["danger", "Open", OctagonAlert],
  acked: ["warn", "Acknowledged", Eye],
  acknowledged: ["warn", "Acknowledged", Eye],
  investigating: ["warn", "Investigating", Eye],
  resolved: ["ok", "Resolved"],
  false_positive: ["neutral", "False positive", CircleSlash],
  suppressed: ["neutral", "Suppressed", VolumeX],
}

const TABLES: Record<Exclude<StatusDomain, "severity">, Table> = {
  outcome: OUTCOME,
  device_state: DEVICE_STATE,
  session_state: SESSION_STATE,
  lease_state: LEASE_STATE,
  workspace_state: WORKSPACE_STATE,
  revision_state: REVISION_STATE,
  alert_status: ALERT_STATUS,
}

/** Every value each domain knows, for tests and for filter pickers. */
export function knownValues(domain: StatusDomain): string[] {
  if (domain === "severity") return [...SEVERITY_LEVELS]
  return Object.keys(TABLES[domain])
}

function fromEntry(e: Entry): StatusInfo {
  return { intent: e[0], label: e[1], icon: e[2] ?? INTENT_ICONS[e[0]] }
}

function unknownStatus(value: string | null | undefined): StatusInfo {
  const raw = value === null || value === undefined ? "" : String(value)
  return { intent: "neutral", label: sentenceCase(raw), icon: INTENT_ICONS.neutral }
}

/**
 * The status of `value` in `domain`: `{ intent, label, icon }`.
 * Unknown values are neutral with a sentence-cased label.
 */
export function statusFor(domain: StatusDomain, value: string | null | undefined): StatusInfo {
  if (value === null || value === undefined || String(value).trim() === "") {
    return unknownStatus(value)
  }
  if (domain === "severity") {
    const level = normalizeSeverity(value)
    return level ? SEVERITY_STATUS[level] : unknownStatus(value)
  }
  const table = TABLES[domain]
  const k = key(value)
  const hit = table[k]
  if (hit) return fromEntry(hit)
  if (domain === "outcome") {
    for (const [needle, target] of OUTCOME_CONTAINS) {
      const t = table[target]
      if (k.includes(needle) && t) return fromEntry(t)
    }
  }
  return unknownStatus(value)
}
