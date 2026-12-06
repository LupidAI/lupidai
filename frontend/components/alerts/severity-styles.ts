/**
 * Severity + alert-status display tokens shared by the alerts list, the
 * firing detail page, the hot-firings rail and the project health card.
 *
 * UX-08: there is now ONE 5-level severity scale (`SEVERITY_LEVELS` in
 * `lib/status.ts`) built from the `--status-*` tokens:
 *
 *   critical → danger, solid      high → danger, soft
 *   medium   → warn,  soft        low  → neutral, soft      info → info, soft
 *
 * No severity is ever green. Every legacy key the backends still emit
 * (`warning`, `warn`, `crit`, `med`, …) is accepted and folded onto the
 * scale through `normalizeSeverity()`, so the old exports keep working:
 * `SEVERITY_CLASSES.warning` is the `high` palette.
 *
 * Also exposes `SEV`, the rich per-severity token bag, so the rich row UI
 * (`<AlertRowRich>`) can pick gutter / dot / hover / accent classes from a
 * single source.
 */
import type { AlertSeverity, AlertStatus } from "@/lib/types"
import {
  INTENT_STYLES,
  SEVERITY_LEVELS,
  SEVERITY_STATUS,
  intentClasses,
  normalizeSeverity,
  statusFor,
  type SeverityLevel,
} from "@/lib/status"

export { SEVERITY_LEVELS, normalizeSeverity, type SeverityLevel }

/** Every severity key accepted by the maps below: the 5-level scale plus the alert backend's `warning`. */
export type SeverityKey = SeverityLevel | AlertSeverity

/** The one palette, per level. */
export const SEVERITY_SCALE: Record<SeverityLevel, string> = {
  critical: intentClasses("danger", "solid"),
  high: intentClasses("danger", "soft"),
  medium: intentClasses("warn", "soft"),
  low: intentClasses("neutral", "soft"),
  info: intentClasses("info", "soft"),
}

/** Level for any severity string; unknown values render as `info`. */
export function severityLevel(value: string | null | undefined): SeverityLevel {
  return normalizeSeverity(value) ?? "info"
}

/** Pill classes for any severity string (legacy vocabularies included). */
export function severityClasses(value: string | null | undefined): string {
  return SEVERITY_SCALE[severityLevel(value)]
}

function byKey<T>(pick: (level: SeverityLevel, key: SeverityKey) => T): Record<SeverityKey, T> {
  const keys: SeverityKey[] = [...SEVERITY_LEVELS, "warning"]
  const out = {} as Record<SeverityKey, T>
  for (const k of keys) out[k] = pick(severityLevel(k), k)
  return out
}

/** Legacy export — pill classes keyed by severity (`warning` aliases `high`). */
export const SEVERITY_CLASSES: Record<SeverityKey, string> = byKey((level) => SEVERITY_SCALE[level])

/**
 * Labels keyed by severity. The scale labels are Critical/High/Medium/Low/Info;
 * the alert backend's own `warning` keeps its word so the alert surfaces
 * still name what the rule author chose (it is coloured as `high`).
 */
export const SEVERITY_LABELS: Record<SeverityKey, string> = byKey((level, k) =>
  k === "warning" ? "Warning" : SEVERITY_STATUS[level].label,
)

/** Alert-status pill classes (open → danger, investigating → warn, resolved → ok, …). */
export const STATUS_CLASSES: Record<AlertStatus, string> = {
  open: intentClasses(statusFor("alert_status", "open").intent),
  investigating: intentClasses(statusFor("alert_status", "investigating").intent),
  resolved: intentClasses(statusFor("alert_status", "resolved").intent),
  false_positive: intentClasses(statusFor("alert_status", "false_positive").intent),
  suppressed: intentClasses(statusFor("alert_status", "suppressed").intent),
}

export const STATUS_LABELS: Record<AlertStatus, string> = {
  open: statusFor("alert_status", "open").label,
  investigating: statusFor("alert_status", "investigating").label,
  resolved: statusFor("alert_status", "resolved").label,
  false_positive: statusFor("alert_status", "false_positive").label,
  suppressed: statusFor("alert_status", "suppressed").label,
}

/**
 * Per-severity display tokens used by the rich row UI. Each entry carries
 * a short code, an indicator-dot colour, a left-gutter accent, hover +
 * selected row backgrounds, a title weight, the badge text colour, and the
 * row's left-border accent.
 */
export interface SevTokens {
  short: string
  dot: string
  gutter: string
  rowHover: string
  rowSelected: string
  titleCls: string
  badge: string
  accent: string
}

const SHORT: Record<SeverityKey, string> = {
  critical: "CRIT",
  high: "HIGH",
  medium: "MED",
  low: "LOW",
  info: "INFO",
  warning: "WARN",
}

const LEVEL_TOKENS: Record<SeverityLevel, Omit<SevTokens, "short">> = {
  critical: {
    dot: INTENT_STYLES.danger.dot,
    gutter: INTENT_STYLES.danger.dot,
    rowHover: "hover:bg-[color:var(--status-danger-bg,var(--color-muted))]",
    rowSelected: "bg-[color:var(--status-danger-bg,var(--color-muted))]",
    titleCls: "text-foreground font-semibold",
    badge: INTENT_STYLES.danger.fg,
    accent: "border-l-[color:var(--status-danger-fg,var(--color-rose-500))]",
  },
  high: {
    dot: INTENT_STYLES.danger.dot,
    gutter: INTENT_STYLES.danger.dot,
    rowHover: "hover:bg-[color:var(--status-danger-bg,var(--color-muted))]",
    rowSelected: "bg-[color:var(--status-danger-bg,var(--color-muted))]",
    titleCls: "text-foreground font-medium",
    badge: INTENT_STYLES.danger.fg,
    accent: "border-l-[color:var(--status-danger-border,var(--color-rose-400))]",
  },
  medium: {
    dot: INTENT_STYLES.warn.dot,
    gutter: INTENT_STYLES.warn.dot,
    rowHover: "hover:bg-[color:var(--status-warn-bg,var(--color-muted))]",
    rowSelected: "bg-[color:var(--status-warn-bg,var(--color-muted))]",
    titleCls: "text-foreground font-medium",
    badge: INTENT_STYLES.warn.fg,
    accent: "border-l-[color:var(--status-warn-border,var(--color-amber-400))]",
  },
  low: {
    dot: INTENT_STYLES.neutral.dot,
    gutter: INTENT_STYLES.neutral.dot,
    rowHover: "hover:bg-muted/40",
    rowSelected: "bg-muted/60",
    titleCls: "text-foreground font-normal",
    badge: INTENT_STYLES.neutral.fg,
    accent: "border-l-[color:var(--status-neutral-border,var(--color-border))]",
  },
  info: {
    dot: INTENT_STYLES.info.dot,
    gutter: INTENT_STYLES.info.dot,
    rowHover: "hover:bg-muted/40",
    rowSelected: "bg-muted/60",
    titleCls: "text-foreground font-normal",
    badge: INTENT_STYLES.info.fg,
    accent: "border-l-[color:var(--status-info-border,var(--color-sky-400))]",
  },
}

export const SEV: Record<SeverityKey, SevTokens> = byKey((level, k) => ({
  short: SHORT[k],
  ...LEVEL_TOKENS[level],
}))

/**
 * 3-letter codes for built-in `alert_type` strings (rendered as a
 * monospace eyebrow on the rich row). Unknown types fall back to the
 * heuristic in `atypeCode()`.
 */
export const ATYPE_CODE: Record<string, string> = {
  prompt_injection_detected: "INJT",
  shadow_detected: "SHAD",
  capability_exceeded: "CAPX",
  policy_deny: "DENY",
  auth_failed: "AUTH",
  data_redacted: "DATA",
  unexpected_tool_use: "TOOL",
  data_exfiltration_attempt: "EXFL",
  policy_violation: "POLV",
  jailbreak_attempt: "JAIL",
  pii_detected: "PIID",
  suspicious_tool_sequence: "SSEQ",
  delegation_chain_depth: "DELG",
}

/** Heuristic short-code for an alert_type — used by the rich row's `TypeCode`. */
export function atypeCode(t: string): string {
  return ATYPE_CODE[t] ?? t.replace(/_/g, "").slice(0, 4).toUpperCase()
}
