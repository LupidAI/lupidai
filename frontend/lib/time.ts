/**
 * Time formatting utilities for the audit log.
 * Timezone-aware formatting.
 */

/** UTC or local timezone mode. */
export type TzMode = "utc" | "local"

/**
 * Format a full ISO datetime string respecting the given timezone mode.
 * Returns a human-readable full datetime string, e.g. "Apr 23, 2026, 14:32:01 UTC".
 */
export function formatWithTz(dateStr: string, tzMode: TzMode = "local"): string {
  const d = new Date(dateStr)
  if (isNaN(d.getTime())) return dateStr

  if (tzMode === "utc") {
    return d.toLocaleString("en-US", {
      timeZone: "UTC",
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }) + " UTC"
  }

  return d.toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  })
}

/**
 * Format only the time portion of an ISO datetime string (HH:MM:SS).
 * Used in pressure-map tooltips and other compact displays.
 */
export function formatTimeWithTz(dateStr: string, tzMode: TzMode = "local"): string {
  const d = new Date(dateStr)
  if (isNaN(d.getTime())) return dateStr

  if (tzMode === "utc") {
    return d.toLocaleTimeString("en-US", {
      timeZone: "UTC",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    })
  }

  return d.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  })
}

/**
 * U2 / X-4 — one time convention across audit and revisions: show the
 * operator's chosen zone (local by default, see `useTz`) and put the other
 * zone in the tooltip, so a value is never ambiguous.
 */
export function timeTooltip(dateStr: string, tzMode: TzMode = "local"): string {
  const d = new Date(dateStr)
  if (isNaN(d.getTime())) return dateStr
  return tzMode === "utc"
    ? `${formatWithTz(dateStr, "local")} (your local time)`
    : formatWithTz(dateStr, "utc")
}

/** U2 / X-4 — short label for the active zone, for column headers. */
export function tzLabel(tzMode: TzMode = "local"): string {
  return tzMode === "utc" ? "UTC" : "local time"
}
