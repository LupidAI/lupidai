/**
 * Lightweight, consistent date/time formatters.
 *
 * Using explicit `Intl.DateTimeFormat` options rather than toLocaleString()
 * ensures we get the same format regardless of the user's locale, which is
 * important for a security dashboard where timestamps need to be unambiguous.
 */

const DATE_FMT: Intl.DateTimeFormatOptions = {
  month: "short",
  day: "numeric",
  year: "numeric",
}

const TIME_FMT: Intl.DateTimeFormatOptions = {
  hour: "2-digit",
  minute: "2-digit",
}

const DATETIME_FMT: Intl.DateTimeFormatOptions = {
  ...DATE_FMT,
  ...TIME_FMT,
}

const DATETIME_FULL_FMT: Intl.DateTimeFormatOptions = {
  ...DATE_FMT,
  ...TIME_FMT,
  second: "2-digit",
}

/** "Mar 24, 2026, 02:45 PM" */
export function fmtDateTime(value: string | number | Date | null | undefined): string {
  if (value == null || value === "") return "—"
  const d = new Date(value as string | number | Date)
  if (isNaN(d.getTime())) return String(value)
  return d.toLocaleString(undefined, DATETIME_FMT)
}

/** "Mar 24, 2026" */
export function fmtDate(value: string | number | Date | null | undefined): string {
  if (value == null || value === "") return "—"
  const d = new Date(value as string | number | Date)
  if (isNaN(d.getTime())) return String(value)
  return d.toLocaleDateString(undefined, DATE_FMT)
}

/**
 * Lookback `from` cutoff as a full RFC3339 timestamp at the start of the day,
 * `lookbackDays` days ago (e.g. `"2026-05-22T00:00:00Z"`).
 *
 * The audit endpoints (`customer-tools` / `customer-sessions`) deserialize
 * `from` into `Option<DateTime<Utc>>` and reject a bare `YYYY-MM-DD` with a 400
 * ("premature end of input"). Emitting midnight-UTC keeps the window semantics
 * (start-of-day) identical to the old date-only string while parsing cleanly.
 *
 * Call once and memoize at the call site so the value (and any query key built
 * from it) stays stable across renders.
 */
export function lookbackFromISO(lookbackDays: number, now: number = new Date().getTime()): string {
  const dayMs = 24 * 60 * 60 * 1000
  return `${new Date(now - lookbackDays * dayMs).toISOString().slice(0, 10)}T00:00:00Z`
}

/** "02:45 PM" */
export function fmtTime(iso: string | Date): string {
  return new Date(iso).toLocaleTimeString(undefined, TIME_FMT)
}

/** "Mar 24, 2026, 02:45:30 PM" — for audit log where seconds matter */
export function fmtDateTimeFull(iso: string | Date): string {
  return new Date(iso).toLocaleString(undefined, DATETIME_FULL_FMT)
}

// Compact number formatter — turns 10000 → "10k", 1234567 → "1.2M".
// Uses Intl's compact notation for correct boundary rounding (so 999_999
// becomes "1M" rather than "1000k"), then normalises the SI prefix:
// lowercase `k` (kilo), uppercase `M` (mega), uppercase `B` (giga).
// We use `B` instead of `G` because operator dashboards in en-US treat
// "billion" as the conventional naming.
const COMPACT_NUMBER_FMT = new Intl.NumberFormat("en-US", {
  notation: "compact",
  compactDisplay: "short",
  maximumFractionDigits: 1,
})

/**
 * Compact integer display.  Examples:
 *   - 0       → "0"
 *   - 999     → "999"
 *   - 1_000   → "1k"
 *   - 1_234   → "1.2k"
 *   - 9_999   → "10k"
 *   - 100_000 → "100k"
 *   - 1.2M    → "1.2M"
 *   - 1.5B    → "1.5B"
 * Returns "—" for non-finite inputs so callers can pass undefined safely.
 */
export function fmtCompact(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "—"
  // Intl gives "1K"/"1M"/"1B" by default in en-US.  Lowercasing only `K`
  // is intentional: SI uses lowercase `k` for kilo (uppercase `K` is
  // Kelvin), but `M` and `B` are conventional capitals for million/billion.
  return COMPACT_NUMBER_FMT.format(n).replace(/K/g, "k")
}

/**
 * Compact relative-age label suitable for high-density tables. Returns
 * the smallest reasonable unit: `"12s"`, `"4m"`, `"2h"`, `"3d"`. Used by
 * `useRelTime` on the rich alerts row. Distinct from `fmtRelative`
 * (which is verbose: "2 min ago", "yesterday").
 */
export function relLabel(ts: string | number | Date): string {
  const ms = Date.now() - new Date(ts).getTime()
  if (ms < 10_000) return "just now"
  if (ms < 60_000) return `${Math.floor(ms / 1_000)}s`
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m`
  if (ms < 86_400_000) return `${Math.floor(ms / 3_600_000)}h`
  return `${Math.floor(ms / 86_400_000)}d`
}

/**
 * "Smart" absolute time — today renders as `"2:45 PM"`, prior days render
 * as `"Mar 24 · 2:45 PM"`. Used by tooltips on the rich alerts row to
 * surface the precise time without crowding the row.
 */
export function smartTime(ts: string | number | Date): string {
  const d = new Date(ts)
  const now = new Date()
  const time = d.toLocaleTimeString("en-US", {
    hour: "numeric",
    minute: "2-digit",
    hour12: true,
  })
  if (d.toDateString() === now.toDateString()) return time
  const date = d.toLocaleDateString("en-US", { month: "short", day: "numeric" })
  return `${date} · ${time}`
}

/** Relative time: "2 min ago", "just now", "3h ago", "yesterday" */
export function fmtRelative(value: string | number | Date | null | undefined): string {
  if (value == null || value === "") return "—"
  const d = new Date(value as string | number | Date)
  if (isNaN(d.getTime())) return String(value)
  const ms = Date.now() - d.getTime()
  if (ms < 30_000) return "just now"
  if (ms < 90_000) return "1 min ago"
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)} min ago`
  if (ms < 7_200_000) return "1 hr ago"
  if (ms < 86_400_000) return `${Math.round(ms / 3_600_000)} hr ago`
  if (ms < 172_800_000) return "yesterday"
  return fmtDate(value)
}
