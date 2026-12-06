"use client"

/**
 * EventVolumeBar — a 48px stacked histogram of events over time, by outcome.
 *
 * Sits above an event list (explorer, project activity) and answers "when did
 * things happen, and how much of it was blocked" at a glance. Bars are a
 * recharts `BarChart` stacked by outcome in status colours. Raw outcomes are
 * classified by the status registry (`statusFor("outcome", …)` in
 * `lib/status.ts`), so a bar segment always agrees with the badge the event
 * list shows: danger → blocked, warn → would block, pending → awaiting
 * approval, info → observed, ok → allowed, neutral → other.
 *
 * Awaiting approval shares the warn palette (the registry's rule), so on the
 * bar it merges with "would block" into one amber block; the tooltip (which
 * marks it with the registry's clock icon) and the sr-only table keep the two
 * counts apart.
 *
 * Interaction lives in a transparent overlay of one cell per bucket:
 *  - hover or focus shows a tooltip with the bucket's time range and counts;
 *  - with `onBrush`, dragging across buckets (or a single click) calls
 *    `onBrush(fromIso, toIso)`; from the keyboard, the buckets are a single
 *    tab stop (roving tabindex): ←/→ move, Shift+←/→ extend, Home/End jump,
 *    Enter/Space apply, Esc clears the selection.
 * An sr-only table mirrors the series.
 *
 * `bucketEvents(events, n)` turns raw `{ts, outcome}` rows into the
 * `buckets` this component draws.
 */

import {
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type KeyboardEvent,
  type PointerEvent,
} from "react"
import { Clock } from "lucide-react"
import { Bar, BarChart, ResponsiveContainer } from "recharts"

import { Skeleton } from "@/components/ui/skeleton"
import { statusFor, type Intent } from "@/lib/status"
import { cn } from "@/lib/utils"
import { INTENT_COLOR_VARS, useCssColors } from "@/components/charts/sparkline"

// ── Outcomes ────────────────────────────────────────────────────────────

/** Bottom-to-top stacking order: the worst outcome sits on the baseline. */
export const VOLUME_OUTCOMES = [
  "blocked",
  "would_block",
  "pending",
  "observed",
  "allowed",
  "other",
] as const

export type VolumeOutcome = (typeof VOLUME_OUTCOMES)[number]

export const VOLUME_OUTCOME_LABELS: Record<VolumeOutcome, string> = {
  blocked: "Blocked / failed",
  would_block: "Would block / flagged",
  pending: "Awaiting approval",
  observed: "Observed",
  allowed: "Allowed",
  other: "Other",
}

const OUTCOME_COLOR_VARS = {
  blocked: INTENT_COLOR_VARS.danger,
  would_block: INTENT_COLOR_VARS.warn,
  // Shares warn (lib/status.ts rule); told apart by label, not hue.
  pending: INTENT_COLOR_VARS.pending,
  observed: INTENT_COLOR_VARS.info,
  allowed: INTENT_COLOR_VARS.ok,
  other: INTENT_COLOR_VARS.neutral,
} satisfies Record<VolumeOutcome, { name: string; fallback: string }>

/** Registry intent → stacked series. The registry decides; this only buckets. */
const SERIES_FOR_INTENT: Record<Intent, VolumeOutcome> = {
  danger: "blocked",
  warn: "would_block",
  pending: "pending",
  info: "observed",
  ok: "allowed",
  neutral: "other",
}

/**
 * Map a raw outcome / decision string onto one of the stacked series, via the
 * one status registry (`statusFor("outcome", raw)`), so compound values such
 * as "denied_by_policy" or "require_hitl" land where the event list's badge
 * says they belong.
 */
export function normalizeVolumeOutcome(raw: string | null | undefined): VolumeOutcome {
  return SERIES_FOR_INTENT[statusFor("outcome", raw).intent]
}

// ── Bucketing ───────────────────────────────────────────────────────────

export interface VolumeBucket {
  /** ISO start of the bucket (inclusive). */
  start: string
  /** ISO end of the bucket (exclusive, except the last bucket). */
  end: string
  counts: Partial<Record<VolumeOutcome, number>>
}

export interface BucketRange {
  from: string | number | Date
  to: string | number | Date
}

function toMs(v: string | number | Date): number {
  if (v instanceof Date) return v.getTime()
  if (typeof v === "number") return v
  return Date.parse(v)
}

/** Half-width of the window used when every event shares one timestamp. */
const SINGLE_INSTANT_PAD_MS = 30_000

/**
 * Split events into `buckets` equal time slices.
 *
 * - The range is `range` when given, otherwise the min..max event time.
 *   Events outside an explicit range, and rows with an unparseable `ts`, are
 *   skipped.
 * - The max timestamp lands in the last bucket (the range end is inclusive).
 * - If every event shares one instant, the range is that instant ± 30s.
 * - No usable events and no range → `[]`. An explicit empty or inverted
 *   range → `[]`. With a range and no events → `buckets` empty slices.
 * - `buckets` is floored and clamped to ≥ 1 (non-finite → 48).
 */
export function bucketEvents(
  events: ReadonlyArray<{ ts: string; outcome: string }>,
  buckets = 48,
  range?: BucketRange,
): VolumeBucket[] {
  const n = Number.isFinite(buckets) ? Math.max(1, Math.floor(buckets)) : 48

  const parsed: Array<{ t: number; outcome: VolumeOutcome }> = []
  for (const e of events) {
    const t = Date.parse(e.ts)
    if (Number.isFinite(t)) parsed.push({ t, outcome: normalizeVolumeOutcome(e.outcome) })
  }

  let from: number
  let to: number
  if (range) {
    from = toMs(range.from)
    to = toMs(range.to)
    if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) return []
  } else {
    if (parsed.length === 0) return []
    from = Infinity
    to = -Infinity
    for (const p of parsed) {
      if (p.t < from) from = p.t
      if (p.t > to) to = p.t
    }
    if (to === from) {
      from -= SINGLE_INSTANT_PAD_MS
      to += SINGLE_INSTANT_PAD_MS
    }
  }

  const width = (to - from) / n
  const out: VolumeBucket[] = Array.from({ length: n }, (_, i) => ({
    start: new Date(from + i * width).toISOString(),
    end: new Date(i === n - 1 ? to : from + (i + 1) * width).toISOString(),
    counts: {},
  }))

  for (const p of parsed) {
    if (p.t < from || p.t > to) continue
    const idx = Math.min(n - 1, Math.floor((p.t - from) / width))
    const counts = out[idx].counts
    counts[p.outcome] = (counts[p.outcome] ?? 0) + 1
  }
  return out
}

export function bucketTotal(b: VolumeBucket): number {
  let total = 0
  for (const k of VOLUME_OUTCOMES) total += b.counts[k] ?? 0
  return total
}

// ── Formatting ──────────────────────────────────────────────────────────

const subscribeNoop = () => () => {}

/** True only on the client after hydration (avoids locale/timezone mismatches). */
function useIsClient(): boolean {
  return useSyncExternalStore(
    subscribeNoop,
    () => true,
    () => false,
  )
}

function makeFormatter(buckets: readonly VolumeBucket[], isClient: boolean) {
  if (!isClient || buckets.length === 0) {
    return (iso: string) => iso.replace("T", " ").replace(/:\d\d\.\d{3}Z$/, " UTC")
  }
  const span = Date.parse(buckets[buckets.length - 1].end) - Date.parse(buckets[0].start)
  const sameDay = span <= 36 * 3_600_000
  const fmt = new Intl.DateTimeFormat(undefined, {
    ...(sameDay ? {} : { month: "short", day: "numeric" }),
    hour: "2-digit",
    minute: "2-digit",
  })
  return (iso: string) => fmt.format(new Date(iso))
}

function describeCounts(b: VolumeBucket): string {
  const total = bucketTotal(b)
  const parts = VOLUME_OUTCOMES.filter((k) => (b.counts[k] ?? 0) > 0).map(
    (k) => `${b.counts[k]} ${VOLUME_OUTCOME_LABELS[k].toLowerCase()}`,
  )
  const head = `${total} event${total === 1 ? "" : "s"}`
  return parts.length > 0 ? `${head}: ${parts.join(", ")}` : head
}

// ── Component ───────────────────────────────────────────────────────────

interface EventVolumeBarProps {
  buckets: readonly VolumeBucket[]
  /** Called with the ISO start of the first and end of the last selected bucket. */
  onBrush?: (fromIso: string, toIso: string) => void
  /** Pixel height of the bars. Default 48. */
  height?: number
  loading?: boolean
  /** Accessible name, e.g. "Event volume, last 24 hours". */
  label?: string
  className?: string
  testId?: string
}

type Range = readonly [number, number]

function ordered(r: Range): Range {
  return r[0] <= r[1] ? r : [r[1], r[0]]
}

function bucketIndexFromEvent(e: PointerEvent<HTMLElement>): number | null {
  const target = e.target
  if (!(target instanceof Element)) return null
  const cell = target.closest<HTMLElement>("[data-bucket-index]")
  if (!cell) return null
  const idx = Number(cell.dataset.bucketIndex)
  return Number.isInteger(idx) ? idx : null
}

export function EventVolumeBar({
  buckets,
  onBrush,
  height = 48,
  loading = false,
  label = "Event volume",
  className,
  testId = "event-volume-bar",
}: EventVolumeBarProps) {
  const colors = useCssColors(OUTCOME_COLOR_VARS)
  const isClient = useIsClient()
  const format = useMemo(() => makeFormatter(buckets, isClient), [buckets, isClient])
  const n = buckets.length

  const [hoverIdx, setHoverIdx] = useState<number | null>(null)
  const [focusIdx, setFocusIdx] = useState<number>(() => Math.max(0, n - 1))
  const [hasFocus, setHasFocus] = useState(false)
  const [selection, setSelection] = useState<Range | null>(null)
  const [dragAnchor, setDragAnchor] = useState<number | null>(null)
  const [kbAnchor, setKbAnchor] = useState<number | null>(null)
  const cellRefs = useRef<Array<HTMLButtonElement | null>>([])

  // Keep the roving index in range when the bucket count changes.
  const safeFocusIdx = Math.min(focusIdx, Math.max(0, n - 1))

  const chartData = useMemo(
    () =>
      buckets.map((b, i) => {
        const row: Record<string, number> = { i }
        for (const k of VOLUME_OUTCOMES) row[k] = b.counts[k] ?? 0
        return row
      }),
    [buckets],
  )
  const present = useMemo(
    () => VOLUME_OUTCOMES.filter((k) => buckets.some((b) => (b.counts[k] ?? 0) > 0)),
    [buckets],
  )

  const commit = (r: Range) => {
    if (!onBrush || n === 0) return
    const [a, b] = ordered(r)
    const first = buckets[Math.max(0, a)]
    const last = buckets[Math.min(n - 1, b)]
    if (first && last) onBrush(first.start, last.end)
  }

  // Finish a drag wherever the pointer is released (even outside the chart).
  useEffect(() => {
    if (dragAnchor == null) return
    const up = () => {
      if (selection) commit(selection)
      setDragAnchor(null)
      setSelection(null)
    }
    window.addEventListener("pointerup", up)
    window.addEventListener("pointercancel", up)
    return () => {
      window.removeEventListener("pointerup", up)
      window.removeEventListener("pointercancel", up)
    }
  })

  if (loading) {
    return (
      <Skeleton
        className={cn("w-full", className)}
        style={{ height }}
        data-testid={`${testId}-loading`}
      />
    )
  }

  if (n === 0) {
    return (
      <div
        className={cn(
          "flex w-full items-center justify-center rounded-md border border-dashed border-border font-sans text-meta text-fg-tertiary",
          className,
        )}
        style={{ height }}
        data-testid={`${testId}-empty`}
      >
        No events in this range
      </div>
    )
  }

  const interactive = Boolean(onBrush)
  const sel = selection ? ordered(selection) : null
  const activeIdx = hoverIdx ?? (hasFocus ? safeFocusIdx : null)
  const active = activeIdx != null ? buckets[activeIdx] : null

  const moveFocus = (next: number) => {
    const clamped = Math.min(n - 1, Math.max(0, next))
    setFocusIdx(clamped)
    cellRefs.current[clamped]?.focus()
    return clamped
  }

  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
    const step = (delta: number) => {
      e.preventDefault()
      const next = moveFocus(safeFocusIdx + delta)
      if (e.shiftKey) {
        const anchor = kbAnchor ?? safeFocusIdx
        setKbAnchor(anchor)
        setSelection([anchor, next])
      } else {
        setKbAnchor(null)
        setSelection(null)
      }
    }
    switch (e.key) {
      case "ArrowRight":
        step(1)
        break
      case "ArrowLeft":
        step(-1)
        break
      case "Home":
        step(-n)
        break
      case "End":
        step(n)
        break
      case "Enter":
      case " ":
        e.preventDefault()
        commit(selection ?? [safeFocusIdx, safeFocusIdx])
        setKbAnchor(null)
        setSelection(null)
        break
      case "Escape":
        setKbAnchor(null)
        setSelection(null)
        break
    }
  }

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (!interactive || e.button > 0) return
    const idx = bucketIndexFromEvent(e)
    if (idx == null) return
    e.preventDefault()
    setDragAnchor(idx)
    setSelection([idx, idx])
    setFocusIdx(idx)
  }

  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const idx = bucketIndexFromEvent(e)
    if (idx == null) return
    if (idx !== hoverIdx) setHoverIdx(idx)
    if (dragAnchor != null) setSelection([dragAnchor, idx])
  }

  // Tooltip placement: centred over the bucket, pinned to an edge near the ends.
  const tooltipStyle = (() => {
    if (activeIdx == null) return undefined
    const centre = ((activeIdx + 0.5) / n) * 100
    if (centre < 15) return { left: 0 }
    if (centre > 85) return { right: 0 }
    return { left: `${centre}%`, transform: "translateX(-50%)" }
  })()

  return (
    <div
      className={cn("relative w-full select-none", className)}
      data-testid={testId}
    >
      <div
        aria-hidden
        className="absolute inset-0 border-b border-border"
        style={{ height }}
      >
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={chartData}
            margin={{ top: 0, right: 0, bottom: 0, left: 0 }}
            barCategoryGap="12%"
          >
            {present.map((k) => (
              <Bar
                key={k}
                dataKey={k}
                stackId="volume"
                fill={colors[k]}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>

      <div
        role={interactive ? "toolbar" : undefined}
        aria-label={interactive ? `${label}. Select a time range` : undefined}
        aria-orientation={interactive ? "horizontal" : undefined}
        className={cn("relative flex w-full", interactive && "cursor-crosshair")}
        style={{ height }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerLeave={() => setHoverIdx(null)}
        data-testid={`${testId}-cells`}
      >
        {buckets.map((b, i) => {
          const selected = sel != null && i >= sel[0] && i <= sel[1]
          const cellClass = cn(
            "h-full min-w-0 flex-1 rounded-[2px] outline-none",
            selected
              ? "bg-status-info-fg/20"
              : i === activeIdx && "bg-foreground/5",
            interactive && "focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
          )
          return interactive ? (
            <button
              key={i}
              ref={(el) => {
                cellRefs.current[i] = el
              }}
              type="button"
              data-bucket-index={i}
              data-selected={selected || undefined}
              data-testid={`${testId}-bucket-${i}`}
              tabIndex={i === safeFocusIdx ? 0 : -1}
              aria-label={`${format(b.start)} to ${format(b.end)}: ${describeCounts(b)}`}
              aria-pressed={selected}
              className={cellClass}
              onKeyDown={onKeyDown}
              onFocus={() => {
                setFocusIdx(i)
                setHasFocus(true)
              }}
              onBlur={() => setHasFocus(false)}
            />
          ) : (
            <div
              key={i}
              data-bucket-index={i}
              data-testid={`${testId}-bucket-${i}`}
              className={cellClass}
            />
          )
        })}
      </div>

      {active && (
        <div
          aria-hidden
          data-testid={`${testId}-tooltip`}
          className="pointer-events-none absolute bottom-full z-10 mb-1.5 min-w-40 rounded-md border border-border bg-popover px-2.5 py-2 font-sans text-meta text-popover-foreground shadow-md"
          style={tooltipStyle}
        >
          <div className="mb-1 font-medium text-foreground">
            {format(active.start)} – {format(active.end)}
          </div>
          {bucketTotal(active) === 0 ? (
            <div className="text-fg-tertiary">No events</div>
          ) : (
            <ul className="flex flex-col gap-0.5">
              {VOLUME_OUTCOMES.filter((k) => (active.counts[k] ?? 0) > 0).map((k) => (
                <li key={k} className="flex items-center gap-1.5">
                  {k === "pending" ? (
                    <Clock
                      aria-hidden
                      className="size-2.5 shrink-0"
                      style={{ color: colors[k] }}
                      data-testid={`${testId}-tooltip-pending-icon`}
                    />
                  ) : (
                    <span
                      className="size-2 shrink-0 rounded-full"
                      style={{ backgroundColor: colors[k] }}
                    />
                  )}
                  <span className="text-fg-secondary">{VOLUME_OUTCOME_LABELS[k]}</span>
                  <span className="ml-auto pl-3 font-medium tabular-nums text-foreground">
                    {(active.counts[k] ?? 0).toLocaleString("en-US")}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <table className="sr-only">
        <caption>{label}</caption>
        <thead>
          <tr>
            <th scope="col">From</th>
            <th scope="col">To</th>
            {VOLUME_OUTCOMES.map((k) => (
              <th key={k} scope="col">
                {VOLUME_OUTCOME_LABELS[k]}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {buckets.map((b, i) => (
            <tr key={i}>
              <td>{format(b.start)}</td>
              <td>{format(b.end)}</td>
              {VOLUME_OUTCOMES.map((k) => (
                <td key={k}>{b.counts[k] ?? 0}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
