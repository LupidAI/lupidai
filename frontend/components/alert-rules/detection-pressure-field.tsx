"use client"

/**
 * Detection Pressure Field.
 *
 * The signature visualization for /alert-rules: a full-bleed, temporal
 * "threat-pressure" board. It answers the operator question a category
 * pie never could — *where is pressure building against my detectors,
 * and which are hot right now* — entirely from real data:
 *
 *   • ambient backbone  — tenant audit-timeline (ONE call): events area
 *                          + copper denies overlay, the volume every
 *                          rule watches.
 *   • rule ridgelines   — one lane per rule. Collapsed = a sensitivity
 *                          glyph from already-loaded fields (no call).
 *                          Expanded = that rule's REAL backtest
 *                          (observed/hour vs threshold; the
 *                          over-threshold band glows = would-fire),
 *                          lazily fetched (one call per expand, never
 *                          N-on-load), with an honest fallback when
 *                          ClickHouse/backtest is unavailable.
 *   • liveness          — firing markers (animate-ping) on the shared
 *                          time axis, linking to /alerts?rule=.
 *   • operator brief    — plain-English lead, hover-driven.
 *
 * Design: no card chrome on the hero, copper-forge semantic palette,
 * hand-rolled inline SVG (zero chart lib / zero new deps), ResizeObserver
 * sizing, micro-motion with a prefers-reduced-motion guard.
 */

import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useProjectBasePath } from "@/lib/project-path"
import { useQuery } from "@tanstack/react-query"
import { ChevronRight } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"
import { useChartPalette, type ChartPalette } from "@/hooks/use-chart-palette"
import type { AlertRule } from "@/lib/types"
import {
  type PressureRange,
  type SeriesPoint,
  type BacktestView,
  rangeWindow,
  backboneSeries,
  parseBacktest,
  backtestUnavailableReason,
  buildOperatorBrief,
} from "@/lib/alert-rules-insights"

// Copper-forge semantic chart palette is now sourced from globals.css via
// useChartPalette() (--ac-chart-critical / -warning / -info / -healthy).
// Build the severity → color map at render time once the palette resolves.
function sevColorMap(p: ChartPalette): Record<string, string> {
  return {
    critical: p.critical,
    warning: p.warning,
    info: p.info,
  }
}

const RANGES: PressureRange[] = ["24h", "7d", "30d"]

/**
 * Logical viewBox width. Every plot is rendered as `width="100%"` with
 * `viewBox="0 0 VBW H"` + `preserveAspectRatio="none"`, so it sizes to
 * its OWN container and is fully responsive — never coupled to a pixel
 * width measured from a different element (the previous design measured
 * the full-width backbone and reused it for the padded, narrower lanes,
 * which overflowed and made an expanded lane visibly grow).
 */
const VBW = 1000

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false)
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)")
    const apply = () => setReduced(mq.matches)
    apply()
    mq.addEventListener("change", apply)
    return () => mq.removeEventListener("change", apply)
  }, [])
  return reduced
}

/** Build an SVG area path (baseline at h) from points + scales. */
function areaPath(
  pts: SeriesPoint[],
  pick: (p: SeriesPoint) => number,
  x: (t: number) => number,
  y: (v: number) => number,
  h: number,
): string {
  if (pts.length === 0) return ""
  if (pts.length === 1) {
    // A zero-width path is invisible — draw a thin sliver so a lone
    // bucket still reads as "there is one data point here".
    const px = x(pts[0].t)
    const yv = y(pick(pts[0]))
    return `M${px - 4},${h} L${px - 4},${yv} L${px + 4},${yv} L${px + 4},${h} Z`
  }
  const top = pts.map((p) => `${x(p.t)},${y(pick(p))}`).join(" L")
  return `M${x(pts[0].t)},${h} L${top} L${x(pts[pts.length - 1].t)},${h} Z`
}

function linePath(
  pts: SeriesPoint[],
  pick: (p: SeriesPoint) => number,
  x: (t: number) => number,
  y: (v: number) => number,
): string {
  if (pts.length === 0) return ""
  return "M" + pts.map((p) => `${x(p.t)},${y(pick(p))}`).join(" L")
}

interface FieldProps {
  rules: AlertRule[]
  /** Required so the ambient backbone + rule backtest queries reach the
   *  project-scoped audit/alerts routes. */
  wsId: string
  pId: string
}

export function DetectionPressureField({ rules, wsId, pId }: FieldProps) {
  const [range, setRange] = useState<PressureRange>("24h")
  const [hovered, setHovered] = useState<AlertRule | null>(null)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const reducedMotion = usePrefersReducedMotion()
  // CSS-variable chart palette — null on first render (effect runs post-mount).
  // Guard the chart render below; the one-frame skeleton trades a tiny visual
  // flash for theme-correctness without baking hex literals into the JS.
  const palette = useChartPalette()

  // `rangeWindow()` pins a `now`. Advance it once a minute (quantized,
  // so the query key churns at most 1×/min, aligned with the 60s
  // refetch) — otherwise a long-lived page keeps a frozen window and
  // "last 24h" silently means "24h ending whenever the tab opened".
  const [nowMin, setNowMin] = useState(() =>
    Math.floor(Date.now() / 60_000),
  )
  useEffect(() => {
    const id = setInterval(
      () => setNowMin(Math.floor(Date.now() / 60_000)),
      60_000,
    )
    return () => clearInterval(id)
  }, [])
  const win = useMemo(
    () => rangeWindow(range, nowMin * 60_000),
    [range, nowMin],
  )

  // Stable so memoized lanes don't re-render on every parent render.
  const handleToggle = useCallback((id: string) => {
    setExpandedId((cur) => (cur === id ? null : id))
  }, [])

  // Audit timeline is workspace-aggregate (not project-scoped) because
  // the ambient backbone shows pressure across the workspace, not just
  // one project. Lives under `api.workspaces.audit.timeline`.
  const timelineQ = useQuery({
    queryKey: ["alert-rules", "audit-timeline", wsId, range, win.from],
    queryFn: () =>
      api.workspaces.audit.timeline(wsId, {
        from: win.from,
        to: win.to,
        bucket: win.bucket,
      }),
    staleTime: 30_000,
    refetchInterval: 60_000,
  })

  const backbone = useMemo(
    () => backboneSeries(timelineQ.data?.buckets ?? []),
    [timelineQ.data],
  )

  const fromMs = useMemo(() => Date.parse(win.from), [win.from])
  const spanMs = win.spanMs
  // Time → [0,1] fraction. Pixel sizing is the SVG's job (viewBox), not
  // ours — this scale is container-agnostic and shared by every lane.
  const xFrac = useCallback(
    (t: number) => Math.max(0, Math.min(1, (t - fromMs) / spanMs)),
    [fromMs, spanMs],
  )
  // SVG-coordinate x (viewBox units) for the backbone path builders.
  const bbX = useCallback((t: number) => xFrac(t) * VBW, [xFrac])

  const brief = useMemo(
    () =>
      hovered
        ? buildOperatorBrief(hovered, win, null)
        : `${rules.length} detection rule${
            rules.length === 1 ? "" : "s"
          } over the audit stream · ${win.label}. Hover a lane for its pressure brief; click to open the rule.`,
    [hovered, rules.length, win],
  )

  // Backbone strip geometry.
  const BB_H = 84
  const bbMax = useMemo(
    () => Math.max(1, ...backbone.map((p) => p.v)),
    [backbone],
  )
  const bbY = useCallback(
    (v: number) => BB_H - (v / bbMax) * (BB_H - 6) - 2,
    [bbMax],
  )

  // One-frame skeleton until useChartPalette resolves (CSS variables read
  // post-mount). Matches the height of the resolved layout so the page
  // doesn't reflow when the chart materializes.
  if (!palette) {
    return (
      <div
        className="relative flex h-full min-h-0 flex-col"
        data-testid="detection-pressure-field-loading"
        aria-busy="true"
      />
    )
  }

  const sevColors = sevColorMap(palette)

  return (
    <div className="relative flex h-full min-h-0 flex-col">
      {/* atmosphere — copper core → patina → transparent, behind all */}
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 -z-10"
        style={{
          background:
            "radial-gradient(120% 90% at 18% 0%, rgba(168,56,40,0.10), rgba(46,127,160,0.05) 45%, transparent 70%)",
        }}
      />

      {/* header: label + live operator brief + range pill */}
      <div className="mb-2 flex items-start justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-sm font-medium">Detection pressure</h2>
          <p
            data-testid="pressure-brief"
            className="mt-0.5 line-clamp-2 text-meta text-muted-foreground"
          >
            {brief}
          </p>
        </div>
        {/* A segmented control, not an ARIA tablist (there is no
            associated tabpanel) — honest `group` + `aria-pressed`. */}
        <div
          role="group"
          aria-label="time range"
          className="flex shrink-0 items-center gap-0.5 rounded-md border border-border bg-card p-0.5"
        >
          {RANGES.map((r) => (
            <button
              key={r}
              type="button"
              aria-pressed={range === r}
              aria-label={`time range ${r}`}
              data-testid={`pressure-range-${r}`}
              onClick={() => setRange(r)}
              className={cn(
                "rounded px-2 py-0.5 text-eyebrow uppercase tracking-[0.04em] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                range === r
                  ? "bg-foreground/90 text-background"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {r}
            </button>
          ))}
        </div>
      </div>

      {/* ambient backbone — tenant audit volume + denies overlay */}
      <div
        data-testid="detection-pressure-field"
        className="relative w-full"
        style={{ height: BB_H }}
      >
        <svg
          width="100%"
          height={BB_H}
          viewBox={`0 0 ${VBW} ${BB_H}`}
          preserveAspectRatio="none"
          role="img"
          aria-label="Tenant audit volume over the selected range"
          className="block"
        >
          {backbone.length > 0 ? (
            <>
              <path
                d={areaPath(backbone, (p) => p.v, bbX, bbY, BB_H)}
                fill={palette.info}
                fillOpacity={0.16}
              />
              <path
                d={linePath(backbone, (p) => p.v, bbX, bbY)}
                fill="none"
                stroke={palette.info}
                strokeOpacity={0.5}
                strokeWidth={1.25}
                vectorEffect="non-scaling-stroke"
              />
              <path
                d={areaPath(backbone, (p) => p.d ?? 0, bbX, bbY, BB_H)}
                fill={palette.critical}
                fillOpacity={0.28}
              />
            </>
          ) : (
            <line
              x1={0}
              y1={BB_H - 2}
              x2={VBW}
              y2={BB_H - 2}
              stroke="currentColor"
              strokeOpacity={0.15}
              strokeDasharray="3 4"
              vectorEffect="non-scaling-stroke"
            />
          )}
        </svg>
        <div className="pointer-events-none absolute inset-x-0 bottom-0 flex justify-between px-0.5 text-[9px] font-mono text-fg-tertiary">
          <span>
            {timelineQ.isError
              ? "audit timeline unavailable"
              : backbone.length === 0
                ? `no audit activity · ${win.label}`
                : "audit volume"}
          </span>
          <span>
            <span style={{ color: palette.critical }}>■</span> denies
          </span>
        </div>
      </div>

      {/* rule ridgelines — shared x-time axis with the backbone */}
      <div
        role="list"
        aria-label="detection rule pressure lanes"
        className="mt-2 min-h-0 flex-1 space-y-1 overflow-y-auto pr-1"
      >
        {rules.map((rule, i) => (
          <RuleLane
            key={rule.rule_id}
            rule={rule}
            range={range}
            win={win}
            xFrac={xFrac}
            expanded={expandedId === rule.rule_id}
            onToggle={handleToggle}
            onHover={setHovered}
            reducedMotion={reducedMotion}
            staggerMs={reducedMotion ? 0 : Math.min(i * 28, 280)}
            palette={palette}
            sevColors={sevColors}
            wsId={wsId}
            pId={pId}
          />
        ))}
      </div>

      <div className="mt-2 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
        <Legend color={palette.critical} label="critical / fired" />
        <Legend color={palette.warning} label="warning" />
        <Legend color={palette.info} label="info / audit" />
        <Legend color={palette.healthy} label="enabled" />
        <span className="text-fg-tertiary">
          expand a lane for its real backtest · glow = over threshold
        </span>
      </div>
    </div>
  )
}

function Legend({ color, label }: { color: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span
        className="inline-block size-2 rounded-sm"
        style={{ background: color }}
      />
      {label}
    </span>
  )
}

interface LaneProps {
  rule: AlertRule
  range: PressureRange
  win: ReturnType<typeof rangeWindow>
  /** Time → [0,1] fraction; the lane turns it into %/viewBox units. */
  xFrac: (t: number) => number
  expanded: boolean
  onToggle: (id: string) => void
  onHover: (r: AlertRule | null) => void
  reducedMotion: boolean
  staggerMs: number
  /** Resolved chart palette from useChartPalette (parent passes once mounted). */
  palette: ChartPalette
  /** Pre-built severity → color map sourced from the palette. */
  sevColors: Record<string, string>
  /** Scoped path captures for the per-rule alerts fetch. */
  wsId: string
  pId: string
}

const RuleLane = memo(function RuleLane({
  rule,
  range,
  win,
  xFrac,
  expanded,
  onToggle,
  onHover,
  reducedMotion,
  staggerMs,
  palette,
  sevColors,
  wsId,
  pId,
}: LaneProps) {
  const router = useRouter()
  const base = useProjectBasePath()
  const sev = rule.action.severity
  const sevColor = sevColors[sev] ?? palette.info
  const firings = rule.firings
  const fired = (firings?.count ?? 0) > 0
  const PLOT_H = 96
  // viewBox-coordinate x for this lane's plot (responsive via viewBox).
  const svgX = useCallback((t: number) => xFrac(t) * VBW, [xFrac])

  const backtestQ = useQuery({
    queryKey: ["alert-rules", "backtest", rule.rule_id, range, win.from],
    queryFn: () =>
      api.alertRules.backtest(rule.rule_id, {
        from: win.from,
        to: win.to,
      }),
    enabled: expanded,
    staleTime: 60_000,
    retry: 1,
  })

  // Project-scoped path captures.
  const alertsQ = useQuery({
    queryKey: ["alert-rules", "rule-alerts", wsId, pId, rule.rule_id, range, win.from],
    queryFn: () =>
      api.alerts.list(wsId, pId, {
        rule_id: rule.rule_id,
        source: "tenant_rule",
        from: win.from,
        to: win.to,
        limit: 100,
      }),
    enabled: expanded,
    staleTime: 60_000,
    retry: 1,
  })

  const view: BacktestView | null = useMemo(
    () =>
      backtestQ.data
        ? parseBacktest(backtestQ.data, rule.threshold)
        : null,
    [backtestQ.data, rule.threshold],
  )

  // Firing marker timestamps within the window (collapsed + expanded).
  const lastFiredAt = firings?.last_fired_at ?? null
  const ruleAlerts = alertsQ.data?.alerts
  const winFrom = win.from
  const winTo = win.to
  const fireMarks = useMemo(() => {
    const fromMs = Date.parse(winFrom)
    const toMs = Date.parse(winTo)
    const set = new Set<number>()
    const last = lastFiredAt ? Date.parse(lastFiredAt) : NaN
    if (Number.isFinite(last) && last >= fromMs && last <= toMs)
      set.add(last)
    for (const a of ruleAlerts ?? []) {
      const t = Date.parse(a.last_seen_at ?? a.ts)
      if (Number.isFinite(t) && t >= fromMs && t <= toMs) set.add(t)
    }
    return [...set].sort((x, y) => x - y)
  }, [lastFiredAt, ruleAlerts, winFrom, winTo])

  const brief = useMemo(
    () => buildOperatorBrief(rule, win, view),
    [rule, win, view],
  )

  const openRule = useCallback(
    () =>
      router.push(`${base}/alert-rules/${encodeURIComponent(rule.rule_id)}`),
    [router, base, rule.rule_id],
  )

  // Expanded backtest geometry.
  const vMax = useMemo(
    () =>
      view
        ? Math.max(
            1,
            view.threshold,
            ...view.points.map((p) => p.v),
          )
        : 1,
    [view],
  )
  const pY = useCallback(
    (v: number) => PLOT_H - (v / vMax) * (PLOT_H - 8) - 2,
    [vMax],
  )
  const thresholdY = view ? pY(view.threshold) : 0

  return (
    <div
      role="listitem"
      data-testid={`pressure-lane-${rule.rule_id}`}
      onMouseEnter={() => onHover(rule)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(rule)}
      onBlur={(e) => {
        // Keyboard parity with hover — only clear when focus actually
        // leaves the lane (Tab between the lane's own buttons keeps it).
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
          onHover(null)
        }
      }}
      style={
        reducedMotion ? undefined : { animationDelay: `${staggerMs}ms` }
      }
      className={cn(
        "rounded-md border border-border bg-card px-2.5 py-1.5 transition-colors hover:bg-surface-2 hover:border-fg-tertiary/40",
        !reducedMotion && "animate-fade-in-up",
      )}
    >
      <div className="flex items-center gap-2">
        <button
          type="button"
          aria-label={expanded ? "collapse lane" : "expand lane"}
          aria-expanded={expanded}
          data-testid={`pressure-lane-expand-${rule.rule_id}`}
          onClick={() => onToggle(rule.rule_id)}
          className="shrink-0 text-muted-foreground hover:text-foreground"
        >
          <ChevronRight
            className={cn(
              "size-3.5 transition-transform",
              expanded && "rotate-90",
            )}
          />
        </button>
        <span
          aria-hidden
          className="size-2 shrink-0 rounded-full"
          style={{
            background: sevColor,
            opacity: rule.enabled ? 1 : 0.35,
          }}
        />
        <button
          type="button"
          onClick={openRule}
          className="min-w-0 flex-1 truncate text-left text-sm font-medium hover:underline"
          title={brief}
        >
          {rule.name}
        </button>
        <span
          className={cn(
            "shrink-0 rounded-sm px-1.5 py-0.5 text-eyebrow uppercase tracking-[0.04em]",
            rule.enabled
              ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
              : "bg-muted text-muted-foreground",
          )}
        >
          {rule.enabled ? "on" : "off"}
        </span>
        <span className="hidden shrink-0 font-mono text-meta text-fg-secondary sm:inline">
          {rule.metric}
          {rule.metric_arg ? `(${rule.metric_arg})` : ""} ≥ {rule.threshold}
        </span>
        {fired ? (
          <Link
            href={`/alerts?rule=${encodeURIComponent(rule.rule_id)}`}
            data-testid={`pressure-fired-${rule.rule_id}`}
            className={cn(
              "shrink-0 font-mono text-meta tabular-nums hover:underline",
              (firings?.open_count ?? 0) > 0
                ? "font-semibold text-rose-700 dark:text-rose-400"
                : "text-fg-secondary",
            )}
            title={`Fired ${firings?.count}× · ${
              firings?.open_count ?? 0
            } open — view alerts`}
          >
            × {firings?.count} · {fmtRelative(firings?.last_fired_at)}
          </Link>
        ) : (
          <span className="shrink-0 text-meta text-fg-tertiary">
            never
          </span>
        )}
      </div>

      {/* collapsed sensitivity track — no network, shared x axis */}
      {!expanded && (
        <div
          className="relative mt-1.5 h-2 w-full overflow-hidden rounded-sm"
          style={{ background: "color-mix(in oklab, var(--muted) 40%, transparent)" }}
        >
          <div
            className="absolute inset-y-0 left-0"
            style={{
              width: `${Math.max(
                6,
                Math.min(
                  100,
                  (rule.window_secs / 86_400) * 100 + 6,
                ),
              )}%`,
              background: sevColor,
              opacity: rule.enabled ? 0.4 : 0.16,
            }}
          />
          {fireMarks.map((t) => (
            <span
              key={t}
              role="img"
              aria-label={`Alert fired ${new Date(t).toLocaleString()}`}
              className="absolute top-1/2 size-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full"
              style={{ left: `${xFrac(t) * 100}%`, background: palette.critical }}
            >
              {!reducedMotion && (
                <span
                  aria-hidden
                  className="absolute inset-0 animate-ping rounded-full"
                  style={{ background: palette.critical, opacity: 0.6 }}
                />
              )}
            </span>
          ))}
        </div>
      )}

      {/* expanded — REAL backtest: observed/hour vs threshold */}
      {expanded && (
        <div className="mt-2">
          {backtestQ.isLoading ? (
            <div
              className="h-24 w-full animate-pulse rounded bg-muted/20"
              data-testid={`pressure-loading-${rule.rule_id}`}
            />
          ) : backtestQ.isError ? (
            <p
              data-testid={`pressure-fallback-${rule.rule_id}`}
              className="rounded border border-amber-500/30 bg-amber-500/5 px-2 py-1.5 text-meta text-amber-700 dark:text-amber-400"
            >
              {backtestUnavailableReason(backtestQ.error)} The lane shows
              the sensitivity glyph above instead.
            </p>
          ) : view && view.empty ? (
            <p className="px-1 py-2 text-meta text-muted-foreground">
              No audit activity matched in the {win.label}.
            </p>
          ) : view ? (
            <div className="relative" style={{ height: PLOT_H }}>
              {/* Continuous series — SHOULD stretch with width (it's a
                  time axis); non-scaling-stroke keeps lines crisp. */}
              <svg
                width="100%"
                height={PLOT_H}
                viewBox={`0 0 ${VBW} ${PLOT_H}`}
                preserveAspectRatio="none"
                role="img"
                aria-label={`${rule.name} observed metric vs threshold`}
                className="block"
              >
                <defs>
                  <linearGradient
                    id={`pf-${rule.rule_id}`}
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="0%"
                      stopColor={sevColor}
                      stopOpacity={0.45}
                    />
                    <stop
                      offset="100%"
                      stopColor={sevColor}
                      stopOpacity={0.04}
                    />
                  </linearGradient>
                </defs>
                <path
                  d={areaPath(view.points, (p) => p.v, svgX, pY, PLOT_H)}
                  fill={`url(#pf-${rule.rule_id})`}
                />
                <path
                  d={linePath(view.points, (p) => p.v, svgX, pY)}
                  fill="none"
                  stroke={sevColor}
                  strokeWidth={1.5}
                  vectorEffect="non-scaling-stroke"
                />
                <line
                  x1={0}
                  y1={thresholdY}
                  x2={VBW}
                  y2={thresholdY}
                  stroke={palette.critical}
                  strokeWidth={1}
                  strokeDasharray="4 3"
                  strokeOpacity={0.8}
                  vectorEffect="non-scaling-stroke"
                />
              </svg>
              {/* Discrete markers as a NON-warping HTML overlay,
                  positioned by % of this box (same technique as the
                  collapsed track) — circles/squares stay round/square
                  regardless of column width. */}
              <div className="pointer-events-none absolute inset-0">
                {/* y-scale anchors so the curve has magnitude context:
                    the peak value and the threshold line. */}
                <span className="absolute right-1 top-0.5 rounded-sm bg-background/70 px-1 text-[9px] font-mono tabular-nums text-fg-secondary">
                  peak {Math.round(vMax)}
                </span>
                <span
                  className="absolute right-1 -translate-y-1/2 rounded-sm bg-background/70 px-1 text-[9px] font-mono tabular-nums"
                  style={{
                    top: `${(pY(view.threshold) / PLOT_H) * 100}%`,
                    color: palette.critical,
                  }}
                >
                  ≥ {view.threshold}
                </span>
                {view.points
                  .filter((p) => p.v >= view.threshold)
                  .map((p) => (
                    <span
                      key={p.t}
                      title={`${new Date(p.t).toLocaleString()} — ${Math.round(
                        p.v,
                      )} (≥ ${view.threshold})`}
                      className={cn(
                        "pointer-events-auto absolute size-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full",
                        !reducedMotion && "animate-pulse",
                      )}
                      style={{
                        left: `${xFrac(p.t) * 100}%`,
                        top: `${(pY(p.v) / PLOT_H) * 100}%`,
                        background: palette.critical,
                      }}
                    />
                  ))}
                {fireMarks.map((t) => (
                  <span
                    key={t}
                    role="img"
                    aria-label={`Alert fired ${new Date(t).toLocaleString()}`}
                    className="absolute inset-y-0 w-px -translate-x-1/2"
                    style={{
                      left: `${xFrac(t) * 100}%`,
                      background: palette.critical,
                      opacity: 0.35,
                    }}
                  >
                    <span
                      aria-hidden
                      className="absolute left-1/2 top-0 size-1.5 -translate-x-1/2 rounded-full"
                      style={{ background: palette.critical }}
                    />
                  </span>
                ))}
              </div>
            </div>
          ) : (
            <p
              data-testid={`pressure-fallback-${rule.rule_id}`}
              className="rounded border border-amber-500/30 bg-amber-500/5 px-2 py-1.5 text-meta text-amber-700 dark:text-amber-400"
            >
              Backtest returned an unreadable shape — sensitivity glyph
              only.
            </p>
          )}
          <div className="mt-1 flex items-center justify-between text-[9px] font-mono text-fg-tertiary">
            <span>{brief}</span>
            {view && !view.empty && (
              <span
                style={{ color: view.wouldFire ? palette.critical : undefined }}
              >
                observed {Math.round(view.observed)} · thr{" "}
                {view.threshold}
              </span>
            )}
          </div>
        </div>
      )}
    </div>
  )
})
