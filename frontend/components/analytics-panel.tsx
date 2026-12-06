"use client"
import { useState, useRef, useLayoutEffect, useMemo, useEffect } from "react"
import { useQuery } from "@tanstack/react-query"
import { ChevronRight } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import type { TopAgent } from "@/lib/types"

// ─── Top-5 event type colors ─────────────────────────────────────────────────
// Mapped to Copper Forge palette: Verdigris / Red-Oxide / Dark Copper /
// Deep Amber / Deep Patina.  These are SVG fill attrs so they bypass CSS
// custom props — hardcoded for parity across themes (acceptable readability
// in dark mode, optimal in light mode).

const EVENT_COLORS: Record<string, string> = {
  policy_allow:    "#3A7045",  /* Deep Verdigris */
  policy_deny:     "#A83828",  /* Red-Oxide */
  mcp_tool_call:   "#9A5E1A",  /* Dark Copper */
  llm_call:        "#9A7020",  /* Deep Amber */
  session_started: "#2E7FA0",  /* Deep Patina (steel blue) */
  other:           "#94a3b8",  /* neutral kept */
}

function pickColor(eventType: string): string {
  return EVENT_COLORS[eventType] ?? EVENT_COLORS.other
}

// ─── Risk gradient (10 stops, Verdigris → Deep Amber → Red-Oxide) ─────────────
// Copper Forge gradient: cool low-risk through warm warning to red-oxide
// critical.  Replaces the previous rainbow which had emerald/green/lime/yellow
// micro-steps that don't read distinctly at small sizes.

const RISK_GRADIENT = [
  "#3A7045", "#4F8F5B", "#5D8E4A", "#7C8632", "#9A7020",
  "#A56627", "#B05528", "#A83828", "#8C2A1E", "#6E2218",
]

// ─── Event Stream Chart ───────────────────────────────────────────────────────
// Smooth stacked area stream — replaces bar chart.
// Based on Havre et al. "ThemeRiver" (2000) + Byron & Wattenberg (2008):
// organic bezier curves encode both volume and composition simultaneously,
// revealing rhythm and temporal patterns that discrete bars obscure.

function EventStreamChart({
  chartData,
  allKeys,
  svgW,
}: {
  chartData: Record<string, unknown>[]
  allKeys: string[]
  svgW: number
}) {
  const [hovered, setHovered] = useState<number | null>(null)
  const H      = 148
  const PAD_T  = 6
  const PAD_B  = 20
  const PLOT_H = H - PAD_T - PAD_B
  const N      = chartData.length
  if (N === 0 || svgW === 0) return null

  const tension  = 0.28
  const bucketW  = svgW / N
  const xAt      = (i: number) => (i + 0.5) * bucketW
  const yBottom  = PAD_T + PLOT_H

  // Stacked cumulative counts per bucket
  const cumulative: number[][] = chartData.map((d) => {
    let acc = 0
    return allKeys.map((k) => { acc += Number(d[k] ?? 0); return acc })
  })
  const globalMax = Math.max(...cumulative.map(row => row[row.length - 1]), 1)
  const yScale = (v: number) => PAD_T + PLOT_H - (v / globalMax) * PLOT_H

  // Area path for each layer using Catmull-Rom bezier for BOTH top and bottom edges
  const layerPaths = allKeys.map((_, k) => {
    const topPts = chartData.map((_, i) => ({ x: xAt(i), y: yScale(cumulative[i][k]) }))
    const topAll = [
      { x: -bucketW * 0.5, y: yScale(cumulative[0][k]) },
      ...topPts,
      { x: svgW + bucketW * 0.5, y: yScale(cumulative[N - 1][k]) },
    ]
    const topPath = buildSmoothPath(topAll, tension)

    if (k === 0) {
      return `${topPath} L ${svgW} ${yBottom} L 0 ${yBottom} Z`
    }

    // Bottom of this layer = smooth path through previous layer's top, traversed right→left
    const prevTopPts = chartData.map((_, i) => ({ x: xAt(i), y: yScale(cumulative[i][k - 1]) }))
    const prevTopAll = [
      { x: svgW + bucketW * 0.5, y: yScale(cumulative[N - 1][k - 1]) },
      ...[...prevTopPts].reverse(),
      { x: -bucketW * 0.5, y: yScale(cumulative[0][k - 1]) },
    ]
    const botRevPath = buildSmoothPath(prevTopAll, tension)
    // Replace the M command to connect from the top path's endpoint
    const botConn = botRevPath.replace(
      /^M [^\s]+ [^\s]+/,
      `L ${(svgW + bucketW * 0.5).toFixed(1)} ${yScale(cumulative[N - 1][k - 1]).toFixed(1)}`
    )
    return `${topPath} ${botConn} Z`
  })

  // Only show x-labels for a readable subset of buckets
  const labelStep = Math.max(1, Math.ceil(N / 6))
  const xLabels = chartData
    .map((d, i) => ({ x: xAt(i), label: String(d.ts ?? ""), i }))
    .filter(({ i }) => i % labelStep === 0)

  return (
    <div className="relative" style={{ height: H }}>
      <svg width={svgW} height={H} style={{ overflow: "visible" }}>
        <defs>
          <clipPath id="ev-clip">
            <rect x="0" y={PAD_T - 2} width={svgW} height={PLOT_H + 4} />
          </clipPath>
        </defs>

        {/* Filled stream layers */}
        <g clipPath="url(#ev-clip)">
          {allKeys.map((k, ki) => (
            <path
              key={k}
              d={layerPaths[ki]}
              fill={pickColor(k)}
              fillOpacity={0.45}
              stroke={pickColor(k)}
              strokeWidth={1.0}
              strokeOpacity={0.80}
              strokeLinejoin="round"
            />
          ))}
        </g>

        {/* Baseline */}
        <line x1={0} y1={yBottom} x2={svgW} y2={yBottom}
          stroke="var(--border)" strokeWidth={1} strokeOpacity={0.4} />

        {/* Hover cursor */}
        {hovered !== null && (
          <line
            x1={xAt(hovered)} y1={PAD_T}
            x2={xAt(hovered)} y2={yBottom}
            stroke="white" strokeWidth={1}
            strokeOpacity={0.25} strokeDasharray="3 2"
          />
        )}

        {/* X-axis labels */}
        {xLabels.map(({ x, label }) => (
          <text
            key={x} x={x} y={H - 4}
            textAnchor="middle" fontSize={9}
            fill="var(--muted-foreground)" fillOpacity={0.55}
          >
            {label}
          </text>
        ))}
      </svg>

      {/* Hover tooltip */}
      {hovered !== null && (() => {
        const d = chartData[hovered]
        const cx = xAt(hovered)
        const isRight = cx > svgW * 0.6
        return (
          <div
            className="absolute z-20 pointer-events-none top-1"
            style={{
              left: isRight ? "auto" : cx + 10,
              right: isRight ? svgW - cx + 8 : "auto",
            }}
          >
            <div className="rounded-md px-2.5 py-2 text-body border shadow-lg bg-card border-border min-w-[130px]">
              <p className="font-semibold text-fg-tertiary mb-1.5 text-body uppercase tracking-wide">{String(d.ts ?? "")}</p>
              {allKeys.map(k => (
                <div key={k} className="flex items-center gap-1.5 py-0.5">
                  <span className="size-1.5 rounded-full shrink-0" style={{ background: pickColor(k) }} />
                  <span className="text-fg-secondary truncate flex-1">{k.replace(/_/g, " ")}</span>
                  <span className="tabular-nums text-fg-secondary font-mono text-body">
                    {Number(d[k] ?? 0).toLocaleString()}
                  </span>
                </div>
              ))}
              <div className="border-t border-border mt-1 pt-1 flex justify-between text-body">
                <span className="text-fg-tertiary">total</span>
                <span className="tabular-nums text-fg-secondary font-mono">
                  {allKeys.reduce((s, k) => s + Number(d[k] ?? 0), 0).toLocaleString()}
                </span>
              </div>
            </div>
          </div>
        )
      })()}

      {/* Invisible hover zones */}
      <div className="absolute inset-0 flex" style={{ paddingBottom: PAD_B }}>
        {chartData.map((_, i) => (
          <div
            key={i}
            className="flex-1 cursor-crosshair"
            onMouseEnter={() => setHovered(i)}
            onMouseLeave={() => setHovered(null)}
          />
        ))}
      </div>
    </div>
  )
}

// ─── Event Volume Sub-panel ───────────────────────────────────────────────────

function EventVolumePanel() {
  const [days, setDays] = useState<1 | 7 | 30>(7)
  const bucket = days === 1 ? "hour" : days <= 7 ? "day" : "week"
  // Date.now() is impure during render, so capture "now" once in a lazy state
  // initializer and re-tick periodically; `from` then derives purely from it.
  const [now, setNow] = useState<number>(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 60_000)
    return () => clearInterval(id)
  }, [])
  const from = useMemo(() => new Date(now - days * 86_400_000).toISOString(), [now, days])

  const containerRef = useRef<HTMLDivElement>(null)
  const [svgW, setSvgW] = useState(300)

  useLayoutEffect(() => {
    const el = containerRef.current
    if (!el) return
    setSvgW(el.getBoundingClientRect().width || 300)
    const obs = new ResizeObserver(([e]) => setSvgW(e.contentRect.width))
    obs.observe(el)
    return () => obs.disconnect()
  }, [])

  const { data, isLoading, isError } = useQuery({
    queryKey: ["analytics-volume", days],
    queryFn: () => api.analytics.eventVolume({ from, bucket }),
    refetchInterval: 120_000,
  })

  if (isLoading) return <Skeleton className="h-40 w-full" />
  if (isError) return <div className="flex items-center justify-center h-40 text-destructive text-sm">Failed to load event volume</div>

  const buckets = data?.buckets ?? []
  if (buckets.length === 0) return (
    <div className="flex items-center justify-center h-40 text-muted-foreground text-sm">No event data</div>
  )

  const totals: Record<string, number> = {}
  for (const b of buckets) {
    for (const [k, v] of Object.entries(b.counts)) {
      totals[k] = (totals[k] ?? 0) + (v as number)
    }
  }
  const topKeys = Object.entries(totals)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([k]) => k)

  const chartData = buckets.map((b) => {
    const point: Record<string, unknown> = {
      ts: new Date(b.ts).toLocaleDateString("en-US", { month: "short", day: "numeric" }),
    }
    let other = 0
    for (const [k, v] of Object.entries(b.counts)) {
      if (topKeys.includes(k)) point[k] = v
      else other += v as number
    }
    if (other > 0) point.other = other
    return point
  })

  const allKeys = [...topKeys, ...(chartData.some(d => d.other) ? ["other"] : [])]

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-end gap-1">
        {([1, 7, 30] as const).map(d => (
          <Button key={d} variant={days === d ? "default" : "ghost"} size="sm" className="h-6 px-2 text-xs" onClick={() => setDays(d)}>
            {d === 1 ? "24h" : `${d}d`}
          </Button>
        ))}
      </div>
      <div ref={containerRef}>
        <EventStreamChart chartData={chartData} allKeys={allKeys} svgW={svgW} />
      </div>
      {/* Minimal legend */}
      <div className="flex flex-wrap gap-x-3 gap-y-1 pt-0.5">
        {allKeys.map(k => (
          <div key={k} className="flex items-center gap-1">
            <span className="size-1.5 rounded-full shrink-0" style={{ background: pickColor(k) }} />
            <span className="text-body text-fg-tertiary">{k.replace(/_/g, " ")}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

// ─── Top Agents Sub-panel ─────────────────────────────────────────────────────

function TopAgentsPanel() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["analytics-top-agents"],
    queryFn: () => api.analytics.topAgents({ days: 7, limit: 8 }),
    refetchInterval: 120_000,
  })

  if (isLoading) return <div className="space-y-2">{Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-8 w-full" />)}</div>
  if (isError) return <div className="flex items-center justify-center h-24 text-destructive text-sm">Failed to load agent activity</div>

  const agents = data?.agents ?? []
  if (agents.length === 0) return (
    <div className="flex items-center justify-center h-24 text-muted-foreground text-sm">No agent activity in the last 7 days</div>
  )

  return (
    <div className="space-y-1.5">
      <div className="grid grid-cols-[1fr_auto_auto_auto] gap-x-3 text-xs text-fg-tertiary font-medium px-1 pb-1 border-b border-border">
        <span>Agent</span><span>Events</span><span>Deny rate</span><span>Avg risk</span>
      </div>
      {agents.map((a: TopAgent) => {
        const denyRate = a.events > 0 ? (a.denies / a.events) * 100 : 0
        return (
          <div key={a.agent_id} className="grid grid-cols-[1fr_auto_auto_auto] gap-x-3 items-center text-xs px-1 py-0.5 rounded hover:bg-muted/40 transition-colors">
            <span className="text-xs truncate text-muted-foreground" title={a.agent_id}>{a.name || a.agent_id.slice(0, 8)}</span>
            <span className="tabular-nums text-right">{a.events.toLocaleString("en-US")}</span>
            <span className="tabular-nums text-right text-muted-foreground">{denyRate.toFixed(0)}%</span>
            <div className="flex items-center gap-1.5 w-20">
              <div className="flex-1 h-1.5 rounded-full bg-muted/40 overflow-hidden">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${a.avg_risk * 100}%`,
                    background: a.avg_risk < 0.33 ? "#3A7045" : a.avg_risk < 0.66 ? "#9A7020" : "#A83828",
                  }}
                />
              </div>
              <span className="text-muted-foreground tabular-nums w-6 text-right text-body">{(a.avg_risk * 100).toFixed(0)}%</span>
            </div>
          </div>
        )
      })}
    </div>
  )
}

// ─── Risk Horizon: smooth ridge visualization ─────────────────────────────────
// Replaces the horizontal bar chart with a gradient-filled area curve.
// The curve shape communicates distribution; the green→red gradient encodes
// risk severity continuously rather than in discrete per-bar color steps.

/** Converts discrete bucket heights into a smooth cubic-bezier SVG path
 *  using the Catmull-Rom → Bezier conversion (tension controls smoothness). */
function buildSmoothPath(pts: Array<{ x: number; y: number }>, tension = 0.35): string {
  if (pts.length < 2) return ""
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`
  for (let i = 1; i < pts.length; i++) {
    const p  = pts[i - 1]
    const c  = pts[i]
    const pp = pts[i - 2] ?? p
    const n  = pts[i + 1] ?? c
    const cp1x = p.x + (c.x - pp.x) * tension
    const cp1y = p.y + (c.y - pp.y) * tension
    const cp2x = c.x - (n.x - p.x) * tension
    const cp2y = c.y - (n.y - p.y) * tension
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${c.x.toFixed(1)} ${c.y.toFixed(1)}`
  }
  return d
}

function RiskHorizon({ histogram }: { histogram: Array<{ range: string; count: number }> }) {
  const [hovered, setHovered] = useState<number | null>(null)
  const containerRef = useRef<HTMLDivElement>(null)
  const [svgW, setSvgW] = useState(300)

  // Measure container width synchronously on mount (no layout flash)
  useLayoutEffect(() => {
    const el = containerRef.current
    if (!el) return
    setSvgW(el.getBoundingClientRect().width || 300)
    const obs = new ResizeObserver(([entry]) => setSvgW(entry.contentRect.width))
    obs.observe(el)
    return () => obs.disconnect()
  }, [])

  const H        = 108
  const PT       = 10          // padding above tallest peak
  const TRACK_Y  = H - 20     // top edge of gradient track (= 88)
  const TRACK_H  = 5
  const PLOT_H   = TRACK_Y - PT   // usable height for ridge curve (= 78)

  const N        = histogram.length   // 10
  const maxCount = Math.max(...histogram.map(b => b.count), 1)
  const total    = histogram.reduce((s, b) => s + b.count, 0)

  // Weighted mean bucket position for center-of-mass indicator
  const meanBucket = total > 0
    ? histogram.reduce((s, b, i) => s + b.count * (i + 0.5), 0) / total
    : N / 2
  const meanX      = (meanBucket / N) * svgW
  const meanColorI = Math.max(0, Math.min(N - 1, Math.floor(meanBucket)))
  const meanColor  = RISK_GRADIENT[meanColorI]

  const bw = svgW / N

  // SVG y-coordinates for each bucket peak
  const pts = histogram.map((b, i) => ({
    x: (i + 0.5) * bw,
    y: TRACK_Y - (b.count / maxCount) * PLOT_H,
  }))

  // Anchor points just beyond each edge so the curve smoothly enters/exits
  // at the baseline rather than with an abrupt slope
  const allPts = [
    { x: -bw * 0.5, y: TRACK_Y },
    ...pts,
    { x: svgW + bw * 0.5, y: TRACK_Y },
  ]

  const linePath = buildSmoothPath(allPts, 0.35)
  const areaPath = `${linePath} L ${svgW} ${TRACK_Y} L 0 ${TRACK_Y} Z`

  return (
    <div ref={containerRef} className="relative w-full select-none" style={{ height: H }}>
      <svg width={svgW} height={H} className="absolute inset-0" style={{ overflow: "visible" }}>
        <defs>
          {/* Clip to prevent bezier overshoot below the gradient track */}
          <clipPath id="rh-clip">
            <rect x="0" y="0" width={svgW} height={TRACK_Y + 1} />
          </clipPath>

          {/* Horizontal gradient — color encodes risk level, not bar position */}
          <linearGradient id="rh-area" x1="0%" y1="0%" x2="100%" y2="0%">
            {RISK_GRADIENT.map((c, i) => (
              <stop key={i} offset={`${(i / (N - 1)) * 100}%`} stopColor={c} stopOpacity="0.16" />
            ))}
          </linearGradient>

          <linearGradient id="rh-line" x1="0%" y1="0%" x2="100%" y2="0%">
            {RISK_GRADIENT.map((c, i) => (
              <stop key={i} offset={`${(i / (N - 1)) * 100}%`} stopColor={c} stopOpacity="0.90" />
            ))}
          </linearGradient>

          <linearGradient id="rh-track" x1="0%" y1="0%" x2="100%" y2="0%">
            {RISK_GRADIENT.map((c, i) => (
              <stop key={i} offset={`${(i / (N - 1)) * 100}%`} stopColor={c} />
            ))}
          </linearGradient>

          {/* Soft glow for interactive dots */}
          <filter id="rh-glow" x="-100%" y="-100%" width="300%" height="300%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>

        {/* ── Filled area under the ridge ── */}
        <g clipPath="url(#rh-clip)">
          <path d={areaPath} fill="url(#rh-area)" />
        </g>

        {/* ── Ridge outline ── */}
        <g clipPath="url(#rh-clip)">
          <path d={linePath} fill="none" stroke="url(#rh-line)" strokeWidth="1.5" strokeLinejoin="round" />
        </g>

        {/* ── Gradient track (the semantic axis) ── */}
        <rect x="0" y={TRACK_Y} width={svgW} height={TRACK_H}
          fill="url(#rh-track)" rx="2" opacity="0.70" />

        {/* ── Center-of-mass indicator on the track ── */}
        {total > 0 && (
          <>
            {/* Soft halo */}
            <circle
              cx={meanX} cy={TRACK_Y + TRACK_H / 2}
              r="6" fill={meanColor} opacity="0.30"
            />
            {/* Solid white dot */}
            <circle
              cx={meanX} cy={TRACK_Y + TRACK_H / 2}
              r="2.8" fill="white" opacity="0.95"
              filter="url(#rh-glow)"
            />
          </>
        )}

        {/* ── Hover state: dashed drop line + peak dot ── */}
        {hovered !== null && (
          <>
            <line
              x1={pts[hovered].x} y1={pts[hovered].y}
              x2={pts[hovered].x} y2={TRACK_Y}
              stroke={RISK_GRADIENT[hovered]}
              strokeWidth="1" strokeDasharray="3 2" opacity="0.45"
            />
            <circle
              cx={pts[hovered].x} cy={pts[hovered].y}
              r="3.5" fill={RISK_GRADIENT[hovered]}
              filter="url(#rh-glow)"
            />
          </>
        )}
      </svg>

      {/* ── Invisible hover zones (one per bucket) ── */}
      <div className="absolute inset-0 flex" style={{ paddingBottom: 16 }}>
        {histogram.map((b, i) => {
          // Position tooltip above the curve peak for this bucket
          const peakFractionFromBottom = (H - pts[i].y) / H
          return (
            <div
              key={i}
              className="flex-1 relative cursor-crosshair"
              onMouseEnter={() => setHovered(i)}
              onMouseLeave={() => setHovered(null)}
            >
              {hovered === i && b.count > 0 && (
                <div
                  className="absolute z-20 pointer-events-none"
                  style={{
                    bottom: `calc(${peakFractionFromBottom * 100}% + 10px)`,
                    left: "50%",
                    transform: "translateX(-50%)",
                  }}
                >
                  <div
                    className="rounded-md px-2 py-1 text-body font-semibold whitespace-nowrap border shadow-lg"
                    style={{
                      background: "var(--card)",
                      borderColor: RISK_GRADIENT[i] + "55",
                      color: RISK_GRADIENT[i],
                    }}
                  >
                    {b.range} · {b.count.toLocaleString()}
                  </div>
                </div>
              )}
            </div>
          )
        })}
      </div>

      {/* ── Axis labels ── */}
      <div className="absolute bottom-0 left-0 right-0 flex justify-between">
        <span className="text-body text-fg-tertiary font-medium">Low risk</span>
        <span className="text-body text-fg-tertiary font-medium">High risk</span>
      </div>
    </div>
  )
}

// ─── Risk Distribution Sub-panel ──────────────────────────────────────────────

function RiskDistributionPanel() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["analytics-risk-dist"],
    queryFn: () => api.analytics.riskDistribution(),
    refetchInterval: 120_000,
  })

  if (isLoading) return <Skeleton className="h-28 w-full" />
  if (isError) return <div className="flex items-center justify-center h-28 text-destructive text-sm">Failed to load risk distribution</div>

  const histogram = data?.histogram ?? []
  const hasData = histogram.some(b => b.count > 0)
  if (!hasData) return (
    <div className="flex items-center justify-center h-28 text-muted-foreground text-sm">No risk data available</div>
  )

  return <RiskHorizon histogram={histogram} />
}

// ─── Main AnalyticsPanel ──────────────────────────────────────────────────────

export function AnalyticsPanel() {
  const [open, setOpen] = useState(false)

  return (
    <div className="border-t border-border/20 pt-1">
      <button
        onClick={() => setOpen(v => !v)}
        className="flex items-center gap-2 py-2 text-body font-medium text-fg-tertiary hover:text-fg-secondary transition-colors group"
        aria-expanded={open}
      >
        <ChevronRight className={cn("size-3 transition-transform duration-200", open && "rotate-90")} />
        <span className="tracking-mono uppercase">Analytics</span>
        {!open && <span className="text-fg-tertiary tracking-normal normal-case">— click to expand</span>}
      </button>

      {open && (
        <div className="pb-4 pt-1">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
            <div className="space-y-2">
              <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary">Event Volume</p>
              <EventVolumePanel />
            </div>
            <div className="space-y-2">
              <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary">Top Agents (7d)</p>
              <TopAgentsPanel />
            </div>
            <div className="space-y-2">
              <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary">Risk Distribution</p>
              <RiskDistributionPanel />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
