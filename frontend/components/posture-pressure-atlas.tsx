"use client"

/**
 * PostureP_ressure_Atlas — full-bleed altitude profile of tenant posture.
 *
 *   • single canvas, two layers (static + live)
 *   • stacked area underneath: allows (verdigris) + denies (copper)
 *   • smooth pressure line on top
 *   • triangular markers above the line at each alert ts
 *   • diamonds + circles below for HITL + vault
 *   • right-edge "now" rail with breathing pulse
 *   • drop targets: time bands when a policy template is being dragged
 *
 * Drag-drop contract:
 *   While `application/agentum-policy-template` is active in dataTransfer,
 *   we paint a copper drop band wherever the cursor hovers.  On drop the
 *   onDropPolicy callback fires with {fromMs, toMs, templateId}.
 */

import {
  useCallback, useEffect, useMemo, useRef, useState,
  type DragEvent,
} from "react"
import { cn } from "@/lib/utils"
import type { PressureSeries, PressureMarker, PressureMarkerKind } from "@/lib/posture-pressure"

const C = {
  copper:    "#A83828",
  amber:     "#9A5E1A",
  patina:    "#2E7FA0",
  verdigris: "#3A7045",
  zinc:      "#6B6B6B",
} as const

const PAD = { top: 28, right: 24, bottom: 40, left: 24 }
const ALERT_LANE_Y = 12   // top lane: alert markers
const SUB_LANE_Y = 14     // bottom lane: HITL + vault

export interface PostureP_ressure_AtlasProps {
  series: PressureSeries
  windowLabel: string
  className?: string
  heightPx?: number
  /** Called when a policy template is dropped on a time band. */
  onDropPolicy?: (info: { fromMs: number; toMs: number; templateId: string }) => void
  /** Click handler for individual alert markers (drill to /alerts etc). */
  onMarkerClick?: (marker: PressureMarker) => void
}

export function PostureP_ressure_Atlas(props: PostureP_ressure_AtlasProps) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const staticRef = useRef<HTMLCanvasElement>(null)
  const liveRef = useRef<HTMLCanvasElement>(null)
  const [size, setSize] = useState({ w: 0, h: 0 })
  const [hover, setHover] = useState<{ mx: number; my: number; bucketIdx: number; marker: PressureMarker | null } | null>(null)
  const [dragHover, setDragHover] = useState<{ x0: number; x1: number; tsFrom: number; tsTo: number } | null>(null)

  const heightPx = props.heightPx ?? 320

  // ── Resize observer ──
  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const ro = new ResizeObserver(([entry]) => {
      const cr = entry.contentRect
      setSize({ w: Math.floor(cr.width), h: Math.floor(cr.height) })
    })
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  // ── Coordinate helpers ──
  const plotW = Math.max(0, size.w - PAD.left - PAD.right)
  const plotH = Math.max(0, size.h - PAD.top - PAD.bottom)

  const xForTs = useCallback((ts: number) => {
    const span = props.series.toMs - props.series.fromMs
    const t = (ts - props.series.fromMs) / Math.max(1, span)
    return PAD.left + Math.max(0, Math.min(1, t)) * plotW
  }, [props.series.fromMs, props.series.toMs, plotW])

  const yForPressure = useCallback((p: number) => {
    const t = p / Math.max(0.0001, props.series.peakPressure)
    return PAD.top + (1 - Math.max(0, Math.min(1, t))) * (plotH * 0.7)
  }, [props.series.peakPressure, plotH])

  const yForDecisions = useCallback((d: number) => {
    const peak = Math.max(1, props.series.peakDecisions)
    const norm = d / peak
    // The stacked-area lives in the bottom 40% of the plot.
    return PAD.top + plotH - norm * (plotH * 0.40)
  }, [props.series.peakDecisions, plotH])

  // ── Static layer (areas + line + axis) ──
  useEffect(() => {
    const cnv = staticRef.current
    if (!cnv || size.w === 0 || size.h === 0) return
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    cnv.width = Math.round(size.w * dpr)
    cnv.height = Math.round(size.h * dpr)
    cnv.style.width = `${size.w}px`
    cnv.style.height = `${size.h}px`
    const ctx = cnv.getContext("2d")
    if (!ctx) return

    ctx.save()
    ctx.scale(dpr, dpr)
    ctx.clearRect(0, 0, size.w, size.h)

    // Background gradient.
    const bg = ctx.createLinearGradient(0, 0, 0, size.h)
    bg.addColorStop(0, "rgba(168,56,40,0.02)")
    bg.addColorStop(1, "rgba(168,56,40,0.00)")
    ctx.fillStyle = bg
    ctx.fillRect(PAD.left, PAD.top, plotW, plotH)

    // Hour grid lines.
    drawTimeGrid(ctx, props.series, xForTs, plotH, size.w)

    // Stacked area: allows + denies (bottom 40% of plot).
    drawStackedArea(ctx, props.series, xForTs, yForDecisions, plotH)

    // Smooth pressure line (top 70% of plot).
    drawPressureLine(ctx, props.series, xForTs, yForPressure, plotW)

    ctx.restore()
  }, [props.series, size.w, size.h, plotW, plotH, xForTs, yForDecisions, yForPressure])

  // ── Live layer (markers + now rail + hover + drop) ──
  useEffect(() => {
    const cnv = liveRef.current
    if (!cnv || size.w === 0 || size.h === 0) return
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    cnv.width = Math.round(size.w * dpr)
    cnv.height = Math.round(size.h * dpr)
    cnv.style.width = `${size.w}px`
    cnv.style.height = `${size.h}px`
    const ctx = cnv.getContext("2d")
    if (!ctx) return

    let raf = 0
    let stopped = false

    const draw = () => {
      if (stopped) return
      const now = Date.now()
      ctx.save()
      ctx.scale(dpr, dpr)
      ctx.clearRect(0, 0, size.w, size.h)

      // Drop band (under markers so markers stay readable).
      if (dragHover) {
        ctx.fillStyle = "rgba(168,56,40,0.10)"
        ctx.fillRect(dragHover.x0, PAD.top, dragHover.x1 - dragHover.x0, plotH)
        ctx.strokeStyle = C.copper
        ctx.setLineDash([4, 3])
        ctx.lineWidth = 1
        ctx.strokeRect(dragHover.x0, PAD.top, dragHover.x1 - dragHover.x0, plotH)
        ctx.setLineDash([])
      }

      // Markers.
      for (const m of props.series.markers) {
        const x = xForTs(m.ts)
        const colour = markerColor(m.kind)
        if (m.kind.startsWith("alert")) {
          // Downward triangle hugging the top of the plot.
          const y = PAD.top + ALERT_LANE_Y
          ctx.beginPath()
          ctx.moveTo(x, y + 6)
          ctx.lineTo(x - 5, y - 4)
          ctx.lineTo(x + 5, y - 4)
          ctx.closePath()
          ctx.fillStyle = colour
          ctx.fill()
          // pulse on critical
          if (m.kind === "alert-critical") {
            const age = (now - m.ts) / 1000
            if (age < 6) {
              const t = age / 6
              ctx.beginPath()
              ctx.arc(x, y, 6 + t * 12, 0, Math.PI * 2)
              ctx.strokeStyle = `rgba(168,56,40,${(1 - t) * 0.5})`
              ctx.lineWidth = 1.4
              ctx.stroke()
            }
          }
        } else if (m.kind === "hitl") {
          // Diamond just below stacked area.
          const y = PAD.top + plotH - SUB_LANE_Y
          ctx.beginPath()
          ctx.moveTo(x, y - 4)
          ctx.lineTo(x + 4, y)
          ctx.lineTo(x, y + 4)
          ctx.lineTo(x - 4, y)
          ctx.closePath()
          ctx.fillStyle = colour
          ctx.fill()
        } else if (m.kind === "vault") {
          // Circle ring just below stacked area.
          const y = PAD.top + plotH - SUB_LANE_Y - 2
          ctx.beginPath()
          ctx.arc(x, y, 4, 0, Math.PI * 2)
          ctx.strokeStyle = colour
          ctx.lineWidth = 1.2
          ctx.stroke()
        }
      }

      // Now-rail with breathing pulse.
      const breath = 0.7 + 0.18 * Math.sin(now / 600)
      const nowX = xForTs(props.series.toMs) - 0.5
      ctx.strokeStyle = `rgba(168,56,40,${breath})`
      ctx.lineWidth = 1.5
      ctx.beginPath()
      ctx.moveTo(nowX, PAD.top)
      ctx.lineTo(nowX, PAD.top + plotH)
      ctx.stroke()
      ctx.beginPath()
      ctx.arc(nowX, PAD.top + 4, 4, 0, Math.PI * 2)
      ctx.fillStyle = `rgba(168,56,40,${breath})`
      ctx.fill()

      // Hover crosshair + value tooltip.
      if (hover) {
        ctx.strokeStyle = "rgba(255,255,255,0.18)"
        ctx.setLineDash([3, 3])
        ctx.lineWidth = 1
        ctx.beginPath()
        ctx.moveTo(hover.mx, PAD.top)
        ctx.lineTo(hover.mx, PAD.top + plotH)
        ctx.stroke()
        ctx.setLineDash([])
      }

      // Time-axis labels.
      drawTimeLabels(ctx, props.series, xForTs, size.h, props.windowLabel)

      ctx.restore()
      raf = requestAnimationFrame(draw)
    }
    raf = requestAnimationFrame(draw)
    return () => { stopped = true; cancelAnimationFrame(raf) }
  }, [props.series, size.w, size.h, plotH, xForTs, hover, dragHover, props.windowLabel])

  // ── Mouse events ──
  const onMouseMove = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    const r = wrapRef.current?.getBoundingClientRect()
    if (!r) return
    const mx = e.clientX - r.left
    const my = e.clientY - r.top
    if (mx < PAD.left || mx > size.w - PAD.right) { setHover(null); return }
    if (my < PAD.top || my > size.h - PAD.bottom) { setHover(null); return }
    const span = props.series.toMs - props.series.fromMs
    const t = (mx - PAD.left) / Math.max(1, plotW)
    const ts = props.series.fromMs + t * span
    const bucketIdx = Math.min(props.series.buckets.length - 1, Math.max(0, Math.floor(t * props.series.buckets.length)))
    // Test marker hit (small radius).
    let hitMarker: PressureMarker | null = null
    for (const m of props.series.markers) {
      const x = xForTs(m.ts)
      let y = 0
      if (m.kind.startsWith("alert")) y = PAD.top + ALERT_LANE_Y
      else                            y = PAD.top + plotH - SUB_LANE_Y
      if (Math.abs(mx - x) < 6 && Math.abs(my - y) < 8) { hitMarker = m; break }
    }
    setHover({ mx, my, bucketIdx, marker: hitMarker })
    void ts
  }, [size.w, size.h, plotW, plotH, props.series, xForTs])

  const onMouseLeave = useCallback(() => setHover(null), [])

  const onClick = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    if (!hover?.marker) return
    e.preventDefault()
    props.onMarkerClick?.(hover.marker)
  }, [hover, props])

  // ── Drag-drop events ──
  const onDragOver = useCallback((e: DragEvent<HTMLDivElement>) => {
    if (!e.dataTransfer.types.includes("application/agentum-policy-template")) return
    e.preventDefault()
    e.dataTransfer.dropEffect = "copy"
    const r = wrapRef.current?.getBoundingClientRect()
    if (!r) return
    const mx = e.clientX - r.left
    // Drop band: ±10% of window width centred on cursor (so the operator
    // applies "to a time region", not to a single instant).
    const span = props.series.toMs - props.series.fromMs
    const halfSpan = span * 0.05
    const t = (mx - PAD.left) / Math.max(1, plotW)
    const tsCentre = props.series.fromMs + t * span
    const tsFrom = Math.max(props.series.fromMs, tsCentre - halfSpan)
    const tsTo   = Math.min(props.series.toMs,   tsCentre + halfSpan)
    setDragHover({
      x0: xForTs(tsFrom),
      x1: xForTs(tsTo),
      tsFrom, tsTo,
    })
  }, [props.series.fromMs, props.series.toMs, plotW, xForTs])

  const onDragLeave = useCallback(() => setDragHover(null), [])

  const onDrop = useCallback((e: DragEvent<HTMLDivElement>) => {
    const payload = e.dataTransfer.getData("application/agentum-policy-template")
    setDragHover(null)
    if (!payload || !props.onDropPolicy) return
    e.preventDefault()
    if (!dragHover) return
    props.onDropPolicy({ fromMs: dragHover.tsFrom, toMs: dragHover.tsTo, templateId: payload })
  }, [dragHover, props])

  // Hover summary (DOM, anchored to viewport corner of canvas).
  const hoverBucket = hover ? props.series.buckets[hover.bucketIdx] : null

  return (
    <div
      ref={wrapRef}
      data-testid="posture-pressure-atlas"
      className={cn("relative w-full overflow-hidden bg-card", props.className)}
      style={{ height: heightPx }}
      onMouseMove={onMouseMove}
      onMouseLeave={onMouseLeave}
      onClick={onClick}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <canvas ref={staticRef} className="absolute inset-0" />
      <canvas ref={liveRef} className="absolute inset-0 pointer-events-none" />

      {/* Top-left overlay legend */}
      <div className="absolute top-2 left-3 flex items-center gap-3 text-eyebrow uppercase text-fg-secondary pointer-events-none" style={{ letterSpacing: "0.025em" }}>
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block h-2 w-3 rounded-sm" style={{ backgroundColor: C.copper }} />pressure
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block h-2 w-3 rounded-sm" style={{ backgroundColor: C.verdigris + "55" }} />allow
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="inline-block h-2 w-3 rounded-sm" style={{ backgroundColor: C.copper + "55" }} />deny
        </span>
        <span className="ml-2 hidden md:inline-flex items-center gap-1.5">
          <Tri /> alert · <Diamond /> hitl · <Ring /> vault
        </span>
      </div>

      {/* Top-right window summary */}
      <div className="absolute top-2 right-3 text-eyebrow uppercase text-fg-secondary pointer-events-none" style={{ letterSpacing: "0.025em" }}>
        {props.series.totals.decisions.toLocaleString()} decisions · {props.series.totals.denies.toLocaleString()} denies · {props.windowLabel}
      </div>

      {/* Hover tooltip */}
      {hoverBucket && (
        <div
          role="status"
          className="absolute z-10 pointer-events-none rounded-md border border-border bg-card/95 backdrop-blur shadow-lg px-2.5 py-1.5"
          style={{
            left: Math.min(size.w - 220, (hover?.mx ?? 0) + 12),
            top:  Math.max(8, (hover?.my ?? 0) - 56),
            width: 200,
          }}
        >
          <div className="text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
            {new Date(hoverBucket.ts).toLocaleString([], { hour: "2-digit", minute: "2-digit", month: "short", day: "numeric" })}
          </div>
          {hover?.marker ? (
            <>
              <div className="text-meta font-mono mt-0.5" style={{ color: markerColor(hover.marker.kind) }}>
                {hover.marker.kind.replace("-", " ").toUpperCase()}
              </div>
              <div className="text-meta text-foreground truncate mt-0.5">{hover.marker.title}</div>
            </>
          ) : (() => {
            const total = hoverBucket.allows + hoverBucket.denies
            const calm = total === 0 && hoverBucket.alertCritical + hoverBucket.alertWarning + hoverBucket.alertInfo + hoverBucket.hitl + hoverBucket.vault === 0
            if (calm) {
              return (
                <div className="text-meta font-mono text-fg-secondary mt-1">calm · no events</div>
              )
            }
            return (
              <div className="text-meta font-mono mt-1 leading-tight">
                {total > 0 && <div className="text-foreground">{total} decision{total === 1 ? "" : "s"}</div>}
                <div className="text-fg-secondary">
                  {total > 0 && <>{hoverBucket.allows} allow · {hoverBucket.denies} deny</>}
                  {hoverBucket.alertCritical + hoverBucket.alertWarning > 0 && (
                    <>{total > 0 ? " · " : ""}<span style={{ color: C.copper }}>{hoverBucket.alertCritical + hoverBucket.alertWarning} alert</span></>
                  )}
                  {hoverBucket.hitl > 0 && <> · {hoverBucket.hitl} hitl</>}
                </div>
                {hoverBucket.pressure > 0 && (
                  <div className="text-fg-secondary mt-0.5">pressure {hoverBucket.pressure.toFixed(1)}</div>
                )}
              </div>
            )
          })()}
        </div>
      )}
    </div>
  )
}

// ── Small helper components for the legend ────────────────────────────────

function Tri() {
  return (
    <svg width="8" height="8" viewBox="0 0 8 8" aria-hidden>
      <polygon points="4,7 0,1 8,1" fill={C.copper} />
    </svg>
  )
}
function Diamond() {
  return (
    <svg width="8" height="8" viewBox="0 0 8 8" aria-hidden>
      <polygon points="4,0 8,4 4,8 0,4" fill={C.amber} />
    </svg>
  )
}
function Ring() {
  return (
    <svg width="8" height="8" viewBox="0 0 8 8" aria-hidden>
      <circle cx="4" cy="4" r="3" fill="none" stroke={C.patina} strokeWidth="1.4" />
    </svg>
  )
}

// ── Drawing primitives ────────────────────────────────────────────────────

function drawTimeGrid(
  ctx: CanvasRenderingContext2D,
  series: PressureSeries,
  xForTs: (ts: number) => number,
  plotH: number,
  fullWidth: number,
) {
  void fullWidth
  const span = series.toMs - series.fromMs
  const hourMs = 60 * 60 * 1000
  const labelHourStep = span <= 12 * hourMs ? 2 :
                        span <= 24 * hourMs ? 4 :
                        span <= 168 * hourMs ? 24 : 96
  const firstHour = Math.ceil(series.fromMs / hourMs) * hourMs
  ctx.strokeStyle = "rgba(255,255,255,0.04)"
  ctx.lineWidth = 1
  for (let h = firstHour; h <= series.toMs; h += labelHourStep * hourMs) {
    const x = xForTs(h)
    ctx.beginPath()
    ctx.moveTo(x, PAD.top)
    ctx.lineTo(x, PAD.top + plotH)
    ctx.stroke()
  }
}

function drawTimeLabels(
  ctx: CanvasRenderingContext2D,
  series: PressureSeries,
  xForTs: (ts: number) => number,
  fullHeight: number,
  windowLabel: string,
) {
  void windowLabel
  ctx.fillStyle = "rgba(180,180,180,0.55)"
  ctx.font = '10px ui-monospace, SFMono-Regular, Menlo, monospace'
  ctx.textAlign = "center"
  const span = series.toMs - series.fromMs
  const hourMs = 60 * 60 * 1000
  const step = span <= 12 * hourMs ? 2 :
               span <= 24 * hourMs ? 4 :
               span <= 168 * hourMs ? 24 : 96
  const first = Math.ceil(series.fromMs / hourMs) * hourMs
  for (let h = first; h <= series.toMs; h += step * hourMs) {
    const x = xForTs(h)
    const d = new Date(h)
    const text = span <= 24 * hourMs
      ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : `${d.getMonth() + 1}/${d.getDate()}`
    ctx.fillText(text, x, fullHeight - PAD.bottom + 14)
  }
}

function drawStackedArea(
  ctx: CanvasRenderingContext2D,
  series: PressureSeries,
  xForTs: (ts: number) => number,
  yForDecisions: (d: number) => number,
  plotH: number,
) {
  if (series.buckets.length === 0) return
  const baseY = PAD.top + plotH
  // Allow area
  ctx.beginPath()
  ctx.moveTo(xForTs(series.buckets[0].ts), baseY)
  for (const b of series.buckets) {
    ctx.lineTo(xForTs(b.ts + (series.bucketMs / 2)), yForDecisions(b.allows))
  }
  ctx.lineTo(xForTs(series.buckets[series.buckets.length - 1].ts + series.bucketMs), baseY)
  ctx.closePath()
  const gAllow = ctx.createLinearGradient(0, PAD.top, 0, baseY)
  gAllow.addColorStop(0, "rgba(58,112,69,0.45)")
  gAllow.addColorStop(1, "rgba(58,112,69,0.05)")
  ctx.fillStyle = gAllow
  ctx.fill()
  // Deny area on top
  ctx.beginPath()
  ctx.moveTo(xForTs(series.buckets[0].ts), baseY)
  for (const b of series.buckets) {
    ctx.lineTo(xForTs(b.ts + (series.bucketMs / 2)), yForDecisions(b.allows + b.denies))
  }
  ctx.lineTo(xForTs(series.buckets[series.buckets.length - 1].ts + series.bucketMs), baseY)
  ctx.closePath()
  const gDeny = ctx.createLinearGradient(0, PAD.top, 0, baseY)
  gDeny.addColorStop(0, "rgba(168,56,40,0.45)")
  gDeny.addColorStop(1, "rgba(168,56,40,0.05)")
  ctx.fillStyle = gDeny
  ctx.fill()
}

function drawPressureLine(
  ctx: CanvasRenderingContext2D,
  series: PressureSeries,
  xForTs: (ts: number) => number,
  yForPressure: (p: number) => number,
  plotW: number,
) {
  if (series.buckets.length === 0) return
  void plotW
  ctx.beginPath()
  for (let i = 0; i < series.buckets.length; i++) {
    const b = series.buckets[i]
    const x = xForTs(b.ts + (series.bucketMs / 2))
    const y = yForPressure(b.pressure)
    if (i === 0) ctx.moveTo(x, y)
    else {
      const prev = series.buckets[i - 1]
      const px = xForTs(prev.ts + (series.bucketMs / 2))
      const py = yForPressure(prev.pressure)
      const cx = (px + x) / 2
      ctx.bezierCurveTo(cx, py, cx, y, x, y)
    }
  }
  ctx.strokeStyle = C.copper
  ctx.lineWidth = 1.6
  ctx.stroke()
  // Glow under the line
  ctx.shadowColor = C.copper
  ctx.shadowBlur = 6
  ctx.stroke()
  ctx.shadowBlur = 0
}

function markerColor(k: PressureMarkerKind): string {
  switch (k) {
    case "alert-critical": return C.copper
    case "alert-warning":  return C.amber
    case "alert-info":     return C.patina
    case "hitl":           return C.amber
    case "vault":          return C.patina
  }
}
