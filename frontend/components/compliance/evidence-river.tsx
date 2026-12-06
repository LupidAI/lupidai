"use client"

/**
 * Evidence River — companion visualization for the compliance
 * redesign. Where the ControlCrosswalkConstellation answers
 * "where do you stand", the river answers "how did you get here".
 *
 * Six stacked ribbons, X = bucketed time over `window_days`,
 * each ribbon's vertical thickness = bucket count for that
 * evidence stream:
 *
 *   - audit_allow / audit_deny (policy + tool decisions)
 *   - hitl (approval requested/granted/denied)
 *   - lifecycle (register, decommission, state_transition)
 *   - dlp (findings)
 *   - revocation (suspend, emergency_revocation)
 *
 * Vertical drop-lines mark drift events (bucket count fell ≥50%
 * vs the previous bucket for any stream) — they render as 2px
 * copper rules with a chip showing the category + direction.
 *
 * Pure SVG. No d3, no recharts.
 */

import { useMemo, useState } from "react"
import type { EvidenceRiverResponse } from "@/lib/types"

const PALETTE = {
  allow: "#3A7045", // verdigris
  deny: "#A83828", // copper
  hitl: "#2E7FA0", // patina
  lifecycle: "#9A5E1A", // amber
  dlp: "#6E7178", // steel
  revocation: "#A83828", // copper (shares the deny tone — both are "stop" signals)
} as const

const STREAM_ORDER: Array<{
  key: keyof typeof PALETTE
  label: string
  pick: (b: EvidenceRiverResponse["buckets"][number]) => number
}> = [
  { key: "allow", label: "Allowed", pick: b => b.audit_allow },
  { key: "deny", label: "Blocked", pick: b => b.audit_deny },
  { key: "hitl", label: "Approvals", pick: b => b.hitl },
  { key: "lifecycle", label: "Lifecycle", pick: b => b.lifecycle },
  { key: "dlp", label: "Data protection", pick: b => b.dlp },
  { key: "revocation", label: "Revocations", pick: b => b.revocation },
]

interface EvidenceRiverProps {
  data: EvidenceRiverResponse | undefined
  loading?: boolean
  height?: number
}

const VB_W = 1000
const VB_H_DEFAULT = 220
const PAD_LEFT = 8
const PAD_RIGHT = 8
const PAD_TOP = 14
const PAD_BOTTOM = 26

export function EvidenceRiver({
  data,
  loading = false,
  height = VB_H_DEFAULT,
}: EvidenceRiverProps) {
  // Hover state: index of the bucket the cursor is over, or null.
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const layout = useMemo(() => {
    if (!data || data.buckets.length === 0) return null
    const usableW = VB_W - PAD_LEFT - PAD_RIGHT
    const usableH = height - PAD_TOP - PAD_BOTTOM
    const bw = usableW / data.buckets.length

    // Find the max stacked total across all buckets so the ribbon
    // heights stay comparable. Floor at 1 to avoid div-by-zero on
    // the empty-tenant case (every bucket = 0); the ribbons then
    // collapse to thin lines, which is the correct visual signal.
    const maxStack = Math.max(
      1,
      ...data.buckets.map(b =>
        STREAM_ORDER.reduce((acc, s) => acc + s.pick(b), 0),
      ),
    )

    // Pre-compute, per bucket, the stacked Y top/bottom for each
    // stream. Coords are in viewBox space.
    const streams = STREAM_ORDER.map(s => {
      const points: Array<{ x: number; yTop: number; yBot: number }> = []
      data.buckets.forEach((b, i) => {
        // Sum streams above s for this bucket → base.
        let base = 0
        for (const above of STREAM_ORDER) {
          if (above.key === s.key) break
          base += above.pick(b)
        }
        const val = s.pick(b)
        const x = PAD_LEFT + bw * (i + 0.5)
        const yBot = PAD_TOP + usableH - (base / maxStack) * usableH
        const yTop = PAD_TOP + usableH - ((base + val) / maxStack) * usableH
        points.push({ x, yTop, yBot })
      })
      return { ...s, points }
    })

    // Convert each stream's points into a closed-area SVG `d` so it
    // renders as a smooth ribbon. We linear-interpolate between
    // bucket centers; for higher granularity a Catmull-Rom spline
    // would be smoother, but linear is more honest about the
    // discrete bucket structure.
    const streamPaths = streams.map(s => {
      const top = s.points.map(p => `${p.x.toFixed(1)} ${p.yTop.toFixed(1)}`)
      const bot = [...s.points]
        .reverse()
        .map(p => `${p.x.toFixed(1)} ${p.yBot.toFixed(1)}`)
      return {
        ...s,
        d: `M ${top.join(" L ")} L ${bot.join(" L ")} Z`,
      }
    })

    // Drift markers — find the matching bucket index for each
    // drift event so we can render the vertical rule.
    const driftMarkers = data.drift_events
      .map(d => {
        const idx = data.buckets.findIndex(b => b.ts === d.ts)
        if (idx < 0) return null
        return {
          x: PAD_LEFT + bw * (idx + 0.5),
          category: d.category,
          direction: d.direction,
        }
      })
      .filter((m): m is NonNullable<typeof m> => m !== null)

    return {
      streams,
      streamPaths,
      driftMarkers,
      bw,
      maxStack,
    }
  }, [data, height])

  if (loading) {
    return (
      <div
        className="w-full border border-dashed border-border grid place-items-center text-meta text-muted-foreground"
        style={{ height }}
      >
        loading evidence river…
      </div>
    )
  }
  if (!data || !layout) return null

  const hoverBucket = hoverIdx !== null ? data.buckets[hoverIdx] : null

  return (
    <div className="relative w-full">
      <svg
        viewBox={`0 0 ${VB_W} ${height}`}
        preserveAspectRatio="none"
        className="w-full"
        style={{ height }}
        role="img"
        aria-label="Evidence river — bucketed audit counts over the window"
      >
        {/* Background grid: subtle horizontal rules at 25/50/75% so
            the ribbon thickness is readable as a ratio. */}
        {[0.25, 0.5, 0.75].map(p => {
          const y = PAD_TOP + (height - PAD_TOP - PAD_BOTTOM) * (1 - p)
          return (
            <line
              key={`grid-${p}`}
              x1={PAD_LEFT}
              x2={VB_W - PAD_RIGHT}
              y1={y}
              y2={y}
              stroke="currentColor"
              strokeOpacity="0.06"
              strokeDasharray="3 4"
            />
          )
        })}

        {/* Ribbons */}
        <g>
          {layout.streamPaths.map(s => (
            <path
              key={`stream-${s.key}`}
              d={s.d}
              fill={PALETTE[s.key]}
              fillOpacity={0.78}
              style={{ transition: "fill-opacity 220ms ease-out" }}
            />
          ))}
        </g>

        {/* Drift drop-lines */}
        <g>
          {layout.driftMarkers.map((m, i) => (
            <g key={`drift-${i}`}>
              <line
                x1={m.x}
                x2={m.x}
                y1={PAD_TOP}
                y2={height - PAD_BOTTOM}
                stroke={PALETTE.deny}
                strokeWidth={1.5}
                strokeOpacity={0.7}
                strokeDasharray="2 3"
              />
              <circle
                cx={m.x}
                cy={PAD_TOP + 4}
                r={3}
                fill={PALETTE.deny}
                fillOpacity={0.9}
              />
            </g>
          ))}
        </g>

        {/* Hover hit-zones — invisible rects, one per bucket, so the
            cursor's bucket-index lookup is exact. */}
        <g>
          {data.buckets.map((_, i) => (
            <rect
              key={`hit-${i}`}
              x={PAD_LEFT + layout.bw * i}
              y={PAD_TOP}
              width={layout.bw}
              height={height - PAD_TOP - PAD_BOTTOM}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
              onMouseLeave={() => setHoverIdx(null)}
            />
          ))}
        </g>

        {/* Cursor rule */}
        {hoverIdx !== null && (
          <line
            x1={PAD_LEFT + layout.bw * (hoverIdx + 0.5)}
            x2={PAD_LEFT + layout.bw * (hoverIdx + 0.5)}
            y1={PAD_TOP}
            y2={height - PAD_BOTTOM}
            stroke="currentColor"
            strokeOpacity={0.35}
            strokeWidth={1}
          />
        )}

        {/* X-axis end labels (no full ticks — keeps the chart calm). */}
        <text
          x={PAD_LEFT}
          y={height - 6}
          className="fill-muted-foreground text-meta font-mono "
        >
          {formatTs(data.buckets[0].ts)}
        </text>
        <text
          x={VB_W - PAD_RIGHT}
          y={height - 6}
          textAnchor="end"
          className="fill-muted-foreground text-meta font-mono "
        >
          {formatTs(data.buckets[data.buckets.length - 1].ts)}
        </text>
        <text
          x={VB_W / 2}
          y={height - 6}
          textAnchor="middle"
          className="fill-fg-tertiary text-meta font-sans"
        >
          Last {data.window_days} days · grouped per {humanBucket(data.bucket_seconds)}
        </text>
      </svg>

      {/* Hover chip — bucket counts. Positioned absolutely above the
          cursor's bucket. */}
      {hoverIdx !== null && hoverBucket && (
        <div
          className="absolute top-2 pointer-events-none"
          style={{
            left: `${((PAD_LEFT + layout.bw * (hoverIdx + 0.5)) / VB_W) * 100}%`,
            transform: "translateX(-50%)",
          }}
        >
          <div className="border border-border bg-background/95 backdrop-blur px-3 py-1.5 text-meta shadow-lg space-y-0.5">
            <div className="font-mono text-meta text-fg-secondary">
              {formatTs(hoverBucket.ts)}
            </div>
            {STREAM_ORDER.map(s => (
              <div key={s.key} className="flex items-center gap-2 text-meta">
                <span
                  className="h-2 w-2 rounded-full shrink-0"
                  style={{ backgroundColor: PALETTE[s.key] }}
                  aria-hidden
                />
                <span className="text-muted-foreground">{s.label}</span>
                <span className="ml-auto text-foreground tabular-nums">{s.pick(hoverBucket)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Legend strip below the chart so colors are decodable
          without hovering. */}
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-meta">
        {STREAM_ORDER.map(s => (
          <div key={s.key} className="flex items-center gap-1.5 text-muted-foreground">
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: PALETTE[s.key] }}
              aria-hidden
            />
            <span>{s.label}</span>
          </div>
        ))}
        {layout.driftMarkers.length > 0 && (
          <div className="flex items-center gap-1.5 text-muted-foreground ml-auto">
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: PALETTE.deny }}
              aria-hidden
            />
            <span>
              {layout.driftMarkers.length} sudden{" "}
              {layout.driftMarkers.length === 1 ? "change" : "changes"}
            </span>
          </div>
        )}
      </div>
    </div>
  )
}

function formatTs(iso: string): string {
  try {
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return `${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })} ${d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false })}`
  } catch {
    return iso
  }
}

function humanBucket(secs: number): string {
  if (secs <= 3600) return "hour"
  if (secs <= 86_400) return "day"
  if (secs <= 3 * 86_400) return "3 days"
  return `${Math.round(secs / 86_400)} days`
}
