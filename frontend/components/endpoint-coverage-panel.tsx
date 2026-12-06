"use client"

/**
 * Endpoint interception coverage panel.
 *
 * Mounts on:
 *   - `EndpointProjectHome` (mode="card") — large card with sparkline
 *   - `ProjectDevicesPage` strip (mode="strip") — compact horizontal row
 *
 * Wraps `lib/endpoint-coverage.ts::coverageOf` + `interceptionRate`.
 * Polls every 30 s via `useProjectEndpointEvents` (15 s staleTime).
 *
 * Empty state:
 *   Matches the `InterceptionHealthPanel.never_seen` palette (sky, not
 *   rose) — never-seen is a *waiting* state, not an incident. The shared
 *   primitive is extracted as `EmptyInterceptionState` and re-exported so
 *   any future panel reuses the same tone instead of copy-pasting the
 *   chrome.
 *
 * Sparkline:
 *   24 buckets × 1 h, hand-rolled SVG (no new dep). `intercepted` as
 *   the visible bar, `passthrough + gap` as a translucent overlay.
 *   Recharts is available but unnecessary at 24 bars, so we keep the
 *   bundle size flat and don't pull in a new lib.
 */

import { useMemo } from "react"
import {
  Activity,
  CheckCircle2,
  HelpCircle,
  AlertTriangle,
} from "lucide-react"

import { cn } from "@/lib/utils"
import {
  coverageOf,
  interceptionRate,
  type CoverageBucket,
} from "@/lib/endpoint-coverage"
import type { EndpointDurableEvent } from "@/lib/types"
import { useProjectEndpointEvents } from "@/lib/hooks/use-project-endpoint-events"

export interface EndpointCoveragePanelProps {
  workspaceId: string
  projectId: string
  /** `"card"` for project home; `"strip"` for the devices-page header. */
  mode?: "card" | "strip"
  /** Override the 24 h default; clamped to [1, 168]. */
  windowHours?: number
  /**
   * Extra classes for the root of every state (loading / error / empty /
   * data). The project home passes `shrink-0`: the card has
   * `overflow-hidden`, so inside a flex column its min-height resolves to 0
   * and it used to be squeezed until the tiles were clipped (issue #27).
   */
  className?: string
}

/**
 * Sky-toned waiting block, shape-shared with `InterceptionHealthPanel`'s
 * `never_seen` palette. Do NOT use the rose palette here; never-seen is
 * a sky/info state, not a failure.
 *
 * Exported so the devices page strip + any future endpoint surface can
 * reuse the chrome without copy-paste drift.
 */
export function EmptyInterceptionState({
  variant = "card",
  className,
}: {
  variant?: "card" | "strip"
  className?: string
}) {
  if (variant === "strip") {
    return (
      <div
        data-testid="endpoint-coverage-empty"
        className={cn(
          "flex items-center gap-2 rounded-md border border-sky-500/20 bg-sky-500/10 px-3 py-2 text-meta text-sky-600 dark:text-sky-400",
          className,
        )}
      >
        <HelpCircle className="size-3.5 shrink-0" aria-hidden />
        <span>Waiting for first device traffic in this project.</span>
      </div>
    )
  }
  return (
    <div
      data-testid="endpoint-coverage-empty"
      className={cn(
        "rounded-lg border border-sky-500/20 bg-sky-500/10 px-4 py-3.5",
        className,
      )}
    >
      <div className="flex items-center gap-2">
        <HelpCircle className="size-4 text-sky-600 dark:text-sky-400" aria-hidden />
        <span className="text-sm font-semibold text-sky-600 dark:text-sky-400">
          Waiting for first device traffic
        </span>
      </div>
      <p className="mt-1.5 text-meta text-sky-700/85 dark:text-sky-300/75">
        No interception events have landed in the last 24 hours. Enrol a
        device and route an LLM/MCP call through it to populate this card.
      </p>
    </div>
  )
}

function formatPercent(rate: number): string {
  // Match the SDK panel's `toLocaleString` posture: one decimal place,
  // rounded half-to-even by the runtime.
  return `${(rate * 100).toLocaleString(undefined, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  })}%`
}

/** 24-bucket × 1h histogram, oldest → newest. */
function bucketByHour(
  events: EndpointDurableEvent[],
  windowHours: number,
): CoverageBucket[] {
  const out: CoverageBucket[] = Array.from({ length: windowHours }, () => ({
    intercepted: 0,
    passthrough: 0,
    gap: 0,
  }))
  const now = Date.now()
  for (const e of events) {
    const t = Date.parse(e.occurred_at)
    if (Number.isNaN(t)) continue
    const ageHours = Math.floor((now - t) / 3_600_000)
    if (ageHours < 0 || ageHours >= windowHours) continue
    const idx = windowHours - 1 - ageHours
    const single = coverageOf([e])
    out[idx].intercepted += single.intercepted
    out[idx].passthrough += single.passthrough
    out[idx].gap += single.gap
  }
  return out
}

function Sparkline({
  buckets,
  className,
}: {
  buckets: CoverageBucket[]
  className?: string
}) {
  // Normalise against the tallest bar across the window so a sparse
  // window doesn't render as a flatline. The "total" track is the
  // visual height baseline; intercepted fills it green.
  const maxTotal = useMemo(
    () =>
      buckets.reduce(
        (m, b) => Math.max(m, b.intercepted + b.passthrough + b.gap),
        0,
      ),
    [buckets],
  )
  const W = 220
  const H = 36
  const gap = 2
  const barW = (W - gap * (buckets.length - 1)) / buckets.length
  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      width={W}
      height={H}
      role="img"
      aria-label={`Hourly interception sparkline — ${buckets.length} buckets`}
      data-testid="endpoint-coverage-sparkline"
      className={cn("text-emerald-500/70", className)}
    >
      {buckets.map((b, i) => {
        const total = b.intercepted + b.passthrough + b.gap
        if (maxTotal === 0 || total === 0) {
          return (
            <rect
              key={i}
              x={i * (barW + gap)}
              y={H - 1}
              width={barW}
              height={1}
              className="fill-muted-foreground/15"
            />
          )
        }
        const totalH = (total / maxTotal) * H
        const interceptedH = (b.intercepted / maxTotal) * H
        const fadedH = totalH - interceptedH
        return (
          <g key={i}>
            {fadedH > 0 ? (
              <rect
                x={i * (barW + gap)}
                y={H - totalH}
                width={barW}
                height={fadedH}
                className="fill-muted-foreground/30"
              />
            ) : null}
            {interceptedH > 0 ? (
              <rect
                x={i * (barW + gap)}
                y={H - interceptedH}
                width={barW}
                height={interceptedH}
                className="fill-emerald-500/80"
              />
            ) : null}
          </g>
        )
      })}
    </svg>
  )
}

export function EndpointCoveragePanel({
  workspaceId,
  projectId,
  mode = "card",
  windowHours = 24,
  className,
}: EndpointCoveragePanelProps) {
  const { data: events = [], isLoading, isError, error } =
    useProjectEndpointEvents({ workspaceId, projectId, windowHours })

  const bucket = useMemo(() => coverageOf(events), [events])
  const rate = useMemo(() => interceptionRate(bucket), [bucket])
  const total = bucket.intercepted + bucket.passthrough + bucket.gap
  const hourly = useMemo(
    () => bucketByHour(events, Math.max(1, Math.min(168, windowHours))),
    [events, windowHours],
  )

  if (isLoading) {
    return (
      <div
        data-testid="endpoint-coverage-loading"
        className={cn(
          "rounded-lg border border-border/30 bg-card animate-pulse",
          mode === "strip" ? "px-3 py-2" : "px-4 py-3.5",
          className,
        )}
        aria-busy="true"
      >
        <div
          className={cn(
            "bg-muted/40 rounded",
            mode === "strip" ? "h-3 w-40" : "h-3 w-32 mb-3",
          )}
        />
        {mode === "card" && <div className="h-2 w-full bg-muted/30 rounded" />}
      </div>
    )
  }

  if (isError) {
    return (
      <div
        data-testid="endpoint-coverage-error"
        className={cn(
          "rounded-lg border border-rose-500/30 bg-rose-500/[0.07] px-4 py-3.5",
          className,
        )}
      >
        <div className="flex items-center gap-2">
          <AlertTriangle className="size-4 text-rose-500" aria-hidden />
          <span className="text-sm font-semibold text-rose-500">
            Coverage unavailable
          </span>
        </div>
        <p className="mt-1 text-meta text-rose-500/80 break-words">
          {error instanceof Error ? error.message : "unknown error"}
        </p>
      </div>
    )
  }

  if (total === 0) {
    return <EmptyInterceptionState variant={mode} className={className} />
  }

  if (mode === "strip") {
    return (
      <div
        data-testid="endpoint-coverage-strip"
        className={cn(
          "flex items-center justify-between gap-3 rounded-md border border-border/55 bg-card px-3 py-2",
          className,
        )}
      >
        <div className="flex items-center gap-2 text-meta">
          <CheckCircle2 className="size-3.5 text-emerald-500" aria-hidden />
          <span
            className="font-semibold tabular-nums text-fg-secondary"
            data-testid="endpoint-coverage-rate"
          >
            {formatPercent(rate)}
          </span>
          <span className="text-fg-secondary">
            · {bucket.intercepted.toLocaleString()} /{" "}
            {total.toLocaleString()} events
          </span>
        </div>
        <span className="text-meta text-fg-secondary">
          {windowHours} h window
        </span>
      </div>
    )
  }

  return (
    <div
      data-testid="endpoint-coverage-panel"
      className={cn(
        "rounded-lg border border-border bg-card overflow-hidden animate-fade-in-up",
        className,
      )}
    >
      <div className="h-0.5 w-full bg-emerald-500" />
      <div className="px-4 py-3.5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="size-4 text-emerald-600 dark:text-emerald-400" aria-hidden />
            {/* Issue #27 / §2 P2: sentence-case card title, no uppercase. */}
            <span
              className="text-subhead font-semibold text-foreground"
              data-testid="endpoint-coverage-title"
            >
              Endpoint interception · {windowHours}h
            </span>
          </div>
          <span className="text-meta text-fg-secondary tabular-nums">
            {total.toLocaleString()} events
          </span>
        </div>
        <div className="flex items-end justify-between gap-3">
          <div>
            <div
              className="text-2xl font-semibold tabular-nums text-foreground"
              data-testid="endpoint-coverage-rate"
            >
              {formatPercent(rate)}
            </div>
            <div className="mt-0.5 text-meta text-fg-secondary">
              intercepted
            </div>
          </div>
          <Sparkline buckets={hourly} />
        </div>
        <div className="grid grid-cols-3 gap-2 text-meta">
          <div className="rounded-md border border-border/30 bg-muted/15 px-3 py-2">
            <span className="block text-fg-secondary">
              Intercepted
            </span>
            <span
              className="mt-0.5 block text-sm font-semibold tabular-nums text-emerald-600 dark:text-emerald-400"
              data-testid="endpoint-coverage-intercepted"
            >
              {bucket.intercepted.toLocaleString()}
            </span>
          </div>
          <div className="rounded-md border border-border/30 bg-muted/15 px-3 py-2">
            <span className="block text-fg-secondary">
              Passthrough
            </span>
            <span
              className={cn(
                "mt-0.5 block text-sm font-semibold tabular-nums",
                // H-7: a count of zero is not a warning — only tint amber
                // once there's actually something to look at.
                bucket.passthrough > 0 ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground",
              )}
              data-testid="endpoint-coverage-passthrough"
            >
              {bucket.passthrough.toLocaleString()}
            </span>
          </div>
          <div className="rounded-md border border-border/30 bg-muted/15 px-3 py-2">
            <span className="block text-fg-secondary">
              Gap
            </span>
            <span
              className={cn(
                "mt-0.5 block text-sm font-semibold tabular-nums",
                bucket.gap > 0 ? "text-rose-500" : "text-muted-foreground",
              )}
              data-testid="endpoint-coverage-gap"
            >
              {bucket.gap.toLocaleString()}
            </span>
          </div>
        </div>
      </div>
    </div>
  )
}
