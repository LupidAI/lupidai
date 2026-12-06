"use client"

/**
 * Allow vs deny chart for the endpoint project home (issue #27).
 *
 * The generic `AllowDenyChart` reads the cloud audit stream filtered to
 * `policy_allow` / `policy_deny` / `llm_call` for one agent over 12 h. Devices
 * don't emit any of those: every endpoint verdict is a `decision_emitted`
 * event in the endpoint audit stream. So on an endpoint project that chart
 * said "No policy decisions in the last 12h" while "Recent conversations"
 * (endpoint stream) listed 14 decisions and "Blocked commands · 24h" showed
 * 14 — three cards, two sources, two windows.
 *
 * This chart reads the same endpoint stream as Recent conversations, narrowed
 * server-side to `decision_emitted` and `process_exec_blocked`, across every
 * device in the project and over the same 24 h window as the Blocked commands
 * tile and the interception card.
 *
 * The red series counts enforced blocks with the same mapping the cloud
 * mirror (`endpoint_event_to_cloud_audit`) uses to feed the Blocked commands
 * tile: a `deny` decision, or a process-exec rule that killed the process.
 * Would-block verdicts (Observe posture, or a process rule in warn mode) are
 * a separate amber series instead of being folded into either side. The two
 * numbers agree while each kind fits in one page (`PAGE_LIMIT`); past that
 * the subtitle says the chart is truncated, and the tile stays the authority.
 *
 * Wire shape: the project audit route returns the stored endpoint
 * `AuditEvent` as `payload`, so the typed body sits under `payload.kind`
 * (`{kind:{type:"decision_emitted",decision:"deny",detail:{would_block}}}`),
 * same as `endpoint_outcome` in `agentum-audit/src/unified.rs`.
 */

import { useQuery } from "@tanstack/react-query"
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts"

import { DashboardCard } from "@/components/dashboard/dashboard-card"
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { useOutcomeColors } from "@/hooks/use-outcome-colors"
import { api } from "@/lib/api"
import type { EndpointDurableEvent } from "@/lib/types"
import { cn } from "@/lib/utils"

/** Same window as "Blocked commands · 24h" and "Endpoint interception · 24h". */
export const DECISIONS_WINDOW_HOURS = 24
const HOUR_MS = 3_600_000
/** 48 × 30 min: coarse enough that a burst stays a drawable bar. */
const BUCKET_COUNT = 48
/** The project audit route caps a page at 500 rows (per kind fetched). */
const PAGE_LIMIT = 500
/** Endpoint kinds that carry an enforcement verdict the Blocked tile counts. */
const VERDICT_KINDS = ["decision_emitted", "process_exec_blocked"] as const

export type EndpointVerdict = "allow" | "deny" | "observe"

function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" ? (v as Record<string, unknown>) : null
}

/**
 * Verdict of one endpoint event, or `null` when it carries none.
 *
 *  - `deny` — the engine blocked it (what the Blocked commands tile counts):
 *    a `deny` decision, or a process-exec rule that killed the process.
 *  - `observe` — a would-be block let through: Observe posture
 *    (`detail.would_block`) or a process rule that only alerted
 *    (`killed: false`).
 *  - `allow` — allowed, including a `transform` (redacted, then sent).
 *
 * Reads the typed body from `payload.kind` (the real wire shape); a flat
 * `payload` is accepted as a fallback.
 */
export function endpointVerdict(e: Pick<EndpointDurableEvent, "kind" | "payload">): EndpointVerdict | null {
  const p = asRecord(e.payload)
  const body = asRecord(p?.kind) ?? p
  const type = typeof body?.type === "string" ? body.type : e.kind
  if (type === "process_exec_blocked") {
    if (body?.killed === true) return "deny"
    if (body?.killed === false) return "observe"
    return null
  }
  if (type !== "decision_emitted") return null
  if (asRecord(body?.detail)?.would_block === true) return "observe"
  const decision = typeof body?.decision === "string" ? body.decision.toLowerCase() : ""
  if (decision === "deny") return "deny"
  if (decision === "allow" || decision === "transform") return "allow"
  return null
}

export interface DecisionBucket {
  /** Bucket-start label (HH:MM, locale time). */
  t: string
  allow: number
  deny: number
  observe: number
}

export interface DecisionSeries {
  buckets: DecisionBucket[]
  allow: number
  deny: number
  observe: number
  /** Max stacked total across buckets — the Y-axis domain top. */
  peak: number
}

/** Pure bucketing over `[start, end)`; exported for tests. */
export function bucketDecisions(
  events: ReadonlyArray<Pick<EndpointDurableEvent, "kind" | "payload" | "occurred_at">>,
  start: number,
  end: number,
  bucketCount: number = BUCKET_COUNT,
): DecisionSeries {
  const bucketMs = Math.max(end - start, 1) / bucketCount
  const counts = Array.from({ length: bucketCount }, () => ({ allow: 0, deny: 0, observe: 0 }))
  for (const e of events) {
    const verdict = endpointVerdict(e)
    if (!verdict) continue
    const t = Date.parse(e.occurred_at)
    if (!Number.isFinite(t) || t < start) continue
    const idx = Math.min(Math.floor((t - start) / bucketMs), bucketCount - 1)
    counts[idx][verdict] += 1
  }
  const out: DecisionSeries = { buckets: [], allow: 0, deny: 0, observe: 0, peak: 0 }
  counts.forEach((c, i) => {
    out.allow += c.allow
    out.deny += c.deny
    out.observe += c.observe
    out.peak = Math.max(out.peak, c.allow + c.deny + c.observe)
    out.buckets.push({
      t: new Date(start + i * bucketMs).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      ...c,
    })
  })
  return out
}

/** "14 blocked · 3 allowed · all devices"; exported for tests. */
export function decisionsSubtitle(s: DecisionSeries): string {
  const parts = [`${s.deny.toLocaleString("en-US")} blocked`, `${s.allow.toLocaleString("en-US")} allowed`]
  if (s.observe > 0) parts.push(`${s.observe.toLocaleString("en-US")} would block (Observe)`)
  parts.push("all devices")
  return parts.join(" · ")
}

interface ChartData {
  series: DecisionSeries
  /** Decisions in the window server-side; more than we fetched when truncated. */
  total: number
  fetched: number
}

export function endpointDecisionsQueryKey(wsId: string, projectId: string) {
  return ["endpoint", "decisions", wsId, projectId, DECISIONS_WINDOW_HOURS] as const
}

export function EndpointDecisionsChart({
  wsId,
  projectId,
  className,
}: {
  wsId: string
  projectId: string
  className?: string
}) {
  const { data, isLoading, isError } = useQuery<ChartData>({
    queryKey: endpointDecisionsQueryKey(wsId, projectId),
    queryFn: async () => {
      const end = Date.now()
      const start = end - DECISIONS_WINDOW_HOURS * HOUR_MS
      // Endpoint plane: `event_type` narrows the endpoint stream to one
      // kind, so each verdict-bearing kind is its own page.
      const pages = await Promise.all(
        VERDICT_KINDS.map((kind) =>
          api.workspaces.projectAuditEvents(wsId, projectId, {
            event_type: kind,
            from: new Date(start).toISOString(),
            limit: PAGE_LIMIT,
          }),
        ),
      )
      const events = pages.flatMap((r) => r.events ?? [])
      return {
        series: bucketDecisions(events, start, end),
        total: pages.reduce((n, r) => n + Math.max(r.total ?? 0, r.events?.length ?? 0), 0),
        fetched: events.length,
      }
    },
    refetchInterval: 30_000,
    staleTime: 15_000,
  })
  const colors = useOutcomeColors()

  const series = data?.series
  const decisions = series ? series.allow + series.deny + series.observe : 0
  const truncated = !!data && data.total > data.fetched

  let subtitle: string
  if (isError) subtitle = "Couldn't load decisions"
  else if (!series || decisions === 0) subtitle = "Every device in this project"
  else subtitle = decisionsSubtitle(series)
  if (truncated && data) {
    subtitle += ` · chart shows the latest ${data.fetched.toLocaleString("en-US")} of ${data.total.toLocaleString("en-US")}`
  }

  return (
    <DashboardCard
      title={`Allow vs deny · ${DECISIONS_WINDOW_HOURS}h`}
      subtitle={<span data-testid="endpoint-decisions-subtitle">{subtitle}</span>}
      testId="endpoint-decisions-chart"
      className={cn("h-auto", className)}
    >
      <div data-testid="endpoint-decisions-chart-body" className="h-44 w-full">
        {isLoading || isError || decisions === 0 || !colors || !series ? (
          <div
            className="flex h-full items-center justify-center text-sm text-fg-secondary"
            data-testid="endpoint-decisions-chart-placeholder"
          >
            {isLoading
              ? "Loading…"
              : isError
                ? "Decisions are unavailable right now."
                : decisions === 0
                  ? `No policy decisions from any device in the last ${DECISIONS_WINDOW_HOURS} hours.`
                  : "Loading…"}
          </div>
        ) : (
          <div
            role="img"
            aria-label={`Endpoint policy decisions over the last ${DECISIONS_WINDOW_HOURS} hours: ${subtitle}.`}
            className="h-full w-full"
          >
            <Table containerClassName="sr-only" data-testid="endpoint-decisions-sr-table">
              <TableCaption>Endpoint policy decisions, last {DECISIONS_WINDOW_HOURS} hours</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Time bucket</TableHead>
                  <TableHead scope="col">Allowed</TableHead>
                  <TableHead scope="col">Blocked</TableHead>
                  <TableHead scope="col">Would block</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {series.buckets.map((b, i) => (
                  <TableRow key={i}>
                    <TableCell>{b.t}</TableCell>
                    <TableCell>{b.allow}</TableCell>
                    <TableCell>{b.deny}</TableCell>
                    <TableCell>{b.observe}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div aria-hidden="true" className="h-full w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={series.buckets} margin={{ top: 8, right: 8, left: 0, bottom: 0 }} barCategoryGap={1}>
                  <CartesianGrid strokeDasharray="2 4" stroke="hsl(var(--border) / 0.4)" vertical={false} />
                  <XAxis
                    dataKey="t"
                    tick={{ fontSize: 10 }}
                    stroke="hsl(var(--muted-foreground))"
                    interval="preserveStartEnd"
                    minTickGap={32}
                  />
                  <YAxis
                    tick={{ fontSize: 10 }}
                    stroke="hsl(var(--muted-foreground))"
                    allowDecimals={false}
                    domain={[0, Math.max(series.peak, 1)]}
                  />
                  <Tooltip
                    cursor={{ fill: "hsl(var(--muted) / 0.3)" }}
                    contentStyle={{
                      background: "hsl(var(--popover))",
                      border: "1px solid hsl(var(--border))",
                      borderRadius: 6,
                      fontSize: 12,
                    }}
                  />
                  <Bar stackId="d" dataKey="allow" name="Allowed" fill={colors.allow} minPointSize={2} isAnimationActive={false} />
                  <Bar stackId="d" dataKey="observe" name="Would block" fill={colors.flag} isAnimationActive={false} />
                  <Bar stackId="d" dataKey="deny" name="Blocked" fill={colors.deny} minPointSize={2} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </div>
    </DashboardCard>
  )
}
