"use client"

/**
 * 12h allow vs deny chart.
 *
 * Fetches up to 5000 policy_decision audit events for the project's agent
 * over the last 12h and renders them as STACKED BARS (allow=green stacked
 * under deny=red) across a fixed ~48-bucket window via Recharts v2.15.4.
 * Polls every 30s.
 *
 * Why stacked bars (not an area+line): the previous Area(allow)+Line(deny)
 * render bucketed into ~720 one-minute bins. A 100%-deny window where 8
 * events clustered into two adjacent minutes collapsed to a sub-pixel red
 * hairline AND the auto Y-axis clipped the deny peak — so a "0% ALLOW"
 * tenant rendered as a flat all-green line (the worst trust bug on
 * Overview). Stacked bars over a coarse bucket grid make a deny-only bucket
 * a FULL red bar: it is structurally impossible for a 100%-deny window to
 * read as "all allowed", because there is no allow segment to draw.
 *
 * The `outcome` field is already on `AuditEvent` (server-side), so even
 * though `api.audit.list` has no `outcome` query param yet (see
 * `useProjectStatsQuery` note), we can split allow vs deny client-side
 * here since we already have to walk the events to bucket them.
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

import { api } from "@/lib/api"
import type { AuditEvent } from "@/lib/types"
import { classifyOutcome } from "@/lib/audit-outcome"
import { useOutcomeColors } from "@/hooks/use-outcome-colors"

import { DashboardCard } from "./dashboard-card"

interface Props {
  wsId: string
  projectId: string
  agentId: string | null
}

export interface Bucket {
  /** Bucket-start label (HH:MM, locale time). */
  t: string
  /** Allow-classified decisions in this bucket. */
  allow: number
  /** Deny-classified decisions in this bucket. */
  deny: number
}

interface ChartData {
  buckets: Bucket[]
  total: number
  /** Max stacked total across buckets — the Y-axis domain top. */
  peak: number
}

const TWELVE_HOURS_MS = 12 * 60 * 60 * 1000
/**
 * Coarse, legibility-driven bucket count. 48 buckets over 12h ≈ 15-minute
 * buckets — wide enough that a handful of clustered events land in a single
 * drawable bar instead of a sub-pixel hairline, while still showing the
 * shape of the 12h window.
 */
const BUCKET_COUNT = 48

/**
 * Pure bucketing helper (exported for unit testing).
 *
 * Buckets the events into `bucketCount` equal-width time bins across
 * `[start, end)`, classifying each via `classifyOutcome`. Returns the
 * buckets, the total classified event count, and the peak stacked total
 * (used to set a non-clipping Y-axis domain).
 *
 * Guarantee under test: a 100%-deny input produces buckets whose `deny`
 * series carries the full count and whose `allow` series is all-zero, so
 * the render can never be flat-green or empty for a deny-only window.
 */
export function buildBuckets(
  events: Pick<AuditEvent, "ts" | "outcome">[],
  start: number,
  end: number,
  bucketCount: number = BUCKET_COUNT,
): ChartData {
  const span = Math.max(end - start, 1)
  const bucketMs = span / bucketCount
  const allowCounts = new Array<number>(bucketCount).fill(0)
  const denyCounts = new Array<number>(bucketCount).fill(0)

  for (const e of events) {
    const t = new Date(e.ts).getTime()
    if (!Number.isFinite(t)) continue
    let bucket = Math.floor((t - start) / bucketMs)
    if (bucket < 0) continue
    if (bucket >= bucketCount) bucket = bucketCount - 1
    // F-14: the chart's two series are "allow" vs "governed-not-allowed".
    // Post-canon `would_block` classifies as `observe`, not `deny`, but an
    // observe-mode counterfactual is still NOT a clean allow — folding it
    // into the allow bar would re-introduce the original "100%-deny window
    // renders all-green" trust bug. So the deny series counts EVERY governed
    // decision that is not an allow (deny / observe / filtered / hold /
    // error / alert) and excludes only `other` (operational/lifecycle leaves
    // and unknowns).
    const cls = classifyOutcome(e.outcome)
    if (cls === "allow") allowCounts[bucket]++
    else if (cls !== "other") denyCounts[bucket]++
  }

  const buckets: Bucket[] = []
  let total = 0
  let peak = 0
  for (let i = 0; i < bucketCount; i++) {
    const allow = allowCounts[i]
    const deny = denyCounts[i]
    total += allow + deny
    peak = Math.max(peak, allow + deny)
    const t = new Date(start + i * bucketMs).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    })
    buckets.push({ t, allow, deny })
  }

  return { buckets, total, peak }
}

export function AllowDenyChart({ wsId, projectId, agentId }: Props) {
  const { data, isLoading } = useQuery<ChartData>({
    queryKey: ["allow-deny-chart", wsId, projectId, agentId],
    queryFn: async (): Promise<ChartData> => {
      if (!agentId) return { buckets: [], total: 0, peak: 0 }
      const start = Date.now() - TWELVE_HOURS_MS
      const from = new Date(start).toISOString()
      // The backend does not accept a merged `policy_decision` event_type
      // — only the canonical `PolicyAllow` / `PolicyDeny` variants exist in
      // the AuditEventType enum. The zero-code R22 reverse-proxy plane emits
      // a third shape: `event_type=llm_call` with `outcome` ∈ {ok,
      // would_block, blocked}. Fetch all three in parallel and merge
      // client-side; the shared `classifyOutcome` helper splits allow vs
      // deny across both vocabularies.
      const [allowResp, denyResp, llmResp] = await Promise.all([
        api.audit
          .list(wsId, projectId, {
            agent_id: agentId,
            from,
            event_type: "policy_allow",
            limit: 2500,
          })
          .catch(() => ({ events: [], total: 0, offset: 0 })),
        api.audit
          .list(wsId, projectId, {
            agent_id: agentId,
            from,
            event_type: "policy_deny",
            limit: 2500,
          })
          .catch(() => ({ events: [], total: 0, offset: 0 })),
        api.audit
          .list(wsId, projectId, {
            agent_id: agentId,
            from,
            event_type: "llm_call",
            limit: 2500,
          })
          .catch(() => ({ events: [], total: 0, offset: 0 })),
      ])
      const events = [
        ...(allowResp.events ?? []),
        ...(denyResp.events ?? []),
        ...(llmResp.events ?? []),
      ]
      return buildBuckets(events, start, Date.now())
    },
    refetchInterval: 30_000,
    staleTime: 15_000,
  })

  const subtitle = data?.total
    ? `${data.total} decisions · ${BUCKET_COUNT} buckets / 12h`
    : "Stacked allow vs deny across 12h"

  // A non-empty render requires at least one classified decision. We key off
  // `total`, NOT `buckets.length`, because buckets are always present (one per
  // time bin) even for a zero-decision window — keying off length would never
  // show the empty state.
  const hasDecisions = (data?.total ?? 0) > 0
  // DS-2: resolve the theme-tuned outcome colors at runtime — Recharts applies
  // `fill` as an SVG attribute, where var(--audit-outcome-*) would not resolve.
  const outcomeColors = useOutcomeColors()

  return (
    <DashboardCard
      title="Allow vs deny — last 12h"
      subtitle={subtitle}
      testId="allow-deny-chart"
    >
      <div
        data-testid="allow-deny-chart-body"
        className="h-44 w-full"
      >
        {isLoading || !hasDecisions || !outcomeColors ? (
          <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
            {isLoading
              ? "Loading…"
              : "No policy decisions in the last 12h."}
          </div>
        ) : (
          // ENT-3: recharts emits no role/label and SVG bars are invisible to
          // screen readers. Wrap in a role=img with a summary label + a
          // visually-hidden data table so SR users get the same allow/deny
          // totals sighted users see. The visual chart is aria-hidden.
          <div
            role="img"
            aria-label={`Allow versus deny policy decisions over the last 12 hours: ${data?.total ?? 0} total.`}
            className="h-full w-full"
          >
            <table className="sr-only" data-testid="allow-deny-chart-sr-table">
              <caption>Allow vs deny policy decisions, last 12 hours</caption>
              <thead>
                <tr><th scope="col">Time bucket</th><th scope="col">Allow</th><th scope="col">Deny</th></tr>
              </thead>
              <tbody>
                {(data?.buckets ?? []).map((b, i) => (
                  <tr key={i}>
                    <td>{b.t}</td>
                    <td>{b.allow}</td>
                    <td>{b.deny}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div aria-hidden="true" className="h-full w-full">
            <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={data?.buckets}
              margin={{ top: 8, right: 8, left: 0, bottom: 0 }}
              barCategoryGap={1}
            >
              <CartesianGrid
                strokeDasharray="2 4"
                stroke="hsl(var(--border) / 0.4)"
                vertical={false}
              />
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
                // Top the axis at the peak stacked total so the deny peak is
                // never clipped (the value-5 deny bin used to vanish above an
                // auto domain that topped at 4).
                domain={[0, Math.max(data?.peak ?? 0, 1)]}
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
              {/* Stacked: allow (green) on the bottom, deny (red) on top.
                  `minPointSize` gives a low-but-nonzero count a visible
                  sliver so a single clustered event is never invisible. */}
              <Bar
                stackId="decisions"
                dataKey="allow"
                fill={outcomeColors.allow}
                minPointSize={2}
                isAnimationActive={false}
              />
              <Bar
                stackId="decisions"
                dataKey="deny"
                fill={outcomeColors.deny}
                minPointSize={2}
                isAnimationActive={false}
              />
            </BarChart>
          </ResponsiveContainer>
            </div>
          </div>
        )}
      </div>
    </DashboardCard>
  )
}
