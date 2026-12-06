"use client"
import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { ComposedChart, Bar, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from "recharts"
import { ChevronDown, ChevronRight } from "lucide-react"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import { api } from "@/lib/api"
import type { TimelineBucket } from "@/lib/types"
import { t } from "@/lib/i18n/audit.en"
import { useChartPalette } from "@/hooks/use-chart-palette"

// Phase B — operator-grade panel rewrite.
//
// Was a stock shadcn <Card><CardHeader><CardTitle>...</CardTitle></CardHeader>
// <CardContent>...</CardContent></Card> with a decorative <Activity/> icon
// and Button variant="default|ghost" time-window picker.  Research notes
// (Linear UI refresh 2026, Stripe dashboard, Datadog dashboard guides):
// mature operator panels strip card chrome — hairline border, eyebrow
// header, no rounded corners, no decorative icons.  Bucket picker uses
// the same boxy segmented-control pattern the dashboard home uses for
// its time-window pills (page.tsx:1295) so operators have one mental
// model, not three.

type Bucket = "hour" | "day" | "week"

const BUCKET_OPTIONS: { value: Bucket; label: string }[] = [
  { value: "hour", label: "1h" },
  { value: "day",  label: "1d" },
  { value: "week", label: "7d" },
]

function formatBucketTs(ts: string, bucket: Bucket): string {
  const d = new Date(ts)
  if (isNaN(d.getTime())) return ts
  if (bucket === "hour") return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
  if (bucket === "week") return d.toLocaleDateString([], { month: "short", day: "numeric" })
  return d.toLocaleDateString([], { month: "short", day: "numeric" })
}

interface Props {
  wsId: string
  agentId?: string
}

export function AuditTimeline({ wsId, agentId }: Props) {
  const [open, setOpen]     = useState(true)
  const [bucket, setBucket] = useState<Bucket>("hour")
  const palette = useChartPalette()

  const { data, isLoading } = useQuery({
    queryKey: ["audit-timeline", wsId, bucket, agentId],
    queryFn: () => api.workspaces.audit.timeline(wsId, { bucket, agent_id: agentId }),
    refetchInterval: 60_000,
  })

  const buckets = data?.buckets ?? []

  const chartData = buckets.map((b: TimelineBucket) => ({
    ts: formatBucketTs(b.ts, bucket),
    Events: b.events,
    "Avg Risk %": Math.round(b.avg_risk * 100),
    Denies: b.denies,
  }))

  const totalEvents = data?.total_events ?? 0

  return (
    <section className="border border-border bg-card">
      {/* Eyebrow header — mono uppercase title, count chip, segmented bucket
          picker.  No decorative icon, no Card chrome. */}
      <header className="flex items-center justify-between gap-3 px-3 py-2 border-b border-border">
        <button
          type="button"
          onClick={() => setOpen(v => !v)}
          aria-expanded={open}
          className="group flex items-center gap-1.5 text-left"
        >
          {open
            ? <ChevronDown className="h-3 w-3 text-fg-secondary shrink-0 transition-colors group-hover:text-foreground" />
            : <ChevronRight className="h-3 w-3 text-fg-secondary shrink-0 transition-colors group-hover:text-foreground" />
          }
          <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground group-hover:text-foreground transition-colors">
            {t("audit.timeline.title")}
          </span>
          {totalEvents > 0 && (
            <span className="text-meta tabular-nums text-fg-secondary ml-1">
              {t("audit.timeline.events_count", { count: totalEvents.toLocaleString() })}
            </span>
          )}
        </button>

        {/* Segmented bucket picker — same pattern as dashboard home time
            windows (page.tsx:1296).  Boxy, hairline border, no rounded. */}
        <div className="inline-flex border border-border overflow-hidden shrink-0">
          {BUCKET_OPTIONS.map(opt => {
            const selected = bucket === opt.value
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => setBucket(opt.value)}
                className={cn(
                  "px-2 py-0.5 text-meta font-medium transition-colors tabular-nums",
                  selected
                    ? "bg-foreground text-background"
                    : "text-muted-foreground hover:text-foreground hover:bg-muted/40",
                )}
              >
                {opt.label}
              </button>
            )
          })}
        </div>
      </header>

      {open && (
        <div className="px-3 pt-2 pb-3">
          {isLoading ? (
            <div className="space-y-2 h-40 flex flex-col justify-end">
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-3 w-3/4" />
            </div>
          ) : chartData.length === 0 ? (
            <div className="flex items-center justify-center h-40 text-meta text-fg-secondary">
              {t("audit.timeline.no_data")}
            </div>
          ) : !palette ? (
            // One-frame gap before the chart palette resolves at mount
            // (useChartPalette reads tokens in an effect). See hook docstring.
            <div className="space-y-2 h-40 flex flex-col justify-end">
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-3 w-3/4" />
            </div>
          ) : (
            // ENT-3: recharts emits no role/label and the SVG bars/area are
            // invisible to screen readers. Wrap in a role=img with a summary
            // label + a visually-hidden data table mirroring the per-bucket
            // events / denies / avg-risk series. The visual chart is aria-hidden.
            <div
              role="img"
              aria-label={`Audit event timeline across ${chartData.length} buckets: ${totalEvents.toLocaleString()} total events.`}
            >
              <table className="sr-only" data-testid="audit-timeline-sr-table">
                <caption>{t("audit.timeline.title")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{t("audit.timeline.sr_col_bucket")}</th>
                    <th scope="col">{t("audit.timeline.sr_col_events")}</th>
                    <th scope="col">{t("audit.timeline.sr_col_denies")}</th>
                    <th scope="col">{t("audit.timeline.sr_col_risk")}</th>
                  </tr>
                </thead>
                <tbody>
                  {chartData.map((row, i) => (
                    <tr key={i}>
                      <td>{row.ts}</td>
                      <td>{row.Events}</td>
                      <td>{row.Denies}</td>
                      <td>{row["Avg Risk %"]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div aria-hidden="true">
            <ResponsiveContainer width="100%" height={180}>
              <ComposedChart data={chartData} margin={{ top: 4, right: 8, bottom: 0, left: -16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" opacity={0.4} />
                <XAxis
                  dataKey="ts"
                  tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                  tickLine={false}
                  axisLine={false}
                  interval="preserveStartEnd"
                />
                <YAxis
                  yAxisId="left"
                  tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  domain={[0, 100]}
                  tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={v => `${v}%`}
                />
                <Tooltip
                  contentStyle={{
                    background: "var(--card)",
                    border: "1px solid var(--border)",
                    // Boxy register — match the panel chrome.
                    borderRadius: "0",
                    fontSize: "11px",
                  }}
                  formatter={(value: number, name: string) => [
                    name === "Avg Risk %" ? `${value}%` : value,
                    name,
                  ]}
                />
                <Legend wrapperStyle={{ fontSize: "11px", paddingTop: "8px" }} iconSize={8} />
                <Bar yAxisId="left" dataKey="Events" fill={palette.warning} opacity={0.8} radius={[1, 1, 0, 0]} />
                <Bar yAxisId="left" dataKey="Denies" fill={palette.critical} opacity={0.75} radius={[1, 1, 0, 0]} />
                <Area
                  yAxisId="right"
                  dataKey="Avg Risk %"
                  type="monotone"
                  stroke={palette.amber}
                  fill={palette.amber}
                  fillOpacity={0.08}
                  strokeWidth={1.5}
                  dot={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
