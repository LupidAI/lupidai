"use client";

/**
 * TimelinePanel — "Alerts over time" on the workspace alerts Overview.
 *
 * Stacked bars, one column per bucket, sized relative to the busiest bucket.
 * No chart lib — Tailwind heights are enough at this density.
 *
 * Colour and order come from the one severity scale (`SEVERITY_LEVELS` /
 * `SEVERITY_STATUS` in `lib/status`, UX-08): Low is neutral grey, never green.
 * Critical and High share the danger hue, so High is drawn at reduced
 * opacity to keep the stack readable; the legend mirrors that exactly.
 */

import { BarChart3 } from "lucide-react";

import { EmptyState } from "@/components/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import {
  INTENT_STYLES,
  SEVERITY_LEVELS,
  SEVERITY_STATUS,
  type SeverityLevel,
} from "@/lib/status";
import { cn } from "@/lib/utils";

interface Bucket {
  bucket_start: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface TimelineData {
  window: string;
  bucket: string;
  buckets: Bucket[];
  prev_period_ratio: number | null;
}

/** The severities the timeline endpoint reports, in `SEVERITY_LEVELS` order. */
type TimelineLevel = Extract<SeverityLevel, "critical" | "high" | "medium" | "low">;
const LEVELS: readonly TimelineLevel[] = SEVERITY_LEVELS.filter(
  (l): l is TimelineLevel => l !== "info",
);

/** Fill per level, built from the status registry. */
function fillClass(level: TimelineLevel): string {
  const dot = INTENT_STYLES[SEVERITY_STATUS[level].intent].dot;
  // High shares the danger hue with Critical — distinguish it by weight.
  return level === "high" ? cn(dot, "opacity-60") : dot;
}

const WINDOW_CAPTION: Record<string, string> = {
  "24h": "last 24 hours",
  "7d": "last 7 days",
  "30d": "last 30 days",
};

/** "1 alert" / "2 alerts". */
export function alertsCountLabel(n: number): string {
  return `${n.toLocaleString()} ${n === 1 ? "alert" : "alerts"}`;
}

function bucketTotal(b: Bucket): number {
  return b.critical + b.high + b.medium + b.low;
}

export function TimelinePanel({
  data,
  loading,
}: {
  data: TimelineData | undefined;
  loading: boolean;
}) {
  const header = (caption?: string) => (
    <div className="mb-3 flex items-baseline justify-between gap-2">
      <h3 className="font-sans text-body font-semibold text-foreground">Alerts over time</h3>
      {caption && <span className="font-sans text-meta text-fg-tertiary">{caption}</span>}
    </div>
  );

  if (loading || !data) {
    return (
      <section
        className="rounded-lg border border-border bg-card p-3 shadow-card"
        data-testid="alerts-timeline"
        aria-busy="true"
      >
        {header()}
        <span className="sr-only">Loading…</span>
        <Skeleton className="h-24 w-full" />
      </section>
    );
  }

  const total = data.buckets.reduce((s, b) => s + bucketTotal(b), 0);
  const max = Math.max(1, ...data.buckets.map(bucketTotal));

  return (
    <section
      className="flex min-w-0 flex-col rounded-lg border border-border bg-card p-3 shadow-card"
      data-testid="alerts-timeline"
      aria-label="Alerts over time"
    >
      {header(WINDOW_CAPTION[data.window] ?? data.window)}

      {total === 0 ? (
        <EmptyState
          variant="inline"
          icon={BarChart3}
          title="No alerts in this window"
          testId="timeline-empty"
        />
      ) : (
        <div className="flex h-24 items-end gap-1 border-b border-border">
          {data.buckets.map((b) => {
            const t = bucketTotal(b);
            return (
              <div
                key={b.bucket_start}
                className="flex h-full flex-1 flex-col-reverse"
                title={`${b.bucket_start}: ${alertsCountLabel(t)}`}
                data-testid={`timeline-bucket-${b.bucket_start}`}
              >
                {[...LEVELS].reverse().map((level) => (
                  <div
                    key={level}
                    style={{ height: `${(b[level] / max) * 100}%` }}
                    className={fillClass(level)}
                  />
                ))}
              </div>
            );
          })}
        </div>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-sans text-meta text-fg-secondary">
        {LEVELS.map((level) => (
          <span key={level} className="inline-flex items-center gap-1.5" data-testid={`timeline-legend-${level}`}>
            <span aria-hidden className={cn("inline-block size-2 rounded-sm", fillClass(level))} />
            {SEVERITY_STATUS[level].label}
          </span>
        ))}
        <span className="ml-auto tabular-nums text-fg-tertiary">{alertsCountLabel(total)}</span>
      </div>
    </section>
  );
}
