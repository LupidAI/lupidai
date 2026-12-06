"use client";
/**
 * TrendChart — Task 1.4.
 *
 * Stacked area chart / multi-line chart for the 5 posture series
 * (deny, masked, anom, hitl, ok). Rendered at the top of the observability
 * hero.
 *
 * Props:
 *   buckets      — PostureSeriesBucket[] from api.posture.series
 *   mode         — "stacked" | "multiline"
 *   onModeChange — called when the user toggles the chart mode
 *   onBandClick  — called with { kind, ts } when a chart area is clicked;
 *                  kind is null when clicking the background
 *
 * Colors sourced from --ac-chart-* CSS tokens via useChartPalette() to comply
 * with the EV-FE-VISUAL-TOKENS lint rule (no inline hex in observability
 * components). Semantic mapping: deny→critical, masked→amber, anom→warning,
 * hitl→info, ok→healthy. `masked` (PII/DLP `filtered` turns) is a distinct
 * band — masking is enforcement, NOT a clean allow, so it must never fold
 * into `ok`.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { Activity } from "lucide-react";
import {
  Area,
  AreaChart,
  Brush,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { EmptyState } from "@/components/empty-state";
import type { PostureSeriesBucket } from "@/lib/types";
import { useChartPalette, type ChartPalette } from "@/hooks/use-chart-palette";

// ─── Types ────────────────────────────────────────────────────────────────────

type Mode = "stacked" | "multiline";
type Kind = "deny" | "masked" | "anom" | "hitl" | "ok";

// Human-readable legend labels per kind.
const KIND_LABELS: Record<Kind, string> = {
  deny: "Denied",
  masked: "Masked",
  anom: "Anomaly",
  hitl: "Needs approval",
  ok: "Allowed",
};

/**
 * What the y-axis counts. Every posture series is a count of agent
 * decisions per time bucket (denied / masked / anomaly / needs approval /
 * allowed), so the axis is labelled once, here, and the legend names the
 * series. Exported for unit tests.
 */
export const Y_AXIS_LABEL = "Decisions";
// Gutter for the rotated y-axis label plus up-to-3-digit tick labels. The
// label is drawn at `insideLeft + offset` and rotated about its centre, so
// it spans roughly offset ± 7px; 16px keeps it clear of the SVG's left
// edge (the container clips overflow) and of the right-anchored ticks.
export const Y_AXIS_WIDTH = 56;
export const Y_AXIS_LABEL_OFFSET = 16;

/** Shared axis/legend typography — tokens only, no inline hex. */
const AXIS_TICK = { fontSize: 11, fill: "currentColor" } as const;

interface BandClickArgs {
  kind: Kind | null;
  ts: string;
}

interface RangeSelection {
  since: string;
  until: string;
}

// Recharts does not export BrushStartEndIndex; mirror the shape locally.
interface BrushIndexChange {
  startIndex?: number;
  endIndex?: number;
}

interface Props {
  buckets: PostureSeriesBucket[];
  mode: Mode;
  onModeChange: (mode: Mode) => void;
  onBandClick: (args: BandClickArgs) => void;
  /**
   * Task 1.4b — fired when the user drags the brush handles to select
   * a time range. `since` / `until` are taken from `buckets[startIndex].ts`
   * and `buckets[endIndex].ts`. Optional: omitting it disables the
   * callback (the brush UI is still rendered for visual zoom).
   */
  onRangeSelect?: (range: RangeSelection) => void;
  /**
   * Width of one bucket in seconds (`PostureSeries.bucket_seconds`). Used to
   * drop the series to zero across empty stretches: the API omits empty
   * buckets, so without it a stacked area would be drawn straight across a
   * six-day gap as if traffic never stopped. Inferred from the smallest
   * spacing between buckets when omitted.
   */
  bucketSeconds?: number;
  /**
   * The full window the series covers, as epoch ms `[since, until]`. The
   * x-axis spans this window so a quiet stretch at either end still takes
   * its share of the width. Defaults to the first → last bucket.
   */
  domain?: readonly [number, number];
}

// Recharts fires chart-level onClick with this shape (simplified from the
// full CategoricalChartState; we only read activeLabel and activePayload).
interface ActivePayloadEntry {
  dataKey?: string;
}

interface ChartClickEvent {
  activeLabel?: string | number;
  activePayload?: ActivePayloadEntry[];
}

// Recharts passes the traveller renderer its geometry plus the Brush's own
// stroke/fill; we only read what we draw with.
interface BrushTravellerProps {
  x: number;
  y: number;
  width: number;
  height: number;
  stroke: string;
}

// Brush track fill. Recharts' default is a hard-coded #fff (a bright white
// bar under the chart in dark mode); the token resolves per theme through
// the cascade, so it is not read via useChartPalette (which snapshots once
// at mount). SVG presentation attributes accept var() in every evergreen
// browser.
const BRUSH_FILL = "var(--ac-brush-track)";

/**
 * Stacked areas draw a stroke along their top edge. A series that is zero
 * in every bucket has no height, so its stroke would sit exactly on the
 * series below it — a red "Denied" line along the top of the green
 * "Healthy" band when nothing was denied. The stacked chart skips the
 * stroke for such series. Exported for unit tests.
 */
export function seriesHasValue(buckets: PostureSeriesBucket[], kind: Kind): boolean {
  return buckets.some((b) => (b[kind] ?? 0) > 0);
}

/**
 * Traveller (drag handle) for the brush. The Recharts default draws its
 * two grip lines with a hard-coded `stroke="#fff"`; this one draws the
 * handle in the brush stroke colour and the grips in the track fill, so
 * nothing in the chart is untokenised white. Exported for unit tests.
 */
export function renderBrushTraveller({ x, y, width, height, stroke }: BrushTravellerProps) {
  const lineY = Math.floor(y + height / 2) - 1;
  return (
    <g data-testid="trend-brush-traveller">
      <rect x={x} y={y} width={width} height={height} fill={stroke} stroke="none" rx={1} />
      <line x1={x + 1} y1={lineY} x2={x + width - 1} y2={lineY} fill="none" stroke={BRUSH_FILL} />
      <line x1={x + 1} y1={lineY + 2} x2={x + width - 1} y2={lineY + 2} fill="none" stroke={BRUSH_FILL} />
    </g>
  );
}

// ─── Time axis ───────────────────────────────────────────────────────────────
//
// The x-axis is a real time scale (epoch ms), not a category axis. A
// category axis gives every bucket the same width, so with sparse data a
// six-day gap is drawn as wide as one hour and the times appear to run
// backwards across midnight. Ticks are computed here (pure, unit-tested)
// rather than left to Recharts' numeric "nice" ticks, which know nothing
// about hours or days.

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
export const DAY_MS = 24 * HOUR_MS;

/** A bucket plus its epoch-ms position on the time axis. */
export interface TrendPoint extends PostureSeriesBucket {
  t: number;
  /** True for a synthetic zero point drawn at the edge of an empty stretch. */
  filler?: boolean;
}

function zeroPoint(t: number): TrendPoint {
  return {
    ts: new Date(t).toISOString(),
    t,
    deny: 0,
    masked: 0,
    anom: 0,
    hitl: 0,
    ok: 0,
    filler: true,
  };
}

/**
 * Buckets → time-axis points, ascending, with zero points at the edges of
 * every empty stretch so areas and lines fall to zero instead of being
 * interpolated across the gap. A bucket whose `ts` doesn't parse is left
 * off the chart (the screen-reader table still lists it). Exported for
 * unit tests.
 */
export function toTrendPoints(
  buckets: PostureSeriesBucket[],
  bucketSeconds?: number,
  domain?: readonly [number, number],
): TrendPoint[] {
  const pts: TrendPoint[] = buckets
    .map((b) => ({ ...b, masked: b.masked ?? 0, t: Date.parse(b.ts) }))
    .filter((p) => Number.isFinite(p.t))
    .sort((a, b) => a.t - b.t);
  if (pts.length === 0) return pts;

  let width = bucketSeconds && bucketSeconds > 0 ? bucketSeconds * 1000 : 0;
  if (width === 0) {
    for (let i = 1; i < pts.length; i++) {
      const d = pts[i].t - pts[i - 1].t;
      if (d > 0 && (width === 0 || d < width)) width = d;
    }
  }
  if (width === 0) return pts;

  const out: TrendPoint[] = [];
  const first = pts[0];
  if (domain && first.t - width >= domain[0]) out.push(zeroPoint(first.t - width));
  pts.forEach((p, i) => {
    const prev = pts[i - 1];
    if (prev && p.t - prev.t > width * 1.5) {
      const after = prev.t + width;
      const before = p.t - width;
      out.push(zeroPoint(after));
      if (before > after) out.push(zeroPoint(before));
    }
    out.push(p);
  });
  const last = pts[pts.length - 1];
  if (domain && last.t + width <= domain[1]) out.push(zeroPoint(last.t + width));
  return out;
}

// Tick spacings, smallest first. Sub-day steps align to the local clock
// (e.g. 3h ticks land on 00:00, 03:00, …); day steps land on local midnight.
const TICK_STEPS_MS = [
  1, 5, 10, 15, 30, 60, 120, 180, 360, 720,
].map((m) => m * MINUTE_MS).concat([1, 2, 3, 7, 14, 30].map((d) => d * DAY_MS));

export const MAX_TIME_TICKS = 8;

export interface TimeTicks {
  ticks: number[];
  /** Spacing between ticks, ms. Drives the label format. */
  stepMs: number;
}

/**
 * Evenly spaced, clock-aligned ticks across `[min, max]` (epoch ms), at most
 * `maxTicks` of them. Exported for unit tests.
 */
export function computeTimeTicks(min: number, max: number, maxTicks = MAX_TIME_TICKS): TimeTicks {
  if (!Number.isFinite(min) || !Number.isFinite(max) || max <= min) {
    return { ticks: Number.isFinite(min) ? [min] : [], stepMs: HOUR_MS };
  }
  const span = max - min;
  const stepMs =
    TICK_STEPS_MS.find((s) => span / s <= maxTicks) ?? TICK_STEPS_MS[TICK_STEPS_MS.length - 1];

  const ticks: number[] = [];
  if (stepMs >= DAY_MS) {
    const days = Math.round(stepMs / DAY_MS);
    const d = new Date(min);
    d.setHours(0, 0, 0, 0);
    if (d.getTime() < min) d.setDate(d.getDate() + 1);
    // setDate keeps local midnight across DST changes.
    for (; d.getTime() <= max; d.setDate(d.getDate() + days)) ticks.push(d.getTime());
  } else {
    const stepMin = stepMs / MINUTE_MS;
    const d = new Date(min);
    d.setSeconds(0, 0);
    const minuteOfDay = d.getHours() * 60 + d.getMinutes();
    d.setMinutes(d.getMinutes() + ((stepMin - (minuteOfDay % stepMin)) % stepMin));
    if (d.getTime() < min) d.setMinutes(d.getMinutes() + stepMin);
    for (; d.getTime() <= max; d.setMinutes(d.getMinutes() + stepMin)) ticks.push(d.getTime());
  }
  return { ticks, stepMs };
}

function isLocalMidnight(ms: number): boolean {
  const d = new Date(ms);
  return d.getHours() === 0 && d.getMinutes() === 0;
}

function formatDay(ms: number): string {
  return new Date(ms).toLocaleDateString([], { month: "short", day: "numeric" });
}

function formatClock(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/**
 * Tick label: the date for day-spaced ticks and for the midnight tick of an
 * hourly axis (so a day boundary is always named), the clock time otherwise.
 * Exported for unit tests.
 */
export function formatTimeTick(ms: number, stepMs: number): string {
  if (!Number.isFinite(ms)) return "";
  return stepMs >= DAY_MS || isLocalMidnight(ms) ? formatDay(ms) : formatClock(ms);
}

/** Tooltip / brush label: always the full date and time. Exported for tests. */
export function formatTimeFull(v: unknown): string {
  const ms = typeof v === "number" ? v : typeof v === "string" ? Date.parse(v) : NaN;
  if (!Number.isFinite(ms)) return String(v ?? "");
  return `${formatDay(ms)}, ${formatClock(ms)}`;
}

/**
 * The x-range to draw: the brushed slice when the user has zoomed, else the
 * requested window widened to cover every point, else the data's own extent
 * (padded when there is a single point). Exported for unit tests.
 */
export function visibleRange(
  points: TrendPoint[],
  domain?: readonly [number, number],
  brush?: { startIndex: number; endIndex: number } | null,
): [number, number] | null {
  if (points.length === 0) return null;
  if (brush) {
    const s = points[brush.startIndex]?.t;
    const e = points[brush.endIndex]?.t;
    if (s !== undefined && e !== undefined && e > s) return [s, e];
  }
  const first = points[0].t;
  const last = points[points.length - 1].t;
  if (domain && Number.isFinite(domain[0]) && Number.isFinite(domain[1])) {
    return [Math.min(domain[0], first), Math.max(domain[1], last)];
  }
  if (last > first) return [first, last];
  return [first - HOUR_MS / 2, first + HOUR_MS / 2];
}

// ─── Constants ───────────────────────────────────────────────────────────────

// Stack order (bottom → top for AreaChart; order of Lines for LineChart).
// `masked` sits just above `ok` — it is a benign-but-enforced lane, distinct
// from clean allows below and from the warning/critical lanes above.
const KINDS: Kind[] = ["ok", "masked", "hitl", "anom", "deny"];

const KIND_SET = new Set<string>(KINDS);

function isKind(v: string | undefined): v is Kind {
  return v !== undefined && KIND_SET.has(v);
}

/** Map posture kind to the semantic ChartPalette key. */
function kindColor(kind: Kind, palette: ChartPalette): string {
  switch (kind) {
    case "deny":
      return palette.critical;
    case "masked":
      return palette.amber;
    case "anom":
      return palette.warning;
    case "hitl":
      return palette.info;
    case "ok":
      return palette.healthy;
  }
}

// ─── Component ───────────────────────────────────────────────────────────────

export function TrendChart({
  buckets,
  mode,
  onModeChange,
  onBandClick,
  onRangeSelect,
  bucketSeconds,
  domain,
}: Props) {
  const palette = useChartPalette();

  // ── Time-axis data ────────────────────────────────────────────────────────
  // Memoised on value, not on the `domain` tuple's identity: Recharts resets
  // the brush whenever `data` changes reference, so a fresh array on every
  // parent render would snap the brush back after each drag.
  const domainStart = domain?.[0];
  const domainEnd = domain?.[1];
  const points = useMemo(
    () =>
      toTrendPoints(
        buckets,
        bucketSeconds,
        domainStart !== undefined && domainEnd !== undefined
          ? [domainStart, domainEnd]
          : undefined,
      ),
    [buckets, bucketSeconds, domainStart, domainEnd],
  );

  // Brush selection, tied to the `points` it was made on so new data (which
  // also resets Recharts' own brush) drops it.
  const [brush, setBrush] = useState<{
    points: TrendPoint[];
    startIndex: number;
    endIndex: number;
  } | null>(null);
  const activeBrush =
    brush && brush.points === points &&
    (brush.startIndex > 0 || brush.endIndex < points.length - 1)
      ? brush
      : null;
  const range = visibleRange(
    points,
    domainStart !== undefined && domainEnd !== undefined ? [domainStart, domainEnd] : undefined,
    activeBrush,
  );
  const timeTicks = range ? computeTimeTicks(range[0], range[1]) : null;

  // ── Chart click handler ───────────────────────────────────────────────────
  // Recharts passes the full CategoricalChartState; we read activeLabel (the
  // x-axis value — epoch ms on the time axis) and activePayload (the
  // hit-tested series entries, with the topmost series last in stacked mode).
  const handleChartClick = (e: ChartClickEvent | undefined) => {
    const label = e?.activeLabel;
    const ts =
      typeof label === "number"
        ? (points.find((p) => p.t === label)?.ts ?? new Date(label).toISOString())
        : (label ?? "");
    const payload = e?.activePayload;
    if (payload && payload.length > 0) {
      // Last entry in the payload is the topmost series in stacked order.
      const topEntry = payload[payload.length - 1];
      const key = topEntry?.dataKey;
      const kind = isKind(key) ? key : null;
      onBandClick({ kind, ts });
    } else {
      onBandClick({ kind: null, ts });
    }
  };

  // ── Brush change handler ─────────────────────────────────────────────────
  // Recharts <Brush> fires onChange with { startIndex, endIndex } each time
  // the user drags either handle. Map back through the chart points to
  // recover the ts boundaries and forward them to the parent. Defensive
  // against partial payloads (some Recharts call sites pass only one index).
  const handleBrushChange = (r: BrushIndexChange) => {
    const { startIndex, endIndex } = r;
    if (startIndex === undefined || endIndex === undefined) return;
    setBrush({ points, startIndex, endIndex });
    if (!onRangeSelect) return;
    const since = points[startIndex]?.ts;
    const until = points[endIndex]?.ts;
    if (since && until) {
      onRangeSelect({ since, until });
    }
  };

  // ── Test-only handle: expose the brush handler on the wrapper DOM node
  // so unit tests can verify the bucket-index → ts mapping without trying
  // to simulate Recharts' SVG drag math (which jsdom can't compute). This
  // is a thin contract — production callers never read this property.
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    const el = wrapperRef.current;
    if (!el) return;
    (el as HTMLDivElement & {
      __test_handleBrushChange__?: (r: BrushIndexChange) => void;
    }).__test_handleBrushChange__ = handleBrushChange;
  });

  // Brush stroke uses the cursor token — the same neutral interactive color
  // Recharts cursors use elsewhere in the chart (see useChartPalette).
  const brushStroke = palette?.cursor ?? "currentColor";

  // Shared axes / tooltip / brush. Plain elements (keyed) so both chart
  // modes draw the identical time axis.
  const xAxis = (
    <XAxis
      key="x"
      dataKey="t"
      type="number"
      scale="time"
      domain={range ?? ["dataMin", "dataMax"]}
      allowDataOverflow
      ticks={timeTicks?.ticks}
      interval={0}
      tick={AXIS_TICK}
      tickFormatter={(v: number) => formatTimeTick(v, timeTicks?.stepMs ?? DAY_MS)}
    />
  );
  const yAxis = (
    <YAxis
      key="y"
      tick={AXIS_TICK}
      allowDecimals={false}
      width={Y_AXIS_WIDTH}
      label={{
        value: Y_AXIS_LABEL,
        angle: -90,
        position: "insideLeft",
        offset: Y_AXIS_LABEL_OFFSET,
        style: { fontSize: 11, textAnchor: "middle", fill: "currentColor" },
      }}
    />
  );
  const tooltip = <Tooltip key="tooltip" labelFormatter={formatTimeFull} />;
  const brushEl = (
    <Brush
      key="brush"
      dataKey="t"
      height={20}
      stroke={brushStroke}
      fill={BRUSH_FILL}
      traveller={renderBrushTraveller}
      travellerWidth={8}
      tickFormatter={formatTimeFull}
      onChange={handleBrushChange}
    />
  );

  // ─────────────────────────────────────────────────────────────────────────
  return (
    <div
      ref={wrapperRef}
      data-testid="trend-chart-area"
      // The rendered x-axis tick labels, for tests (jsdom never lays out the SVG).
      data-x-ticks={
        timeTicks
          ? timeTicks.ticks.map((t) => formatTimeTick(t, timeTicks.stepMs)).join("|")
          : undefined
      }
      className="flex flex-col gap-2 w-full"
    >
      {/* Header strip */}
      <div className="flex items-center justify-between px-1">
        <span className="text-body font-medium text-foreground">Posture trend</span>
        <div className="flex gap-1">
          <button
            data-testid="trend-mode-stacked"
            aria-pressed={mode === "stacked"}
            onClick={() => onModeChange("stacked")}
            className={[
              "px-2 py-0.5 rounded text-xs font-medium transition-colors",
              mode === "stacked"
                ? "bg-primary text-primary-foreground"
                : "bg-muted text-muted-foreground hover:bg-muted/80",
            ].join(" ")}
          >
            Stacked
          </button>
          <button
            data-testid="trend-mode-multiline"
            aria-pressed={mode === "multiline"}
            onClick={() => onModeChange("multiline")}
            className={[
              "px-2 py-0.5 rounded text-xs font-medium transition-colors",
              mode === "multiline"
                ? "bg-primary text-primary-foreground"
                : "bg-muted text-muted-foreground hover:bg-muted/80",
            ].join(" ")}
          >
            Multi-line
          </button>
        </div>
      </div>

      {/* Legend — names every stacked / multi-line series (UX-40). Rendered
          as HTML rather than Recharts <Legend> so it survives the jsdom
          no-width case and stays tokenised. */}
      {palette !== null && buckets.length > 0 && (
        <ul
          data-testid="trend-chart-legend"
          aria-label="Series"
          className="flex flex-wrap items-center gap-x-3 gap-y-1 px-1 text-meta text-fg-secondary"
        >
          {[...KINDS].reverse().map((kind) => (
            <li key={kind} className="inline-flex items-center gap-1.5">
              <span
                aria-hidden
                className="inline-block size-2 rounded-sm"
                style={{ backgroundColor: kindColor(kind, palette) }}
              />
              {KIND_LABELS[kind]}
            </li>
          ))}
        </ul>
      )}

      {/* Chart — skeleton until the CSS-variable palette resolves (one frame) */}
      {buckets.length === 0 ? (
        <EmptyState
          icon={Activity}
          title="No decisions in this window"
          description="The trend fills in as agents make requests. Widen the time range or check back shortly."
          variant="inline"
          testId="trend-chart-empty"
          className="min-h-[200px] justify-center"
        />
      ) : palette === null ? (
        <div
          className="w-full animate-pulse rounded bg-muted"
          style={{ height: 200 }}
          aria-label="Loading chart"
        />
      ) : (
        // ENT-3: recharts emits no role/label and SVG areas/lines are invisible
        // to screen readers. Wrap in a role=img with a summary label + a
        // visually-hidden data table mirroring the 5 posture series so SR users
        // get the same numbers. The visual chart is aria-hidden.
        <div
          role="img"
          aria-label={`Posture trend over ${buckets.length} time buckets: denied, masked, anomaly, needs-approval and allowed decision counts.`}
        >
          {buckets.length > 0 && (
            <table className="sr-only" data-testid="trend-chart-sr-table">
              <caption>Posture trend by time bucket</caption>
              <thead>
                <tr>
                  <th scope="col">Time bucket</th>
                  {KINDS.map((kind) => (
                    <th scope="col" key={kind}>
                      {KIND_LABELS[kind]}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {buckets.map((b, i) => (
                  <tr key={i}>
                    <td>{formatTimeFull(b.ts)}</td>
                    {KINDS.map((kind) => (
                      <td key={kind}>{b[kind]}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div aria-hidden="true" className="text-fg-secondary">
        <ResponsiveContainer width="100%" height={200} minWidth={0} debounce={50}>
          {mode === "stacked" ? (
            <AreaChart
              data={points}
              onClick={handleChartClick}
              margin={{ top: 4, right: 8, bottom: 0, left: 8 }}
            >
              <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
              {xAxis}
              {yAxis}
              {tooltip}
              {KINDS.map((kind) => (
                <Area
                  key={kind}
                  type="monotone"
                  dataKey={kind}
                  name={KIND_LABELS[kind]}
                  stackId="posture"
                  stroke={seriesHasValue(buckets, kind) ? kindColor(kind, palette) : "none"}
                  fill={kindColor(kind, palette)}
                  fillOpacity={0.6}
                  isAnimationActive={false}
                />
              ))}
              {brushEl}
            </AreaChart>
          ) : (
            <LineChart
              data={points}
              onClick={handleChartClick}
              margin={{ top: 4, right: 8, bottom: 0, left: 8 }}
            >
              <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
              {xAxis}
              {yAxis}
              {tooltip}
              {KINDS.map((kind) => (
                <Line
                  key={kind}
                  type="monotone"
                  dataKey={kind}
                  name={KIND_LABELS[kind]}
                  stroke={kindColor(kind, palette)}
                  dot={false}
                  activeDot={{ r: 4 }}
                  isAnimationActive={false}
                />
              ))}
              {brushEl}
            </LineChart>
          )}
        </ResponsiveContainer>
          </div>
        </div>
      )}
    </div>
  );
}
