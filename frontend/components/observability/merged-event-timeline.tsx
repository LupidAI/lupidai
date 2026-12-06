/**
 * MergedEventTimeline — generic merged-stream renderer.
 *
 * Pure-presentational primitive consumed by the firing detail Timeline
 * tab and the device-timeline page. The caller owns sorting + filtering
 * — this component renders the supplied `items` exactly as provided.
 *
 * Row anatomy:
 *   - Left rail: small dot tinted by `kind` (audit / firing / heartbeat /
 *     policy_apply).
 *   - Title (bold) + optional subtitle.
 *   - Right: relative timestamp via `fmtRelative`.
 *
 * When `item.href` is set the row renders as an `<a>` so deep-linking
 * works without a JS handler. Without `href`, the row is a non-
 * interactive `<div>`.
 */
import Link from "next/link"

import { fmtRelative } from "@/lib/format"
import type { RecentFiring } from "@/lib/types"
import { cn } from "@/lib/utils"

import { FiringBadge } from "./firing-badge"

export type MergedEventKind =
  | "audit"
  | "firing"
  | "heartbeat"
  | "policy_apply"

export interface MergedEventItem {
  id: string
  /** ISO timestamp. Rendered via `fmtRelative`; sorting is caller-owned. */
  ts: string
  kind: MergedEventKind
  title: string
  subtitle?: string
  /** Link target. When omitted the row is non-interactive. */
  href?: string
  /**
   * Firings correlated to this event (via `contributing_event_ids`).
   * When present + non-empty + the parent passes `workspaceSlug`, a
   * `<FiringBadge>` is rendered on the row.
   */
  firings?: RecentFiring[]
}

export interface MergedEventTimelineProps {
  items: MergedEventItem[]
  emptyHint?: string
  /** Override the default `data-testid="merged-event-timeline"`. */
  "data-testid"?: string
  /**
   * Override the per-row testid prefix. Defaults to `merged-event-row`,
   * so a row with `item.id = "abc"` is `data-testid="merged-event-row-abc"`.
   * The device-timeline page passes `device-timeline-row` so device-
   * scoped tests can address rows under their required prefix.
   */
  rowTestIdPrefix?: string
  /**
   * Workspace slug used to build the firing badge's deep-link
   * `/workspaces/<slug>/projects/<p>/alerts/<id>`. When omitted the
   * badge is not rendered even if `item.firings` is populated.
   */
  workspaceSlug?: string
}

const DOT_CLASSES: Record<MergedEventKind, string> = {
  audit: "bg-sky-500",
  firing: "bg-red-500",
  heartbeat: "bg-emerald-500",
  policy_apply: "bg-violet-500",
}

const KIND_LABELS: Record<MergedEventKind, string> = {
  audit: "Audit",
  firing: "Firing",
  heartbeat: "Heartbeat",
  policy_apply: "Policy",
}

export function MergedEventTimeline({
  items,
  emptyHint,
  "data-testid": dataTestId,
  rowTestIdPrefix,
  workspaceSlug,
}: MergedEventTimelineProps) {
  const testid = dataTestId ?? "merged-event-timeline"
  const rowPrefix = rowTestIdPrefix ?? "merged-event-row"

  if (items.length === 0) {
    return (
      <div
        data-testid={`${testid}-empty`}
        className="rounded-md border border-dashed border-muted-foreground/30 p-8 text-center text-sm text-muted-foreground"
      >
        {emptyHint ?? "No events in this window."}
      </div>
    )
  }

  return (
    <ol
      data-testid={testid}
      className="flex flex-col gap-1"
      aria-label="Merged event timeline"
    >
      {items.map((item) => {
        const rowClasses = cn(
          "flex items-start gap-3 rounded-md px-3 py-2",
          item.href
            ? "transition-colors hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
            : "",
        )
        const rowTestId = `${rowPrefix}-${item.id}`
        const body = (
          <>
            <span
              aria-hidden
              className={cn(
                "mt-1.5 h-2 w-2 shrink-0 rounded-full",
                DOT_CLASSES[item.kind],
              )}
            />
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
              <span className="truncate text-sm font-medium text-foreground">
                {item.title}
              </span>
              {item.subtitle && (
                <span className="truncate text-xs text-muted-foreground">
                  {item.subtitle}
                </span>
              )}
            </div>
            {item.firings && item.firings.length > 0 && workspaceSlug && (
              <FiringBadge
                firings={item.firings}
                workspaceSlug={workspaceSlug}
              />
            )}
            <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
              {fmtRelative(item.ts)}
            </span>
          </>
        )
        return (
          <li key={item.id}>
            {item.href ? (
              <Link
                href={item.href}
                data-testid={rowTestId}
                data-kind={item.kind}
                aria-label={`${KIND_LABELS[item.kind]} ${item.title}`}
                className={rowClasses}
              >
                {body}
              </Link>
            ) : (
              <div
                data-testid={rowTestId}
                data-kind={item.kind}
                className={rowClasses}
              >
                {body}
              </div>
            )}
          </li>
        )
      })}
    </ol>
  )
}
