"use client";

/**
 * Task 7.1 — alerts timeline query.
 *
 * Default bucket size follows the active window: 24h windows render
 * hour-bucketed bars; 7d/30d windows render day-bucketed bars. Callers
 * can override `bucket` explicitly when needed (e.g. tests).
 */

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

import type { Window } from "./useAlertsUrlState";

export type TimelineBucket = "hour" | "day";

export interface UseAlertsTimelineArgs {
  ws: string;
  window: Window;
  bucket?: TimelineBucket;
}

function defaultBucket(window: Window): TimelineBucket {
  return window === "24h" ? "hour" : "day";
}

export function useAlertsTimeline(args: UseAlertsTimelineArgs) {
  const { ws, window, bucket = defaultBucket(window) } = args;
  return useQuery({
    queryKey: ["alerts", "timeline", ws, { window, bucket }],
    queryFn: () =>
      api.workspaceAlerts.timeline(ws, { window, bucket }),
    staleTime: 30_000,
  });
}
