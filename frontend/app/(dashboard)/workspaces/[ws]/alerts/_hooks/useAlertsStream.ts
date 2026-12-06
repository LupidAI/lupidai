"use client";

/**
 * Task 10.1 — Workspace alerts SSE hook.
 *
 * Opens an `EventSource` against
 *   GET /api/v1/workspaces/:ws/alerts/stream
 * and forwards every parsed JSON message to the caller's `onMessage`
 * callback. The caller (today: `ViewOverview`) uses the signal to
 * invalidate the three workspace alert queries — list, heatmap,
 * timeline — so the UI stays live without a polling cadence.
 *
 * As of DATA-5 this is a thin wrapper over the canonical `useSseStream`
 * hook, which owns the EventSource lifecycle + bounded reconnect/backoff
 * (close on hard error, `setTimeout` a fresh EventSource — the prior 2s
 * cadence is preserved). The JSON-parse + swallow-on-malformed behaviour
 * lives here so the exported signature is unchanged.
 *
 * NAME COLLISION FIX (DATA-5): this hook was named `useAlertsStream`, the
 * same name as the distinct project-scoped hook in
 * `frontend/hooks/use-alerts-stream.ts`. It is now exported as
 * `useWorkspaceAlertsStream` to disambiguate the workspace-aggregate
 * stream from the project-scoped one.
 */
import { useCallback } from "react";

import { useSseStream } from "@/hooks/use-sse-stream";

/** Reconnect delay after a hard `onerror`. */
const RECONNECT_DELAY_MS = 2_000;

export function useWorkspaceAlertsStream(
  ws: string,
  onMessage: (msg: unknown) => void,
): void {
  const onEvent = useCallback(
    (event: MessageEvent) => {
      try {
        onMessage(JSON.parse(event.data));
      } catch {
        // Swallow malformed payloads; the stream is best-effort.
      }
    },
    [onMessage],
  );

  useSseStream({
    url: `/api/v1/workspaces/${ws}/alerts/stream`,
    onEvent,
    reconnectBaseMs: RECONNECT_DELAY_MS,
    reconnectMaxMs: RECONNECT_DELAY_MS,
  });
}
