"use client"
/**
 * useAlertsStream — SSE hook for real-time alert firing notifications.
 *
 * The backend exposes a workspace-scoped stream
 * at `/api/v1/workspaces/:ws/alerts/events`
 * that emits an opaque `"changed"` notification whenever any alert in
 * that workspace is created, ack'd, or transitioned. We use it as a
 * pure cache-bust signal: on every message we invalidate the
 * `["project", projectId, "alerts"]` query so TanStack Query refetches
 * the scoped list. (Per-project SSE channels in the form
 * `alerts.{project_id}` aren't established server-side — see A.4 plan
 * note about the channel format gap. When that lands we'll switch to a
 * project-scoped URL without touching consumers.)
 *
 * As of DATA-5 this is a thin wrapper over the canonical `useSseStream`
 * hook, which owns the EventSource lifecycle + bounded reconnect/backoff.
 * The `connected` / `lastEventAt` surface and the reconnect resilience
 * (close on hard error, `setTimeout` a fresh EventSource) are preserved —
 * the base reconnect delay is pinned to 4s to match the prior cadence.
 * The exported signature is unchanged, so existing consumers don't move.
 */
import { useCallback, useState } from "react"
import { useQueryClient } from "@tanstack/react-query"

import { useSseStream } from "@/hooks/use-sse-stream"

/** Reconnect delay after a hard `onerror`. Matches `audit/audit-shell` cadence. */
const RECONNECT_DELAY_MS = 4_000

export interface UseAlertsStreamOptions {
  /** Project ID — folded into the invalidated query key. */
  projectId: string
  /** Workspace ID — invalidated so workspace posture rolls up the change. */
  workspaceId: string
  /** When false, no EventSource is opened. Default true. */
  enabled?: boolean
}

export interface UseAlertsStreamResult {
  connected: boolean
  /** Last `onerror`/`onopen` event time (epoch ms). For debug overlays. */
  lastEventAt: number | null
}

export function useAlertsStream(
  options: UseAlertsStreamOptions,
): UseAlertsStreamResult {
  const { projectId, workspaceId, enabled = true } = options
  const qc = useQueryClient()
  const [connected, setConnected] = useState(false)
  const [lastEventAt, setLastEventAt] = useState<number | null>(null)

  const onOpen = useCallback(() => {
    setConnected(true)
    setLastEventAt(Date.now())
  }, [])

  const onEvent = useCallback(() => {
    setConnected(true)
    setLastEventAt(Date.now())
    // Invalidate both:
    //   1. The project-scoped alerts list (this page's primary query).
    //   2. The workspace posture roll-up (B.2 will consume this query
    //      to surface unacked counts in the workspace sidebar; we
    //      invalidate eagerly so the rollup stays in sync the moment
    //      a firing changes, regardless of whether that consumer is
    //      mounted in this session).
    qc.invalidateQueries({ queryKey: ["project", projectId, "alerts"] })
    qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "posture"] })
  }, [qc, projectId, workspaceId])

  const onError = useCallback(() => {
    setConnected(false)
  }, [])

  useSseStream({
    url: `/api/v1/workspaces/${workspaceId}/alerts/events`,
    enabled,
    onEvent,
    onOpen,
    onError,
    reconnectBaseMs: RECONNECT_DELAY_MS,
    reconnectMaxMs: RECONNECT_DELAY_MS,
  })

  return { connected, lastEventAt }
}
