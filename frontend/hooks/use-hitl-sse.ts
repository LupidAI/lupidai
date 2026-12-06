"use client"

/**
 * useHitlSse — SSE hook for real-time HITL queue changes.
 *
 * Subscribes to the project-scoped stream
 * (`/api/v1/workspaces/:ws/projects/:p/hitl/events`) and, on every message,
 * prefix-busts `hitlKeys.root(ws, p)` so TanStack Query refetches both the
 * full HITL list and the inline-queue widget. The flat `/api/v1/hitl/events`
 * path 404s — only the project-scoped URL works.
 *
 * As of DATA-5 this is a thin wrapper over the canonical `useSseStream` hook,
 * which owns the EventSource lifecycle + bounded reconnect/backoff. The
 * exported signature is unchanged, so existing consumers don't move.
 */

import { useCallback } from "react"
import { useQueryClient } from "@tanstack/react-query"

import { hitlKeys } from "@/lib/query-keys"
import { useSseStream } from "@/hooks/use-sse-stream"

export interface UseHitlSseOptions {
  workspaceId: string
  projectId: string
  /** When false, no EventSource is opened. Default true. */
  enabled?: boolean
}

export function useHitlSse({
  workspaceId,
  projectId,
  enabled = true,
}: UseHitlSseOptions): void {
  const qc = useQueryClient()

  const onEvent = useCallback(() => {
    // Prefix-busts both the full HITL page list and the inline-queue widget.
    qc.invalidateQueries({ queryKey: hitlKeys.root(workspaceId, projectId) })
  }, [qc, workspaceId, projectId])

  useSseStream({
    url: `/api/v1/workspaces/${workspaceId}/projects/${projectId}/hitl/events`,
    enabled,
    onEvent,
  })
}
