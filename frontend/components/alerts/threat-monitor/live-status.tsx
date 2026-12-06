"use client"

/**
 * LiveStatus — the stream indicator for the alerts page.
 *
 *   ● Live                          green dot, stream connected
 *   ● Connecting…                   neutral dot, the stream has not opened
 *                                   yet on this page load (the server only
 *                                   flushes the stream's first bytes with
 *                                   its first keep-alive, so this can last
 *                                   ~15s — it is not a dropped connection)
 *   ● Reconnecting…                 neutral dot, the stream was live and
 *                                   dropped (the page still polls every
 *                                   minute while the SSE hook retries)
 *   ● Live updates unavailable —    neutral dot, the page spent its retry
 *     refresh to update             budget (`STREAM_GIVE_UP_MS` on the page)
 *                                   and stopped retrying; a refresh re-arms it
 *
 * A calm status, not a spinner: the stream being down is a steady fact
 * about the page, not an activity in progress, and a perpetual spinner
 * next to the title reads as "the page is broken". Replaces the former
 * LIVE / RECONN mono chip (glossary §4: "Reconnecting…").
 */

import { useState } from "react"

import { StatusBadge } from "@/components/ui/status-badge"

export type LiveState = "live" | "connecting" | "reconnecting" | "paused"

export interface LiveStatusProps {
  connected: boolean
  /** The page stopped retrying the stream (see `STREAM_GIVE_UP_MS` on the page). */
  paused?: boolean
  className?: string
  testId?: string
}

/**
 * `everConnected` separates a first connect ("Connecting…") from a drop
 * after the stream was live ("Reconnecting…"). It defaults to `true` so
 * two-argument callers keep the old connected/reconnecting/paused mapping.
 */
export function liveState(connected: boolean, paused = false, everConnected = true): LiveState {
  if (connected) return "live"
  if (paused) return "paused"
  return everConnected ? "reconnecting" : "connecting"
}

const COPY: Record<LiveState, { label: string; title: string; intent: "ok" | "neutral" }> = {
  live: { label: "Live", title: "Receiving alerts as they happen", intent: "ok" },
  connecting: {
    label: "Connecting…",
    title: "Opening the live stream. The page polls every minute in the meantime.",
    intent: "neutral",
  },
  reconnecting: {
    label: "Reconnecting…",
    title: "The live stream dropped. The page keeps polling every minute while it reconnects.",
    intent: "neutral",
  },
  paused: {
    label: "Live updates unavailable — refresh to update",
    title: "The live stream could not be established. The page still polls every minute; refresh to try the live stream again.",
    intent: "neutral",
  },
}

export function LiveStatus({ connected, paused = false, className, testId = "alerts-live-status" }: LiveStatusProps) {
  // Latches once the stream has opened on this mount. Adjusting state while
  // rendering (React's "storing information from previous renders" pattern)
  // avoids a one-frame "Reconnecting…" flash an effect would cause.
  const [everConnected, setEverConnected] = useState(connected)
  if (connected && !everConnected) setEverConnected(true)

  const state = liveState(connected, paused, everConnected)
  const copy = COPY[state]
  return (
    <StatusBadge
      intent={copy.intent}
      variant="dot"
      label={copy.label}
      title={copy.title}
      testId={testId}
      role="status"
      data-connected={connected ? "true" : "false"}
      data-live-state={state}
      className={className}
    />
  )
}
