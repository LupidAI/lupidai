"use client"

/**
 * useSseStream — the ONE canonical Server-Sent-Events hook.
 *
 * Owns the full `EventSource` lifecycle so the ~5 near-duplicate reconnect
 * implementations across the dashboard can collapse onto a single, tested
 * primitive (DATA-5). It:
 *
 *   - opens an `EventSource` only when `enabled` AND `url` are present,
 *   - wires the default `message` listener plus any named `events[]`,
 *   - self-heals a dropped stream. `EventSource` auto-reconnects on a
 *     TRANSIENT drop (readyState === CONNECTING) — we leave that to the
 *     browser. But on a HARD close (readyState === CLOSED: a 401 after the
 *     session expires, or a 5xx during open) the connection sits in CLOSED
 *     forever and the live surface silently freezes. So we close explicitly
 *     and schedule a BOUNDED manual reconnect with linear backoff, capped so
 *     a persistent 5xx can't hot-loop the endpoint.
 *   - tears everything down on unmount, on `url` change, and when
 *     `enabled` flips to false.
 *
 * Reconnect semantics preserved from the hooks it replaces
 * (`use-hitl-sse.ts`, `use-audit-stream.ts`, `use-alerts-stream.ts`):
 * close-on-CLOSED-error + `setTimeout` a fresh `EventSource`. The base delay
 * defaults to the HITL cadence (5s); backoff grows linearly to a ceiling so
 * we never regress the "must recover after a drop" guarantee while also not
 * hammering a hard-down backend.
 */

import { useEffect, useRef } from "react"

/** Base reconnect delay after a hard `onerror`. Matches the HITL cadence. */
const DEFAULT_RECONNECT_BASE_MS = 5_000
/** Ceiling for the linear backoff so a persistent 5xx can't hot-loop. */
const DEFAULT_RECONNECT_MAX_MS = 30_000

export interface UseSseStreamOptions {
  /** Fully-qualified SSE URL (e.g. `/api/v1/.../events`). When falsy, nothing opens. */
  url: string | null | undefined
  /** When false, no EventSource is opened (and any open one is torn down). Default true. */
  enabled?: boolean
  /**
   * Handler for every inbound frame. `eventName` is `"message"` for default
   * frames or the named event for `events[]` listeners.
   */
  onEvent: (event: MessageEvent, eventName: string) => void
  /**
   * Named server events to subscribe to in ADDITION to the default `message`
   * event (e.g. `["changed", "pending_count"]`). Omit to only receive
   * default `message` frames.
   */
  events?: readonly string[]
  /**
   * Optional open hook, fired on `onopen` (each successful (re)connect).
   * Consumers that surface a live/connected indicator (the alerts streams)
   * use this to flip their `connected` state true.
   */
  onOpen?: () => void
  /** Optional hard-error hook, fired on `onerror` before the reconnect is scheduled. */
  onError?: (event: Event) => void
  /** Base backoff delay (ms) after a hard close. Default 5000. */
  reconnectBaseMs?: number
  /** Backoff ceiling (ms). Default 30000. */
  reconnectMaxMs?: number
}

export function useSseStream({
  url,
  enabled = true,
  onEvent,
  events,
  onOpen,
  onError,
  reconnectBaseMs = DEFAULT_RECONNECT_BASE_MS,
  reconnectMaxMs = DEFAULT_RECONNECT_MAX_MS,
}: UseSseStreamOptions): void {
  // Keep the latest callbacks in refs so changing an inline handler identity
  // doesn't tear down and re-open the stream (which would drop live events).
  // Sync in an effect — assigning ref.current during render is impure
  // (react-hooks/refs).
  const onEventRef = useRef(onEvent)
  const onOpenRef = useRef(onOpen)
  const onErrorRef = useRef(onError)
  useEffect(() => {
    onEventRef.current = onEvent
    onOpenRef.current = onOpen
    onErrorRef.current = onError
  }, [onEvent, onOpen, onError])

  // Stable primitive key for named events so an inline array literal doesn't
  // thrash the effect on every render.
  const eventsKey = events ? events.join(",") : ""

  useEffect(() => {
    if (!enabled || !url) return

    const eventNames = eventsKey ? eventsKey.split(",") : []

    let source: EventSource | null = null
    let retry: ReturnType<typeof setTimeout> | null = null
    let disposed = false
    let attempt = 0

    const handleDefault = (e: MessageEvent) => onEventRef.current(e, "message")

    const connect = () => {
      if (disposed) return
      // `withCredentials` makes the browser send the session cookie so the BFF
      // (`proxy.ts`) can inject the HMAC operator header; without it the
      // backend rejects the upgrade with a silent 401.
      const es = new EventSource(url, { withCredentials: true })
      source = es

      es.addEventListener("message", handleDefault)
      for (const name of eventNames) {
        es.addEventListener(name, (e) =>
          onEventRef.current(e as MessageEvent, name),
        )
      }

      es.onopen = () => {
        // A clean open resets the backoff ladder.
        attempt = 0
        onOpenRef.current?.()
      }

      es.onerror = (event) => {
        onErrorRef.current?.(event)
        // Only self-heal a HARD close; a CONNECTING readyState means the
        // browser is already retrying and re-creating would double-connect.
        if (es.readyState === EventSource.CLOSED) {
          es.close()
          if (source === es) source = null
          if (!disposed && retry === null) {
            const delay = Math.min(
              reconnectBaseMs * (attempt + 1),
              reconnectMaxMs,
            )
            attempt += 1
            retry = setTimeout(() => {
              retry = null
              connect()
            }, delay)
          }
        }
      }
    }

    connect()

    return () => {
      disposed = true
      if (retry !== null) clearTimeout(retry)
      source?.close()
      source = null
    }
  }, [url, enabled, eventsKey, reconnectBaseMs, reconnectMaxMs])
}
