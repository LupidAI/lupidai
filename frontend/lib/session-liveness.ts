/**
 * Session liveness — heartbeat-freshness derivation.
 *
 * A session row reports `status === "active"` long after the agent has gone
 * away: `ended_at` stays NULL and a naive duration ticks indefinitely. "Live"
 * must be derived from a fresh heartbeat, not from `status` alone. A session is
 * live only when it is unended AND has reported a heartbeat within the TTL
 * window. Anything still `active` but heartbeat-stale (or that never beat) is
 * "stale". Everything else is "ended".
 *
 * Pure functions, no React — unit-testable and shared by the sessions page.
 */
import type { Session } from "@/lib/types"

export const HEARTBEAT_TTL_MS = 5 * 60 * 1000 // 5 minutes

export type Liveness = "live" | "stale" | "ended"

export function sessionLiveness(s: Session, nowMs: number): Liveness {
  if (s.status !== "active" || s.ended_at) return "ended"
  if (!s.heartbeat_at) return "stale"
  const hbMs = new Date(s.heartbeat_at).getTime()
  if (Number.isNaN(hbMs)) return "stale"
  return nowMs - hbMs <= HEARTBEAT_TTL_MS ? "live" : "stale"
}

/**
 * Count how many sessions are genuinely live by heartbeat. Reads `Date.now()`
 * once so the count is stable across the pass.
 */
export function countLive(sessions: Session[]): number {
  const nowMs = Date.now()
  return sessions.filter((s) => sessionLiveness(s, nowMs) === "live").length
}
