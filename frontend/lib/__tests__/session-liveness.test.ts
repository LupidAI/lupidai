/**
 * USER-SESSION-FIXES #2 — liveness must come from heartbeat freshness, not
 * `status` alone. 17 sessions were `status=active` with NULL/stale heartbeats
 * yet rendered "live" with durations ticking to 10h+. These tests pin the
 * derivation: live ⇔ unended AND heartbeat within the TTL window.
 */
import { describe, expect, it } from "vitest"

import type { Session } from "@/lib/types"
import {
  HEARTBEAT_TTL_MS,
  sessionLiveness,
  countLive,
} from "@/lib/session-liveness"

const NOW = Date.parse("2026-06-21T12:00:00Z")

function session(overrides: Partial<Session>): Session {
  return {
    session_id: "s",
    agent_id: "a",
    jwt_jti: "j",
    started_at: "2026-06-21T08:00:00Z",
    status: "active",
    ...overrides,
  }
}

describe("sessionLiveness", () => {
  it("is live when active, unended, and heartbeat is within the TTL", () => {
    const s = session({
      heartbeat_at: new Date(NOW - 60_000).toISOString(), // 1m ago
    })
    expect(sessionLiveness(s, NOW)).toBe("live")
  })

  it("is stale when active but heartbeat is older than the TTL", () => {
    const s = session({
      heartbeat_at: new Date(NOW - HEARTBEAT_TTL_MS - 1).toISOString(),
    })
    expect(sessionLiveness(s, NOW)).toBe("stale")
  })

  it("is stale when active but heartbeat was never reported (NULL)", () => {
    const s = session({ heartbeat_at: undefined })
    expect(sessionLiveness(s, NOW)).toBe("stale")
  })

  it("is ended when ended_at is set, even if status is still active", () => {
    const s = session({
      ended_at: "2026-06-21T09:00:00Z",
      heartbeat_at: new Date(NOW - 1000).toISOString(),
    })
    expect(sessionLiveness(s, NOW)).toBe("ended")
  })

  it("is ended for non-active statuses", () => {
    expect(sessionLiveness(session({ status: "ended" }), NOW)).toBe("ended")
    expect(sessionLiveness(session({ status: "pending" }), NOW)).toBe("ended")
  })

  it("treats a malformed heartbeat timestamp as stale (never live)", () => {
    const s = session({ heartbeat_at: "not-a-date" })
    expect(sessionLiveness(s, NOW)).toBe("stale")
  })
})

describe("countLive", () => {
  it("counts only genuinely-live sessions, not all status=active rows", () => {
    const fresh = new Date(Date.now() - 30_000).toISOString()
    const stale = new Date(Date.now() - HEARTBEAT_TTL_MS - 60_000).toISOString()
    const sessions: Session[] = [
      session({ session_id: "1", heartbeat_at: fresh }), // live
      session({ session_id: "2", heartbeat_at: stale }), // stale
      session({ session_id: "3", heartbeat_at: undefined }), // stale (null hb)
      session({ session_id: "4", status: "ended" }), // ended
    ]
    expect(countLive(sessions)).toBe(1)
  })
})
