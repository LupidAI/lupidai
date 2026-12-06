import { describe, expect, it } from "vitest"

import type { AuditEvent } from "@/lib/types"

import { buildBuckets } from "../allow-deny-chart"

type Ev = Pick<AuditEvent, "ts" | "outcome">

const WINDOW_MS = 12 * 60 * 60 * 1000

function ev(ts: string, outcome: string): Ev {
  return { ts, outcome }
}

describe("buildBuckets", () => {
  it("does not render flat-green or empty for a 100%-deny clustered window", () => {
    // The proven bug: 8 deny events clustered in ~2 adjacent minutes inside a
    // 12h window collapsed to a sub-pixel red hairline + clipped Y-axis, so a
    // 0%-allow tenant looked all-green.
    const start = Date.UTC(2026, 5, 20, 0, 0, 0)
    const end = start + WINDOW_MS
    // Cluster the denies a few hours in, within ~2 minutes of each other.
    const base = start + 3 * 60 * 60 * 1000
    const events: Ev[] = []
    for (let i = 0; i < 8; i++) {
      events.push(ev(new Date(base + i * 15_000).toISOString(), "would_block"))
    }

    const { buckets, total, peak } = buildBuckets(events, start, end)

    // All 8 denies are classified and counted.
    expect(total).toBe(8)
    // The deny SERIES carries the full count — this is the trust-critical
    // assertion: a 100%-deny window must surface its denies.
    const denyTotal = buckets.reduce((s, b) => s + b.deny, 0)
    const allowTotal = buckets.reduce((s, b) => s + b.allow, 0)
    expect(denyTotal).toBe(8)
    // ...and NOT a single allow (would be the "flat-green lie").
    expect(allowTotal).toBe(0)
    // The Y-axis peak reflects the deny cluster so it cannot be clipped.
    expect(peak).toBe(8)
    // At least one bucket actually carries the deny mass (not all-zero/empty).
    expect(buckets.some((b) => b.deny > 0)).toBe(true)
  })

  it("classifies allow vs deny across both plane vocabularies", () => {
    const start = Date.UTC(2026, 5, 20, 0, 0, 0)
    const end = start + WINDOW_MS
    const mid = start + 60 * 60 * 1000
    const events: Ev[] = [
      ev(new Date(mid).toISOString(), "allow"), // Cedar plane
      ev(new Date(mid).toISOString(), "ok"), // R22 plane allow
      ev(new Date(mid).toISOString(), "denied"), // Cedar plane deny
      ev(new Date(mid).toISOString(), "blocked"), // R22 enforce deny
      ev(new Date(mid).toISOString(), "would_block"), // R22 observe deny
    ]

    const { buckets, total, peak } = buildBuckets(events, start, end)

    const allowTotal = buckets.reduce((s, b) => s + b.allow, 0)
    const denyTotal = buckets.reduce((s, b) => s + b.deny, 0)
    expect(allowTotal).toBe(2)
    expect(denyTotal).toBe(3)
    expect(total).toBe(5)
    // One bucket holds all 5 → peak stacked total is 5 (no clipping).
    expect(peak).toBe(5)
  })

  it("produces one bucket per bin and ignores unknown / out-of-window events", () => {
    const start = Date.UTC(2026, 5, 20, 0, 0, 0)
    const end = start + WINDOW_MS
    const events: Ev[] = [
      ev(new Date(start + 60_000).toISOString(), "deny"),
      ev(new Date(start - 60_000).toISOString(), "deny"), // before window → dropped
      ev(new Date(start + 60_000).toISOString(), "other"), // unknown → neither
      ev("not-a-date", "deny"), // unparseable → dropped
    ]

    const { buckets, total } = buildBuckets(events, start, end, 48)

    expect(buckets).toHaveLength(48)
    // Only the single in-window deny is counted.
    expect(total).toBe(1)
    expect(buckets.reduce((s, b) => s + b.deny, 0)).toBe(1)
    expect(buckets.reduce((s, b) => s + b.allow, 0)).toBe(0)
  })

  it("returns a zero-total, all-zero result for a genuinely empty window (drives the empty state)", () => {
    const start = Date.UTC(2026, 5, 20, 0, 0, 0)
    const end = start + WINDOW_MS

    const { buckets, total, peak } = buildBuckets([], start, end)

    expect(total).toBe(0)
    expect(peak).toBe(0)
    expect(buckets.every((b) => b.allow === 0 && b.deny === 0)).toBe(true)
  })
})
