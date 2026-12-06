import { describe, expect, it } from "vitest"

import {
  INTENTS,
  INTENT_ICONS,
  INTENT_STYLES,
  SEVERITY_LEVELS,
  STATUS_DOMAINS,
  countIntent,
  intentClasses,
  knownValues,
  normalizeSeverity,
  sentenceCase,
  severityRank,
  statusFor,
  type Intent,
  type StatusDomain,
} from "@/lib/status"

function expectStatus(domain: StatusDomain, value: string, intent: Intent, label?: string) {
  const s = statusFor(domain, value)
  expect(s.intent, `${domain}:${value}`).toBe(intent)
  if (label !== undefined) expect(s.label, `${domain}:${value}`).toBe(label)
  expect(s.icon).toBeTruthy()
}

describe("statusFor — outcome", () => {
  it.each([
    ["allow", "ok", "Allowed"],
    ["allowed", "ok", "Allowed"],
    ["permit", "ok", "Allowed"],
    ["deny", "danger", "Blocked"],
    ["denied", "danger", "Blocked"],
    ["blocked", "danger", "Blocked"],
    ["forbid", "danger", "Blocked"],
    ["observed", "info", "Observed"],
    ["would_block", "warn", "Would block"],
    ["pending", "pending", "Awaiting approval"],
    ["held", "pending", "Awaiting approval"],
    ["flag", "warn", "Flagged"],
    ["flagged", "warn", "Flagged"],
  ] as const)("%s → %s %s", (value, intent, label) => {
    expectStatus("outcome", value, intent, label)
  })

  it("is case- and separator-insensitive", () => {
    expectStatus("outcome", "DENIED", "danger", "Blocked")
    expectStatus("outcome", "Would-Block", "warn", "Would block")
    expectStatus("outcome", "would block", "warn", "Would block")
  })

  it("matches compound outcomes by substring", () => {
    expectStatus("outcome", "denied_by_policy", "danger", "Blocked")
    expectStatus("outcome", "would_block_dlp", "warn", "Would block")
  })
})

describe("statusFor — severity", () => {
  it.each([
    ["critical", "danger", "Critical"],
    ["crit", "danger", "Critical"],
    ["high", "danger", "High"],
    ["warning", "danger", "High"],
    ["warn", "danger", "High"],
    ["medium", "warn", "Medium"],
    ["med", "warn", "Medium"],
    ["low", "neutral", "Low"],
    ["info", "info", "Info"],
  ] as const)("%s → %s %s", (value, intent, label) => {
    expectStatus("severity", value, intent, label)
  })

  it("never maps any severity to ok (green)", () => {
    for (const level of SEVERITY_LEVELS) expect(statusFor("severity", level).intent).not.toBe("ok")
    for (const alias of ["crit", "warn", "warning", "med", "minor", "error", "notice", "moderate", "fatal"]) {
      expect(statusFor("severity", alias).intent).not.toBe("ok")
    }
  })
})

describe("statusFor — device_state", () => {
  it.each([
    ["active", "ok", "Active"],
    ["silent", "warn", "Silent"],
    ["offline", "danger", "Offline"],
    ["disconnected", "danger", "Offline"],
    ["stale_policy", "warn", "Policy out of date"],
    ["stale", "warn", "Policy out of date"],
    ["version_drift", "warn", "Outdated engine"],
    ["drift", "warn", "Outdated engine"],
    ["never_seen", "neutral", "Never connected"],
    ["online", "ok", "Online"],
  ] as const)("%s → %s %s", (value, intent, label) => {
    expectStatus("device_state", value, intent, label)
  })
})

describe("statusFor — session_state / lease_state / workspace_state", () => {
  it.each([
    ["session_state", "active", "ok", "Active"],
    ["session_state", "pending", "pending", "Starting"],
    ["session_state", "ended", "neutral", "Ended"],
    ["session_state", "terminated", "neutral", "Ended"],
    ["session_state", "expired", "neutral", "Expired"],
    ["session_state", "revoked", "danger", "Revoked"],
    ["lease_state", "active", "ok", "Active"],
    ["lease_state", "pending", "pending", "Awaiting approval"],
    ["lease_state", "expired", "neutral", "Expired"],
    ["lease_state", "revoked", "danger", "Revoked"],
    ["lease_state", "rotated", "neutral", "Rotated"],
    ["workspace_state", "active", "ok", "Active"],
    ["workspace_state", "archived", "neutral", "Archived"],
    ["workspace_state", "suspended", "danger", "Suspended"],
    ["workspace_state", "frozen", "warn", "Frozen"],
  ] as const)("%s %s → %s %s", (domain, value, intent, label) => {
    expectStatus(domain, value, intent, label)
  })
})

describe("statusFor — revision_state", () => {
  it.each([
    ["draft", "neutral", "Draft"],
    ["proposed", "neutral", "Proposed"],
    ["validating", "info", "Validating"],
    ["simulating", "info", "Simulating"],
    ["awaiting_approval", "pending", "Needs approval"],
    ["approved", "info", "Approved"],
    ["applied", "info", "Applied"],
    ["rolling_out", "info", "Rolling out"],
    ["live", "ok", "Live"],
    ["rejected", "danger", "Rejected"],
    ["invalid", "danger", "Invalid"],
    ["rolled_back", "warn", "Rolled back"],
    ["emergency_rolled_back", "danger", "Emergency rollback"],
    ["superseded", "neutral", "Superseded"],
    ["expired", "neutral", "Expired"],
    ["cancelled", "neutral", "Cancelled"],
  ] as const)("%s → %s %s", (value, intent, label) => {
    expectStatus("revision_state", value, intent, label)
  })
})

describe("statusFor — alert_status", () => {
  it.each([
    ["open", "danger", "Open"],
    ["acked", "warn", "Acknowledged"],
    ["investigating", "warn", "Investigating"],
    ["resolved", "ok", "Resolved"],
    ["false_positive", "neutral", "False positive"],
    ["suppressed", "neutral", "Suppressed"],
  ] as const)("%s → %s %s", (value, intent, label) => {
    expectStatus("alert_status", value, intent, label)
  })
})

describe("statusFor — every known value of every domain", () => {
  it("returns a valid intent, a non-empty sentence-case label and an icon", () => {
    for (const domain of STATUS_DOMAINS) {
      const values = knownValues(domain)
      expect(values.length, domain).toBeGreaterThan(0)
      for (const v of values) {
        const s = statusFor(domain, v)
        expect(INTENTS).toContain(s.intent)
        expect(s.label.length).toBeGreaterThan(0)
        expect(s.label).not.toMatch(/_/)
        expect(s.label).not.toBe(s.label.toUpperCase())
        expect(s.icon).toBeTruthy()
      }
    }
  })
})

describe("statusFor — unknown values", () => {
  it("degrades to neutral with a sentence-cased label", () => {
    for (const domain of STATUS_DOMAINS) {
      const s = statusFor(domain, "totally_new_state")
      expect(s.intent).toBe("neutral")
      expect(s.label).toBe("Totally new state")
      expect(s.icon).toBe(INTENT_ICONS.neutral)
    }
  })

  it("handles empty / missing values", () => {
    expect(statusFor("outcome", null)).toMatchObject({ intent: "neutral", label: "Unknown" })
    expect(statusFor("device_state", undefined)).toMatchObject({ intent: "neutral", label: "Unknown" })
    expect(statusFor("severity", "  ")).toMatchObject({ intent: "neutral", label: "Unknown" })
  })
})

describe("severity helpers", () => {
  it("exports the single 5-level scale, most severe first", () => {
    expect(SEVERITY_LEVELS).toEqual(["critical", "high", "medium", "low", "info"])
  })

  it("normalizeSeverity folds every vocabulary onto the scale", () => {
    expect(normalizeSeverity("crit")).toBe("critical")
    expect(normalizeSeverity("CRITICAL")).toBe("critical")
    expect(normalizeSeverity("warn")).toBe("high")
    expect(normalizeSeverity("warning")).toBe("high")
    expect(normalizeSeverity("med")).toBe("medium")
    expect(normalizeSeverity("medium")).toBe("medium")
    expect(normalizeSeverity("low")).toBe("low")
    expect(normalizeSeverity("info")).toBe("info")
    expect(normalizeSeverity("nope")).toBeNull()
    expect(normalizeSeverity(null)).toBeNull()
    expect(normalizeSeverity(undefined)).toBeNull()
  })

  it("severityRank orders worst first and puts unknowns last", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("high"))
    expect(severityRank("high")).toBeGreaterThan(severityRank("medium"))
    expect(severityRank("medium")).toBeGreaterThan(severityRank("low"))
    expect(severityRank("low")).toBeGreaterThan(severityRank("info"))
    expect(severityRank("info")).toBeGreaterThan(severityRank("bogus"))
    expect(severityRank("warning")).toBe(severityRank("high"))
    const sorted = ["info", "bogus", "warn", "crit", "low", "medium"].sort(
      (a, b) => severityRank(b) - severityRank(a),
    )
    expect(sorted).toEqual(["crit", "warn", "medium", "low", "info", "bogus"])
  })
})

describe("countIntent", () => {
  it("is neutral for 0 / missing / NaN", () => {
    expect(countIntent(0, "danger")).toBe("neutral")
    expect(countIntent(0, "warn")).toBe("neutral")
    expect(countIntent(null, "danger")).toBe("neutral")
    expect(countIntent(undefined, "danger")).toBe("neutral")
    expect(countIntent(Number.NaN, "danger")).toBe("neutral")
  })

  it("takes the positive intent for any non-zero count", () => {
    expect(countIntent(1, "danger")).toBe("danger")
    expect(countIntent(42, "warn")).toBe("warn")
    expect(countIntent(3, "ok")).toBe("ok")
  })
})

describe("sentenceCase", () => {
  it.each([
    ["would_block", "Would block"],
    ["FALSE-POSITIVE", "False positive"],
    ["stalePolicy", "Stale policy"],
    ["", "Unknown"],
  ])("%s → %s", (input, out) => {
    expect(sentenceCase(input)).toBe(out)
  })
})

describe("intent styles", () => {
  it("every intent uses the --status-* tokens", () => {
    for (const intent of INTENTS) {
      const s = INTENT_STYLES[intent]
      for (const cls of [s.fg, s.bg, s.border, s.dot]) expect(cls).toMatch(/var\(--status-/)
    }
  })

  it("pending shares the warn palette", () => {
    expect(INTENT_STYLES.pending.fg).toBe(INTENT_STYLES.warn.fg)
    expect(INTENT_ICONS.pending).not.toBe(INTENT_ICONS.warn)
  })

  it("intentClasses composes soft / solid / outline / text", () => {
    expect(intentClasses("danger")).toContain(INTENT_STYLES.danger.bg)
    expect(intentClasses("danger", "solid")).toContain(INTENT_STYLES.danger.solid)
    expect(intentClasses("ok", "outline")).toContain("bg-transparent")
    expect(intentClasses("info", "text")).toBe(INTENT_STYLES.info.fg)
  })
})
