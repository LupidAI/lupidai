import { describe, expect, it } from "vitest"

import {
  canonicalizeOutcomeFilterKey,
  classifyOutcome,
  isAllowOutcome,
  isDenyOutcome,
  isFilteredOutcome,
  isObserveOutcome,
  outcomeGroupKey,
} from "@/lib/audit-outcome"

describe("classifyOutcome", () => {
  it("classifies R22 proxy-plane allow vocabulary as allow", () => {
    expect(classifyOutcome("ok")).toBe("allow")
  })

  it("classifies legacy Cedar/SDK allow vocabulary as allow", () => {
    expect(classifyOutcome("allow")).toBe("allow")
    expect(classifyOutcome("allowed")).toBe("allow")
  })

  it("classifies the F-14 canonical + old allow synonyms as allow", () => {
    for (const o of ["permit", "success", "passthrough", "allow_observed_drift"]) {
      expect(classifyOutcome(o)).toBe("allow")
    }
  })

  it("classifies enforce-mode denials (canonical + legacy) as deny", () => {
    for (const o of ["blocked", "block", "deny", "denied", "throttled", "blocked_unconfirmed"]) {
      expect(classifyOutcome(o)).toBe("deny")
    }
  })

  it("classifies observe-mode counterfactuals as observe, NOT deny (F-14)", () => {
    // `would_block` / `allow_would_block` are observe-mode counterfactuals —
    // post-canon they are `observed`, never enforced denies.
    for (const o of ["observed", "would_block", "allow_would_block", "shadow_recorded"]) {
      expect(classifyOutcome(o)).toBe("observe")
    }
  })

  it("classifies the filtered / hold / error / alert axes", () => {
    expect(classifyOutcome("filtered")).toBe("filtered")
    expect(classifyOutcome("redacted")).toBe("filtered")
    expect(classifyOutcome("transform")).toBe("filtered")
    expect(classifyOutcome("hold")).toBe("hold")
    expect(classifyOutcome("pending")).toBe("hold")
    expect(classifyOutcome("error")).toBe("error")
    expect(classifyOutcome("failure")).toBe("error")
    expect(classifyOutcome("alert")).toBe("alert")
    expect(classifyOutcome("warn")).toBe("alert")
    expect(classifyOutcome("flagged")).toBe("alert")
  })

  it("is case-insensitive and trims whitespace", () => {
    expect(classifyOutcome("OK")).toBe("allow")
    expect(classifyOutcome("  Would_Block  ")).toBe("observe")
    expect(classifyOutcome("  BLOCKED ")).toBe("deny")
  })

  it("returns other for operational leaves, unknown, empty, null, or undefined", () => {
    // Operational / lifecycle leaves are never decision-bucketed.
    for (const o of ["reloaded", "usage", "decommissioned", "explicit_enabled"]) {
      expect(classifyOutcome(o)).toBe("other")
    }
    expect(classifyOutcome("")).toBe("other")
    expect(classifyOutcome(null)).toBe("other")
    expect(classifyOutcome(undefined)).toBe("other")
  })
})

describe("predicates", () => {
  it("isAllowOutcome is true only for allow outcomes", () => {
    expect(isAllowOutcome("ok")).toBe(true)
    expect(isAllowOutcome("allowed")).toBe(true)
    expect(isAllowOutcome("would_block")).toBe(false)
    expect(isAllowOutcome("warn")).toBe(false)
  })

  it("isDenyOutcome spans canonical + legacy enforced denies only", () => {
    expect(isDenyOutcome("blocked")).toBe(true)
    expect(isDenyOutcome("deny")).toBe(true)
    expect(isDenyOutcome("denied")).toBe(true)
    // observe-mode counterfactual is NOT a deny post-canon
    expect(isDenyOutcome("would_block")).toBe(false)
    expect(isDenyOutcome("ok")).toBe(false)
    expect(isDenyOutcome("warn")).toBe(false)
  })

  it("isObserveOutcome captures observe-mode records", () => {
    expect(isObserveOutcome("observed")).toBe(true)
    expect(isObserveOutcome("would_block")).toBe(true)
    expect(isObserveOutcome("blocked")).toBe(false)
  })

  it("isFilteredOutcome captures masked-but-proceeded records", () => {
    expect(isFilteredOutcome("filtered")).toBe(true)
    expect(isFilteredOutcome("redacted")).toBe(true)
    expect(isFilteredOutcome("allowed")).toBe(false)
  })
})

describe("outcomeGroupKey", () => {
  it("collapses old + canonical synonyms onto the canonical group key", () => {
    expect(outcomeGroupKey("ok")).toBe("allowed")
    expect(outcomeGroupKey("allow")).toBe("allowed")
    expect(outcomeGroupKey("denied")).toBe("blocked")
    expect(outcomeGroupKey("would_block")).toBe("observed")
    expect(outcomeGroupKey("redacted")).toBe("filtered")
    expect(outcomeGroupKey("warn")).toBe("alert")
  })

  it("leaves operational leaves as their own (lower-cased) key", () => {
    expect(outcomeGroupKey("reloaded")).toBe("reloaded")
    expect(outcomeGroupKey("Usage")).toBe("usage")
  })
})

describe("canonicalizeOutcomeFilterKey (URL back-compat)", () => {
  it("maps old bookmarked filter keys onto canonical keys", () => {
    expect(canonicalizeOutcomeFilterKey("allow")).toBe("allowed")
    expect(canonicalizeOutcomeFilterKey("deny")).toBe("blocked")
    expect(canonicalizeOutcomeFilterKey("flagged")).toBe("alert")
  })

  it("passes canonical keys through unchanged", () => {
    expect(canonicalizeOutcomeFilterKey("allowed")).toBe("allowed")
    expect(canonicalizeOutcomeFilterKey("blocked")).toBe("blocked")
    expect(canonicalizeOutcomeFilterKey("observed")).toBe("observed")
  })
})

// MCP-R22-RESOLVE-GAP — the MCP Tool-Calls table + Allow/Deny filter pills
// previously keyed on `outcome === "deny"`, so a live blocked row
// (`outcome === "blocked"` enforce) rendered a green "Allow" badge and the
// Deny pill counted 0. Lock the live MCP deny vocabulary to the shared
// classifier so the row/filter can never split-brain again.
describe("MCP tool-call deny vocabulary (split-brain regression)", () => {
  it("treats every live MCP enforce-block outcome as a deny", () => {
    for (const o of ["deny", "denied", "blocked"]) {
      expect(isDenyOutcome(o)).toBe(true)
    }
  })

  it("treats observe-mode would_block as observe, not deny", () => {
    expect(isObserveOutcome("would_block")).toBe(true)
    expect(isDenyOutcome("would_block")).toBe(false)
  })

  it("keeps an allowed MCP tool call out of the deny bucket", () => {
    expect(isDenyOutcome("ok")).toBe(false)
    expect(isDenyOutcome("allow")).toBe(false)
    expect(isDenyOutcome("allowed")).toBe(false)
  })
})
