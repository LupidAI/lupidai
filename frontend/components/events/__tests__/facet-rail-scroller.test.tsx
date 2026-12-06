/**
 * W6-T9 — the facet rail's scroll box fades the edge that has more rows
 * past it instead of slicing a row in half, and is crisp at either end.
 */
import { describe, expect, it } from "vitest"

import { facetRailMask } from "@/components/events/event-explorer"

describe("facetRailMask", () => {
  it("has no mask when everything fits", () => {
    expect(facetRailMask(false, false)).toBeUndefined()
  })

  it("fades only the bottom at the top of the scroll", () => {
    expect(facetRailMask(false, true)).toBe(
      "linear-gradient(to bottom, #000 0, #000 calc(100% - 2rem), transparent 100%)",
    )
  })

  it("fades only the top at the end of the scroll, so the last row is whole", () => {
    expect(facetRailMask(true, false)).toBe(
      "linear-gradient(to bottom, transparent 0, #000 2rem, #000 100%)",
    )
  })

  it("fades both edges mid-scroll", () => {
    expect(facetRailMask(true, true)).toBe(
      "linear-gradient(to bottom, transparent 0, #000 2rem, #000 calc(100% - 2rem), transparent 100%)",
    )
  })
})
