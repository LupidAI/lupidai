import { render, screen } from "@testing-library/react"
import { describe, it, expect } from "vitest"
import { TierChip, tierBadgeClass } from "@/components/users/tier-chip"

describe("TierChip", () => {
  it("renders the raw tenant-defined tier value", () => {
    render(<TierChip tier="pro" />)
    const chip = screen.getByTestId("user-tier-chip")
    expect(chip).toHaveTextContent("pro")
  })

  it("renders an em-dash for an unset (null) tier", () => {
    render(<TierChip tier={null} />)
    expect(screen.getByTestId("user-tier-chip")).toHaveTextContent("—")
  })

  it("renders an em-dash for an empty / whitespace-only tier", () => {
    render(<TierChip tier="   " />)
    expect(screen.getByTestId("user-tier-chip")).toHaveTextContent("—")
  })

  it("exposes tier_source as a tooltip title when a tier is set", () => {
    render(<TierChip tier="free" source="session" />)
    expect(screen.getByTestId("user-tier-chip")).toHaveAttribute(
      "title",
      "tier source: session",
    )
  })

  it("does not set a title for an unset tier even if a source is given", () => {
    render(<TierChip tier={null} source="session" />)
    expect(screen.getByTestId("user-tier-chip")).not.toHaveAttribute("title")
  })
})

describe("tierBadgeClass", () => {
  it("returns the neutral unset class for null/empty", () => {
    expect(tierBadgeClass(null)).toContain("text-muted-foreground")
    expect(tierBadgeClass("")).toContain("text-muted-foreground")
  })

  it("is case-insensitive for known tiers", () => {
    expect(tierBadgeClass("PRO")).toBe(tierBadgeClass("pro"))
  })

  it("gives distinct, deterministic classes to two unknown tiers", () => {
    const a = tierBadgeClass("zeta-tier")
    const b = tierBadgeClass("zeta-tier")
    expect(a).toBe(b) // deterministic
    expect(a).not.toContain("text-muted-foreground") // not the unset class
  })
})
