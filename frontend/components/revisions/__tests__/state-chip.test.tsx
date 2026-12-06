/**
 * REVISIONS-QUORUM-TRUTH #3 — the "Live" column must gate on `is_live`, not
 * `state`. A revision can carry `state="live"` while `is_live=false` (it was
 * superseded by a newer live revision but its lifecycle state never
 * transitioned). The chip must reflect the enforced reality: render
 * "Superseded" — not a misleading green "Live" — for `state=live && !is_live`.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { StateChip } from "@/components/revisions/state-chip"

describe("StateChip is_live gating", () => {
  it("renders Live when state=live and is_live is true", () => {
    render(<StateChip state="live" isLive={true} />)
    expect(screen.getByTestId("state-chip-live")).toHaveTextContent("Live")
  })

  it("renders Live when state=live and is_live is omitted (back-compat)", () => {
    render(<StateChip state="live" />)
    expect(screen.getByTestId("state-chip-live")).toHaveTextContent("Live")
  })

  it("renders Superseded when state=live but is_live is false", () => {
    render(<StateChip state="live" isLive={false} />)
    // The chip is re-keyed to the superseded testid and label.
    expect(screen.getByTestId("state-chip-superseded")).toHaveTextContent(
      "Superseded",
    )
    expect(screen.queryByTestId("state-chip-live")).toBeNull()
  })

  it("does not override non-live states based on is_live", () => {
    render(<StateChip state="rejected" isLive={false} />)
    expect(screen.getByTestId("state-chip-rejected")).toHaveTextContent(
      "Rejected",
    )
  })
})
