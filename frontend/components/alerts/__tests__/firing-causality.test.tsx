/**
 * FiringCausality — stub render test.
 *
 * EV-FE-FIRING-DETAIL (A.5). The graph backend (#58) is out of v1; this
 * component is intentionally a placeholder until EV-BE-FIRING-GRAPH
 * lands. Test asserts the deferred-backend message is on screen so a
 * future change can't silently swap in a half-built graph view.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { FiringCausality } from "@/components/alerts/firing-causality"

describe("FiringCausality", () => {
  it("renders the deferred-backend placeholder", () => {
    render(<FiringCausality />)
    const placeholder = screen.getByTestId("firing-causality")
    expect(placeholder).toBeInTheDocument()
    expect(placeholder).toHaveTextContent(
      /Graph backend pending — see EV-BE-FIRING-GRAPH/,
    )
  })
})
