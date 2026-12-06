/**
 * Task J (J-3) — a revision that switches the agent's governance posture
 * carries `posture_change` ({to, classification, summary}). The review shows
 * the readable line plus a Widens / Narrows chip — never "No-op".
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { PostureChangeLine } from "../posture-change-line"
import { DiffClassBadge } from "../diff-class-badge"
import type { RevisionPostureChange } from "@/lib/types"

const toObserve: RevisionPostureChange = {
  to: "observe",
  classification: "widens",
  summary:
    "Switches enforcement to Observe — commands not yet allowed (Low/Medium) will run and be logged",
}
const toEnforce: RevisionPostureChange = {
  to: "enforce",
  classification: "narrows",
  summary: "Switches to Enforce — only allowed commands run; everything else is blocked",
}

describe("PostureChangeLine", () => {
  it("renders the Observe line with a widens chip", () => {
    render(<PostureChangeLine change={toObserve} />)
    expect(screen.getByTestId("revision-posture-change")).toHaveTextContent(
      "Switches enforcement to Observe — commands not yet allowed (Low/Medium) will run and be logged",
    )
    expect(screen.getByTestId("revision-posture-change-chip")).toHaveAttribute("data-value", "widens")
    expect(screen.getByTestId("revision-posture-change")).toHaveAttribute("data-to", "observe")
  })

  it("renders the Enforce line with a narrows chip", () => {
    render(<PostureChangeLine change={toEnforce} />)
    expect(screen.getByTestId("revision-posture-change")).toHaveTextContent("Switches to Enforce")
    expect(screen.getByTestId("revision-posture-change-chip")).toHaveAttribute("data-value", "narrows")
  })

  it("renders nothing without a posture change", () => {
    const { container } = render(<PostureChangeLine change={null} />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe("DiffClassBadge with a posture change", () => {
  it("never says No-op when the revision switches posture, even on an old zero-count wire", () => {
    render(
      <DiffClassBadge changes={{ widened: 0, narrowed: 0, neutral: 0 }} postureChange={toObserve} />,
    )
    const badge = screen.getByTestId("revision-diff-class-badge")
    expect(badge).toHaveTextContent("Widens")
    expect(badge).not.toHaveTextContent("No-op")
  })

  it("maps →enforce to Narrows", () => {
    render(
      <DiffClassBadge changes={{ widened: 0, narrowed: 0, neutral: 0 }} postureChange={toEnforce} />,
    )
    expect(screen.getByTestId("revision-diff-class-badge")).toHaveTextContent("Narrows")
  })

  it("still says No-op for an empty non-posture revision", () => {
    render(<DiffClassBadge changes={{ widened: 0, narrowed: 0, neutral: 0 }} />)
    expect(screen.getByTestId("revision-diff-class-badge")).toHaveTextContent("No-op")
  })
})
