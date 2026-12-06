import { render, screen } from "@testing-library/react"
import { describe, it, expect } from "vitest"

import { FiringBadge } from "@/components/observability/firing-badge"
import type { RecentFiring } from "@/lib/types"

const firing: RecentFiring = {
  alert_id: "alt_1",
  rule_id: "r_1",
  rule_name: "data_exfil_blocked",
  severity: "critical",
  project_id: "p_1",
  project_name: "proj-a",
  device_id: "dev_1",
  first_seen_at: "2026-06-02T12:00:00Z",
  last_seen_at: "2026-06-02T12:05:00Z",
  contributing_event_ids: ["e1"],
}

describe("<FiringBadge>", () => {
  it("renders rule name and severity", () => {
    render(<FiringBadge firing={firing} workspaceSlug="ws-1" />)
    expect(screen.getByText("data_exfil_blocked")).toBeInTheDocument()
    expect(screen.getByRole("link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p_1/alerts/alt_1"
    )
  })

  it("applies critical severity styling", () => {
    render(<FiringBadge firing={firing} workspaceSlug="ws-1" />)
    expect(screen.getByTestId("firing-badge")).toHaveAttribute("data-severity", "critical")
  })

  it("collapses to a count when given multiple firings", () => {
    const second = { ...firing, alert_id: "alt_2", rule_name: "other_rule" }
    render(<FiringBadge firings={[firing, second]} workspaceSlug="ws-1" />)
    expect(screen.getByText("2 firings")).toBeInTheDocument()
  })
})
