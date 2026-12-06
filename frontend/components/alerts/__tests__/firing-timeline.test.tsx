/**
 * FiringTimeline — render tests.
 *
 * EV-FE-FIRING-DETAIL (A.5). Asserts that contributing_event_ids are
 * rendered as audit rows with deep-links to the project audit page,
 * and that the empty state surfaces when the list is empty.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

import { FiringTimeline } from "@/components/alerts/firing-timeline"
import type { ProjectFiringDetail } from "@/lib/types"

const detail = (
  over: Partial<ProjectFiringDetail>,
): ProjectFiringDetail => ({
  alert_id: "a1",
  rule_id: "r1",
  rule_name: "Rule",
  severity: "critical",
  status: "open",
  first_seen_at: "2026-06-01T10:00:00.000Z",
  last_seen_at: "2026-06-01T11:00:00.000Z",
  occurrence_count: 1,
  dedup_key: "dk",
  device_id: null,
  incident_id: null,
  contributing_event_ids: [],
  notes_md: null,
  ...over,
})

describe("FiringTimeline", () => {
  it("renders the empty state when contributing_event_ids is empty", () => {
    render(
      <FiringTimeline
        workspaceId="ws-1"
        projectId="p-1"
        firing={detail({ contributing_event_ids: [] })}
      />,
    )
    expect(
      screen.getByTestId("firing-timeline-list-empty"),
    ).toBeInTheDocument()
  })

  it("renders one row per contributing event with a deep-link", () => {
    render(
      <FiringTimeline
        workspaceId="ws-1"
        projectId="p-1"
        firing={detail({
          contributing_event_ids: ["evt-abc", "evt-def"],
        })}
      />,
    )
    const rowAbc = screen.getByTestId("merged-event-row-evt-abc")
    const rowDef = screen.getByTestId("merged-event-row-evt-def")
    expect(rowAbc.tagName).toBe("A")
    expect(rowDef.tagName).toBe("A")
    expect(rowAbc).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/audit?event=evt-abc",
    )
    expect(rowDef).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/audit?event=evt-def",
    )
    expect(rowAbc).toHaveAttribute("data-kind", "audit")
  })
})
