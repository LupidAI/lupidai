/**
 * FiringActions — render tests.
 *
 * Phase 4.5 Task 4.5.1. Ships "Open in audit" + "Suppress firing".
 * HITL approve, suspend agent, and mute-rule remain TODO'd pending
 * backend support (see the component file for the per-button rationale).
 */
import type { ReactNode } from "react"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { FiringActions } from "@/components/firings/firing-actions"
import { api } from "@/lib/api"
import type { ProjectFiringDetail } from "@/lib/types"

const detail = (over: Partial<ProjectFiringDetail>): ProjectFiringDetail => ({
  alert_id: "alert-1",
  rule_id: "rule-1",
  rule_name: "Excessive denies",
  severity: "critical",
  status: "open",
  first_seen_at: "2026-06-01T10:00:00.000Z",
  last_seen_at: "2026-06-01T11:00:00.000Z",
  occurrence_count: 7,
  dedup_key: "dk-xyz",
  device_id: null,
  incident_id: null,
  contributing_event_ids: ["evt-1", "evt-2"],
  notes_md: null,
  ...over,
})

function renderWithClient(node: ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>{node}</QueryClientProvider>,
  )
}

beforeEach(() => {
  if (typeof window !== "undefined") {
    vi.spyOn(window, "confirm").mockReturnValue(true)
  }
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe("FiringActions", () => {
  it("renders an 'Open in audit' deep-link with event_id_in carried through", () => {
    renderWithClient(
      <FiringActions
        firing={detail({ contributing_event_ids: ["evt-1", "evt-2"] })}
        workspaceId="ws-1"
        projectId="proj-1"
      />,
    )
    const link = screen.getByTestId("firing-actions-open-in-audit")
    expect(link).toBeInTheDocument()
    const href = link.getAttribute("href") ?? ""
    expect(href).toContain("/workspaces/ws-1/projects/proj-1/audit")
    expect(href).toContain("event_id_in=evt-1%2Cevt-2")
  })

  it("omits event_id_in when there are no contributing events", () => {
    renderWithClient(
      <FiringActions
        firing={detail({ contributing_event_ids: [] })}
        workspaceId="ws-1"
        projectId="proj-1"
      />,
    )
    const link = screen.getByTestId("firing-actions-open-in-audit")
    const href = link.getAttribute("href") ?? ""
    expect(href).not.toContain("event_id_in=")
  })

  it("calls api.alerts.suppress when the Suppress button is clicked", async () => {
    const spy = vi
      .spyOn(api.alerts, "suppress")
      .mockResolvedValue({ alert_id: "alert-1", updated: true })
    renderWithClient(
      <FiringActions
        firing={detail({ status: "open" })}
        workspaceId="ws-1"
        projectId="proj-1"
      />,
    )
    fireEvent.click(screen.getByTestId("firing-actions-suppress"))
    await waitFor(() => {
      expect(spy).toHaveBeenCalledWith("ws-1", "proj-1", "alert-1")
    })
  })

  it("hides the Suppress button when the firing is already suppressed", () => {
    renderWithClient(
      <FiringActions
        firing={detail({ status: "suppressed" })}
        workspaceId="ws-1"
        projectId="proj-1"
      />,
    )
    expect(screen.queryByTestId("firing-actions-suppress")).toBeNull()
  })
})
