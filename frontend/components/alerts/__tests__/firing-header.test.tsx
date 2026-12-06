/**
 * FiringHeader — render tests.
 *
 * EV-FE-FIRING-DETAIL (A.5). Asserts that:
 *   - Severity pill renders correctly for each tone (critical/warning/info).
 *   - Status pill reflects the lifecycle string.
 *   - `device_id` and `incident_id` only render when truthy.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { FiringHeader } from "@/components/alerts/firing-header"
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
  contributing_event_ids: [],
  notes_md: null,
  ...over,
})

describe("FiringHeader", () => {
  it("renders the critical severity tone", () => {
    render(<FiringHeader firing={detail({ severity: "critical" })} />)
    const sev = screen.getByTestId("firing-header-severity")
    expect(sev).toHaveTextContent("Critical")
    expect(screen.getByTestId("firing-header")).toHaveAttribute(
      "data-severity",
      "critical",
    )
  })

  it("renders the warning severity tone", () => {
    render(<FiringHeader firing={detail({ severity: "warning" })} />)
    expect(screen.getByTestId("firing-header-severity")).toHaveTextContent(
      "Warning",
    )
  })

  it("renders the info severity tone", () => {
    render(<FiringHeader firing={detail({ severity: "info" })} />)
    expect(screen.getByTestId("firing-header-severity")).toHaveTextContent(
      "Info",
    )
  })

  it("renders status, dedup_key, occurrence_count, and timestamps", () => {
    render(
      <FiringHeader
        firing={detail({
          status: "investigating",
          dedup_key: "dk-abc",
          occurrence_count: 42,
        })}
      />,
    )
    expect(screen.getByTestId("firing-header-status")).toHaveTextContent(
      "Investigating",
    )
    expect(screen.getByTestId("firing-header-dedup-key")).toHaveTextContent(
      "dk-abc",
    )
    expect(
      screen.getByTestId("firing-header-occurrence-count"),
    ).toHaveTextContent("42")
    expect(screen.getByTestId("firing-header-first-seen")).toBeInTheDocument()
    expect(screen.getByTestId("firing-header-last-seen")).toBeInTheDocument()
  })

  it("renders device_id only when set", () => {
    const { rerender } = render(
      <FiringHeader firing={detail({ device_id: null })} />,
    )
    expect(screen.queryByTestId("firing-header-device")).toBeNull()

    rerender(<FiringHeader firing={detail({ device_id: "dev-9001" })} />)
    expect(screen.getByTestId("firing-header-device")).toHaveTextContent(
      "dev-9001",
    )
  })

  it("renders incident_id only when set", () => {
    const { rerender } = render(
      <FiringHeader firing={detail({ incident_id: null })} />,
    )
    expect(screen.queryByTestId("firing-header-incident")).toBeNull()

    rerender(<FiringHeader firing={detail({ incident_id: "inc-7" })} />)
    expect(screen.getByTestId("firing-header-incident")).toHaveTextContent(
      "inc-7",
    )
  })

  it("renders the rule name as the title", () => {
    render(<FiringHeader firing={detail({ rule_name: "Bursty denials" })} />)
    expect(screen.getByTestId("firing-header-title")).toHaveTextContent(
      "Bursty denials",
    )
  })
})
