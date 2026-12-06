/**
 * FiringSummary — render tests.
 *
 * Phase 4.5 Task 4.5.1 — at-a-glance metadata row rendered above the
 * existing 4-tab triage stack. Asserts shape contract:
 *   - rule_name + severity chip render
 *   - duration window first_seen_at→last_seen_at is exposed
 *   - occurrence_count + distinct device count are visible
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { FiringSummary } from "@/components/firings/firing-summary"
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

describe("FiringSummary", () => {
  it("renders rule_name, severity chip, occurrences, and the first/last seen pair", () => {
    render(<FiringSummary firing={detail({ rule_name: "Excessive denies", severity: "critical", occurrence_count: 7 })} />)
    expect(screen.getByTestId("firing-summary")).toBeInTheDocument()
    expect(screen.getByTestId("firing-summary-rule-name")).toHaveTextContent(
      "Excessive denies",
    )
    expect(screen.getByTestId("firing-summary-severity")).toHaveTextContent(
      "Critical",
    )
    expect(screen.getByTestId("firing-summary-occurrences")).toHaveTextContent(
      "7",
    )
    expect(screen.getByTestId("firing-summary-window")).toBeInTheDocument()
  })

  it("renders the distinct device count derived from contributing_event_ids when device_id is set", () => {
    render(
      <FiringSummary
        firing={detail({
          device_id: "device-abc",
          contributing_event_ids: ["e1", "e2", "e3"],
        })}
      />,
    )
    const devices = screen.getByTestId("firing-summary-device-count")
    // device_id is set → minimum 1 distinct device. Triage wall surface;
    // exact count is best-effort (single firing payload has only one
    // primary device_id, so we expose `1` when device_id is non-null and
    // `0` when null — the DevicesAffectedExcerpt does the wider derive).
    expect(devices).toHaveTextContent("1")
  })

  it("renders 0 distinct devices when device_id is null", () => {
    render(<FiringSummary firing={detail({ device_id: null })} />)
    expect(screen.getByTestId("firing-summary-device-count")).toHaveTextContent(
      "0",
    )
  })
})
