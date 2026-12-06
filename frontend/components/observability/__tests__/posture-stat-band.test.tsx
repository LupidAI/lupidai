/**
 * Posture stat band (W3-T1) — unit tests.
 *
 * Locks the cell-id mapping, the alert-sum reduction across severities,
 * the deep links (every cell is a link to the page that owns the concept,
 * using the `?event_type=` param the audit explorer already parses), and
 * the status colour rule (0 is neutral, non-zero takes the alarm intent).
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect } from "vitest"

describe("PostureStatBand", () => {
  it("renders the four named cells with the expected values", async () => {
    const { PostureStatBand } = await import("@/components/observability/posture-stat-band")
    render(
      <PostureStatBand
        workspaceId="ws-1"
        band={{
          open_alerts_by_severity: { critical: 5, warning: 2, info: 1 },
          silent_devices: 4,
          stale_policy_devices: 3,
          audit_anomalies_24h: 2,
        }}
      />,
    )

    expect(screen.getByTestId("posture-stat-band")).toBeInTheDocument()
    // Open alerts sums across severities.
    expect(screen.getByTestId("posture-stat-open_alerts")).toHaveTextContent("8")
    expect(screen.getByTestId("posture-stat-silent_devices")).toHaveTextContent("4")
    expect(screen.getByTestId("posture-stat-stale_policy")).toHaveTextContent("3")
    expect(screen.getByTestId("posture-stat-audit_anomalies")).toHaveTextContent("2")
  })

  it("every cell deep-links to the filtered page that owns the concept", async () => {
    const { PostureStatBand } = await import("@/components/observability/posture-stat-band")
    render(
      <PostureStatBand
        workspaceId="ws-42"
        band={{
          open_alerts_by_severity: { critical: 1 },
          silent_devices: 3,
          stale_policy_devices: 2,
          audit_anomalies_24h: 5,
        }}
      />,
    )

    expect(screen.getByTestId("posture-stat-open_alerts")).toHaveAttribute(
      "href",
      "/workspaces/ws-42/alerts?status=open",
    )
    expect(screen.getByTestId("posture-stat-silent_devices")).toHaveAttribute(
      "href",
      "/workspaces/ws-42/agents?status=silent",
    )
    expect(screen.getByTestId("posture-stat-stale_policy")).toHaveAttribute(
      "href",
      "/workspaces/ws-42/agents?status=stale_policy",
    )
    const anomalies = screen.getByTestId("posture-stat-audit_anomalies")
    expect(anomalies).toHaveAttribute("href", "/workspaces/ws-42/audit?event_type=chain_break")
    expect(anomalies.getAttribute("href")).not.toContain("anomaly=")
  })

  it("colours only non-zero values (0 stays neutral)", async () => {
    const { PostureStatBand } = await import("@/components/observability/posture-stat-band")
    render(
      <PostureStatBand
        workspaceId="ws-1"
        band={{
          open_alerts_by_severity: {},
          silent_devices: 3,
          stale_policy_devices: 0,
          audit_anomalies_24h: 1,
        }}
      />,
    )

    expect(screen.getByTestId("posture-stat-open_alerts")).toHaveAttribute("data-intent", "neutral")
    expect(screen.getByTestId("posture-stat-silent_devices")).toHaveAttribute("data-intent", "warn")
    expect(screen.getByTestId("posture-stat-stale_policy")).toHaveAttribute("data-intent", "neutral")
    expect(screen.getByTestId("posture-stat-audit_anomalies")).toHaveAttribute("data-intent", "danger")
  })
})
