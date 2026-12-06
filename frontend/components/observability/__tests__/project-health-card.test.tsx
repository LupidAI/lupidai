/**
 * EV-FE-POSTURE-DASHBOARD (B.2) — project health card tests.
 *
 * Locks: critical/warning/silent counts paint, audit-anomaly chip is
 * conditional on the flag, the whole card links to the project overview.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
}))

describe("ProjectHealthCard", () => {
  it("renders the project name, counts, and version chip", async () => {
    const { ProjectHealthCard } = await import(
      "@/components/observability/project-health-card"
    )
    render(
      <ProjectHealthCard
        workspaceId="ws-1"
        project={{
          project_id: "p1",
          name: "My Project",
          open_critical: 3,
          open_warning: 5,
          silent_devices: 2,
          latest_version: "1.4.0",
          has_audit_anomaly: false,
        }}
      />,
    )

    const card = screen.getByTestId("project-health-card-p1")
    expect(card).toBeInTheDocument()
    expect(card).toHaveAttribute("href", "/workspaces/ws-1/projects/p1")
    expect(screen.getByTestId("project-health-card-p1-critical")).toHaveTextContent(
      "3",
    )
    expect(screen.getByTestId("project-health-card-p1-warning")).toHaveTextContent(
      "5",
    )
    expect(screen.getByTestId("project-health-card-p1-silent")).toHaveTextContent(
      "2",
    )
    expect(screen.getByTestId("project-health-card-p1-version")).toHaveTextContent(
      "v1.4.0",
    )
    expect(screen.queryByTestId("project-health-card-p1-audit-anomaly")).toBeNull()
  })

  it("shows the audit-anomaly chip when has_audit_anomaly = true", async () => {
    const { ProjectHealthCard } = await import(
      "@/components/observability/project-health-card"
    )
    render(
      <ProjectHealthCard
        workspaceId="ws-1"
        project={{
          project_id: "p2",
          name: "Broken Chain",
          open_critical: 0,
          open_warning: 0,
          silent_devices: 0,
          latest_version: null,
          has_audit_anomaly: true,
        }}
      />,
    )

    expect(
      screen.getByTestId("project-health-card-p2-audit-anomaly"),
    ).toBeInTheDocument()
    // Honest placeholder when latest_version is null (no devices is a
    // different fact, so the card no longer claims it).
    expect(screen.getByTestId("project-health-card-p2-version")).toHaveTextContent(
      "No version reported",
    )
  })

  it("renders zero counts neutral and non-zero counts in their status colour", async () => {
    const { ProjectHealthCard } = await import(
      "@/components/observability/project-health-card"
    )
    render(
      <ProjectHealthCard
        workspaceId="ws-1"
        project={{
          project_id: "p3",
          name: "Mixed",
          open_critical: 0,
          open_warning: 2,
          silent_devices: 1,
          latest_version: "2.0.0",
          has_audit_anomaly: false,
        }}
      />,
    )

    expect(screen.getByTestId("project-health-card-p3-critical")).toHaveAttribute(
      "data-intent",
      "neutral",
    )
    expect(screen.getByTestId("project-health-card-p3-warning")).toHaveAttribute(
      "data-intent",
      "warn",
    )
    // silent > 0 is a warning, never grey.
    expect(screen.getByTestId("project-health-card-p3-silent")).toHaveAttribute(
      "data-intent",
      "warn",
    )
  })

  it("reconciles the silent count against the device count", async () => {
    const { ProjectHealthCard, reconcileSilent } = await import(
      "@/components/observability/project-health-card"
    )
    expect(reconcileSilent({ silent_devices: 7, device_count: 5 })).toEqual({ silent: 5, total: 5 })
    expect(reconcileSilent({ silent_devices: 2 })).toEqual({ silent: 2, total: null })

    render(
      <ProjectHealthCard
        workspaceId="ws-1"
        project={{
          project_id: "p4",
          name: "Fleet",
          open_critical: 0,
          open_warning: 0,
          silent_devices: 2,
          device_count: 5,
          latest_version: "2.0.0",
          has_audit_anomaly: false,
        }}
      />,
    )
    expect(screen.getByTestId("project-health-card-p4-silent")).toHaveTextContent(
      "2 of 5 silent",
    )
  })
})
