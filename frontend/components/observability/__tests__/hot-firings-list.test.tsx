/**
 * EV-FE-POSTURE-DASHBOARD (B.2) — hot firings list tests.
 *
 * Locks: rows link to the A.5 firing detail page, empty list renders
 * the "no firings" placeholder, severity chip uses the A.4 token.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"

import type { FiringSummary } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
}))

function firing(over: Partial<FiringSummary> = {}): FiringSummary {
  return {
    alert_id: "f1",
    rule_name: "Rule 1",
    project_id: "p1",
    project_name: "Proj 1",
    severity: "critical",
    status: "open",
    first_seen_at: "2026-06-01T11:00:00.000Z",
    last_seen_at: "2026-06-01T11:55:00.000Z",
    occurrence_count: 1,
    device_id: null,
    ...over,
  }
}

describe("HotFiringsList", () => {
  it("renders one row per firing, each linking to the firing detail page", async () => {
    const { HotFiringsList } = await import(
      "@/components/observability/hot-firings-list"
    )
    render(
      <HotFiringsList
        workspaceId="ws-1"
        firings={[
          firing({ alert_id: "alt-a", project_id: "proj-1" }),
          firing({ alert_id: "alt-b", project_id: "proj-2" }),
        ]}
      />,
    )

    const a = screen.getByTestId("hot-firing-row-alt-a")
    const b = screen.getByTestId("hot-firing-row-alt-b")
    expect(a).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/proj-1/alerts/alt-a",
    )
    expect(b).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/proj-2/alerts/alt-b",
    )
  })

  it("uses glossary copy: 'Critical open alerts', never 'firing' (UX plan §4)", async () => {
    const { HotFiringsList } = await import(
      "@/components/observability/hot-firings-list"
    )
    const { container, rerender } = render(
      <HotFiringsList workspaceId="ws-1" firings={[firing()]} />,
    )
    expect(
      screen.getByRole("heading", { name: /critical open alerts/i }),
    ).toBeInTheDocument()
    expect(container.textContent).not.toMatch(/firing/i)

    rerender(<HotFiringsList workspaceId="ws-1" firings={[]} />)
    expect(screen.getByTestId("hot-firings-empty")).toHaveTextContent(
      /no open critical alerts/i,
    )
    expect(container.textContent).not.toMatch(/firing/i)
  })

  it("renders the empty-state placeholder when firings is []", async () => {
    const { HotFiringsList } = await import(
      "@/components/observability/hot-firings-list"
    )
    render(<HotFiringsList workspaceId="ws-1" firings={[]} />)
    expect(screen.getByTestId("hot-firings-empty")).toBeInTheDocument()
  })
})
