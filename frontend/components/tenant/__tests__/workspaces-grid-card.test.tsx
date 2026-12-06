/**
 * #27 — the Workspaces card's per-workspace sparklines. A count of 0 is
 * neutral: no red / amber underline or icon beneath an alert or approval
 * count of 0; the alarm colour only appears once something is in the window.
 */
import { render, screen } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { describe, expect, it, vi } from "vitest"

import type { Workspace } from "@/lib/types"

const sparklines = vi.hoisted(() => ({
  data: undefined as
    | { alerts7d: { d: string; n: number }[]; hitl7d: { d: string; n: number }[] }
    | undefined,
}))

vi.mock("@/lib/api", () => ({
  api: { observability: { risk: { tenant: () => Promise.resolve({ self: null, children: [] }) } } },
}))
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions: new Set(["WorkspaceAlertsView", "WorkspaceHitlView"]) }),
}))
vi.mock("@/hooks/use-workspace-sparklines-query", () => ({
  useWorkspaceSparklinesQuery: () => ({ data: sparklines.data, isLoading: false }),
}))
// CSS keywords, not hex (design-token lint).
vi.mock("@/hooks/use-outcome-colors", () => ({
  useOutcomeColors: () => ({ allow: "green", deny: "red", flag: "orange" }),
}))

import { Sparkline, WorkspacesGridCard } from "@/components/tenant/workspaces-grid-card"
import { AlertTriangle } from "lucide-react"

const WS = {
  workspace_id: "w1",
  name: "r06-ws",
  slug: "r06-ws",
  project_count: 1,
  member_count: 1,
} as Workspace

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <WorkspacesGridCard workspaces={[WS]} />
    </QueryClientProvider>,
  )
}

const zeros = [
  { d: "a", n: 0 },
  { d: "b", n: 0 },
]

describe("WorkspacesGridCard sparklines — neutral zeros (#27)", () => {
  it("draws no alarm colour under counts of 0", () => {
    sparklines.data = { alerts7d: zeros, hitl7d: zeros }
    renderCard()
    for (const id of ["workspace-grid-card-alerts-sparkline", "workspace-grid-card-hitl-sparkline"]) {
      const spark = screen.getByTestId(id)
      expect(spark).toHaveTextContent("0")
      expect(spark).toHaveAttribute("data-zero", "true")
      const path = spark.querySelector("svg[role=img] path")!
      expect(path).toHaveAttribute("stroke", "currentColor")
      expect(spark.querySelector("svg[role=img]")!.getAttribute("class")).toContain("text-fg-tertiary")
      const icon = screen.getByTestId(`${id}-icon`)
      expect(icon.getAttribute("class")).toContain("text-fg-tertiary")
      expect(icon.getAttribute("class")).not.toMatch(/text-(red|amber)-/)
    }
  })

  it("keeps the alarm colour once something is in the window", () => {
    sparklines.data = {
      alerts7d: [
        { d: "a", n: 0 },
        { d: "b", n: 2 },
      ],
      hitl7d: zeros,
    }
    renderCard()
    const alerts = screen.getByTestId("workspace-grid-card-alerts-sparkline")
    expect(alerts).toHaveTextContent("2")
    expect(alerts).not.toHaveAttribute("data-zero")
    expect(alerts.querySelector("svg[role=img] path")).toHaveAttribute("stroke", "red")
    expect(screen.getByTestId("workspace-grid-card-alerts-sparkline-icon").getAttribute("class")).toContain(
      "text-red-600",
    )
    // The other one, still at 0, stays neutral.
    const hitl = screen.getByTestId("workspace-grid-card-hitl-sparkline")
    expect(hitl.querySelector("svg[role=img] path")).toHaveAttribute("stroke", "currentColor")
  })

  it("treats an empty series as zero", () => {
    render(
      <Sparkline
        points={[]}
        stroke="red"
        ariaLabel="Unacked alerts last 7 days"
        icon={AlertTriangle}
        iconClassName="text-red-600"
        testId="s"
      />,
    )
    expect(screen.getByTestId("s")).toHaveAttribute("data-zero", "true")
    expect(screen.getByTestId("s").querySelector("svg[role=img] path")).toHaveAttribute("stroke", "currentColor")
  })
})
