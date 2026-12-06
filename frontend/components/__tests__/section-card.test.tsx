import { fireEvent, render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { Activity } from "lucide-react"

import { SectionCard } from "../section-card"
import { DashboardCard } from "../dashboard/dashboard-card"
import { Card, CardDescription, CardTitle } from "../ui/card"

describe("SectionCard", () => {
  it("renders title, icon, description, meta, actions, footer and body", () => {
    render(
      <SectionCard
        title="Recent activity"
        icon={Activity}
        description="Last 24 hours"
        meta={<span>12 events</span>}
        actions={<a href="/x">View all</a>}
        footer={<span>Footer text</span>}
        testId="activity"
      >
        <p>Body</p>
      </SectionCard>,
    )
    expect(screen.getByRole("heading", { level: 3, name: "Recent activity" }).className).toContain("text-subhead")
    expect(screen.getByTestId("activity").querySelector("svg")).not.toBeNull()
    expect(screen.getByText("Last 24 hours").className).toContain("text-fg-secondary")
    expect(screen.getByText("12 events")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "View all" })).toBeInTheDocument()
    expect(screen.getByTestId("activity-footer")).toHaveTextContent("Footer text")
    expect(screen.getByText("Body")).toBeVisible()
    expect(screen.queryByTestId("activity-toggle")).toBeNull()
  })

  it("collapsible toggles aria-expanded and hides the body without unmounting it", () => {
    render(
      <SectionCard title="Advanced" collapsible testId="adv" footer={<span>f</span>}>
        <p>Hidden body</p>
      </SectionCard>,
    )
    const toggle = screen.getByTestId("adv-toggle")
    expect(toggle.tagName).toBe("BUTTON")
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    const content = screen.getByTestId("adv-content")
    expect(toggle).toHaveAttribute("aria-controls", content.id)
    expect(content).not.toHaveAttribute("hidden")

    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    expect(screen.getByTestId("adv-content")).toHaveAttribute("hidden")
    expect(screen.getByText("Hidden body")).toBeInTheDocument()
    expect(screen.queryByTestId("adv-footer")).toBeNull()
    expect(screen.getByTestId("adv")).toHaveAttribute("data-state", "closed")

    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
  })

  it("collapsible keeps the title a heading, with the disclosure button inside it", () => {
    render(
      <SectionCard title="Advanced" icon={Activity} collapsible testId="adv">
        <p>Body</p>
      </SectionCard>,
    )
    const heading = screen.getByRole("heading", { level: 3, name: "Advanced" })
    const toggle = screen.getByRole("button", { name: "Advanced" })
    expect(toggle).toBe(screen.getByTestId("adv-toggle"))
    // WAI disclosure pattern: heading wraps the button, never the reverse.
    expect(heading).toContainElement(toggle)
    expect(toggle.querySelector("h1,h2,h3,h4,h5,h6")).toBeNull()
    expect(toggle.querySelector("svg")).not.toBeNull()
    expect(heading).toHaveAttribute("data-slot", "card-title")

    fireEvent.click(toggle)
    expect(screen.getByRole("heading", { level: 3, name: "Advanced" })).toBeInTheDocument()
  })

  it("collapsible honours titleAs for the outer heading", () => {
    render(
      <SectionCard title="Fleet" collapsible titleAs="h2" testId="fleet">
        x
      </SectionCard>,
    )
    expect(screen.getByRole("heading", { level: 2, name: "Fleet" })).toContainElement(
      screen.getByTestId("fleet-toggle"),
    )
  })

  it("defaultOpen=false starts collapsed", () => {
    render(
      <SectionCard title="Advanced" collapsible defaultOpen={false} testId="adv">
        <p>Body</p>
      </SectionCard>,
    )
    expect(screen.getByTestId("adv-toggle")).toHaveAttribute("aria-expanded", "false")
    expect(screen.getByTestId("adv-content")).toHaveAttribute("hidden")
  })

  it("info renders an (i) popover with the explainer", () => {
    render(
      <SectionCard title="Coverage" info="How coverage is computed." testId="cov">
        x
      </SectionCard>,
    )
    const trigger = screen.getByTestId("cov-info")
    expect(trigger).toHaveAccessibleName("About Coverage")
    expect(screen.queryByText("How coverage is computed.")).toBeNull()
    fireEvent.click(trigger)
    expect(screen.getByText("How coverage is computed.")).toBeInTheDocument()
  })
})

describe("DashboardCard (SectionCard alias)", () => {
  it("keeps the dashboard-card-<testId> root id and legacy slots", () => {
    render(
      <DashboardCard title="Approvals" subtitle="Awaiting review" cta={<a href="/h">View all</a>} testId="inline-hitl-queue">
        <p>queue</p>
      </DashboardCard>,
    )
    const root = screen.getByTestId("dashboard-card-inline-hitl-queue")
    expect(root).toHaveAttribute("data-slot", "card")
    expect(root.className).toContain("h-full")
    expect(screen.getByText("Approvals")).toHaveAttribute("data-slot", "card-title")
    expect(screen.getByText("Awaiting review")).toHaveAttribute("data-slot", "card-description")
    expect(screen.getByRole("link", { name: "View all" })).toBeInTheDocument()
    expect(screen.getByText("queue")).toBeInTheDocument()
    // legacy cards stay heading-free
    expect(screen.queryByRole("heading")).toBeNull()
  })

  it("defaults the root id to dashboard-card", () => {
    render(<DashboardCard title="T">c</DashboardCard>)
    expect(screen.getByTestId("dashboard-card")).toBeInTheDocument()
  })
})

describe("Card primitive", () => {
  it("uses the shared surface + type tokens and keeps data-slot attrs", () => {
    render(
      <Card data-testid="c">
        <CardTitle>Title</CardTitle>
        <CardDescription>Desc</CardDescription>
      </Card>,
    )
    const card = screen.getByTestId("c")
    expect(card).toHaveAttribute("data-slot", "card")
    for (const cls of ["rounded-lg", "border", "bg-card", "shadow-card"]) expect(card.className).toContain(cls)
    expect(screen.getByText("Title").className).toContain("text-subhead")
    expect(screen.getByText("Title").className).toContain("font-semibold")
    expect(screen.getByText("Desc").className).toContain("text-meta")
    expect(screen.getByText("Desc").className).toContain("text-fg-secondary")
  })
})
