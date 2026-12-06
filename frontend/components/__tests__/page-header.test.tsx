import { fireEvent, render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { ShieldCheck } from "lucide-react"

import { EYEBROW_CLASS, PageHeader } from "../page-header"
import { PageOpener } from "../page-opener"
import { PageContainer } from "../page-container"
import { PageSkeleton } from "../page-skeleton"

describe("PageHeader", () => {
  it("renders title as h1 by default and h2 with as=h2", () => {
    const { rerender } = render(<PageHeader title="Policies" />)
    expect(screen.getByRole("heading", { level: 1, name: "Policies" })).toBeInTheDocument()
    rerender(<PageHeader title="Policies" as="h2" />)
    expect(screen.getByRole("heading", { level: 2, name: "Policies" })).toBeInTheDocument()
  })

  it("renders icon tile, eyebrow, status, description and meta", () => {
    render(
      <PageHeader
        icon={ShieldCheck}
        eyebrow="Tenant settings"
        title="Team"
        status={<span>Healthy</span>}
        description="Operators with access."
        meta={<span>Updated 2m ago</span>}
      />,
    )
    const tile = screen.getByTestId("page-header-icon")
    expect(tile.className).toContain("size-9")
    expect(tile.className).toContain("bg-surface-2")
    expect(tile.querySelector("svg")).not.toBeNull()
    expect(screen.getByTestId("page-header-eyebrow").className).toBe(EYEBROW_CLASS)
    expect(screen.getByTestId("page-header-status")).toHaveTextContent("Healthy")
    expect(screen.getByText("Operators with access.").className).toContain("line-clamp-2")
    expect(screen.getByTestId("page-header-meta")).toHaveTextContent("Updated 2m ago")
  })

  it("wraps a wide action cluster under the title at md instead of squeezing it", () => {
    render(
      <PageHeader
        title="Operators"
        description="Operators with access to this control plane."
        primaryAction={<button type="button">Invite</button>}
      />,
    )
    const row = screen.getByTestId("page-header-row")
    // Row only from md, and it may wrap so the actions drop to their own line.
    for (const cls of ["flex-col", "md:flex-row", "md:flex-wrap"]) expect(row.className).toContain(cls)
    // The title block keeps a basis wide enough to read the description.
    const titleBlock = row.firstElementChild as HTMLElement
    for (const cls of ["min-w-0", "md:flex-1", "md:basis-[28rem]"]) expect(titleBlock.className).toContain(cls)
    const actions = screen.getByTestId("page-header-actions")
    expect(actions.className).toContain("flex-wrap")
    expect(actions.className).toContain("max-w-full")
    // Description still clamps at two lines (spec §5).
    expect(screen.getByText(/Operators with access/).className).toContain("line-clamp-2")
  })

  it("exports the sans 0.04em eyebrow class", () => {
    expect(EYEBROW_CLASS).toContain("font-sans")
    expect(EYEBROW_CLASS).toContain("tracking-[0.04em]")
    expect(EYEBROW_CLASS).not.toContain("font-mono")
  })

  it("orders secondary before primary and omits the action cluster when empty", () => {
    const { rerender } = render(<PageHeader title="X" />)
    expect(screen.queryByTestId("page-header-actions")).toBeNull()
    rerender(
      <PageHeader
        title="X"
        primaryAction={<button>Create</button>}
        secondaryActions={<button>Export</button>}
      />,
    )
    const buttons = within(screen.getByTestId("page-header-actions")).getAllByRole("button")
    expect(buttons.map((b) => b.textContent)).toEqual(["Export", "Create"])
  })

  it("renders overflow actions in a menu with destructive items last after a separator", () => {
    const onRename = vi.fn()
    const onDelete = vi.fn()
    const onExport = vi.fn()
    render(
      <PageHeader
        title="Project"
        testId="ph"
        overflowActions={[
          { label: "Delete project", onSelect: onDelete, destructive: true, testId: "ph-delete" },
          { label: "Rename", onSelect: onRename, testId: "ph-rename" },
          { label: "Export", onSelect: onExport, testId: "ph-export" },
        ]}
      />,
    )
    const trigger = screen.getByTestId("ph-overflow")
    expect(trigger).toHaveAccessibleName("More actions")
    expect(screen.queryByTestId("ph-delete")).toBeNull()

    fireEvent.click(trigger)
    const items = screen.getAllByRole("menuitem")
    expect(items.map((i) => i.textContent)).toEqual(["Rename", "Export", "Delete project"])
    expect(screen.getByTestId("ph-overflow-separator")).toBeInTheDocument()
    const del = screen.getByTestId("ph-delete")
    expect(del).toHaveAttribute("data-variant", "destructive")
    expect(del.className).toContain("text-destructive")

    fireEvent.click(del)
    expect(onDelete).toHaveBeenCalledTimes(1)
    expect(onRename).not.toHaveBeenCalled()
  })

  it("omits the separator when every overflow action is non-destructive", () => {
    render(
      <PageHeader title="P" overflowActions={[{ label: "Rename", onSelect: () => {} }]} />,
    )
    fireEvent.click(screen.getByTestId("page-header-overflow"))
    expect(screen.getAllByRole("menuitem")).toHaveLength(1)
    expect(screen.queryByTestId("page-header-overflow-separator")).toBeNull()
  })

  it("renders the tabs slot below the header", () => {
    render(
      <PageHeader
        title="Activity"
        tabs={<div role="tablist" aria-label="Activity views"><button role="tab">Events</button></div>}
      />,
    )
    const tabs = screen.getByTestId("page-header-tabs")
    expect(within(tabs).getByRole("tablist")).toBeInTheDocument()
    // tabs live outside the title row
    expect(screen.getByRole("heading").closest("[data-testid='page-header-tabs']")).toBeNull()
  })
})

describe("PageOpener (legacy wrapper)", () => {
  it("maps eyebrow segments, meta, description and actions onto PageHeader", () => {
    render(
      <PageOpener
        eyebrow={["workspace", "review"]}
        title="Shadow & orphaned agents"
        meta={[
          { kind: "chip", tone: "warn", label: "3 awaiting" },
          { kind: "dot", tone: "ok", label: "queue clear" },
          { kind: "id", label: "ws_123" },
          { kind: "ts", label: "2m ago" },
        ]}
        description="Unregistered agents seen at the gateway."
        actions={<button>Promote</button>}
      />,
    )
    expect(screen.getByRole("heading", { level: 1, name: "Shadow & orphaned agents" })).toBeInTheDocument()
    expect(screen.getByTestId("page-header-eyebrow")).toHaveTextContent("workspace · review")
    const status = screen.getByTestId("page-header-status")
    expect(status).toHaveTextContent("3 awaiting")
    expect(status).toHaveTextContent("queue clear")
    expect(within(status).getByText("ws_123").className).toContain("font-mono")
    expect(within(status).getByText("3 awaiting").className).not.toContain("font-mono")
    expect(screen.getByText("Unregistered agents seen at the gateway.")).toBeInTheDocument()
    expect(within(screen.getByTestId("page-header-actions")).getByRole("button", { name: "Promote" })).toBeInTheDocument()
  })

  it("renders no eyebrow or status when not given", () => {
    render(<PageOpener title="Sessions" />)
    expect(screen.queryByTestId("page-header-eyebrow")).toBeNull()
    expect(screen.queryByTestId("page-header-status")).toBeNull()
    expect(screen.queryByTestId("page-header-actions")).toBeNull()
  })
})

describe("PageContainer", () => {
  it("applies gutter and max-width by default", () => {
    render(<PageContainer>body</PageContainer>)
    const el = screen.getByTestId("page-container")
    expect(el.className).toContain("max-w-[1440px]")
    expect(el.className).toContain("px-4")
    expect(el.className).toContain("md:px-6")
    expect(el.className).toContain("py-5")
    expect(el).toHaveAttribute("data-width", "default")
  })

  it("narrow width uses max-w-5xl", () => {
    render(<PageContainer width="narrow">body</PageContainer>)
    const el = screen.getByTestId("page-container")
    expect(el.className).toContain("max-w-5xl")
    expect(el.className).not.toContain("max-w-[1440px]")
  })

  it("bleed drops padding and max-width", () => {
    render(<PageContainer bleed>canvas</PageContainer>)
    const el = screen.getByTestId("page-container")
    expect(el).toHaveAttribute("data-width", "bleed")
    expect(el.className).not.toContain("px-4")
    expect(el.className).not.toContain("py-5")
    expect(el.className).not.toContain("max-w-[1440px]")
    expect(el.className).toContain("p-0")
    expect(el).toHaveTextContent("canvas")
  })
})

describe("PageSkeleton", () => {
  it("page variant renders header, 4 tiles and 6 rows", () => {
    render(<PageSkeleton />)
    expect(screen.getByTestId("page-skeleton")).toHaveAttribute("aria-busy", "true")
    expect(screen.getByTestId("page-skeleton-header")).toBeInTheDocument()
    expect(screen.getByTestId("page-skeleton-tiles").children).toHaveLength(4)
    expect(screen.getByTestId("page-skeleton-rows").children).toHaveLength(6)
  })

  it("content variant has no header", () => {
    render(<PageSkeleton variant="content" />)
    expect(screen.queryByTestId("page-skeleton-header")).toBeNull()
    expect(screen.getByTestId("page-skeleton-tiles")).toBeInTheDocument()
  })
})
