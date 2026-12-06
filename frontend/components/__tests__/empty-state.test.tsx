import { describe, it, expect, vi } from "vitest"
import { render, screen, fireEvent } from "@testing-library/react"
import { Search } from "lucide-react"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { Button, buttonVariants } from "@/components/ui/button"

vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

describe("EmptyState v2", () => {
  it("renders title and description with no default eyebrow", () => {
    render(<EmptyState title="No pending approvals" description="Updates arrive in real time." />)
    expect(screen.getByText("No pending approvals")).toBeInTheDocument()
    expect(screen.getByText("Updates arrive in real time.")).toBeInTheDocument()
    expect(screen.queryByText(/nothing to show/i)).not.toBeInTheDocument()
    const root = screen.getByTestId("empty-state")
    expect(root).toHaveAttribute("data-tone", "neutral")
    expect(root).toHaveAttribute("data-variant", "panel")
  })

  it("renders an explicit eyebrow in sans, never mono", () => {
    render(<EmptyState title="No results" eyebrow="search" />)
    const eyebrow = screen.getByText("search")
    expect(eyebrow.className).toContain("font-sans")
    expect(eyebrow.className).not.toContain("font-mono")
  })

  it("uses the caller icon in a 48px circle for the neutral tone", () => {
    const { container } = render(<EmptyState icon={Search} title="Nothing matches" />)
    const circle = container.querySelector("[data-slot=empty-state-icon]")
    expect(circle).not.toBeNull()
    expect(circle?.className).toContain("size-12")
    expect(circle?.querySelector("svg.lucide-search")).not.toBeNull()
  })

  it("success tone shows a check and defaults the title to 'All clear'", () => {
    const { container } = render(<EmptyState tone="success" />)
    expect(screen.getByText("All clear")).toBeInTheDocument()
    expect(container.querySelector("svg.lucide-circle-check")).not.toBeNull()
    expect(screen.getByTestId("empty-state")).toHaveAttribute("data-tone", "success")
  })

  it("waiting tone shows a pulsing dot instead of an icon", () => {
    render(<EmptyState tone="waiting" icon={Search} title="Waiting for the first event" />)
    const dot = screen.getByTestId("empty-state-waiting-dot")
    expect(dot.querySelector(".animate-ping")).not.toBeNull()
  })

  it("locked tone shows a lock", () => {
    const { container } = render(<EmptyState tone="locked" title="Not on your plan" />)
    expect(container.querySelector("svg.lucide-lock")).not.toBeNull()
  })

  it("maps the legacy `action` prop onto the primary action slot", () => {
    render(
      <EmptyState
        title="No workspaces yet"
        action={<button data-testid="legacy-cta">Create</button>}
      />,
    )
    expect(screen.getByTestId("legacy-cta")).toBeInTheDocument()
  })

  it("maps EmptyDoc props (headline, body, command, doc)", () => {
    render(
      <EmptyState
        headline="No clusters connected"
        body="Install the operator to begin."
        command="lupid cluster connect"
        doc={{ label: "Docs", href: "/docs/clusters" }}
      />,
    )
    expect(screen.getByText("No clusters connected")).toBeInTheDocument()
    expect(screen.getByText("Install the operator to begin.")).toBeInTheDocument()
    expect(screen.getByText("lupid cluster connect").tagName).toBe("PRE")
    expect(screen.getByRole("link", { name: /Docs/ })).toHaveAttribute("href", "/docs/clusters")
  })

  it("renders described primary + secondary actions as buttons/links", () => {
    const onClick = vi.fn()
    render(
      <EmptyState
        title="No keys yet"
        primaryAction={{ label: "Create key", onClick, testId: "create-key" }}
        secondaryAction={{ label: "Read the guide", href: "/docs/keys", testId: "read-guide" }}
      />,
    )
    fireEvent.click(screen.getByTestId("create-key"))
    expect(onClick).toHaveBeenCalledTimes(1)
    expect(screen.getByTestId("read-guide")).toHaveAttribute("href", "/docs/keys")
  })

  it("forwards testId / data-testid and supports the inline variant", () => {
    const { rerender } = render(<EmptyState title="x" testId="my-empty" variant="inline" />)
    expect(screen.getByTestId("my-empty")).toHaveAttribute("data-variant", "inline")
    rerender(<EmptyState title="x" data-testid="other-empty" />)
    expect(screen.getByTestId("other-empty")).toBeInTheDocument()
  })
})

describe("ErrorState", () => {
  it("leads with the human title and hides the raw message in Details", () => {
    render(
      <ErrorState
        title="Couldn't load alert rules"
        details={new Error("upstream 502: connect ECONNREFUSED 127.0.0.1:7071")}
      />,
    )
    expect(screen.getByText("Couldn't load alert rules")).toBeInTheDocument()
    const details = screen.getByTestId("error-state-details")
    expect(details.tagName).toBe("DETAILS")
    expect(details).not.toHaveAttribute("open")
    expect(details).toHaveTextContent("ECONNREFUSED")
    expect(screen.queryByText("Error")).not.toBeInTheDocument()
  })

  it("falls back to catalogue copy and omits Details when none given", () => {
    render(<ErrorState />)
    expect(screen.getByText("Failed to load")).toBeInTheDocument()
    expect(screen.queryByTestId("error-state-details")).not.toBeInTheDocument()
  })

  it("renders Retry when onRetry is given", () => {
    const onRetry = vi.fn()
    render(<ErrorState onRetry={onRetry} />)
    fireEvent.click(screen.getByRole("button", { name: /retry/i }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })
})

describe("Button variants", () => {
  it("destructive is outlined red text on a transparent background", () => {
    const cls = buttonVariants({ variant: "destructive" })
    expect(cls).toContain("border-destructive/50")
    expect(cls).toContain("text-destructive")
    expect(cls).toContain("bg-transparent")
    expect(cls).toContain("hover:bg-destructive/10")
  })

  it("destructive-solid is a filled red button", () => {
    render(<Button variant="destructive-solid">Delete</Button>)
    const btn = screen.getByRole("button", { name: "Delete" })
    expect(btn.className).toContain("bg-destructive")
    expect(btn.className).toContain("text-white")
  })

  it("default disabled is neutral grey at full opacity, not faded copper", () => {
    render(<Button disabled>Save</Button>)
    // The rendered class list is twMerge'd, so the base opacity-50 is dropped.
    const cls = screen.getByRole("button", { name: "Save" }).className
    expect(cls).toContain("disabled:bg-muted")
    expect(cls).toContain("disabled:text-fg-tertiary")
    expect(cls).toContain("disabled:opacity-100")
    expect(cls).not.toContain("disabled:opacity-50")
  })
})
