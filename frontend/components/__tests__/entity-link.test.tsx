import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import { EntityLink } from "@/components/entity-link"

const DEVICE_ID = "1a3032ba-85c1-4e17-b7e1-f076e82ce1b5"

afterEach(() => {
  vi.restoreAllMocks()
})

describe("EntityLink", () => {
  it("leads with the human name in sans, not the id", () => {
    render(<EntityLink kind="device" id={DEVICE_ID} name="spear-laptop" />)
    const label = screen.getByTestId("entity-link-label")
    expect(label).toHaveTextContent("spear-laptop")
    expect(label.className).toContain("font-sans")
    expect(label.className).not.toContain("font-mono")
    expect(label.className).not.toContain("uppercase")
    // The id is not printed anywhere in the visible row.
    expect(screen.queryByText(DEVICE_ID)).toBeNull()
  })

  it("falls back to the first 8 characters of the id in mono when there is no name", () => {
    render(<EntityLink kind="device" id={DEVICE_ID} />)
    const label = screen.getByTestId("entity-link-label")
    expect(label).toHaveTextContent(/^1a3032ba$/)
    expect(label.className).toContain("font-mono")
    expect(label.className).toContain("normal-case")
  })

  it("treats a blank name like no name", () => {
    render(<EntityLink kind="agent" id="abcdef0123456789" name="   " />)
    expect(screen.getByTestId("entity-link-label")).toHaveTextContent(/^abcdef01$/)
  })

  it("strips machine prefixes before shortening", () => {
    render(<EntityLink kind="device" id="device:9f8e7d6c5b4a" />)
    expect(screen.getByTestId("entity-link-label")).toHaveTextContent(/^9f8e7d6c$/)
  })

  it("shows the full id in a mono tooltip on hover", async () => {
    render(<EntityLink kind="device" id={DEVICE_ID} name="spear-laptop" />)
    fireEvent.mouseEnter(screen.getByTestId("entity-link-label"))
    fireEvent.pointerEnter(screen.getByTestId("entity-link-label"))
    fireEvent.focus(screen.getByTestId("entity-link-label"))
    const tip = await screen.findByTestId("entity-link-tooltip-id")
    expect(tip).toHaveTextContent(DEVICE_ID)
    expect(tip.className).toContain("font-mono")
    expect(tip.className).toContain("normal-case")
  })

  it("renders a link when href is given and a plain label otherwise", () => {
    const { rerender } = render(
      <EntityLink kind="agent" id="a1" name="Billing bot" href="/workspaces/w/projects/p/agent" />,
    )
    const link = screen.getByRole("link", { name: "Billing bot" })
    expect(link).toHaveAttribute("href", "/workspaces/w/projects/p/agent")

    rerender(<EntityLink kind="agent" id="a1" name="Billing bot" />)
    expect(screen.queryByRole("link")).toBeNull()
  })

  it("renders the concept icon and the secondary line", () => {
    render(
      <EntityLink kind="device" id={DEVICE_ID} name="spear-laptop" secondary="Ubuntu 24.04" testId="dev" />,
    )
    expect(screen.getByTestId("entity-link-icon")).toBeInTheDocument()
    expect(screen.getByTestId("entity-link-secondary")).toHaveTextContent("Ubuntu 24.04")
    const root = screen.getByTestId("dev")
    expect(root).toHaveAttribute("data-entity-kind", "device")
    expect(root).toHaveAttribute("data-entity-id", DEVICE_ID)
  })

  it("only offers a copy button with copyable, and copies the full id", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    })

    const { rerender } = render(<EntityLink kind="device" id={DEVICE_ID} name="x" />)
    expect(screen.queryByTestId("entity-link-copy")).toBeNull()

    rerender(<EntityLink kind="device" id={DEVICE_ID} name="x" copyable />)
    const btn = screen.getByTestId("entity-link-copy")
    expect(btn).toHaveAccessibleName("Copy ID")
    fireEvent.click(btn)
    expect(writeText).toHaveBeenCalledWith(DEVICE_ID)
    await waitFor(() => expect(btn).toHaveAttribute("data-copied", "true"))
  })
})
