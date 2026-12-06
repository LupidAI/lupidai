/**
 * CommandPalette — ENT-9 focus management (hand-rolled modal).
 *
 * The ⌘K palette is a fixed overlay, NOT a base-ui dialog, so it needs an
 * explicit focus trap. This suite asserts the W3C APG modal-dialog contract:
 *
 *   - On open, focus moves INTO the palette (its search input).
 *   - Tab / Shift+Tab cycle WITHIN the palette (focus never escapes to the
 *     trigger or the page behind the scrim).
 *   - On close (Esc), focus is RESTORED to the element that was focused when
 *     the palette opened (the trigger).
 *   - The open palette has no axe violations.
 *
 * The shared `useFocusTrap` hook (hooks/use-focus-trap.ts) drives all three
 * hand-rolled modals; command-palette exercises it end-to-end here.
 */
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { axe } from "vitest-axe"
import "vitest-axe/extend-expect"

const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
  usePathname: () => "",
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isAdmin: true, isSuperAdmin: true }),
}))

vi.mock("@/hooks/use-active-scope", () => ({
  useActiveScope: () => ({ workspaceId: null }),
}))

const searchMock = vi.fn(async () => ({
  query: "",
  total: 0,
  results: {},
}))

vi.mock("@/lib/api", () => ({
  api: {
    search: { query: () => searchMock() },
  },
}))

import { CommandPalette } from "@/components/command-palette"

function wrap(children: ReactNode): ReactNode {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

function openPalette() {
  act(() => {
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true }),
    )
  })
}

describe("CommandPalette — ENT-9 focus trap + restore", () => {
  beforeEach(() => {
    pushMock.mockReset()
    searchMock.mockClear()
  })

  it("moves focus into the palette on open", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const input = (await screen.findByPlaceholderText(
      /search pages, settings/i,
    )) as HTMLInputElement

    // The palette focuses its search input itself (setTimeout 10ms).
    await waitFor(() => {
      expect(document.activeElement).toBe(input)
    })
  })

  it("traps Tab within the palette", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const dialog = await screen.findByRole("dialog", { name: /command palette/i })
    const input = (await screen.findByPlaceholderText(
      /search pages, settings/i,
    )) as HTMLInputElement
    await waitFor(() => expect(document.activeElement).toBe(input))

    // Tab from the last focusable wraps back inside the dialog — never out.
    act(() => {
      fireEvent.keyDown(dialog, { key: "Tab" })
    })
    expect(dialog.contains(document.activeElement)).toBe(true)

    // Shift+Tab likewise stays within.
    act(() => {
      fireEvent.keyDown(dialog, { key: "Tab", shiftKey: true })
    })
    expect(dialog.contains(document.activeElement)).toBe(true)
  })

  it("restores focus to the trigger on Esc-close", async () => {
    // A real trigger the operator focused before opening the palette.
    const trigger = document.createElement("button")
    trigger.setAttribute("data-testid", "ext-trigger")
    document.body.appendChild(trigger)
    trigger.focus()
    expect(document.activeElement).toBe(trigger)

    render(wrap(<CommandPalette />))
    openPalette()

    const input = await screen.findByPlaceholderText(/search pages, settings/i)
    await waitFor(() => expect(document.activeElement).toBe(input))

    // Esc closes the palette.
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Escape", bubbles: true }),
      )
    })

    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: /command palette/i })).toBeNull()
    })
    // Focus is restored to the trigger the palette captured on open.
    expect(document.activeElement).toBe(trigger)

    trigger.remove()
  })

  it("has no axe violations while open", async () => {
    const { container } = render(wrap(<CommandPalette />))
    openPalette()
    await screen.findByRole("dialog", { name: /command palette/i })

    expect(await axe(container)).toHaveNoViolations()
  })
})
