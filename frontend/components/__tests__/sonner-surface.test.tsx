/**
 * W5-T10 — toasts must render on an OPAQUE elevated surface so they stay
 * readable over dense content (e.g. the Cedar side panel on
 * /policies/builder). Tone is carried by icon + left accent + title colour,
 * never by a near-transparent background tint.
 */
import { act, render, screen } from "@testing-library/react"
import { toast } from "sonner"
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest"

import { Toaster } from "@/components/ui/sonner"

beforeAll(() => {
  // jsdom has no matchMedia; sonner reads prefers-color-scheme on mount.
  if (typeof window.matchMedia !== "function") {
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      value: vi.fn((query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    })
  }
})

afterEach(() => {
  act(() => {
    toast.dismiss()
  })
})

async function showToast(kind: "success" | "error" | "info" | "warning", title: string): Promise<HTMLElement> {
  render(<Toaster />)
  act(() => {
    toast[kind](title)
  })
  const titleEl = await screen.findByText(title)
  const shell = titleEl.closest("[data-sonner-toast]")
  expect(shell).not.toBeNull()
  return shell as HTMLElement
}

describe("Toaster surface", () => {
  it.each(["success", "error", "info", "warning"] as const)(
    "%s toast is opaque and elevated, with a tone accent instead of a tint",
    async (kind) => {
      const shell = await showToast(kind, `Added 2 rules (${kind})`)
      const cls = shell.className
      expect(cls).toContain("!bg-popover")
      expect(cls).toContain("!text-popover-foreground")
      expect(cls).toContain("!shadow-lg")
      expect(cls).not.toContain("!shadow-none")
      // No translucent tone background (the old `!bg-emerald-500/[0.06]`).
      expect(cls).not.toMatch(/!bg-[a-z]+-\d{3}\/\[/)
      // Tone shown by a left accent + icon colour.
      expect(cls).toContain("!border-l-2")
      expect(cls).toMatch(/!border-l-(emerald|rose|sky|amber)-600/)
      expect(cls).toMatch(/\[&_\[data-icon\]\]:!text-(emerald|rose|sky|amber)-700/)
    },
  )
})
