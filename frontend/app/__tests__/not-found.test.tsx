/**
 * N-6 — a genuinely unmatched route must get the app's themed not-found
 * page (background/foreground tokens, a way back in), not a bare browser
 * default with no chrome.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import NotFound from "@/app/not-found"

describe("not-found.tsx (N-6)", () => {
  it("renders themed 404 chrome with a link back into the app", () => {
    render(<NotFound />)
    expect(screen.getByText(/doesn't exist/i)).toBeInTheDocument()
    const link = screen.getByRole("link", { name: /workspaces/i })
    expect(link).toHaveAttribute("href", "/workspaces")
  })
})
