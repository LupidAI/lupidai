/**
 * L-3 — the login page must not carry a11y clutter: the CAPS LOCK status
 * node should only exist in the DOM while Caps Lock is actually on, and
 * there must be exactly one `<h1>` in the document (the decorative brand
 * panel is `aria-hidden` and must not duplicate the page heading).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

const params: Record<string, string> = {}
vi.mock("next/navigation", () => ({
  useSearchParams: () => ({ get: (k: string) => params[k] ?? null, toString: () => "" }),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

vi.mock("sonner", () => ({
  toast: { info: vi.fn(), error: vi.fn(), success: vi.fn() },
}))

vi.mock("next-auth/react", () => ({ signIn: vi.fn() }))

vi.mock("@/components/brand/brand-icon", () => ({
  BrandIcon: () => null,
}))

import { LoginForm } from "@/app/login/login-form"

function renderForm() {
  const qc = new QueryClient()
  return render(
    <QueryClientProvider client={qc}>
      <LoginForm />
    </QueryClientProvider>,
  )
}

describe("LoginForm — a11y hygiene (L-3)", () => {
  it("renders exactly one <h1> in the document", () => {
    renderForm()
    expect(document.querySelectorAll("h1")).toHaveLength(1)
  })

  it("has no CAPS LOCK status node until Caps Lock is actually on", () => {
    renderForm()
    expect(screen.queryByText(/caps lock/i)).not.toBeInTheDocument()

    const password = screen.getByLabelText(/password/i, { selector: "input" })

    const down = new window.KeyboardEvent("keydown", { key: "CapsLock", bubbles: true, cancelable: true })
    Object.defineProperty(down, "getModifierState", { value: () => true, configurable: true })
    fireEvent(password, down)
    expect(screen.getByText(/caps lock/i)).toBeInTheDocument()

    const up = new window.KeyboardEvent("keyup", { key: "CapsLock", bubbles: true, cancelable: true })
    Object.defineProperty(up, "getModifierState", { value: () => false, configurable: true })
    fireEvent(password, up)
    expect(screen.queryByText(/caps lock/i)).not.toBeInTheDocument()
  })
})
