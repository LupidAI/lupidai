/**
 * NEW-1 — `/login?error=Configuration` (NextAuth's generic OIDC-config
 * failure, e.g. the canonical-origin / PKCE-cookie mismatch) must show a
 * human-readable message instead of silently re-rendering the plain form.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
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

describe("LoginForm — error=Configuration (NEW-1)", () => {
  it("shows a human-readable message when redirected with error=Configuration", () => {
    params.error = "Configuration"
    renderForm()
    expect(
      screen.getByText(/this console was opened on an address the server isn't configured for/i),
    ).toBeInTheDocument()
    delete params.error
  })

  it("shows nothing extra when there is no error param", () => {
    renderForm()
    expect(
      screen.queryByText(/this console was opened on an address the server isn't configured for/i),
    ).not.toBeInTheDocument()
  })
})
