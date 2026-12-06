/**
 * L-1 — bad credentials must render the "Invalid email or password" error
 * exactly once (inline under the password field), not twice (top-of-form
 * alert banner AND inline field error).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

const params: Record<string, string> = {}
vi.mock("next/navigation", () => ({
  useSearchParams: () => ({ get: (k: string) => params[k] ?? null, toString: () => "" }),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

vi.mock("sonner", () => ({
  toast: { info: vi.fn(), error: vi.fn(), success: vi.fn() },
}))

const signIn = vi.fn().mockResolvedValue({ error: "CredentialsSignin", ok: false })
vi.mock("next-auth/react", () => ({ signIn: (...args: unknown[]) => signIn(...args) }))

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

describe("LoginForm — error dedup (L-1)", () => {
  it("shows the invalid-credentials error exactly once", async () => {
    renderForm()

    fireEvent.change(screen.getByLabelText(/email/i, { selector: "input" }), {
      target: { value: "bad@example.com" },
    })
    fireEvent.change(screen.getByLabelText(/password/i, { selector: "input" }), {
      target: { value: "wrong-password" },
    })
    const submitButton = await screen.findByRole("button", { name: "Sign in" })
    fireEvent.click(submitButton)

    await waitFor(() => {
      expect(screen.getAllByText(/invalid email or password/i)).toHaveLength(1)
    })
  })
})
