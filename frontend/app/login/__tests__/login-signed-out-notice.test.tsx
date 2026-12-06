/**
 * N18 — the login page must SAY why the operator landed here when a live
 * session was cut off (`/login?reason=idle` from proxy.ts / lib/api.ts),
 * instead of looking like a silent bounce.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const params: Record<string, string> = {}
vi.mock("next/navigation", () => ({
  useSearchParams: () => ({ get: (k: string) => params[k] ?? null, toString: () => "" }),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

const toastInfo = vi.fn()
vi.mock("sonner", () => ({
  toast: { info: (...a: unknown[]) => toastInfo(...a), error: vi.fn(), success: vi.fn() },
}))

vi.mock("next-auth/react", () => ({ signIn: vi.fn() }))

// BrandIcon pulls in @lobehub/icons — ESM-only and irrelevant to the notice.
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

beforeEach(() => {
  for (const k of Object.keys(params)) delete params[k]
  toastInfo.mockReset()
})

describe("LoginForm — signed-out notice (N18)", () => {
  it("shows the 30-minute inactivity notice + toast for ?reason=idle", () => {
    params.reason = "idle"
    params.from = "/workspaces/a"
    renderForm()
    const notice = screen.getByTestId("login-signed-out-notice")
    expect(notice).toHaveAttribute("data-reason", "idle")
    expect(notice).toHaveTextContent(/signed out after 30 minutes of inactivity/i)
    expect(toastInfo).toHaveBeenCalledTimes(1)
    expect(String(toastInfo.mock.calls[0][0])).toMatch(/30 minutes of inactivity/i)
  })

  it("shows the generic expiry notice for ?reason=expired", () => {
    params.reason = "expired"
    renderForm()
    expect(screen.getByTestId("login-signed-out-notice")).toHaveTextContent(/session expired/i)
  })

  it("renders no notice on a plain visit", () => {
    renderForm()
    expect(screen.queryByTestId("login-signed-out-notice")).toBeNull()
    expect(toastInfo).not.toHaveBeenCalled()
  })
})
