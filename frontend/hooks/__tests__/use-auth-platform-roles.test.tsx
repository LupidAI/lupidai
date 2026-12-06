/**
 * RBAC-03c — useAuth platform-role flag derivation.
 *
 * Asserts isPlatformSupport / isPlatformAuditor / isPlatformRole are derived
 * from session.user.role, and that isSuperAdmin stays true ONLY for
 * "superadmin" (support/auditor are read-only platform-plane roles, not
 * super-admins).
 */
import { renderHook } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { DashboardRole } from "@/lib/types"

const useSessionMock = vi.fn()
vi.mock("next-auth/react", () => ({
  useSession: () => useSessionMock(),
}))

import { useAuth } from "@/hooks/use-auth"

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

function mockAuthenticated(role: DashboardRole) {
  useSessionMock.mockReturnValue({
    status: "authenticated",
    data: {
      user: {
        id: "u1",
        email: `${role}@x.io`,
        name: role,
        role,
        tenant_id: "00000000-0000-0000-0000-0000000000aa",
      },
    },
  })
}

beforeEach(() => {
  useSessionMock.mockReset()
})

describe("useAuth — RBAC-03c platform-role flags", () => {
  it("support → isPlatformSupport + isPlatformRole, NOT isSuperAdmin", () => {
    mockAuthenticated("support")
    const { result } = renderHook(() => useAuth(), { wrapper })

    expect(result.current.isPlatformSupport).toBe(true)
    expect(result.current.isPlatformAuditor).toBe(false)
    expect(result.current.isPlatformRole).toBe(true)
    expect(result.current.isSuperAdmin).toBe(false)
  })

  it("auditor → isPlatformAuditor + isPlatformRole, NOT isSuperAdmin", () => {
    mockAuthenticated("auditor")
    const { result } = renderHook(() => useAuth(), { wrapper })

    expect(result.current.isPlatformAuditor).toBe(true)
    expect(result.current.isPlatformSupport).toBe(false)
    expect(result.current.isPlatformRole).toBe(true)
    expect(result.current.isSuperAdmin).toBe(false)
  })

  it("superadmin → isPlatformRole + isSuperAdmin, not support/auditor", () => {
    mockAuthenticated("superadmin")
    const { result } = renderHook(() => useAuth(), { wrapper })

    expect(result.current.isSuperAdmin).toBe(true)
    expect(result.current.isPlatformRole).toBe(true)
    expect(result.current.isPlatformSupport).toBe(false)
    expect(result.current.isPlatformAuditor).toBe(false)
  })

  it("viewer → no platform flags", () => {
    mockAuthenticated("viewer")
    const { result } = renderHook(() => useAuth(), { wrapper })

    expect(result.current.isPlatformRole).toBe(false)
    expect(result.current.isPlatformSupport).toBe(false)
    expect(result.current.isPlatformAuditor).toBe(false)
    expect(result.current.isSuperAdmin).toBe(false)
  })
})
