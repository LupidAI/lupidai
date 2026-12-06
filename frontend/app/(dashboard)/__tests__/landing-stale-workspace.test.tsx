/**
 * W2P-T5 — a stale `lupid_last_ws` cookie must not strand `/` on a 404.
 *
 * End to end across the two halves, with the REAL cookie helpers: `/`
 * (server) redirects to the remembered workspace; the workspace layout
 * (client) finds it gone, forgets it and replaces the URL with the picker;
 * the next visit to `/` goes straight to `/workspaces`.
 */
import { Suspense } from "react"
import { act, render, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

const redirectMock = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT:${url}`)
})
const routerReplace = vi.fn()
const notFoundMock = vi.fn()
vi.mock("next/navigation", () => ({
  redirect: (url: string) => redirectMock(url),
  usePathname: () => pathname,
  useRouter: () => ({ replace: routerReplace, push: vi.fn(), prefetch: vi.fn() }),
  notFound: () => notFoundMock(),
}))

// The server reads the same cookie jar the browser writes (jsdom's).
function cookieFromJar(name: string): string | undefined {
  for (const part of document.cookie.split(";")) {
    const eq = part.indexOf("=")
    if (eq !== -1 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim()
  }
  return undefined
}
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => {
      const value = cookieFromJar(name)
      return value === undefined ? undefined : { name, value }
    },
  }),
}))

vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions: undefined, isLoading: true, isError: false, role: null }),
}))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "admin", user: { tenant_id: "t-1" } }),
}))

const getWorkspace = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { get: (...args: unknown[]) => getWorkspace(...args) },
    projects: { get: vi.fn(() => new Promise(() => {})) },
    addons: { getEffective: vi.fn(() => new Promise(() => {})) },
  },
}))

import { ApiStatusError } from "@/lib/errors"
import { LAST_WS_COOKIE, rememberWorkspace } from "@/lib/nav/last-workspace"
import DashboardRoot from "../page"
import WorkspaceLayout from "../workspaces/[ws]/layout"

const STALE = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
let pathname = "/"

async function landing(): Promise<string> {
  await expect(DashboardRoot()).rejects.toThrow(/NEXT_REDIRECT/)
  return redirectMock.mock.calls.at(-1)?.[0] ?? ""
}

async function openWorkspace(ws: string) {
  pathname = `/workspaces/${ws}`
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    render(
      <QueryClientProvider client={queryClient}>
        <Suspense fallback={null}>
          <WorkspaceLayout params={Promise.resolve({ ws })}>
            <div data-testid="child" />
          </WorkspaceLayout>
        </Suspense>
      </QueryClientProvider>,
    )
  })
}

function clearJar() {
  document.cookie = `${LAST_WS_COOKIE}=; Max-Age=0; Path=/`
  localStorage.clear()
}

describe("/ with a stale last-workspace cookie", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    clearJar()
  })
  afterEach(clearJar)

  it("lands on /workspaces, not a 404, and stops redirecting to the stale workspace", async () => {
    rememberWorkspace(STALE)
    // The workspace was deleted since it was remembered.
    getWorkspace.mockRejectedValue(new ApiStatusError("workspace not found", 404, null))

    // 1. `/` still trusts the well-formed cookie...
    expect(await landing()).toBe(`/workspaces/${STALE}`)

    // 2. ...the workspace layout finds it gone and sends the operator to the
    //    picker instead of rendering the 404 page.
    await openWorkspace(STALE)
    await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/workspaces"))
    expect(notFoundMock).not.toHaveBeenCalled()

    // 3. The cookie is gone, so the next `/` goes straight to the picker.
    expect(cookieFromJar(LAST_WS_COOKIE) ?? "").toBe("")
    expect(await landing()).toBe("/workspaces")
  })

  it("still 404s a typed-in workspace URL that is not the remembered one", async () => {
    const remembered = "11111111-1111-4111-8111-111111111111"
    rememberWorkspace(remembered)
    getWorkspace.mockRejectedValue(new ApiStatusError("workspace not found", 404, null))

    await openWorkspace(STALE)
    await waitFor(() => expect(notFoundMock).toHaveBeenCalled())
    expect(routerReplace).not.toHaveBeenCalled()
    expect(await landing()).toBe(`/workspaces/${remembered}`)
  })
})
