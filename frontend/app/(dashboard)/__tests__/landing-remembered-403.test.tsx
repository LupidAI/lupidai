/**
 * W2P-T5 (review fix) — `/` must not strand the operator on the global
 * access-denied panel when they lost access to the remembered workspace.
 *
 * Mounted the way the running app is: the REAL `AccessDeniedBoundary` around
 * the REAL workspace layout, plus shell-style sibling queries outside the
 * boundary (the sidebar's `["workspaces", ws]` observer with no `meta`, which
 * overwrites the layout's `meta: local`, and its always-on
 * `["workspaces", ws, "projects"]` list). Those shell 403s arrive BEFORE the
 * layout's own workspace 403, which is what used to trip the panel and
 * unmount the layout before its recovery effect ran. Real cookie helpers.
 */
import { Suspense } from "react"
import { act, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

const redirectMock = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT:${url}`)
})
const routerReplace = vi.fn()
const notFoundMock = vi.fn()
let pathname = "/"
vi.mock("next/navigation", () => ({
  redirect: (url: string) => redirectMock(url),
  usePathname: () => pathname,
  useRouter: () => ({ replace: routerReplace, push: vi.fn(), prefetch: vi.fn() }),
  notFound: () => notFoundMock(),
}))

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
const listProjects = vi.fn()
const bellAlerts = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { get: (...args: unknown[]) => getWorkspace(...args) },
    projects: { get: vi.fn(() => new Promise(() => {})) },
    addons: { getEffective: vi.fn(() => new Promise(() => {})) },
    me: { home: vi.fn().mockResolvedValue({ landing: { path: "/workspaces" } }) },
  },
}))

import { AccessDeniedBoundary } from "@/components/access-denied-boundary"
import { AccessDeniedError } from "@/lib/errors"
import {
  LAST_WS_COOKIE,
  clearLeavingWorkspace,
  rememberWorkspace,
} from "@/lib/nav/last-workspace"
import DashboardRoot from "../page"
import WorkspaceLayout from "../workspaces/[ws]/layout"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const OTHER = "11111111-1111-4111-8111-111111111111"

/** The `permission_denied` body the backend sends: no `scope`. */
const denied = () => new AccessDeniedError("permission denied")

/** Resolve/reject after a macrotask, so the shell's 403s land first. */
function later<T>(settle: () => T): Promise<Awaited<T>> {
  return new Promise((resolve, reject) =>
    setTimeout(() => {
      try {
        Promise.resolve(settle()).then(resolve, reject)
      } catch (e) {
        reject(e)
      }
    }, 20),
  )
}

/**
 * Shell-style observers: same keys as `lupi-shell.tsx`, no `meta` and no
 * `retry` (they inherit the client default, like the real shell).
 */
function ShellSiblings({ ws }: { ws: string }) {
  useQuery({ queryKey: ["workspaces", ws], queryFn: () => getWorkspace(ws) })
  useQuery({ queryKey: ["workspaces", ws, "projects"], queryFn: () => listProjects(ws) })
  // The bell's workspace alerts: a late 403 while the replace is landing.
  useQuery({ queryKey: ["alerts-recent-workspace", ws], queryFn: () => bellAlerts(ws), retry: false })
  return null
}

function tree(ws: string, qc: QueryClient) {
  return (
    <QueryClientProvider client={qc}>
      <ShellSiblings ws={ws} />
      <AccessDeniedBoundary>
        <Suspense fallback={null}>
          <WorkspaceLayout params={Promise.resolve({ ws })}>
            <div data-testid="child" />
          </WorkspaceLayout>
        </Suspense>
      </AccessDeniedBoundary>
    </QueryClientProvider>
  )
}

async function openWorkspace(ws: string, retry: number | false = false) {
  pathname = `/workspaces/${ws}`
  // `retry: 3` + a long delay mimics the app's providers (default retry 3,
  // exponential backoff): the query sits in its retry backoff, not `error`.
  const qc = new QueryClient({ defaultOptions: { queries: { retry, retryDelay: 60_000 } } })
  let utils!: ReturnType<typeof render>
  await act(async () => {
    utils = render(tree(ws, qc))
  })
  return { qc, ...utils }
}

async function landing(): Promise<string> {
  await expect(DashboardRoot()).rejects.toThrow(/NEXT_REDIRECT/)
  return redirectMock.mock.calls.at(-1)?.[0] ?? ""
}

function clearJar() {
  document.cookie = `${LAST_WS_COOKIE}=; Max-Age=0; Path=/`
  localStorage.clear()
}

describe("remembered workspace answers 403, with the shell and boundary mounted", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    clearJar()
    pathname = "/"
    clearLeavingWorkspace()
    bellAlerts.mockImplementation(() => new Promise(() => {}))
  })
  afterEach(clearJar)

  it("forgets it and replaces the URL with the picker, never showing the panel", async () => {
    rememberWorkspace(WS)
    listProjects.mockRejectedValue(denied())
    getWorkspace.mockImplementation(() =>
      later(() => {
        throw denied()
      }),
    )

    expect(await landing()).toBe(`/workspaces/${WS}`)

    await openWorkspace(WS)
    await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/workspaces"))
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
    expect(notFoundMock).not.toHaveBeenCalled()

    // The loop is broken: the next `/` goes straight to the picker.
    expect(cookieFromJar(LAST_WS_COOKIE) ?? "").toBe("")
    expect(await landing()).toBe("/workspaces")
  })

  it("recovers on the first 403, without waiting out the app's default retries", async () => {
    rememberWorkspace(WS)
    listProjects.mockRejectedValue(denied())
    getWorkspace.mockRejectedValue(denied())

    // A shell query that 403s AFTER the layout already forgot the workspace,
    // while the replace is still landing (the mock router never navigates,
    // so a flash of the panel would stick).
    bellAlerts.mockImplementation(() =>
      later(() => {
        throw denied()
      }),
    )

    await openWorkspace(WS, 3)
    await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/workspaces"))
    expect(cookieFromJar(LAST_WS_COOKIE) ?? "").toBe("")
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })
    expect(bellAlerts).toHaveBeenCalled()
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
  })

  it("still shows the panel when the remembered workspace loads but a shell query 403s", async () => {
    rememberWorkspace(WS)
    listProjects.mockRejectedValue(denied())
    getWorkspace.mockImplementation(() => later(() => ({ workspace_id: WS, name: "Prod" })))

    await openWorkspace(WS)
    expect(await screen.findByTestId("access-denied-panel")).toBeInTheDocument()
    expect(routerReplace).not.toHaveBeenCalled()
    expect(await landing()).toBe(`/workspaces/${WS}`)
  })

  it("keeps the panel for a typed-in workspace that is not the remembered one, until navigation", async () => {
    rememberWorkspace(OTHER)
    listProjects.mockRejectedValue(denied())
    getWorkspace.mockRejectedValue(denied())

    const { qc, rerender } = await openWorkspace(WS)
    expect(await screen.findByTestId("access-denied-panel")).toBeInTheDocument()
    expect(routerReplace).not.toHaveBeenCalled()
    expect(await landing()).toBe(`/workspaces/${OTHER}`)

    // The panel belongs to the page it was raised on: navigating away
    // (e.g. its own "Switch workspace" button) clears it.
    pathname = "/workspaces"
    await act(async () => {
      rerender(
        <QueryClientProvider client={qc}>
          <AccessDeniedBoundary>
            <div data-testid="picker" />
          </AccessDeniedBoundary>
        </QueryClientProvider>,
      )
    })
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
    expect(screen.getByTestId("picker")).toBeInTheDocument()
  })
})
