/**
 * U6 (perf) — WorkspaceLayout's project-scope prefetch.
 *
 * Over a high-latency link, `WorkspaceLayout` gating `{children}` behind
 * its own workspace-fetch `isLoading` meant the nested `ProjectLayout`
 * (and its `["projects", ws, p]` + addons-effective queries) couldn't even
 * mount — let alone fetch — until the workspace query resolved, turning two
 * independent GETs into a serial waterfall.
 *
 * These tests assert the fix at the query-cache level (not full DOM render,
 * which would require mocking the whole workspace chrome tree): at project
 * scope, the layout fires non-blocking `prefetchQuery` calls for the
 * project + its effective add-ons using the EXACT query keys `ProjectLayout`
 * mounts with, in parallel with — not after — the workspace fetch, and does
 * nothing extra at workspace scope.
 */
import { Suspense } from "react"
import { act, render, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { describe, expect, it, vi, beforeEach } from "vitest"

const routerReplace = vi.fn()
vi.mock("next/navigation", () => ({
  usePathname: vi.fn(),
  useRouter: () => ({ replace: routerReplace, push: vi.fn(), prefetch: vi.fn() }),
  // Records the call without throwing, so a test can assert on it without
  // an error boundary (the real one throws to render the 404 page).
  notFound: vi.fn(),
}))

// The sub-tab row reads RBAC + role through its own hooks; stub those so the
// layout renders without a session or an effective-actions fetch.
// Actions resolve to every action: unresolved (`undefined`) actions fail
// closed and would hide the action-gated sub-tabs (FR-T1).
vi.mock("@/hooks/use-effective-actions", async () => {
  const { ALL_ACTIONS } = await import("@/lib/actions")
  const actions = new Set(ALL_ACTIONS)
  return {
    useEffectiveActions: () => ({ actions, isLoading: false, isError: false, role: "admin" }),
  }
})
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "admin", user: { tenant_id: "t-1" } }),
}))

const rememberWorkspace = vi.fn()
const forgetWorkspace = vi.fn()
let lastWorkspace: string | null = null
vi.mock("@/lib/nav/last-workspace", () => ({
  rememberWorkspace: (id: string) => rememberWorkspace(id),
  forgetWorkspace: (id: string) => forgetWorkspace(id),
  isLastWorkspace: (id: string) => lastWorkspace !== null && lastWorkspace === id.toLowerCase(),
}))

const getWorkspace = vi.fn()
const getProject = vi.fn()
const getEffectiveAddons = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { get: (...args: unknown[]) => getWorkspace(...args) },
    projects: { get: (...args: unknown[]) => getProject(...args) },
    addons: { getEffective: (...args: unknown[]) => getEffectiveAddons(...args) },
  },
}))

import { notFound, usePathname } from "next/navigation"
import { AccessDeniedError, ApiStatusError } from "@/lib/errors"
import WorkspaceLayout from "../layout"

// The prefetch keys off the UUID-validated project id (UX-15), so the
// fixtures use a real UUID.
const P1 = "0f6c2f1e-3b7a-4c2d-9e8f-1a2b3c4d5e6f"

async function renderLayout(pathname: string, ws = "ws-1") {
  vi.mocked(usePathname).mockReturnValue(pathname)
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  let utils!: ReturnType<typeof render>
  // `use(params)` suspends on first render even for an already-resolved
  // promise (React only caches its result after the first internal
  // `.then()`), so the initial mount must be flushed inside `act` before
  // asserting.
  await act(async () => {
    utils = render(
      <QueryClientProvider client={queryClient}>
        <Suspense fallback={null}>
          <WorkspaceLayout params={Promise.resolve({ ws })}>
            <div data-testid="child" />
          </WorkspaceLayout>
        </Suspense>
      </QueryClientProvider>,
    )
  })
  return { queryClient, ...utils }
}

describe("WorkspaceLayout project-scope prefetch (U6)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    // Workspace fetch never resolves in these tests — the point is to prove
    // the project/addons prefetch does NOT wait on it.
    getWorkspace.mockReturnValue(new Promise(() => {}))
    getProject.mockResolvedValue({ project_id: P1 })
    getEffectiveAddons.mockResolvedValue({ addons: {} })
  })

  it("prefetches the project + effective-addons queries in parallel with the (still-pending) workspace fetch, at project scope", async () => {
    await renderLayout(`/workspaces/ws-1/projects/${P1}`)

    await waitFor(() => {
      expect(getProject).toHaveBeenCalledWith("ws-1", P1)
      expect(getEffectiveAddons).toHaveBeenCalledWith(P1)
    })
    // The workspace query is still pending at this point (its mock promise
    // never resolves) — proving the prefetch ran BEFORE/independent of it,
    // not after.
    expect(getWorkspace).toHaveBeenCalledWith("ws-1")
  })

  it("warms the cache under the exact keys ProjectLayout mounts with", async () => {
    const { queryClient } = await renderLayout(`/workspaces/ws-1/projects/${P1}`)

    await waitFor(() => {
      expect(
        queryClient.getQueryData(["projects", "ws-1", P1]),
      ).toEqual({ project_id: P1 })
      expect(
        queryClient.getQueryData(["project", P1, "addons", "effective"]),
      ).toEqual({ addons: {} })
    })
  })

  it("does nothing extra at plain workspace scope (no project segment)", async () => {
    await renderLayout("/workspaces/ws-1/members")

    // Give any stray microtask a chance to run, then assert no prefetch fired.
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    expect(getProject).not.toHaveBeenCalled()
    expect(getEffectiveAddons).not.toHaveBeenCalled()
    expect(getWorkspace).toHaveBeenCalledWith("ws-1")
  })

  it("never prefetches a project called \"new\" on the create-project wizard (UX-15)", async () => {
    await renderLayout("/workspaces/ws-1/projects/new")
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    expect(getProject).not.toHaveBeenCalledWith(expect.anything(), "new")
    expect(getEffectiveAddons).not.toHaveBeenCalledWith("new")
    expect(getProject).not.toHaveBeenCalled()
    expect(getEffectiveAddons).not.toHaveBeenCalled()
  })

  it("does not prefetch for a non-UUID project segment", async () => {
    await renderLayout("/workspaces/ws-1/projects/not-a-uuid/policies")
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    expect(getProject).not.toHaveBeenCalled()
    expect(getEffectiveAddons).not.toHaveBeenCalled()
  })

  it("renders /projects/new with the workspace chrome (not project scope)", async () => {
    getWorkspace.mockResolvedValue({ workspace_id: "ws-1", name: "WS One" })
    const { findByTestId } = await renderLayout("/workspaces/ws-1/projects/new")
    expect(await findByTestId("workspace-layout-shell")).toBeInTheDocument()
    expect(await findByTestId("child")).toBeInTheDocument()
  })
})

describe("WorkspaceLayout chrome (W2-T5)", () => {
  const WS = "33333333-3333-4333-8333-333333333333"

  beforeEach(() => {
    vi.clearAllMocks()
    getProject.mockResolvedValue({ project_id: P1 })
    getEffectiveAddons.mockResolvedValue({ addons: {} })
  })

  it("keeps the chrome and shows a skeleton while the workspace loads (UX-09)", async () => {
    getWorkspace.mockReturnValue(new Promise(() => {}))
    const { findByTestId, queryByTestId } = await renderLayout(`/workspaces/${WS}/members`)
    expect(await findByTestId("workspace-layout-shell")).toBeInTheDocument()
    expect(await findByTestId("workspace-layout-loading")).toBeInTheDocument()
    expect(await findByTestId("page-skeleton")).toBeInTheDocument()
    // People & access has sub-tabs: the row is already there before data lands.
    expect(await findByTestId("section-tabs")).toBeInTheDocument()
    expect(queryByTestId("child")).toBeNull()
    expect(rememberWorkspace).not.toHaveBeenCalled()
  })

  it("renders children inside a PageContainer with the sub-tabs once loaded, and remembers the workspace", async () => {
    getWorkspace.mockResolvedValue({ workspace_id: WS, name: "WS Three" })
    const { findByTestId, getByTestId } = await renderLayout(`/workspaces/${WS}/access`)
    const child = await findByTestId("child")
    expect(child.closest("[data-testid='page-container']")).not.toBeNull()
    expect(getByTestId("workspace-tab-access")).toHaveAttribute("aria-current", "page")
    expect(getByTestId("subtab-members")).toHaveAttribute("href", `/workspaces/${WS}/members`)
    await waitFor(() => expect(rememberWorkspace).toHaveBeenCalledWith(WS))
  })

  it("renders no sub-tab row on a childless destination", async () => {
    getWorkspace.mockResolvedValue({ workspace_id: WS, name: "WS Three" })
    const { findByTestId, queryByTestId } = await renderLayout(`/workspaces/${WS}/settings`)
    await findByTestId("child")
    expect(queryByTestId("section-tabs")).toBeNull()
  })
})

describe("WorkspaceLayout stale last workspace (W2P-T5)", () => {
  const WS = "44444444-4444-4444-8444-444444444444"

  beforeEach(() => {
    vi.clearAllMocks()
    lastWorkspace = null
  })

  it.each([
    ["deleted (404)", () => new ApiStatusError("not found", 404, { error: "not found" })],
    ["no longer accessible (403)", () => new AccessDeniedError("forbidden")],
  ])(
    "forgets the remembered workspace and replaces the URL with the picker when it is %s",
    async (_label, makeError) => {
      lastWorkspace = WS
      getWorkspace.mockRejectedValue(makeError())
      const { findByTestId, queryByTestId } = await renderLayout(`/workspaces/${WS}`, WS)
      await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/workspaces"))
      expect(forgetWorkspace).toHaveBeenCalledWith(WS)
      expect(notFound).not.toHaveBeenCalled()
      // The chrome + skeleton stay up while the replace lands.
      expect(await findByTestId("workspace-layout-loading")).toBeInTheDocument()
      expect(queryByTestId("child")).toBeNull()
      expect(rememberWorkspace).not.toHaveBeenCalled()
    },
  )

  it("matches the remembered id case-insensitively", async () => {
    lastWorkspace = WS
    getWorkspace.mockRejectedValue(new ApiStatusError("not found", 404, null))
    await renderLayout(`/workspaces/${WS.toUpperCase()}/agents`, WS.toUpperCase())
    await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/workspaces"))
  })

  it("recovers at project scope too (e.g. /agents forwarding to a stale workspace)", async () => {
    lastWorkspace = WS
    getWorkspace.mockRejectedValue(new ApiStatusError("not found", 404, null))
    getProject.mockReturnValue(new Promise(() => {}))
    getEffectiveAddons.mockReturnValue(new Promise(() => {}))
    await renderLayout(`/workspaces/${WS}/projects/${P1}`, WS)
    await waitFor(() => expect(routerReplace).toHaveBeenCalledWith("/workspaces"))
    expect(notFound).not.toHaveBeenCalled()
  })

  it("keeps the real 404 for a workspace that is not the remembered one (typed-in URL)", async () => {
    lastWorkspace = "55555555-5555-4555-8555-555555555555"
    getWorkspace.mockRejectedValue(new ApiStatusError("not found", 404, null))
    await renderLayout(`/workspaces/${WS}`, WS)
    await waitFor(() => expect(notFound).toHaveBeenCalled())
    expect(routerReplace).not.toHaveBeenCalled()
    expect(forgetWorkspace).not.toHaveBeenCalled()
  })

  it("does not forget the remembered workspace on a transient (5xx) failure", async () => {
    lastWorkspace = WS
    getWorkspace.mockRejectedValue(new ApiStatusError("upstream", 503, null))
    await renderLayout(`/workspaces/${WS}`, WS)
    await waitFor(() => expect(notFound).toHaveBeenCalled())
    expect(routerReplace).not.toHaveBeenCalled()
    expect(forgetWorkspace).not.toHaveBeenCalled()
  })

  it("keeps a 403 on the remembered workspace local (no global access-denied panel)", async () => {
    lastWorkspace = WS
    getWorkspace.mockRejectedValue(new AccessDeniedError("forbidden"))
    const { queryClient } = await renderLayout(`/workspaces/${WS}`, WS)
    await waitFor(() => expect(routerReplace).toHaveBeenCalled())
    const query = queryClient.getQueryCache().find({ queryKey: ["workspaces", WS] })
    expect(query?.meta).toEqual({ accessDenied: "local" })
  })

  it("leaves the query meta unset for any other workspace", async () => {
    getWorkspace.mockReturnValue(new Promise(() => {}))
    const { queryClient } = await renderLayout(`/workspaces/${WS}`, WS)
    const query = queryClient.getQueryCache().find({ queryKey: ["workspaces", WS] })
    expect(query?.meta).toBeUndefined()
  })
})
