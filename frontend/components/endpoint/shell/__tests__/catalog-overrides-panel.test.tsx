/**
 * Task H — Catalog overrides admin view: list, Owner-only denial, hard-floor
 * lock, uncatalogued flag-protection warning, raise = immediate, lower =
 * reason required + queued.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const listSafe = vi.fn()
const get = vi.fn()
const put = vi.fn()
const del = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    shellCatalog: {
      listOverridesSafe: (...a: unknown[]) => listSafe(...a),
      getOverride: (...a: unknown[]) => get(...a),
      putOverride: (...a: unknown[]) => put(...a),
      deleteOverride: (...a: unknown[]) => del(...a),
    },
  },
}))

import { CatalogOverridesPanel, overrideNeedsApproval } from "../catalog-overrides-panel"

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const row = {
  action: "tool:bash:git:log", tier: "low", catalog_tier: "medium", catalog_version: "v", reason: "our repos are vetted",
  created_by: "owner@example.com", revision_id: "r1", created_at: "2026-10-07T00:00:00Z", updated_at: "2026-10-07T00:00:00Z",
}
const view = (extra: Record<string, unknown>) => ({
  action: "tool:bash:journalctl", tier: "low", tier_source: "catalog", catalog_tier: "low", hard_floor: false,
  customized: false, catalogued: true, flag_protection: true, catalog_version: "v", override: null, ...extra,
})

beforeEach(() => {
  listSafe.mockReset().mockResolvedValue({ catalog_version: "v", overrides: [row], restricted: false })
  get.mockReset()
  put.mockReset()
  del.mockReset()
})

async function lookup(action: string) {
  fireEvent.change(await screen.findByTestId("override-lookup-input"), { target: { value: action } })
  fireEvent.click(screen.getByTestId("override-lookup-go"))
  return screen.findByTestId("override-lookup-result")
}

describe("CatalogOverridesPanel", () => {
  it("lists overrides with tier, catalog tier, reason, who and when", async () => {
    wrap(<CatalogOverridesPanel />)
    const li = await screen.findByTestId("catalog-override-tool:bash:git:log")
    expect(li).toHaveTextContent("git log")
    expect(li).toHaveTextContent("was Medium")
    expect(li).toHaveTextContent("owner@example.com")
    expect(li).toHaveTextContent("our repos are vetted")
  })

  it("shows an Owner-only message on 403 (restricted), with no raw error code", async () => {
    // G-1: the panel reads `restricted` from the non-throwing `listOverridesSafe` —
    // it never sees a thrown AccessDeniedError, so there is no raw reason/code to leak.
    listSafe.mockResolvedValue({ catalog_version: "", overrides: [], restricted: true })
    wrap(<CatalogOverridesPanel />)
    const denied = await screen.findByTestId("catalog-overrides-denied")
    expect(denied).toHaveTextContent("Only a tenant Owner can view and change catalog overrides.")
    expect(screen.queryByTestId("catalog-overrides-error")).not.toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/approver_not_tenant_owner_or_superadmin/)
  })

  it("shows an empty state", async () => {
    listSafe.mockResolvedValue({ catalog_version: "v", overrides: [], restricted: false })
    wrap(<CatalogOverridesPanel />)
    expect(await screen.findByTestId("catalog-overrides-empty")).toBeInTheDocument()
  })

  it("G-2: accepts a bare command and normalises it to a tool: action id", async () => {
    get.mockResolvedValue(view({ action: "tool:bash:journalctl" }))
    wrap(<CatalogOverridesPanel />)
    await lookup("journalctl")
    expect(get).toHaveBeenCalledWith("tool:bash:journalctl")
  })

  it("G-2: accepts a \"bin verb\" pair and normalises it to a tool: action id", async () => {
    get.mockResolvedValue(view({ action: "tool:bash:kubectl:get" }))
    wrap(<CatalogOverridesPanel />)
    await lookup("kubectl get")
    expect(get).toHaveBeenCalledWith("tool:bash:kubectl:get")
  })

  it("locks hard-floor commands", async () => {
    get.mockResolvedValue(view({ action: "tool:bash:curl", tier: "high", catalog_tier: "high", hard_floor: true }))
    wrap(<CatalogOverridesPanel />)
    await lookup("tool:bash:curl")
    expect(screen.getByTestId("override-hard-floor-locked")).toBeInTheDocument()
    expect(screen.queryByTestId("override-editor")).not.toBeInTheDocument()
  })

  it("warns that uncatalogued commands have no flag protection; classifying needs a reason", async () => {
    get.mockResolvedValue(view({ action: "tool:bash:frob", tier: "unknown", catalog_tier: "unknown", catalogued: false, flag_protection: false }))
    put.mockResolvedValue({ outcome: "queued", revision_id: "abcdef1234" })
    wrap(<CatalogOverridesPanel />)
    await lookup("tool:bash:frob")
    expect(screen.getByTestId("override-no-flag-protection")).toBeInTheDocument()
    const save = screen.getByTestId("override-save")
    expect(save).toBeDisabled()
    fireEvent.change(screen.getByTestId("override-reason"), { target: { value: "internal read-only tool" } })
    fireEvent.click(save)
    expect(await screen.findByTestId("override-outcome-queued")).toBeInTheDocument()
    expect(put).toHaveBeenCalledWith("tool:bash:frob", { tier: "high", reason: "internal read-only tool" })
  })

  it("raising risk applies immediately without a reason", async () => {
    get.mockResolvedValue(view({}))
    put.mockResolvedValue({ outcome: "applied" })
    wrap(<CatalogOverridesPanel />)
    await lookup("tool:bash:journalctl")
    fireEvent.change(screen.getByTestId("override-tier-select"), { target: { value: "high" } })
    expect(screen.getByTestId("override-routing")).toHaveTextContent(/applies immediately/)
    fireEvent.click(screen.getByTestId("override-save"))
    await waitFor(() => expect(screen.getByTestId("override-outcome-applied")).toBeInTheDocument())
  })

  it("classifies approval routing", () => {
    expect(overrideNeedsApproval("medium", "low")).toBe(true)
    expect(overrideNeedsApproval("low", "high")).toBe(false)
    expect(overrideNeedsApproval("unknown", "high")).toBe(true)
  })
})
