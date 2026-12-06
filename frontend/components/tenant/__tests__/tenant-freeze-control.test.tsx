import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"

import type * as React from "react"

import type { TenantFreezeActive } from "@/lib/types"

// ── API surface under test ──────────────────────────────────────────────
const getActive = vi.fn()
const freeze = vi.fn()
const unfreeze = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    tenantFreeze: {
      getActive: () => getActive(),
      freeze: (reason: string) => freeze(reason),
      unfreeze: (reason: string) => unfreeze(reason),
    },
  },
}))

// Operator is a tenant super-admin with the break-glass authority (the action
// the freeze routes gate on), so the controls render (not hidden).
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set(["TenantWorkspaceBreakGlass"]),
    isLoading: false,
    isError: false,
    role: "superadmin",
  }),
}))

vi.mock("next-auth/react", () => ({
  useSession: () => ({
    data: { user: { tenant_id: "tenant-abc" } },
    status: "authenticated",
  }),
}))

const toastSuccess = vi.fn()
const toastError = vi.fn()
vi.mock("sonner", () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))

// Import AFTER the mocks are registered.
import { TenantFreezeControl } from "@/components/tenant/tenant-freeze-control"

function renderControl(
  props: React.ComponentProps<typeof TenantFreezeControl> = { tenantName: "Acme Corp" },
) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <TenantFreezeControl {...props} />
    </QueryClientProvider>,
  )
}

const ACTIVE_ROW: TenantFreezeActive = {
  freeze_id: "11111111-1111-1111-1111-111111111111",
  frozen_by_email: "sec@example.com",
  reason: "Active breach; freezing per incident SEC-1234",
  frozen_at: "2026-07-11T10:00:00Z",
  frozen_agent_ids: ["a1", "a2", "a3"],
}

describe("TenantFreezeControl", () => {
  beforeEach(() => {
    getActive.mockReset()
    freeze.mockReset()
    unfreeze.mockReset()
    toastSuccess.mockReset()
    toastError.mockReset()
  })

  it("shows the Danger zone card (not the banner) when NOT frozen", async () => {
    getActive.mockResolvedValue(null)
    renderControl()

    const zone = await screen.findByTestId("tenant-emergency-controls")
    expect(zone).toHaveTextContent("Danger zone")
    expect(screen.queryByTestId("tenant-freeze-banner")).toBeNull()
    expect(screen.getByTestId("tenant-freeze-trigger")).toBeInTheDocument()
  })

  it("keeps confirm disabled until reason ≥10 AND the typed tenant name match, then calls freeze()", async () => {
    getActive.mockResolvedValue(null)
    freeze.mockResolvedValue({ freeze_id: "f1", frozen: 3, failed: 0 })
    renderControl()

    fireEvent.click(await screen.findByTestId("tenant-freeze-trigger"))

    const dialog = await screen.findByTestId("tenant-freeze-dialog")
    expect(dialog).toHaveTextContent("Every active agent in the tenant is suspended at once.")
    expect(screen.getByTestId("tenant-freeze-dialog-applies")).toHaveAttribute("data-applies", "now")
    const confirm = screen.getByTestId("tenant-freeze-dialog-confirm")
    expect(confirm).toBeDisabled()

    // A too-short reason doesn't arm it, even with the right name.
    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-typed"), {
      target: { value: "Acme Corp" },
    })
    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-reason"), {
      target: { value: "too short" },
    })
    expect(confirm).toBeDisabled()

    // Long-enough reason but a wrong name → still disabled.
    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-reason"), {
      target: { value: "freezing the tenant for the incident" },
    })
    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-typed"), {
      target: { value: "acme corp" },
    })
    expect(confirm).toBeDisabled()

    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-typed"), {
      target: { value: "Acme Corp" },
    })
    expect(confirm).toBeEnabled()

    fireEvent.click(confirm)
    await waitFor(() => expect(freeze).toHaveBeenCalledTimes(1))
    expect(freeze).toHaveBeenCalledWith("freezing the tenant for the incident")
    await waitFor(() => expect(toastSuccess).toHaveBeenCalled())
  })

  it("falls back to the literal FREEZE as the typed confirmation when the tenant name is unknown", async () => {
    getActive.mockResolvedValue(null)
    renderControl({ tenantName: null })

    fireEvent.click(await screen.findByTestId("tenant-freeze-trigger"))
    fireEvent.change(await screen.findByTestId("tenant-freeze-dialog-reason"), {
      target: { value: "incident response freeze now" },
    })
    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-typed"), {
      target: { value: "FREEZE" },
    })
    expect(screen.getByTestId("tenant-freeze-dialog-confirm")).toBeEnabled()
  })

  it("keeps the dialog open with the error inline when freeze() fails", async () => {
    getActive.mockResolvedValue(null)
    freeze.mockRejectedValue(new Error("backend exploded"))
    renderControl()

    fireEvent.click(await screen.findByTestId("tenant-freeze-trigger"))
    fireEvent.change(await screen.findByTestId("tenant-freeze-dialog-reason"), {
      target: { value: "freezing the tenant for the incident" },
    })
    fireEvent.change(screen.getByTestId("tenant-freeze-dialog-typed"), {
      target: { value: "Acme Corp" },
    })
    fireEvent.click(screen.getByTestId("tenant-freeze-dialog-confirm"))

    expect(await screen.findByTestId("tenant-freeze-dialog-error")).toHaveTextContent(
      "backend exploded",
    )
    expect(screen.getByTestId("tenant-freeze-dialog")).toBeInTheDocument()
  })

  it("renders the danger banner with an unfreeze trigger when getActive() returns an active row", async () => {
    getActive.mockResolvedValue(ACTIVE_ROW)
    renderControl()

    const banner = await screen.findByTestId("tenant-freeze-banner")
    expect(banner).toBeInTheDocument()
    expect(banner).toHaveTextContent("sec@example.com")
    expect(banner).toHaveTextContent(ACTIVE_ROW.reason)
    expect(banner).toHaveTextContent("3 agents affected")
    expect(screen.queryByTestId("tenant-emergency-controls")).toBeNull()
    expect(screen.getByTestId("tenant-unfreeze-trigger")).toBeInTheDocument()
  })

  it("gates unfreeze behind the same typed-confirm + reason and calls unfreeze()", async () => {
    getActive.mockResolvedValue(ACTIVE_ROW)
    unfreeze.mockResolvedValue({ freeze_id: "f1", reactivated: 3, failed: 0 })
    renderControl()

    fireEvent.click(await screen.findByTestId("tenant-unfreeze-trigger"))

    const confirm = await screen.findByTestId("tenant-unfreeze-dialog-confirm")
    expect(confirm).toBeDisabled()

    fireEvent.change(screen.getByTestId("tenant-unfreeze-dialog-reason"), {
      target: { value: "incident resolved; restoring service" },
    })
    fireEvent.change(screen.getByTestId("tenant-unfreeze-dialog-typed"), {
      target: { value: "Acme Corp" },
    })
    expect(confirm).toBeEnabled()

    fireEvent.click(confirm)
    await waitFor(() => expect(unfreeze).toHaveBeenCalledTimes(1))
    expect(unfreeze).toHaveBeenCalledWith("incident resolved; restoring service")
  })

  describe("placement", () => {
    it("banner placement renders nothing while the tenant is not frozen", async () => {
      getActive.mockResolvedValue(null)
      const { container } = renderControl({ placement: "banner", tenantName: "Acme Corp" })
      await waitFor(() => expect(getActive).toHaveBeenCalled())
      await new Promise((r) => setTimeout(r, 10))
      expect(screen.queryByTestId("tenant-emergency-controls")).toBeNull()
      expect(screen.queryByTestId("tenant-freeze-banner")).toBeNull()
      expect(container).toBeEmptyDOMElement()
    })

    it("danger-zone placement renders nothing while the tenant IS frozen", async () => {
      getActive.mockResolvedValue(ACTIVE_ROW)
      renderControl({ placement: "danger-zone", tenantName: "Acme Corp" })
      await waitFor(() => expect(getActive).toHaveBeenCalled())
      await new Promise((r) => setTimeout(r, 10))
      expect(screen.queryByTestId("tenant-freeze-banner")).toBeNull()
      expect(screen.queryByTestId("tenant-emergency-controls")).toBeNull()
    })

    it("banner placement shows the banner while frozen", async () => {
      getActive.mockResolvedValue(ACTIVE_ROW)
      renderControl({ placement: "banner", tenantName: "Acme Corp" })
      expect(await screen.findByTestId("tenant-freeze-banner")).toBeInTheDocument()
    })
  })
})
