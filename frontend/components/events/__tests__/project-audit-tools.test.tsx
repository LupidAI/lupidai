/**
 * W3-T4 (UX-13, UX-37) — the project audit tools: integrity as a StatusBadge
 * (neutral / ok / danger + link to the break), Verify as a secondary button,
 * and "Prune logs…" in a ⋯ overflow behind a destructive confirmation.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const { pruneMock } = vi.hoisted(() => ({ pruneMock: vi.fn() }))

const { toastMock } = vi.hoisted(() => ({
  toastMock: { success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() },
}))

vi.mock("sonner", () => ({ toast: toastMock }))
vi.mock("@/lib/api", () => ({ api: { audit: { prune: pruneMock, verify: vi.fn() } } }))
vi.mock("@/components/permission-gate", () => ({
  PermissionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

import {
  integrityBadge,
  isValidRetention,
  ProjectAuditTools,
  CHAIN_BREAK_ANCHOR,
  PRUNE_RETENTION_DAYS,
  pruneResultMessage,
  retentionLabel,
} from "@/components/events/project-audit-tools"

function renderTools(posture: Parameters<typeof integrityBadge>[0]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ProjectAuditTools workspaceId="w1" projectId="p1" posture={posture} onVerify={vi.fn()} verifying={false} />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  pruneMock.mockReset()
  toastMock.success.mockReset()
  toastMock.info.mockReset()
})

describe("integrityBadge", () => {
  it("maps posture to a neutral / ok / danger badge", () => {
    expect(integrityBadge({ status: "unknown", lastVerifiedAt: null })).toEqual({ intent: "neutral", label: "Not verified" })
    expect(integrityBadge({ status: "verified", lastVerifiedAt: "2026-06-01T12:00:00.000Z", batchesChecked: 3 })).toMatchObject({
      intent: "ok",
      label: expect.stringMatching(/^Verified /),
    })
    expect(integrityBadge({ status: "broken", lastVerifiedAt: "2026-06-01T12:00:00.000Z", breakAt: 7 })).toEqual({
      intent: "danger",
      label: "Chain broken at batch 7",
    })
    expect(integrityBadge({ status: "verifying", lastVerifiedAt: null }).intent).toBe("info")
  })
})

describe("ProjectAuditTools", () => {
  it("renders the integrity badge (test-id kept) and links to the break when the chain is broken", () => {
    renderTools({ status: "unknown", lastVerifiedAt: null })
    expect(screen.getByTestId("chain-posture-panel")).toHaveTextContent("Not verified")
    expect(screen.getByTestId("chain-posture-panel")).toHaveAttribute("data-posture-status", "unknown")
    expect(screen.getByTestId("verify-integrity")).toBeInTheDocument()

    renderTools({ status: "broken", lastVerifiedAt: "2026-06-01T12:00:00.000Z", breakAt: 2, detail: "hash mismatch" })
    expect(screen.getByTestId("chain-posture-break-link")).toHaveAttribute("href", `#${CHAIN_BREAK_ANCHOR}`)
  })

  it("Prune lives in the overflow and requires confirmation before calling the API", async () => {
    pruneMock.mockResolvedValue({ pruned: 12, older_than_days: 90 })
    renderTools({ status: "unknown", lastVerifiedAt: null })
    // Not a primary-weight button beside Verify.
    expect(screen.queryByTestId("prune-trigger")).toBeNull()
    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    const trigger = await screen.findByTestId("prune-trigger")
    fireEvent.click(trigger)
    // Opening the dialog prunes nothing.
    expect(pruneMock).not.toHaveBeenCalled()
    const dialog = await screen.findByTestId("prune-confirm")
    expect(dialog).toHaveTextContent(/older than 90 days/)
    expect(dialog).toHaveTextContent(/cannot be recovered/)
    // Only true consequences: the backend never re-anchors the chain, and the
    // ClickHouse store answers the prune with its own count (which may be 0,
    // retention there is the table TTL) — so no "permanently deleted" promise.
    expect(dialog).not.toHaveTextContent(/re-anchored/)
    expect(dialog).not.toHaveTextContent(/permanently/i)
    expect(dialog).toHaveTextContent(/how many events were removed/)
    expect(dialog).toHaveTextContent(/Verify integrity will only cover the events that remain/)
    fireEvent.click(screen.getByTestId("prune-confirm-confirm"))
    await waitFor(() => expect(pruneMock).toHaveBeenCalledWith("w1", "p1", 90))
  })

  it("offers 7-day and multi-year presets (no lost range)", () => {
    expect(PRUNE_RETENTION_DAYS).toContain(7)
    expect(PRUNE_RETENTION_DAYS).toContain(730)
    expect(PRUNE_RETENTION_DAYS).toContain(2555)
    expect(retentionLabel(7)).toBe("7 days")
    expect(retentionLabel(365)).toBe("1 year")
    expect(retentionLabel(2555)).toBe("7 years")
    expect(retentionLabel(400)).toBe("400 days")
    expect(isValidRetention(7)).toBe(true)
    expect(isValidRetention(6)).toBe(false)
    expect(isValidRetention(3650)).toBe(true)
    expect(isValidRetention(3651)).toBe(false)
    expect(isValidRetention(12.5)).toBe(false)
  })

  it("accepts an arbitrary retention through the dialog's number input and refuses < 7", async () => {
    pruneMock.mockResolvedValue({ pruned: 3, older_than_days: 1460 })
    renderTools({ status: "unknown", lastVerifiedAt: null })
    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    fireEvent.click(await screen.findByTestId("prune-trigger"))
    const dialog = await screen.findByTestId("prune-confirm")
    const input = screen.getByTestId("prune-days-input") as HTMLInputElement
    expect(input).toHaveAttribute("min", "7")
    expect(input).toHaveAttribute("max", "3650")
    expect(input.value).toBe("90")

    // Below the backend minimum: inline error, confirm does not call the API.
    fireEvent.change(input, { target: { value: "5" } })
    expect(screen.getByTestId("prune-days-error")).toBeInTheDocument()
    expect(input).toHaveAttribute("aria-invalid", "true")
    fireEvent.click(screen.getByTestId("prune-confirm-confirm"))
    await waitFor(() => expect(screen.getByTestId("prune-confirm")).toBeInTheDocument())
    expect(pruneMock).not.toHaveBeenCalled()

    // Four years (not a preset) goes through as entered.
    fireEvent.change(input, { target: { value: "1460" } })
    expect(screen.queryByTestId("prune-days-error")).toBeNull()
    expect(dialog).toHaveTextContent(/older than 4 years/)
    fireEvent.click(screen.getByTestId("prune-confirm-confirm"))
    await waitFor(() => expect(pruneMock).toHaveBeenCalledWith("w1", "p1", 1460))
  })
})

describe("ProjectAuditTools — W3P-T3 review fixes", () => {
  it("never shows 'Custom (NaN days)…': an empty or out-of-range input dismissed mid-edit falls back to the last valid value", async () => {
    renderTools({ status: "unknown", lastVerifiedAt: null })
    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    fireEvent.click(await screen.findByTestId("prune-trigger"))
    const input = (await screen.findByTestId("prune-days-input")) as HTMLInputElement
    // A valid custom value becomes the fallback …
    fireEvent.change(input, { target: { value: "400" } })
    // … then the operator clears the field and dismisses the dialog.
    fireEvent.change(input, { target: { value: "" } })
    expect(screen.getByTestId("prune-days-error")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("prune-confirm-cancel"))
    await waitFor(() => expect(screen.queryByTestId("prune-confirm")).toBeNull())

    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    const custom = await screen.findByTestId("prune-retention-custom")
    expect(custom).toHaveTextContent("Custom (400 days)…")
    expect(custom).not.toHaveTextContent(/NaN/)
    expect(screen.getByTestId("prune-retention-custom")).toHaveAttribute("aria-checked", "true")
  })

  it("while the input is invalid the Custom item carries no suffix", async () => {
    renderTools({ status: "unknown", lastVerifiedAt: null })
    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    fireEvent.click(await screen.findByTestId("prune-trigger"))
    const input = (await screen.findByTestId("prune-days-input")) as HTMLInputElement
    fireEvent.change(input, { target: { value: "5" } })
    // The menu is a sibling of the dialog; its label is driven by the same state.
    fireEvent.click(screen.getByTestId("prune-confirm-cancel"))
    await waitFor(() => expect(screen.queryByTestId("prune-confirm")).toBeNull())
    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    const custom = await screen.findByTestId("prune-retention-custom")
    expect(custom).toHaveTextContent(/^Custom…$/)
    // 5 was never valid, so the preset in force is still the default 90 days.
    expect(screen.getByTestId("prune-retention-90")).toHaveAttribute("aria-checked", "true")
  })

  it("reports the API's own count after a prune, and says so plainly when nothing was removed", async () => {
    expect(pruneResultMessage({ pruned: 12, older_than_days: 90 })).toEqual({
      kind: "success",
      message: "12 events removed (older than 90 days)",
    })
    expect(pruneResultMessage({ pruned: 1, older_than_days: 365 }).message).toBe("1 event removed (older than 1 year)")
    const none = pruneResultMessage({ pruned: 0, older_than_days: 90 })
    expect(none.kind).toBe("info")
    expect(none.message).toBe("No events removed older than 90 days")
    expect(none.description).toMatch(/applies retention automatically/)

    pruneMock.mockResolvedValue({ pruned: 0, older_than_days: 90 })
    renderTools({ status: "unknown", lastVerifiedAt: null })
    fireEvent.click(screen.getByTestId("audit-tools-overflow"))
    fireEvent.click(await screen.findByTestId("prune-trigger"))
    await screen.findByTestId("prune-confirm")
    fireEvent.click(screen.getByTestId("prune-confirm-confirm"))
    await waitFor(() => expect(pruneMock).toHaveBeenCalledWith("w1", "p1", 90))
    await waitFor(() => expect(toastMock.info).toHaveBeenCalled())
    expect(toastMock.info.mock.calls[0][0]).toBe("No events removed older than 90 days")
    expect(toastMock.success).not.toHaveBeenCalled()
  })
})
