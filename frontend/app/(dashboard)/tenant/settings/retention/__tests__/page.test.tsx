/**
 * W6-T3 (UX-58 / UX-13) — Audit retention page.
 *
 *   * "Run now" deletes data, so it lives in a Danger zone and goes through a
 *     ConfirmActionDialog whose consequence quotes the status counts; nothing
 *     runs until the user confirms.
 *   * Stages read Searchable / Archived / Deleted, duration first, count second.
 *   * The erased (data-subject) stage is hidden while there is no count.
 *   * Storage engine, compression and paths are only in the collapsed
 *     Technical details card, never in the primary copy.
 *   * A row points to the compliance profile that sets the windows.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const statusMock = vi.fn()
const runNowMock = vi.fn()
const settingsGetMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    retention: {
      status: (...a: unknown[]) => statusMock(...a),
      runNow: (...a: unknown[]) => runNowMock(...a),
    },
    tenantSettings: {
      get: (...a: unknown[]) => settingsGetMock(...a),
    },
  },
}))

const useAuthMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => useAuthMock() }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import RetentionPage from "../page"

const STATUS = {
  tenant_id: "t1",
  effective_hot_days: 365,
  effective_cold_days: 2555,
  hot_event_count: 35,
  cold_file_count: 4,
  cold_bytes_on_disk: 2048,
  cold_dir: "./retention/t1",
  next_run_at: "2026-11-20T07:30:00Z",
}

function renderPage(node: ReactNode = <RetentionPage />) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const ADMIN = {
  user: { tenant_id: "t1" },
  role: "admin",
  isAdmin: true,
  isLoading: false,
}

beforeEach(() => {
  statusMock.mockReset().mockResolvedValue(STATUS)
  runNowMock.mockReset().mockResolvedValue({
    tenant_id: "t1",
    hot_to_cold_events: 3,
    hot_to_cold_bytes: 100,
    hot_to_cold_files: 1,
    cold_deleted_files: 0,
    cold_deleted_bytes: 0,
  })
  settingsGetMock.mockReset().mockResolvedValue({
    tenant_id: "t1",
    effective_compliance_profile: "standard",
    effective_compliance_framework: "SOC 2 Type II",
  })
  useAuthMock.mockReset().mockReturnValue(ADMIN)
})

describe("Retention page", () => {
  it("shows stages with duration first and count second, and hides the erased stage", async () => {
    renderPage()
    const hot = await screen.findByTestId("retention-hot-card")
    expect(within(hot).getByText("Searchable")).toBeInTheDocument()
    expect(screen.getByTestId("retention-hot-card-duration")).toHaveTextContent("365 days")
    expect(screen.getByTestId("retention-hot-card-count")).toHaveTextContent("35 events")
    // W6P-T2 — the count is the tenant-wide searchable store, not a number
    // Activity (one project, a short window) would show.
    expect(screen.getByTestId("retention-hot-card-count")).toHaveTextContent(
      "35 events in the searchable store, across the whole tenant",
    )
    expect(screen.getByTestId("retention-hot-card-count")).not.toHaveTextContent(/in Activity/)

    const cold = screen.getByTestId("retention-cold-card")
    expect(within(cold).getByText("Archived")).toBeInTheDocument()
    expect(screen.getByTestId("retention-cold-card-duration")).toHaveTextContent("7 years")
    expect(screen.getByTestId("retention-cold-card-count")).toHaveTextContent("4 archive files")

    expect(screen.getByTestId("retention-deleted-card-duration")).toHaveTextContent("After 8 years")
    expect(screen.queryByTestId("retention-erased-card")).not.toBeInTheDocument()
  })

  it("keeps engine, compression and paths out of the primary copy", async () => {
    renderPage()
    await screen.findByTestId("retention-pipeline")
    const details = screen.getByTestId("retention-technical-details")
    expect(details).toHaveAttribute("data-state", "closed")

    // Everything visible outside the collapsed technical card is plain language.
    const details_content = screen.getByTestId("retention-technical-details-content")
    expect(details_content).not.toBeVisible()
    const page = screen.getByTestId("retention-page")
    const visibleText = Array.from(page.querySelectorAll("*"))
      .filter((el) => !details_content.contains(el) && el.children.length === 0)
      .map((el) => el.textContent ?? "")
      .join(" ")
    expect(visibleText).not.toMatch(/ClickHouse|zstd|jsonl|tenant_settings|retention_cold_storage_dir/i)
    expect(visibleText).not.toContain(STATUS.cold_dir)

    fireEvent.click(screen.getByTestId("retention-technical-details-toggle"))
    expect(details_content).toBeVisible()
    expect(within(details_content).getByText(STATUS.cold_dir)).toBeInTheDocument()
  })

  it("links to the compliance profile that sets the windows", async () => {
    renderPage()
    const row = await screen.findByTestId("retention-profile-row")
    expect(row).toHaveTextContent("Retention windows are set by your compliance profile")
    await waitFor(() =>
      expect(row).toHaveTextContent("set by your compliance profile (Standard)."),
    )
    // The backend framework string never reaches the primary copy.
    expect(row).not.toHaveTextContent("SOC 2")
    expect(screen.getByTestId("retention-change-profile-link")).toHaveAttribute(
      "href",
      "/tenant/settings/compliance",
    )
  })

  it("names the profile from its id, not the backend framework string", async () => {
    settingsGetMock.mockResolvedValue({
      tenant_id: "t1",
      effective_compliance_profile: "minimal",
      effective_compliance_framework: "none (dev/test)",
    })
    renderPage()
    const row = await screen.findByTestId("retention-profile-row")
    await waitFor(() =>
      expect(row).toHaveTextContent("set by your compliance profile (Minimal)."),
    )
    expect(row).not.toHaveTextContent("dev/test")
  })

  it("leaves the name out for an unknown profile id", async () => {
    settingsGetMock.mockResolvedValue({
      tenant_id: "t1",
      effective_compliance_profile: "custom_future",
      effective_compliance_framework: "Something (else)",
    })
    renderPage()
    const row = await screen.findByTestId("retention-profile-row")
    await waitFor(() => expect(settingsGetMock).toHaveBeenCalled())
    expect(row).toHaveTextContent("Retention windows are set by your compliance profile.")
    expect(row).not.toHaveTextContent("(")
  })

  it("requires confirmation before Run now, with counts in the consequence", async () => {
    renderPage()
    await screen.findByTestId("retention-pipeline")
    const zone = screen.getByTestId("retention-danger-zone")
    fireEvent.click(within(zone).getByTestId("retention-run-now-btn"))

    const dialog = await screen.findByTestId("retention-run-now-confirm")
    expect(runNowMock).not.toHaveBeenCalled()
    const consequence = screen.getByTestId("retention-run-now-confirm-consequence")
    expect(consequence).toHaveTextContent("older than 365 days")
    expect(consequence).toHaveTextContent("35 events are searchable now, across the whole tenant")
    expect(consequence).toHaveTextContent("older than 7 years are permanently deleted")
    expect(consequence).toHaveTextContent("4 archive files")
    expect(dialog).toHaveAttribute("data-tone", "danger")

    fireEvent.click(screen.getByTestId("retention-run-now-confirm-cancel"))
    await waitFor(() =>
      expect(screen.queryByTestId("retention-run-now-confirm")).not.toBeInTheDocument(),
    )
    expect(runNowMock).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId("retention-run-now-btn"))
    fireEvent.click(await screen.findByTestId("retention-run-now-confirm-confirm"))
    await waitFor(() => expect(runNowMock).toHaveBeenCalledTimes(1))
    expect(await screen.findByTestId("retention-last-run-card")).toHaveTextContent("Events archived")
  })

  it("does not offer Run now to a non-admin", async () => {
    useAuthMock.mockReturnValue({ ...ADMIN, role: "viewer", isAdmin: false })
    renderPage()
    await screen.findByTestId("retention-pipeline")
    expect(screen.queryByTestId("retention-run-now-btn")).not.toBeInTheDocument()
    expect(screen.queryByTestId("retention-danger-zone")).not.toBeInTheDocument()
    expect(settingsGetMock).not.toHaveBeenCalled()
  })

  it("keeps the Refresh action", async () => {
    renderPage()
    await screen.findByTestId("retention-pipeline")
    fireEvent.click(screen.getByTestId("retention-refresh-btn"))
    await waitFor(() => expect(statusMock).toHaveBeenCalledTimes(2))
  })
})
