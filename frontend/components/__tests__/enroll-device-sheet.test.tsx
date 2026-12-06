/**
 * EnrollDeviceSheet — UX-50 (W5-T4).
 *
 *  - Title is "Enroll device" (glossary), never "Add device".
 *  - Plain copy: no "operator-scoped API key", "PDP sync" or
 *    "TLS interception" jargon.
 *  - After minting, the install command is the one artifact shown; the raw
 *    token sits behind "Show raw token" (one token visible by default).
 *  - While polling, the footer shows a spinner + "Waiting for the device to
 *    connect…".
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const enrolTokenMock = vi.fn()
const devicesListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    launcher: {
      enrolToken: (body: unknown) => enrolTokenMock(body),
      revokeToken: vi.fn(),
    },
    devices: {
      list: (q: unknown) => devicesListMock(q),
    },
    adminKeys: {
      create: vi.fn(),
      revoke: vi.fn(() => Promise.resolve()),
    },
  },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ user: { email: "op@example.com" } }),
}))

vi.mock("@/lib/public-api-url", () => ({
  publicApiUrl: () => "https://central.example.com",
  isPublicApiUrlPlaceholder: () => false,
}))

import { EnrollDeviceSheet } from "@/components/enroll-device-sheet"

const RAW_KEY = "lupid_enrol_RAW_key_value_123"

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function renderSheet(mode: "sheet" | "inline" = "sheet") {
  return render(
    <EnrollDeviceSheet
      open
      onOpenChange={() => {}}
      mode={mode}
      projectId="prj_1"
      workspaceId="ws_1"
    />,
    { wrapper },
  )
}

async function mint() {
  fireEvent.change(screen.getByTestId("device-name-input"), {
    target: { value: "jane-laptop" },
  })
  await act(async () => {
    fireEvent.click(screen.getByTestId("generate-token-btn"))
  })
  await screen.findByTestId("enroll-command")
}

beforeEach(() => {
  enrolTokenMock.mockReset()
  devicesListMock.mockReset()
  devicesListMock.mockResolvedValue({ devices: [], total: 0 })
  enrolTokenMock.mockResolvedValue({
    id: "tok_1",
    plaintext_key: RAW_KEY,
    token: null,
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  })
})

describe("EnrollDeviceSheet (UX-50)", () => {
  it('is titled "Enroll device" and uses plain copy', () => {
    renderSheet()
    expect(screen.getByTestId("enroll-device-title")).toHaveTextContent("Enroll device")
    expect(
      screen.getByText(/Watches AI traffic on this machine/i),
    ).toBeInTheDocument()
    const text = screen.getByTestId("enroll-device-body").textContent ?? ""
    expect(text).not.toMatch(/Add device/)
    expect(text).not.toMatch(/operator-scoped/i)
    expect(text).not.toMatch(/PDP/)
    expect(text).not.toMatch(/TLS interception/i)
    expect(text).not.toMatch(/\benrol\b/i)
  })

  it("shows the install command by default and hides the raw token behind a toggle", async () => {
    renderSheet()
    await mint()

    expect(enrolTokenMock).toHaveBeenCalledWith(
      expect.objectContaining({ workspace_id: "ws_1", project_id: "prj_1", scope: "single" }),
    )
    const command = screen.getByTestId("enroll-command")
    expect(command.textContent).toContain(
      "curl -fsSL https://central.example.com/engine/install.sh",
    )
    // One token visible by default: no separate raw-token card.
    expect(screen.queryByTestId("token-card")).toBeNull()

    fireEvent.click(screen.getByTestId("show-raw-token-toggle"))
    expect(screen.getByTestId("token-card")).toHaveTextContent(RAW_KEY)
    expect(screen.getByTestId("show-raw-token-toggle")).toHaveTextContent("Hide raw token")

    fireEvent.click(screen.getByTestId("show-raw-token-toggle"))
    expect(screen.queryByTestId("token-card")).toBeNull()
  })

  it('shows a spinner footer "Waiting for the device to connect…" while polling', async () => {
    renderSheet()
    await mint()
    await waitFor(() =>
      expect(screen.getByTestId("enroll-waiting-footer")).toHaveTextContent(
        "Waiting for the device to connect…",
      ),
    )
  })

  it("inline mode renders without the sheet header or footer", async () => {
    renderSheet("inline")
    expect(screen.queryByTestId("enroll-device-title")).toBeNull()
    await mint()
    expect(screen.queryByTestId("enroll-waiting-footer")).toBeNull()
    expect(screen.getByTestId("enroll-waiting-card")).toHaveTextContent(
      "Waiting for the device to connect",
    )
  })
})
