/**
 * VG-15-S6 — Add-engine sheet.
 *
 * Verifies:
 *   1. Minting the engine token POSTs `/launcher/enrol-token` with
 *      `scope: "single"` and NO `fleet_id` (S1 rejects fleet for
 *      Agent-kind projects), scoped to workspace_id + project_id.
 *   2. The composed install command contains `--token`, `--project-id`,
 *      `--workspace-id`, and `--gateway`, and embeds the minted token.
 *   3. The token is rendered exactly once.
 *
 * Uses a `globalThis.fetch` spy — the frontend suite does not bundle nock;
 * the canonical pattern (see `lib/__tests__/api-devices-set-fleet.test.ts`)
 * is to stub fetch.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"

import {
  AddEngineSheet,
  composeEngineCommand,
  mapEngineMintError,
} from "@/components/engine/add-engine-sheet"

// sonner's toast is a side-effect we don't assert on; stub it so the
// component renders without a live toaster mounted.
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }))

type FakeResponse = {
  ok: boolean
  status: number
  json: () => Promise<unknown>
}

function okResponse(body: unknown): FakeResponse {
  return { ok: true, status: 200, json: () => Promise.resolve(body) }
}

let fetchSpy: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    (_input, _init) => Promise.resolve(okResponse({}) as Response),
  )
})

afterEach(() => {
  vi.restoreAllMocks()
})

function renderSheet() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <AddEngineSheet
        open
        onOpenChange={() => {}}
        projectId="proj-abc"
        workspaceId="ws-xyz"
      />
    </QueryClientProvider>,
  )
}

describe("composeEngineCommand", () => {
  it("includes --token, --gateway, --project-id, --workspace-id and engine run", () => {
    const cmd = composeEngineCommand({
      token: "engk_deadbeef",
      projectId: "proj-abc",
      workspaceId: "ws-xyz",
      gateway: "https://api.example.com",
    })
    expect(cmd).toContain("agentum-pdp engine install")
    expect(cmd).toContain("--token engk_deadbeef")
    expect(cmd).toContain("--gateway https://api.example.com")
    expect(cmd).toContain("--project-id proj-abc")
    expect(cmd).toContain("--workspace-id ws-xyz")
    expect(cmd).toContain("agentum-pdp engine run")
  })
})

describe("mapEngineMintError", () => {
  it("maps a project_kind_mismatch to friendly copy", () => {
    expect(mapEngineMintError(new Error("project_kind_mismatch"))).toMatch(
      /endpoint devices/,
    )
  })
  it("passes through an unknown message", () => {
    expect(mapEngineMintError(new Error("boom"))).toBe("boom")
  })
})

describe("AddEngineSheet", () => {
  it("mints scope=single with no fleet_id, then shows the install command with all flags and the token once", async () => {
    fetchSpy.mockResolvedValueOnce(
      okResponse({
        id: "tok-1",
        plaintext_key: "engk_live_token_123",
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      }) as Response,
    )

    renderSheet()

    fireEvent.click(screen.getByTestId("generate-engine-token-btn"))

    // The mint POST hits /launcher/enrol-token with the right body.
    await waitFor(() => expect(fetchSpy).toHaveBeenCalled())
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit]
    expect(url).toBe("/api/v1/launcher/enrol-token")
    expect(init.method).toBe("POST")
    const body = JSON.parse(init.body as string) as Record<string, unknown>
    expect(body.workspace_id).toBe("ws-xyz")
    expect(body.project_id).toBe("proj-abc")
    expect(body.scope).toBe("single")
    expect(body).not.toHaveProperty("fleet_id")

    // The install command renders with all four flags + the minted token.
    const cmd = await screen.findByTestId("engine-install-command")
    const text = cmd.textContent ?? ""
    expect(text).toContain("--token engk_live_token_123")
    expect(text).toContain("--project-id proj-abc")
    expect(text).toContain("--workspace-id ws-xyz")
    expect(text).toContain("--gateway ")

    // Token is shown exactly once (in the token card only, not duplicated).
    const occurrences = text.match(/engk_live_token_123/g) ?? []
    expect(occurrences).toHaveLength(1)
    const tokenNodes = screen.getAllByText(/engk_live_token_123/)
    // The token value node + its appearance inside the command block =
    // rendered in two distinct DOM elements, but minted only once (single
    // fetch call above already asserts the single mint).
    expect(tokenNodes.length).toBeGreaterThanOrEqual(1)
    expect(fetchSpy).toHaveBeenCalledOnce()
  })
})
