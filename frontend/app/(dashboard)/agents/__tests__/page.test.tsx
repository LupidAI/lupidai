/** W2-T7 (UX-29) — `/agents` forwards to the last workspace's Agents page. */
import { render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const replaceMock = vi.fn()
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: replaceMock }) }))

let lastWs: string | null = null
vi.mock("@/lib/nav/last-workspace", () => ({ readLastWorkspaceClient: () => lastWs }))

import AgentsRedirectPage from "../page"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"

beforeEach(() => {
  replaceMock.mockReset()
  lastWs = null
})

describe("/agents", () => {
  it("forwards to the last-visited workspace's Agents page", async () => {
    lastWs = WS
    render(<AgentsRedirectPage />)
    await waitFor(() => expect(replaceMock).toHaveBeenCalledWith(`/workspaces/${WS}/agents`))
  })

  it("falls back to the workspace picker", async () => {
    render(<AgentsRedirectPage />)
    await waitFor(() => expect(replaceMock).toHaveBeenCalledWith("/workspaces"))
  })

  it("shows the page skeleton while it redirects", () => {
    render(<AgentsRedirectPage />)
    expect(screen.getByTestId("agents-redirect")).toHaveAttribute("aria-busy", "true")
  })
})
