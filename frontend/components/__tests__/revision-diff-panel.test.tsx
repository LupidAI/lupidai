/**
 * R-4 — the posture-revision diff:
 *   1. Showed raw internal YAML (`lupid_internal: diff_payload: …`) inline;
 *      it must sit behind a collapsed "Show raw" toggle.
 *   2. Said "1 changes" (ungrammatical) instead of "1 change".
 *   3. Duplicated the widened/narrowed/neutral counters (once in a static
 *      summary line, again on the filter chips) — keep them in one place.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, fireEvent } from "@testing-library/react"
import { describe, expect, it, vi, beforeEach } from "vitest"
import type { Revision, RevisionDiffResponse } from "@/lib/types"

const { pushMock } = vi.hoisted(() => ({ pushMock: vi.fn() }))
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
}))

vi.mock("@/hooks/use-project-agent-names", () => ({
  useProjectAgentNames: () => ({}),
}))

const getRevisionMock = vi.fn()
const getDiffMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    revisions: {
      get: (...a: unknown[]) => getRevisionMock(...a),
      diff: (...a: unknown[]) => getDiffMock(...a),
    },
  },
}))

import { RevisionDiffPanel } from "@/components/revision-diff-panel"

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const REV: Revision = {
  revision_id: "rev-1",
  agent_id: "agent-1",
  seq: 9,
  state: "live",
  parent_revision_id: "rev-0",
  access_change: "narrows",
  created_at: "2026-01-01T00:00:00Z",
} as unknown as Revision

function diffResponse(overrides: Partial<RevisionDiffResponse> = {}): RevisionDiffResponse {
  return {
    from_revision_id: "rev-0",
    to_revision_id: "rev-1",
    diff_class: "narrowed",
    blocks: [
      {
        id: "manifest:posture",
        file: "manifest",
        kind: "YAML",
        title: "Posture: Observe → Enforce",
        path: "/governance_posture",
        before: "lupid_internal:\n  diff_payload:\n    owner_email: null\n    governance_posture: observe",
        after: "lupid_internal:\n  diff_payload:\n    owner_email: null\n    governance_posture: enforce",
        classification: "narrowed",
      },
    ],
    summary: { widened: 0, narrowed: 1, neutral: 0 },
    ...overrides,
  }
}

beforeEach(() => {
  getRevisionMock.mockReset().mockResolvedValue(REV)
  getDiffMock.mockReset().mockResolvedValue(diffResponse())
})

describe("RevisionDiffPanel (R-4)", () => {
  it("pluralises the change count correctly for a single change", async () => {
    wrap(<RevisionDiffPanel wsId="ws-1" projectId="p-1" revisionId="rev-1" />)
    const totalEl = await screen.findByTestId("diff-total-changes")
    expect(totalEl).toHaveTextContent("1 change")
    expect(totalEl).not.toHaveTextContent("1 changes")
  })

  it("does not duplicate the widened/narrowed/neutral counts outside the filter chips", async () => {
    wrap(<RevisionDiffPanel wsId="ws-1" projectId="p-1" revisionId="rev-1" />)
    await screen.findByTestId("diff-total-changes")
    // The filter chips (data-testid="filter-chip-*") are the ONE place
    // these counts should render.
    expect(screen.getByTestId("filter-chip-narrowed")).toHaveTextContent("1")
    // No separate static "widened N narrowed N neutral N" breakdown line.
    expect(screen.queryByTestId("diff-summary-breakdown")).not.toBeInTheDocument()
  })

  it("hides the raw YAML stanza behind a collapsed 'Show raw' toggle", async () => {
    wrap(<RevisionDiffPanel wsId="ws-1" projectId="p-1" revisionId="rev-1" />)
    await screen.findByTestId("diff-total-changes")

    expect(screen.queryByText(/lupid_internal/)).not.toBeInTheDocument()
    const toggle = screen.getByRole("button", { name: /show raw/i })
    fireEvent.click(toggle)
    expect(screen.getAllByText(/lupid_internal/).length).toBeGreaterThan(0)
  })

  it("embedded mode drops the standalone header and points Sign & approve at the tab", async () => {
    wrap(<RevisionDiffPanel wsId="ws-1" projectId="p-1" revisionId="rev-1" embedded />)
    await screen.findByTestId("diff-total-changes")
    expect(screen.queryByRole("heading", { name: "Revision diff" })).not.toBeInTheDocument()
    expect(screen.queryByTestId("back-to-revision")).not.toBeInTheDocument()
    expect(screen.queryByTestId("sign-and-approve")).not.toBeInTheDocument()
    // Blocks still render.
    expect(screen.getByTestId("diff-block-manifest:posture")).toBeInTheDocument()
  })

  it("standalone mode keeps the header, and its Sign & approve goes to ?tab=sign", async () => {
    getRevisionMock.mockResolvedValue({ ...REV, state: "awaiting_approval" })
    wrap(<RevisionDiffPanel wsId="ws-1" projectId="p-1" revisionId="rev-1" />)
    await screen.findByTestId("diff-total-changes")
    expect(screen.getByRole("heading", { name: "Revision diff" })).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("sign-and-approve"))
    expect(pushMock).toHaveBeenCalledWith("/workspaces/ws-1/projects/p-1/revisions/rev-1?tab=sign")
  })
})
