/**
 * Task I — revision detail: the semantic review card renders before the
 * quorum panel for Cedar revisions, and the action row offers
 * "Approve & apply" only when the server says this approval completes the
 * quorum (otherwise the plain "Sign & approve").
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/workspaces/w/projects/p/revisions/r1",
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isLoading: false, user: { email: "owner@b.com", tenant_id: "t1" } }),
}))
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: { project_id: "p", name: "Proj", approval_threshold_role: "Admin" } }),
}))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set(["ProjectRevisionRead", "ProjectRevisionApprove", "ProjectRevisionApply", "ProjectRevisionReject"]),
    role: "ProjectAdmin",
  }),
}))
vi.mock("@/lib/revision-proposer", () => ({
  PROPOSER_BLOCKED_REASON: "You proposed this revision.",
  isMyPseudonym: () => true,
  whoCanApprove: () => "An admin can approve.",
}))
const revGet = vi.fn()
const diff = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    revisions: {
      get: (...a: unknown[]) => revGet(...a),
      diff: (...a: unknown[]) => diff(...a),
      canonicalBytes: vi.fn(),
    },
  },
}))

import RevisionDetailPage from "../page"
import type { Revision } from "@/lib/types"

function rev(over: Partial<Revision>): Revision {
  return {
    revision_id: "r1", parent_revision_id: "r0", tenant_id: "t", agent_id: "a", state: "awaiting_approval",
    manifest_hash_hex: "", printer_version: 1, binding_mode: "", submitted_by: "u",
    submitted_at: "2026-10-07T00:00:00Z", state_changed_at: "2026-10-07T00:00:00Z",
    is_live: false, governing_revision_id: null, source_system: null, source_commit_sha: null,
    proposed_via: "console", seq: 4, title: "Edit Cedar policy", quorum: { have: 0, need: 1, met: false },
    changes: { widened: 1, narrowed: 0, neutral: 0 }, access_change: "widens", approvers: [],
    ...over,
  } as Revision
}

async function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const params = Promise.resolve({ ws: "w", p: "p", id: "r1" })
  await act(async () => {
    await params
  })
  await act(async () => {
    render(
    <QueryClientProvider client={qc}>
      <RevisionDetailPage params={params} />
    </QueryClientProvider>,
    )
  })
}

beforeEach(() => {
  revGet.mockReset()
  diff.mockReset()
  diff.mockResolvedValue({
    from_revision_id: "r0", to_revision_id: "r1", diff_class: "widened",
    summary: { widened: 1, narrowed: 0, neutral: 0 },
    blocks: [{ id: "cedar:policy", file: "cedar", kind: "CEDAR", title: "Cedar policy", classification: "widened",
      unified: "--- live\n+++ proposed\n@@ -1,0 +1,1 @@\n+permit(x);\n" }],
    semantic: {
      added_permits: [{ principal: "p", principal_agent_id: "1a2b3c4d-x", conditional: false, resource_constrained: false,
        modifies_existing: false, actions: [{ action: "tool:bash:journalctl", tier: "low", tier_source: "catalog", hard_floor: false, all_commands: false }] }],
      removed_permits: [], added_forbids: [], removed_forbids: [], changed_other: 0,
      widens: true, narrows: false, classification: "widens", label: "widens access", parse_error: null,
    },
    baseline: "live_policy", live_changed_since_submit: false,
  })
})

describe("revision detail — Task I", () => {
  it("offers Approve & apply when the server predicts quorum completion (even for the proposer)", async () => {
    revGet.mockResolvedValue(rev({ approve_and_apply: { available: true, reason: null } }))
    await renderPage()
    expect(await screen.findByTestId("revision-action-approve-and-apply")).toHaveTextContent("Approve & apply")
    // Fix round 1: the plain approve stays available alongside.
    expect(screen.getByTestId("revision-action-sign-approve")).toBeInTheDocument()
    // Semantic summary first, before the quorum panel.
    const summary = await screen.findByTestId("semantic-summary-sentence")
    expect(summary).toHaveTextContent("adds 1 command for agent 1a2b3c4d: journalctl (Low)")
    const quorum = screen.getByTestId("revision-quorum-panel")
    expect(summary.compareDocumentPosition(quorum) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByTestId("unified-cedar-diff")).toHaveTextContent("+permit(x);")
  })

  it("falls back to the plain approve when quorum would not complete", async () => {
    revGet.mockResolvedValue(rev({ approve_and_apply: { available: false, reason: "approver_is_submitter" } }))
    await renderPage()
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-approve-and-apply")).not.toBeInTheDocument()
  })

  it("non-Cedar revisions render no review card", async () => {
    revGet.mockResolvedValue(rev({ access_change: null }))
    await renderPage()
    await screen.findByTestId("revision-detail-page")
    await waitFor(() => expect(screen.queryByTestId("cedar-review-card")).not.toBeInTheDocument())
    expect(diff).not.toHaveBeenCalled()
  })
})

describe("revision detail — Task J (J-3) posture switch", () => {
  it("shows the readable posture line and a widens chip, never No-op", async () => {
    revGet.mockResolvedValue(
      rev({
        title: "Edit agent: governance_posture",
        changes: { widened: 1, narrowed: 0, neutral: 0 },
        access_change: "widens",
        posture_change: {
          to: "observe",
          classification: "widens",
          summary:
            "Switches enforcement to Observe — commands not yet allowed (Low/Medium) will run and be logged",
        },
      }),
    )
    await renderPage()
    const line = await screen.findByTestId("revision-posture-change")
    expect(line).toHaveTextContent("Switches enforcement to Observe")
    expect(screen.getByTestId("revision-posture-change-chip")).toHaveAttribute("data-value", "widens")
    expect(screen.getByTestId("revision-detail-page")).not.toHaveTextContent("No-op")
    // A posture revision is not a Cedar edit: no Cedar review card / diff fetch.
    expect(screen.queryByTestId("cedar-review-card")).not.toBeInTheDocument()
  })
})
