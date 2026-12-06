/**
 * W3-T6 — ApprovalRequestCard helpers + confirm flow.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"

import {
  ApprovalRequestCard,
  approvalArguments,
  approvalCountdown,
  approvalTimeoutSecs,
  DEFAULT_APPROVAL_TIMEOUT_SECS,
} from "../approval-request-card"
import type { HitlRequest } from "@/lib/types"

const T0 = Date.UTC(2026, 6, 10, 12, 0, 0)

function req(overrides: Partial<HitlRequest> = {}): HitlRequest {
  return {
    request_id: "h1",
    agent_id: "aaaaaaaa-1111-2222-3333-444444444444",
    tenant_id: "t1",
    project_id: "p1",
    action: "mcp.tool.call",
    resource: "mcp/github/create_pr",
    context: {},
    created_at: new Date(T0).toISOString(),
    status: "pending",
    ...overrides,
  }
}

describe("approvalCountdown", () => {
  it("defaults to the 300s server window", () => {
    expect(approvalTimeoutSecs(req())).toBe(DEFAULT_APPROVAL_TIMEOUT_SECS)
    expect(approvalTimeoutSecs(req({ context: { hitl_timeout_secs: 120 } }))).toBe(120)
  })

  it("is warn above 25% left, danger below, and 'Past timeout' after", () => {
    const r = req({ context: { hitl_timeout_secs: 100 } })
    expect(approvalCountdown(r, T0 + 10_000)).toMatchObject({ intent: "warn", label: "1m 30s left" })
    expect(approvalCountdown(r, T0 + 80_000)).toMatchObject({ intent: "danger", label: "20s left" })
    expect(approvalCountdown(r, T0 + 100_000)).toMatchObject({ intent: "danger", label: "Past timeout", expired: true })
  })
})

describe("approvalArguments", () => {
  it("prefers an explicit arguments key and strips metadata otherwise", () => {
    expect(approvalArguments({ arguments: { cmd: "ls" }, session_id: "s" })).toEqual({ cmd: "ls" })
    expect(approvalArguments({ hitl_timeout_secs: 30, session_id: "s", path: "/etc" })).toEqual({ path: "/etc" })
    expect(approvalArguments({ hitl_timeout_secs: 30 })).toBeNull()
  })
})

describe("ApprovalRequestCard", () => {
  it("names the agent in the confirm dialog and decides only after confirm", async () => {
    const onDecide = vi.fn().mockResolvedValue(undefined)
    render(
      <ApprovalRequestCard
        request={req({ context: { rule_id: "allow-pr", user_id: "u-42" } })}
        agentName="release-bot"
        projectName="Payments"
        policiesHref="/workspaces/w/projects/p/policies"
        onDecide={onDecide}
        now={T0 + 1000}
      />,
    )
    expect(screen.getByTestId("approvals-hitl-h1")).toHaveTextContent("release-bot")
    // The held call's action is shown verbatim, never paraphrased.
    expect(screen.getByTestId("approvals-hitl-sentence-h1")).toHaveTextContent(
      "wants to run mcp.tool.call on mcp/github/create_pr",
    )
    expect(screen.getByTestId("approvals-hitl-action-h1").tagName).toBe("CODE")
    expect(screen.getByTestId("approvals-hitl-rule-h1")).toHaveAttribute(
      "href",
      "/workspaces/w/projects/p/policies?rule=allow-pr",
    )
    expect(screen.getByTestId("approvals-hitl-h1")).toHaveTextContent("u-42")

    fireEvent.click(screen.getByTestId("approvals-hitl-deny-h1"))
    expect(onDecide).not.toHaveBeenCalled()
    expect(await screen.findByText("Deny release-bot's request?")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("approvals-hitl-deny-dialog-h1-confirm"))
    await waitFor(() => expect(onDecide).toHaveBeenCalledWith(false))
  })

  it("keeps the raw action literal (no 'Any …', no re-casing) on the card and in the confirm copy", async () => {
    render(
      <ApprovalRequestCard
        request={req({ action: "tool:bash", resource: "build/" })}
        agentName="billing-bot"
        onDecide={vi.fn().mockResolvedValue(undefined)}
        now={T0}
      />,
    )
    const card = screen.getByTestId("approvals-hitl-h1")
    expect(card).toHaveTextContent("wants to run tool:bash on build/")
    expect(card).not.toHaveTextContent(/Any command/)

    fireEvent.click(screen.getByTestId("approvals-hitl-approve-h1"))
    const dialog = await screen.findByTestId("approvals-hitl-approve-dialog-h1")
    expect(dialog).toHaveTextContent("billing-bot will be allowed to run tool:bash on build/.")
    expect(dialog).not.toHaveTextContent(/allowed to any|allowed to bash/)
  })

  it("never sentence-cases a bare tool name", () => {
    render(
      <ApprovalRequestCard
        request={req({ action: "stripe.charges.create", resource: "" })}
        onDecide={vi.fn()}
        now={T0}
      />,
    )
    expect(screen.getByTestId("approvals-hitl-action-h1")).toHaveTextContent("stripe.charges.create")
    expect(screen.getByTestId("approvals-hitl-h1")).not.toHaveTextContent("Stripe charges create")
  })

  it("hides the buttons and shows the hint when the viewer can't decide", () => {
    render(
      <ApprovalRequestCard
        request={req({ project_id: null })}
        onDecide={vi.fn()}
        canDecide={false}
        decideHint="Decide it from its project."
        now={T0}
      />,
    )
    expect(screen.queryByTestId("approvals-hitl-approve-h1")).not.toBeInTheDocument()
    expect(screen.getByTestId("approvals-hitl-decide-hint-h1")).toHaveTextContent("Decide it from its project.")
  })
})
