"use client"

/**
 * US-8 / R5 — custom-MCP proposal review (operator-only console surface).
 *
 * Consumes the US-7c routes (`06423358`), mounted flat under `/api/v1`:
 *   - `GET  /agents/:id/mcp-proposals?status=pending`
 *   - `POST /agents/:id/mcp-proposals/:pid/approve` `{allowed_tools?, scope_dimension?, scope_value?}`
 *   - `POST /agents/:id/mcp-proposals/:pid/deny`    `{reason?}`
 *
 * R95-4 — a 404 (agent unknown to the proposals route, e.g. an endpoint
 * project's declared agent, or an older API build) means "no proposals":
 * it renders the empty state and is never retried.
 *
 * These are custom MCP servers a USER configured INSIDE the agent that the
 * engine OBSERVED — they are NOT operator-added. This is the observe→govern
 * loop: the operator reviews an observed server and either promotes it into the
 * governed allowlist (Approve, optionally narrowing tools / re-scoping) or
 * rejects it (Deny, with a reason recorded for the audit trail). On decision we
 * invalidate the pending-proposals query and toast.
 */

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Check, Radar, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { isApiStatus } from "@/lib/errors"
import type { McpProposal } from "@/lib/types"
import { cn } from "@/lib/utils"
import { fmtRelative, fmtDateTime } from "@/lib/format"

export interface McpProposalReviewPanelProps {
  wsId: string
  pId: string
  agentId: string
}

export function McpProposalReviewPanel({
  wsId,
  pId,
  agentId,
}: McpProposalReviewPanelProps): React.JSX.Element {
  const queryClient = useQueryClient()
  const proposalsKey = ["mcp", "proposals", wsId, pId, agentId, "pending"]

  const proposalsQ = useQuery({
    queryKey: proposalsKey,
    queryFn: async () => {
      try {
        return await api.mcp.proposals(wsId, pId, agentId, { status: "pending" })
      } catch (e) {
        if (isApiStatus(e, 404)) return { proposals: [] }
        throw e
      }
    },
    enabled: !!agentId,
    // Never hammer a failing route (the old default retried 3x per poll).
    retry: false,
    refetchInterval: (q) => (q.state.status === "error" ? false : 30_000),
    staleTime: 15_000,
  })

  const [denyTarget, setDenyTarget] = useState<McpProposal | null>(null)
  const [denyReason, setDenyReason] = useState("")

  const invalidate = () =>
    void queryClient.invalidateQueries({ queryKey: proposalsKey })

  const approveMutation = useMutation({
    mutationFn: (proposalId: string) =>
      api.mcp.approveProposal(wsId, pId, agentId, proposalId),
    onSuccess: () => {
      toast.success("Custom MCP server approved")
      invalidate()
    },
    onError: (e: unknown) => {
      toast.error(e instanceof Error ? e.message : "Failed to approve proposal")
    },
  })

  const denyMutation = useMutation({
    mutationFn: ({
      proposalId,
      reason,
    }: {
      proposalId: string
      reason: string
    }) =>
      api.mcp.denyProposal(wsId, pId, agentId, proposalId, {
        reason: reason.trim() || undefined,
      }),
    onSuccess: () => {
      toast.success("Custom MCP server denied")
      setDenyTarget(null)
      setDenyReason("")
      invalidate()
    },
    onError: (e: unknown) => {
      toast.error(e instanceof Error ? e.message : "Failed to deny proposal")
    },
  })

  const proposals = proposalsQ.data?.proposals ?? []

  return (
    <div
      data-testid="mcp-proposal-review-panel"
      className="rounded-lg border border-border bg-card p-4 space-y-4"
    >
      <div className="flex items-start gap-2.5">
        <span className="mt-0.5 flex size-8 items-center justify-center rounded-md bg-amber-500/10 text-amber-600 dark:text-amber-400 shrink-0">
          <Radar className="size-4" aria-hidden />
        </span>
        <div className="min-w-0">
          <h3 className="text-sm font-semibold tracking-tight text-foreground">
            Observed custom MCP servers
          </h3>
          <p className="text-meta text-fg-secondary leading-relaxed">
            Custom MCP servers a user configured inside the agent that the
            engine OBSERVED (not operator-added). Approve to promote one into the
            governed allowlist, or deny to reject it.
          </p>
        </div>
      </div>

      {proposalsQ.isLoading ? (
        <div className="space-y-2" data-testid="mcp-proposals-loading">
          {Array.from({ length: 2 }).map((_, i) => (
            <div key={i} className="h-14 bg-muted/20 animate-pulse rounded-md" />
          ))}
        </div>
      ) : proposalsQ.isError ? (
        <p
          role="alert"
          data-testid="mcp-proposals-error"
          className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-meta text-rose-700 dark:text-rose-300"
        >
          Failed to load proposals:{" "}
          {proposalsQ.error instanceof Error
            ? proposalsQ.error.message
            : "unknown error"}
        </p>
      ) : proposals.length === 0 ? (
        <p
          data-testid="mcp-proposals-empty"
          className="rounded-md border border-dashed border-border bg-card p-4 text-center text-xs text-muted-foreground"
        >
          No pending custom MCP servers. Observed servers appear here for review.
        </p>
      ) : (
        <div className="space-y-2" data-testid="mcp-proposals-list">
          {proposals.map((p) => (
            <div
              key={p.proposal_id}
              data-testid={`mcp-proposal-row-${p.proposal_id}`}
              className="flex flex-wrap items-center gap-3 rounded-md border border-border bg-card p-3"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <code className="text-body font-mono font-medium text-fg-secondary truncate">
                    {p.server_name}
                  </code>
                  <span className="inline-flex items-center rounded-md border border-border bg-muted/30 px-1.5 py-0.5 text-meta font-medium text-muted-foreground">
                    {p.scope_dimension} = {p.scope_value}
                  </span>
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-2 text-meta text-fg-tertiary">
                  <span className="truncate font-mono max-w-[320px]" title={p.server_url}>
                    {p.server_url}
                  </span>
                  <span className="text-fg-tertiary">·</span>
                  <span title={fmtDateTime(p.created_at)}>
                    first seen {fmtRelative(p.created_at)}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <Button
                  type="button"
                  size="sm"
                  data-testid={`mcp-proposal-approve-${p.proposal_id}`}
                  onClick={() => approveMutation.mutate(p.proposal_id)}
                  disabled={
                    approveMutation.isPending || denyMutation.isPending
                  }
                >
                  <Check aria-hidden />
                  Approve
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  data-testid={`mcp-proposal-deny-${p.proposal_id}`}
                  onClick={() => {
                    setDenyReason("")
                    setDenyTarget(p)
                  }}
                  disabled={
                    approveMutation.isPending || denyMutation.isPending
                  }
                  className={cn(
                    "border-rose-500/30 text-rose-700 dark:text-rose-300 hover:bg-rose-500/10",
                  )}
                >
                  <X aria-hidden />
                  Deny
                </Button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Deny dialog — capture an optional reason for the audit trail. */}
      <Dialog
        open={denyTarget !== null}
        onOpenChange={(open: boolean) => {
          if (!open) {
            setDenyTarget(null)
            setDenyReason("")
          }
        }}
      >
        <DialogContent data-testid="mcp-proposal-deny-dialog">
          <DialogHeader>
            <DialogTitle>Deny custom MCP server</DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <p className="text-sm text-muted-foreground">
              Reject{" "}
              <code className="font-mono text-fg-secondary">
                {denyTarget?.server_name}
              </code>
              . An optional reason is recorded for the audit trail.
            </p>
            <Textarea
              data-testid="mcp-proposal-deny-reason"
              value={denyReason}
              onChange={(e) => setDenyReason(e.target.value)}
              placeholder="Reason (optional)"
              rows={3}
            />
          </div>
          <DialogFooter>
            <DialogClose
              render={
                <Button type="button" variant="ghost" size="sm">
                  Cancel
                </Button>
              }
            />
            <Button
              type="button"
              size="sm"
              data-testid="mcp-proposal-deny-confirm"
              onClick={() => {
                if (denyTarget) {
                  denyMutation.mutate({
                    proposalId: denyTarget.proposal_id,
                    reason: denyReason,
                  })
                }
              }}
              disabled={denyMutation.isPending}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {denyMutation.isPending ? "Denying…" : "Deny server"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
