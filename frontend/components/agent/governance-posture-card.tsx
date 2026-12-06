"use client"

/**
 * POSTURE-TOGGLE-UI — Per-agent governance posture control.
 *
 * The product write path for the observe→enforce least-privilege switch. A
 * 3-way segmented control on the agent Overview lets an operator flip the
 * agent's `governance_posture`:
 *
 *   - "observe"  — record would-block signals but never block.
 *   - "enforce"  — hard-block undeclared tools/MCP (turns blocking ON).
 *   - "inherit"  — clear the per-agent override; follow the project/global
 *                  gateway mode. Sent to the backend as `"inherit"`; surfaced
 *                  in `GET /agents/:id` as `governance_posture: null`.
 *
 * On change we call `api.agents.update(wsId, pId, agentId, { governance_posture })`.
 * That PUT routes through the Revisions orchestrator — a posture flip is an
 * enforcement-surface change — so the response is a `ProposalOutcome` envelope
 * (applied-live OR queued-awaiting-approval), NOT an `Agent`. We hand it to the
 * shared `handleProposalOutcome` helper (same as `promote-candidates-panel.tsx`)
 * so a queued flip shows the "queued for approval" toast and an applied flip
 * shows success. We do NOT read the posture back off the response — on the
 * applied path we invalidate the agent queries and let the re-fetch drive it.
 */

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Eye, ShieldCheck, GitMerge } from "lucide-react"

import { api } from "@/lib/api"
import { PermissionGate } from "@/components/permission-gate"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { cn } from "@/lib/utils"

// The wire value sent to the backend. `null` (inherit) maps to "inherit".
type PostureChoice = "observe" | "enforce" | "inherit"

export interface GovernancePostureCardProps {
  wsId: string
  pId: string
  agentId: string
  /**
   * Current effective posture from `GET /agents/:id`. `null`/`undefined` =
   * the agent has no per-agent override and inherits the global gateway mode.
   */
  posture?: "observe" | "enforce" | null
}

const OPTIONS: {
  choice: PostureChoice
  label: string
  testid: string
  icon: typeof Eye
  active: string
}[] = [
  {
    choice: "observe",
    label: "Observe",
    testid: "agent-posture-observe",
    icon: Eye,
    active:
      "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/40",
  },
  {
    choice: "enforce",
    label: "Enforce",
    testid: "agent-posture-enforce",
    icon: ShieldCheck,
    // Enforce turns hard-blocking on — make it visually prominent.
    active:
      "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/50 ring-1 ring-rose-500/30",
  },
  {
    choice: "inherit",
    label: "Inherit",
    testid: "agent-posture-inherit",
    icon: GitMerge,
    active:
      "bg-muted/40 text-foreground border-border",
  },
]

export function GovernancePostureCard({
  wsId,
  pId,
  agentId,
  posture,
}: GovernancePostureCardProps) {
  const qc = useQueryClient()

  // `null`/absent override renders as the "Inherit" selection.
  const current: PostureChoice = posture ?? "inherit"
  const currentLabel =
    OPTIONS.find(o => o.choice === current)?.label ?? "Inherit"

  const update = useMutation({
    mutationFn: (choice: PostureChoice) =>
      api.agents.update(wsId, pId, agentId, { governance_posture: choice }),
    onSuccess: (res, choice) => {
      const label = OPTIONS.find(o => o.choice === choice)?.label ?? choice
      handleProposalOutcome(res, {
        wsId,
        pId,
        verbApplied: `Governance posture set to ${label}`,
        verbQueued: `Governance posture change to ${label} queued for two-person approval`,
        // Only re-pull when the flip actually shipped. On the queued path the
        // posture hasn't changed yet — the second approver still has to act —
        // so leave the current selection in place.
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["agents"] })
          qc.invalidateQueries({ queryKey: ["agent", agentId] })
        },
      })
    },
    // Errors surface inline below via `update.isError` / `update.error`.
  })

  return (
    <div
      data-testid="agent-posture-card"
      className="rounded-lg border border-border bg-card px-4 py-3.5 space-y-3 animate-fade-in-up stagger-1"
    >
      <div className="flex items-baseline justify-between">
        <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary">
          Governance posture
        </span>
        <span
          data-testid="agent-posture-current"
          className="text-meta tabular-nums text-fg-tertiary"
        >
          {currentLabel}
        </span>
      </div>

      <p className="text-meta text-fg-tertiary leading-relaxed">
        <span className="font-medium text-fg-tertiary">Observe</span> records
        would-block but never blocks ·{" "}
        <span className="font-medium text-rose-700 dark:text-rose-400">Enforce</span>{" "}
        hard-blocks undeclared tools/MCP ·{" "}
        <span className="font-medium text-fg-tertiary">Inherit</span> follows
        the project/global gateway mode.
      </p>

      <PermissionGate minRole="admin">
        <div
          role="radiogroup"
          aria-label="Governance posture"
          data-testid="agent-posture-toggle"
          className="grid grid-cols-3 gap-1.5 p-1 rounded-md border border-border bg-muted/20"
        >
          {OPTIONS.map(opt => {
            const isCurrent = opt.choice === current
            const Icon = opt.icon
            return (
              <button
                key={opt.choice}
                type="button"
                role="radio"
                aria-checked={isCurrent}
                data-testid={opt.testid}
                disabled={update.isPending || isCurrent}
                onClick={() => update.mutate(opt.choice)}
                className={cn(
                  "flex items-center justify-center gap-1.5 px-2.5 py-1.5 border text-body font-medium transition-colors",
                  isCurrent
                    ? opt.active
                    : "border-transparent text-fg-secondary hover:text-foreground hover:bg-muted/40",
                  update.isPending && !isCurrent && "opacity-50",
                )}
              >
                <Icon className="size-3.5 shrink-0" />
                {opt.label}
              </button>
            )
          })}
        </div>

        {update.isError && (
          <p
            data-testid="agent-posture-error"
            className="text-meta text-rose-600 dark:text-rose-400"
          >
            {update.error instanceof Error
              ? update.error.message
              : "Failed to change governance posture."}
          </p>
        )}
      </PermissionGate>
    </div>
  )
}
