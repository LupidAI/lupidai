"use client"

/**
 * Observe ⇄ Enforce for an endpoint (device) agent.
 *
 * Same write path and semantics as the SDK `GovernancePostureCard`
 * (`PUT …/agents/:id { governance_posture }` → Revisions orchestrator →
 * applied-live or queued), with endpoint wording: under Observe policy denies
 * don't block — every would-be block runs and is logged with its reason (R01).
 * Still blocked: a suspended or deactivated agent (kill switch), and anything
 * before the engine has loaded the policy (it stays Enforce until then); an
 * Observe posture not refreshed for 24 h falls back to Enforce. No per-agent
 * posture (`null`) means the engine default, which is Enforce. Enforce →
 * Observe always waits for a second approver; a pending change (agent read
 * `pending_posture_change`) stays visible after a reload, not just as a toast.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { Clock, Eye, Info, ShieldCheck } from "lucide-react"

import { PermissionGate } from "@/components/permission-gate"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { api } from "@/lib/api"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { cn } from "@/lib/utils"

type Choice = "observe" | "enforce"

const OPTIONS: { choice: Choice; label: string; icon: typeof Eye; line: string }[] = [
  {
    choice: "observe",
    label: "Observe",
    icon: Eye,
    // R01 semantics: Observe softens every policy deny on the endpoint. The
    // exceptions (kill switch, fail-closed engine states) live in the info
    // popover — §2 Principle 1: explainers go in a popover, not a paragraph
    // (issue #27).
    line: "Policy denies don't block — commands that aren't allowed run anyway and are logged with the reason.",
  },
  {
    choice: "enforce",
    label: "Enforce",
    icon: ShieldCheck,
    line: "Only allowed commands run; everything else is blocked.",
  },
]

/** What Observe still blocks (R01). Shown in the card's (i) popover. */
export const OBSERVE_EXCEPTIONS: readonly string[] = [
  "A suspended or deactivated agent stays blocked.",
  "The engine stays in Enforce until it has loaded the policy.",
  "Observe falls back to Enforce if the engine can't sync for 24 hours.",
]

export function endpointPostureQueryKey(agentId: string) {
  return ["agent", agentId] as const
}

export function EndpointPostureCard({
  wsId,
  pId,
  agentId,
}: {
  wsId: string
  pId: string
  agentId: string
}) {
  const qc = useQueryClient()

  const agentQ = useQuery({
    queryKey: endpointPostureQueryKey(agentId),
    queryFn: () => api.agents.getById(agentId),
    enabled: !!agentId,
    // U6: was 15s — matches the rest of project-home's ~30s polling
    // cadence; `refetchIntervalInBackground` defaults to false (TanStack
    // v5), so this already pauses while the tab is hidden.
    staleTime: 30_000,
    refetchInterval: 30_000,
  })
  // H3: the agent read carries the open posture revision (Task H2
  // `pending_posture_change`) — no revision-title matching.
  const pending = agentQ.data?.pending_posture_change ?? null

  const raw = agentQ.data?.governance_posture ?? null
  // I-2: no override ⇒ the endpoint enforces (default). Never render it as a
  // softer "inherit" state — the operator must see that blocking is on.
  const posture: Choice = raw === "observe" ? "observe" : "enforce"

  const update = useMutation({
    mutationFn: (choice: Choice) => api.agents.update(wsId, pId, agentId, { governance_posture: choice }),
    onSuccess: (res, choice) => {
      const label = choice === "observe" ? "Observe" : "Enforce"
      handleProposalOutcome(res, {
        wsId,
        pId,
        verbApplied: `Posture set to ${label}`,
        verbQueued: `Switch to ${label} is waiting for a second approver`,
        onApplied: () => {
          qc.invalidateQueries({ queryKey: endpointPostureQueryKey(agentId) })
          qc.invalidateQueries({ queryKey: ["agents"] })
        },
      })
      qc.invalidateQueries({ queryKey: endpointPostureQueryKey(agentId) })
    },
  })

  return (
    <section
      data-testid="endpoint-posture-card"
      aria-labelledby="endpoint-posture-title"
      className="space-y-3 border border-border bg-card px-4 py-3.5"
    >
      <div className="flex items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-1.5">
          {/* Issue #27 / §2 P2: sentence-case card title, no uppercase eyebrow. */}
          <h2 id="endpoint-posture-title" className="text-subhead font-semibold text-foreground">
            Posture
          </h2>
          <Popover>
            <PopoverTrigger
              render={
                <button
                  type="button"
                  aria-label="About Observe and Enforce"
                  data-testid="endpoint-posture-info"
                  className="inline-flex size-5 shrink-0 items-center justify-center rounded-full text-fg-tertiary outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                />
              }
            >
              <Info aria-hidden className="size-3.5" />
            </PopoverTrigger>
            <PopoverContent
              align="start"
              className="w-80 text-body text-fg-secondary"
              data-testid="endpoint-posture-info-content"
            >
              <p>
                Under Observe, commands that aren&apos;t allowed still run and are logged with the
                reason, so you can review them before you enforce. Observe still blocks in these cases:
              </p>
              <ul className="list-disc space-y-1 pl-4">
                {OBSERVE_EXCEPTIONS.map(line => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </PopoverContent>
          </Popover>
        </div>
        <span className="text-meta text-muted-foreground" data-testid="endpoint-posture-current">
          {agentQ.isLoading ? "…" : raw === "observe" ? "Observe" : raw === "enforce" ? "Enforce" : "Enforce (default)"}
        </span>
      </div>

      <div
        role="radiogroup"
        aria-label="Command posture"
        data-testid="endpoint-posture-toggle"
        className="grid grid-cols-1 gap-1.5 sm:grid-cols-2"
      >
        {OPTIONS.map(opt => {
          const current = posture === opt.choice
          const Icon = opt.icon
          return (
            <PermissionGate
              key={opt.choice}
              minRole="admin"
              fallback={
                <div
                  className={cn("border px-3 py-2", current ? "border-foreground/40" : "border-border opacity-60")}
                  data-testid={`endpoint-posture-${opt.choice}-readonly`}
                >
                  <span className="flex items-center gap-1.5 text-body font-medium">
                    <Icon className="size-3.5" /> {opt.label}
                  </span>
                  <span className="text-meta text-muted-foreground">{opt.line}</span>
                </div>
              }
            >
              <button
                type="button"
                role="radio"
                aria-checked={current}
                data-testid={`endpoint-posture-${opt.choice}`}
                disabled={agentQ.isLoading || update.isPending || current || !!pending}
                onClick={() => update.mutate(opt.choice)}
                className={cn(
                  "flex flex-col items-start gap-0.5 border px-3 py-2 text-left transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring",
                  current
                    ? "border-foreground/50 bg-muted/40"
                    : "border-border hover:border-foreground/30 hover:bg-muted/20 disabled:opacity-60",
                )}
              >
                <span className="flex items-center gap-1.5 text-body font-medium">
                  <Icon className="size-3.5" aria-hidden /> {opt.label}
                  {current && <span className="sr-only">(current)</span>}
                </span>
                <span className="text-meta text-muted-foreground">{opt.line}</span>
              </button>
            </PermissionGate>
          )
        })}
      </div>

      {pending && (
        <p
          role="status"
          data-testid="endpoint-posture-pending"
          className="flex items-center gap-1.5 text-meta"
          style={{ color: "var(--audit-outcome-flag)" }}
        >
          <Clock className="size-3.5" aria-hidden />
          A switch to {pending.to === "observe" ? "Observe" : pending.to === "enforce" ? "Enforce" : "the default posture"} is
          waiting for a second approver.
          <Link
            href={`/workspaces/${wsId}/projects/${pId}/revisions/${pending.revision_id}`}
            className="underline underline-offset-2"
          >
            Review
          </Link>
        </p>
      )}
      {!pending && posture === "enforce" && (
        <p className="text-meta text-muted-foreground" data-testid="endpoint-posture-second-approver-note">
          Switching to Observe needs a second approver.
        </p>
      )}
      {update.isError && (
        <p role="alert" className="text-meta" style={{ color: "var(--audit-outcome-deny)" }} data-testid="endpoint-posture-error">
          {update.error instanceof Error ? update.error.message : "Couldn't change the posture."}
        </p>
      )}
    </section>
  )
}
