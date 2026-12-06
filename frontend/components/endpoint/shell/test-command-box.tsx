"use client"

/**
 * Test a command — type a shell line exactly as the agent would run it and
 * see, per command, whether it would be allowed and why (Task F
 * `POST …/policies/simulate-shell`). Runs against the live policy, or against
 * the operator's unsaved draft (Admin only) before anything is submitted.
 *
 * Replays central Cedar + the command parser only; endpoint-only fences are
 * not simulated (the server's `note` says so and is shown verbatim).
 */

import { useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { AlertTriangle, CheckCircle2, Loader2, Play, Plus, XCircle } from "lucide-react"

import { Button } from "@/components/ui/button"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { humanAction, unanalyzableReasonCopy, type ShellTier, type SimulateShellResponse } from "@/lib/shell-commands"
import { cn } from "@/lib/utils"
import { Eyebrow, TierBadge } from "./shell-ui"

function denyCopy(kind: string | null | undefined): string {
  switch (kind) {
    case "forbid":
      return "blocked by a forbid rule"
    case "default_deny":
      return "not allowed yet"
    case "hard_floor":
      return "never allowed"
    case "no_policy":
      return "agent has no policy"
    case "error":
      return "policy failed to evaluate"
    default:
      return kind ? kind.replace(/_/g, " ") : "denied"
  }
}

export interface StageableCommand {
  action: string
  tier: ShellTier
  example: string | null
}

export function TestCommandBox({
  wsId,
  pId,
  agentId,
  draftPolicy,
  onStage,
  stagedActions,
}: {
  wsId: string
  pId: string
  agentId: string
  /** The proposed policy text; when set the operator can test against it. */
  draftPolicy?: string | null
  /** When set, "not allowed yet" commands can be staged for allowing. */
  onStage?: (cmd: StageableCommand) => void
  stagedActions?: Set<string>
}) {
  const { isAdmin } = useAuth()
  const [command, setCommand] = useState("")
  const [source, setSource] = useState<"live" | "draft">("live")
  const canDraft = isAdmin && draftPolicy != null
  const useDraft = canDraft && source === "draft"

  const run = useMutation({
    mutationFn: (): Promise<SimulateShellResponse> =>
      api.endpointCommands.simulate(wsId, pId, {
        agent_id: agentId,
        command,
        ...(useDraft && draftPolicy != null ? { policy_source: draftPolicy } : {}),
      }),
  })
  const res = run.data

  return (
    <section className="space-y-3" data-testid="test-command-box" aria-labelledby="test-command-title">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <Eyebrow>
          <span id="test-command-title">Test a command</span>
        </Eyebrow>
        {canDraft && (
          <div role="radiogroup" aria-label="Policy to test against" className="flex text-meta">
            {(["live", "draft"] as const).map(s => (
              <button
                key={s}
                type="button"
                role="radio"
                aria-checked={source === s}
                onClick={() => {
                  if (s !== source) run.reset()
                  setSource(s)
                }}
                data-testid={`test-command-source-${s}`}
                className={cn(
                  "border px-2 py-0.5 first:border-r-0",
                  source === s ? "border-foreground/50 bg-muted/50 text-foreground" : "border-border text-muted-foreground",
                )}
              >
                {s === "live" ? "Live policy" : "With my changes"}
              </button>
            ))}
          </div>
        )}
      </div>
      <form
        className="flex gap-2"
        onSubmit={e => {
          e.preventDefault()
          if (command.trim()) run.mutate()
        }}
      >
        <label htmlFor="test-command-input" className="sr-only">
          Command to test
        </label>
        <input
          id="test-command-input"
          value={command}
          onChange={e => {
            setCommand(e.target.value)
            // P-5 / R95-5 — the verdict belongs to the command that was
            // tested; editing or clearing the input drops it.
            if (run.data || run.isError) run.reset()
          }}
          // W6P-T6: short enough to show whole in the narrow side panel
          // (the longer example was clipped mid-flag at 1440px).
          placeholder="journalctl -u nginx"
          spellCheck={false}
          autoComplete="off"
          maxLength={8192}
          data-testid="test-command-input"
          className="min-w-0 flex-1 border border-border bg-background px-2.5 py-1.5 font-mono text-body focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring"
        />
        <Button type="submit" size="sm" disabled={!command.trim() || run.isPending} data-testid="test-command-run">
          {run.isPending ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Play className="mr-1.5 size-3.5" />}
          Test
        </Button>
      </form>

      {run.isError && (
        <p role="alert" className="text-meta" style={{ color: "var(--audit-outcome-deny)" }} data-testid="test-command-error">
          {run.error instanceof Error ? run.error.message : "Test failed."}
        </p>
      )}

      {res && (
        <div className="space-y-2" data-testid="test-command-result" aria-live="polite">
          <div
            className="flex items-center gap-2 border px-3 py-2 text-body"
            data-testid="test-command-overall"
            data-overall={res.overall}
            style={{ borderColor: res.overall === "allow" ? "var(--audit-outcome-allow)" : "var(--audit-outcome-deny)" }}
          >
            {res.overall === "allow" ? (
              <CheckCircle2 className="size-4" style={{ color: "var(--audit-outcome-allow)" }} aria-hidden />
            ) : (
              <XCircle className="size-4" style={{ color: "var(--audit-outcome-deny)" }} aria-hidden />
            )}
            <span className="font-medium">{res.overall === "allow" ? "Would run" : "Would be blocked"}</span>
            <span className="text-meta text-muted-foreground">
              against {useDraft ? "your changes" : "the live policy"}
            </span>
          </div>

          {res.unanalyzable_reason && (() => {
            const copy = unanalyzableReasonCopy(res.unanalyzable_reason, command)
            return (
              <p className="text-meta" data-testid="test-command-unanalyzable">
                Can&apos;t be analyzed ({copy.message}) — always blocked.
                {copy.hint && <span data-testid="test-command-unanalyzable-hint"> {copy.hint}</span>}
              </p>
            )
          })()}
          {res.base_action.verdict !== "allow" && !res.unanalyzable_reason && (
            <p className="text-meta" style={{ color: "var(--audit-outcome-flag)" }} data-testid="test-command-base-denied">
              The shell itself (<code className="font-mono">{res.base_action.action}</code>) isn&apos;t permitted, so
              nothing runs until it is.
            </p>
          )}

          {res.commands.length > 0 && (
            <ul className="divide-y divide-border/40 border border-border" data-testid="test-command-breakdown">
              {res.commands.map((c, i) => {
                const stageable =
                  !!onStage && c.verdict !== "allow" && c.deny_kind === "default_deny" && !c.hard_floor && c.tier !== "unknown"
                const staged = stagedActions?.has(c.action) ?? false
                return (
                  <li
                    key={`${c.action}-${i}`}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5"
                    data-testid={`test-command-row-${c.action}`}
                  >
                    <code className="font-mono text-body font-medium">{humanAction(c.action)}</code>
                    <TierBadge tier={c.tier} customized={c.tier_source === "override"} />
                    <span
                      className="text-meta"
                      style={{ color: c.verdict === "allow" ? "var(--audit-outcome-allow)" : "var(--audit-outcome-deny)" }}
                    >
                      {c.verdict === "allow" ? "allowed" : denyCopy(c.deny_kind)}
                    </span>
                    {c.hard_floor && c.verdict === "allow" && (
                      <span className="flex items-center gap-1 text-meta" style={{ color: "var(--audit-outcome-deny)" }}>
                        <AlertTriangle className="size-3" aria-hidden /> never-allowed command permitted by a hand-written rule
                      </span>
                    )}
                    {c.tier === "unknown" && (
                      <span className="text-meta text-muted-foreground">not in catalog · no flag protection</span>
                    )}
                    {stageable && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="ml-auto h-6 text-meta"
                        disabled={staged}
                        onClick={() => onStage?.({ action: c.action, tier: c.tier, example: c.catalog_example })}
                        data-testid={`test-command-stage-${c.action}`}
                      >
                        <Plus className="mr-1 size-3" /> {staged ? "Staged" : "Add to allowed"}
                      </Button>
                    )}
                  </li>
                )
              })}
            </ul>
          )}
          {res.note && <p className="text-meta text-muted-foreground">{res.note}</p>}
        </div>
      )}
    </section>
  )
}
