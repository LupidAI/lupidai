"use client"

/**
 * Observed commands — the "what did the agent try to run" ledger for one
 * endpoint agent, and the one-click path to allow the safe ones.
 *
 * Rows come from `GET …/endpoint/observed-commands` (Task C), already split
 * into concrete sub-actions (`journalctl`, `kubectl get`), tiered from the
 * versioned catalog (+ tenant overrides), with the live Cedar verdict and a
 * server-computed `allowable` flag. The UI never decides allowability on its
 * own: rows the server marks not-allowable show a disabled control with the
 * reason in plain words.
 *
 * The base shell row (`tool:bash`) is not a command; it is surfaced only as a
 * banner when the shell itself is denied (an Allow would be inert).
 * Unanalyzable calls get their own section with rephrasing guidance.
 */

import { useState } from "react"
import { Check, Info, Minus, Terminal } from "lucide-react"

import { Button } from "@/components/ui/button"
import { PermissionGate } from "@/components/permission-gate"
import { fmtRelative } from "@/lib/format"
import {
  humanAction,
  notAllowableCopy,
  observedStatus,
  TIER_TOKEN,
  unanalyzableReasonCopy,
  type ObservedCommand,
  type UnanalyzableCommand,
} from "@/lib/shell-commands"
import { cn } from "@/lib/utils"
import { ShellChangeDialog, type ShellChangeItem } from "./shell-change-dialog"
import { CommandText, Eyebrow, StatusChip, TierBadge } from "./shell-ui"

export interface ObservedCommandsPanelProps {
  wsId: string
  pId: string
  agentId: string
  agentName?: string
  rows: ObservedCommand[]
  unanalyzable: UnanalyzableCommand[]
  isLoading: boolean
  error: unknown
  truncated?: boolean
  posture?: "observe" | "enforce" | null
}

export function ObservedCommandsPanel({
  wsId,
  pId,
  agentId,
  agentName,
  rows,
  unanalyzable,
  isLoading,
  error,
  truncated,
  posture,
}: ObservedCommandsPanelProps) {
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [dialogOpen, setDialogOpen] = useState(false)
  // Snapshot at open: rows re-poll (and flip to "allowed") while the dialog
  // is still showing what was submitted.
  const [dialogItems, setDialogItems] = useState<ShellChangeItem[]>([])

  const baseRows = rows.filter(r => r.bin === null)
  const commandRows = rows
    .filter(r => r.bin !== null)
    .sort((a, b) => b.last_seen.localeCompare(a.last_seen))
  const baseShellDenied = baseRows.some(r => r.current_verdict?.decision === "deny")
  const allowableRows = commandRows.filter(r => r.allowable)
  const selectedRows = commandRows.filter(r => selected.has(r.action) && r.allowable)

  const toggle = (action: string) =>
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(action)) next.delete(action)
      else next.add(action)
      return next
    })
  const allSelected = allowableRows.length > 0 && allowableRows.every(r => selected.has(r.action))
  const toggleAll = () =>
    setSelected(allSelected ? new Set() : new Set(allowableRows.map(r => r.action)))

  return (
    <section
      data-testid="observed-commands-panel"
      aria-labelledby="observed-commands-title"
      className="border border-border/50 bg-card"
    >
      <header className="flex flex-wrap items-end justify-between gap-3 border-b border-border/50 px-4 py-3">
        {/* W3-T3: SectionCard-style header — sentence-case title row with the
            window as inline meta; no mono eyebrow (Principle 2). */}
        <div className="min-w-0 space-y-0.5">
          <h2 id="observed-commands-title" className="flex min-w-0 items-center gap-2 text-subhead font-semibold text-foreground">
            <Terminal className="size-4 shrink-0 text-fg-secondary" aria-hidden />
            Observed commands
            <span className="text-meta font-normal text-fg-secondary">· Last 7 days</span>
          </h2>
          <p className="max-w-2xl text-meta text-fg-secondary">
            What this agent tried to run, split into individual commands. Select the ones it should be able to
            run and allow them — risk is shown for each.
          </p>
        </div>
        <PermissionGate minRole="admin">
          <div className="flex items-center gap-3">
            <span className="text-meta tabular-nums text-muted-foreground" data-testid="observed-selected-count">
              {selectedRows.length > 0 ? `${selectedRows.length} selected` : `${allowableRows.length} can be allowed`}
            </span>
            <Button
              size="sm"
              data-testid="observed-allow-selected"
              disabled={selectedRows.length === 0}
              onClick={() => {
                setDialogItems(
                  selectedRows.map(r => ({
                    action: r.action,
                    tier: r.tier,
                    customized: r.tier_source === "override",
                    example: r.catalog_example,
                  })),
                )
                setDialogOpen(true)
              }}
            >
              Allow selected
            </Button>
          </div>
        </PermissionGate>
      </header>

      {baseShellDenied && (
        <div
          data-testid="observed-base-shell-denied"
          className="flex items-start gap-2 border-b border-border/50 px-4 py-2 text-meta"
          style={{ backgroundColor: "color-mix(in oklab, var(--audit-outcome-flag) 8%, transparent)" }}
        >
          <Info className="mt-0.5 size-3.5 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
          <span>
            The shell tool itself is not permitted for this agent, so even allowed commands are blocked at the
            endpoint. Permit the shell in Policies → Cedar first.
          </span>
        </div>
      )}

      {isLoading ? (
        <div className="space-y-1.5 p-4" data-testid="observed-commands-loading" aria-busy="true">
          {[0, 1, 2, 3].map(i => (
            <div key={i} className="h-10 animate-pulse bg-muted/40" />
          ))}
        </div>
      ) : error ? (
        <p className="px-4 py-6 text-body" style={{ color: "var(--audit-outcome-deny)" }} data-testid="observed-commands-error">
          Couldn&apos;t load observed commands. {error instanceof Error ? error.message : ""}
        </p>
      ) : commandRows.length === 0 && unanalyzable.length === 0 ? (
        <div className="space-y-2 px-4 py-8 text-center" data-testid="observed-commands-empty">
          <p className="text-body font-medium">No shell commands seen yet</p>
          <p className="mx-auto max-w-md text-meta text-muted-foreground">
            Commands appear here once the agent runs them through the shell.{" "}
            {posture === "observe"
              ? "This agent is in Observe mode, so its attempts are recorded — give it a task that needs the shell."
              : "Blocked attempts show up here too. Switch the agent to Observe to let every command run while it is recorded."}
          </p>
        </div>
      ) : (
        <div className="relative overflow-x-auto">
          <table className="w-full min-w-[760px] border-collapse text-left" data-testid="observed-commands-table">
            <caption className="sr-only">Observed shell commands for this agent</caption>
            <thead>
              <tr className="border-b border-border/50 text-eyebrow font-mono uppercase tracking-mono text-muted-foreground">
                <th scope="col" className="w-10 px-4 py-2">
                  <PermissionGate minRole="admin">
                    <input
                      type="checkbox"
                      aria-label="Select all commands that can be allowed"
                      checked={allSelected}
                      disabled={allowableRows.length === 0}
                      onChange={toggleAll}
                      data-testid="observed-select-all"
                      className="size-3.5 accent-[var(--primary)]"
                    />
                  </PermissionGate>
                </th>
                <th scope="col" className="px-2 py-2 font-normal">Command</th>
                <th scope="col" className="px-2 py-2 font-normal">Risk</th>
                <th scope="col" className="px-2 py-2 font-normal">Status</th>
                <th scope="col" className="px-2 py-2 text-right font-normal">Runs</th>
                <th scope="col" className="px-2 py-2 font-normal">Last seen</th>
                <th scope="col" className="px-2 py-2 pr-4 font-normal">Latest example</th>
              </tr>
            </thead>
            <tbody>
              {commandRows.map(r => (
                <ObservedRow
                  key={`${r.agent_id}-${r.action}`}
                  row={r}
                  posture={posture}
                  selected={selected.has(r.action)}
                  onToggle={() => toggle(r.action)}
                />
              ))}
            </tbody>
          </table>
          {truncated && (
            <p className="border-t border-border/50 px-4 py-2 text-meta text-muted-foreground">
              Showing the most recent commands only.
            </p>
          )}
        </div>
      )}

      {unanalyzable.length > 0 && <UnanalyzableSection rows={unanalyzable} />}

      {dialogOpen && (
        <ShellChangeDialog
          open={dialogOpen}
          onOpenChange={o => {
            setDialogOpen(o)
            if (!o) setSelected(new Set())
          }}
          wsId={wsId}
          pId={pId}
          agentId={agentId}
          agentName={agentName}
          via="allow"
          adds={dialogItems}
          baseShellDenied={baseShellDenied}
        />
      )}
    </section>
  )
}

function ObservedRow({
  row,
  posture,
  selected,
  onToggle,
}: {
  row: ObservedCommand
  posture?: "observe" | "enforce" | null
  selected: boolean
  onToggle: () => void
}) {
  const status = observedStatus(row, posture)
  const reason = row.allowable ? null : notAllowableCopy(row.not_allowable_reason)
  const reasonId = `observed-reason-${row.action.replace(/[^a-zA-Z0-9_-]/g, "_")}`
  const hardFloorPermitted = row.hard_floor && row.current_verdict?.decision === "allow"
  return (
    <tr
      data-testid={`observed-row-${row.action}`}
      data-allowable={row.allowable ? "true" : "false"}
      className={cn(
        "border-b border-border/30 align-top transition-colors",
        selected ? "bg-primary/[0.05]" : "hover:bg-muted/30",
      )}
    >
      <td className="relative px-4 py-2.5">
        {/* Tier rail: the row's risk, readable at a glance down the column. */}
        <span aria-hidden className="absolute inset-y-0 left-0 w-[3px]" style={{ backgroundColor: TIER_TOKEN[row.tier] }} />
        <PermissionGate minRole="admin">
          {row.allowable ? (
            <input
              type="checkbox"
              checked={selected}
              onChange={onToggle}
              aria-label={`Select ${humanAction(row.action)} to allow`}
              data-testid={`observed-select-${row.action}`}
              className="size-3.5 accent-[var(--primary)]"
            />
          ) : status === "allowed" ? (
            <Check className="size-3.5" style={{ color: "var(--audit-outcome-allow)" }} aria-label="Already allowed" />
          ) : (
            <input
              type="checkbox"
              disabled
              aria-label={`${humanAction(row.action)} cannot be allowed`}
              aria-describedby={reasonId}
              data-testid={`observed-select-${row.action}`}
              className="size-3.5 cursor-not-allowed opacity-40"
            />
          )}
        </PermissionGate>
      </td>
      <td className="px-2 py-2.5">
        <div className="flex flex-col gap-0.5">
          <code className="font-mono text-body font-medium text-foreground">{humanAction(row.action)}</code>
          {row.catalog_example && row.allowable && (
            <span className="text-meta text-muted-foreground">
              accepted form <code className="font-mono text-foreground/75">{row.catalog_example}</code>
            </span>
          )}
          {reason && status !== "allowed" && (
            <span id={reasonId} className="flex items-center gap-1 text-meta text-muted-foreground" data-testid={`observed-reason-${row.action}`}>
              <Minus className="size-3 shrink-0" aria-hidden />
              {reason}
            </span>
          )}
          {hardFloorPermitted && (
            <span className="text-meta" style={{ color: "var(--audit-outcome-deny)" }} data-testid={`observed-floor-permitted-${row.action}`}>
              A hand-written rule permits a never-allowed command — review the Cedar policy.
            </span>
          )}
        </div>
      </td>
      <td className="px-2 py-2.5">
        <TierBadge tier={row.tier} customized={row.tier_source === "override"} testId={`observed-tier-${row.action}`} />
      </td>
      <td className="px-2 py-2.5">
        <StatusChip kind={status} testId={`observed-status-${row.action}`} />
      </td>
      <td className="px-2 py-2.5 text-right font-mono text-meta tabular-nums text-muted-foreground">
        {row.count.toLocaleString()}
      </td>
      <td className="whitespace-nowrap px-2 py-2.5 text-meta text-muted-foreground">
        <time dateTime={row.last_seen} title={row.last_seen}>{fmtRelative(row.last_seen)}</time>
      </td>
      <td className="max-w-[280px] px-2 py-2.5 pr-4">
        {row.example_command_redacted ? (
          <CommandText text={row.example_command_redacted} max={48} />
        ) : (
          <span className="text-meta text-muted-foreground">—</span>
        )}
      </td>
    </tr>
  )
}

function UnanalyzableSection({ rows }: { rows: UnanalyzableCommand[] }) {
  return (
    <div className="border-t border-border/50 px-4 py-3" data-testid="observed-unanalyzable">
      <div className="flex flex-wrap items-baseline gap-2">
        <Eyebrow>Could not be analyzed · always blocked</Eyebrow>
        <span className="text-meta tabular-nums text-muted-foreground">
          {rows.reduce((n, r) => n + r.count, 0).toLocaleString()} attempts
        </span>
      </div>
      <ul className="mt-2 space-y-1.5">
        {rows.map(r => {
          const copy = unanalyzableReasonCopy(r.reason, r.example_command_redacted)
          return (
            <li
              key={`${r.agent_id}-${r.tool}-${r.reason}`}
              className="flex flex-wrap items-start gap-x-3 gap-y-1 border border-dashed border-border/60 px-3 py-1.5"
              data-testid="observed-unanalyzable-row"
            >
              <div className="min-w-0 flex-1 space-y-0.5">
                <span className="block text-meta font-medium">{copy.message}</span>
                {copy.hint && (
                  <span className="block text-meta text-muted-foreground" data-testid="observed-unanalyzable-hint">
                    {copy.hint}
                  </span>
                )}
                {r.example_command_redacted && <CommandText text={r.example_command_redacted} max={56} />}
              </div>
              <span className="ml-auto shrink-0 text-meta tabular-nums text-muted-foreground">
                {r.count}× · {fmtRelative(r.last_seen)}
              </span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
