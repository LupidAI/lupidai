"use client"

/**
 * Policies → Shell commands: a structured editor for which shell commands an
 * endpoint agent may run, so nobody has to hand-write Cedar to grant
 * `journalctl` or `systemctl status`.
 *
 *   - Allowed now: the agent's managed `// lupid:allowed-commands` block
 *     (removable), hand-written shell permits (read-only — edit in Cedar) and
 *     commands named in forbid rules (always blocked).
 *   - Add: commands already seen from this agent (one click), or any command
 *     looked up with "Test a command" (parsed, tiered, staged).
 *   - Changes are staged locally, then reviewed in the same confirmation
 *     dialog as the home-page Allow: exact Cedar diff, risk acknowledgement,
 *     self-approve vs second approver. Pure additions of observed, allowable
 *     commands go through the server's Allow route (can self-approve);
 *     anything else (removals, not-yet-observed commands) is proposed as a
 *     policy revision. Removals are never self-approved.
 *   - "Test a command" can run against the live policy or against the
 *     staged changes before anything is submitted.
 *
 * Hard-floor and uncatalogued commands are never stageable here.
 */

import { Fragment, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Ban, Lock, Minus, Plus, Undo2 } from "lucide-react"

import { Button } from "@/components/ui/button"
import { PermissionGate } from "@/components/permission-gate"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import {
  allowForbidOverlap,
  describeAction,
  findAllowedBlock,
  forbiddenShellRules,
  handWrittenShellPermits,
  humanAction,
  isSafeAction,
  isWildcardAction,
  previewAllow,
  previewRemove,
  summarizeWildcards,
  type ShellTier,
} from "@/lib/shell-commands"
import { observedCommandsQueryKey } from "./endpoint-commands-section"
import { CatalogBrowser, useShellCatalog } from "./catalog-browser"
import { ShellChangeDialog, type ShellChangeItem } from "./shell-change-dialog"
import { Eyebrow, ShellActionLabel, TierBadge } from "./shell-ui"
import { TestCommandBox, type StageableCommand } from "./test-command-box"

export function ShellCommandsTab({
  wsId,
  pId,
  agentId,
  agentName,
  livePolicy,
  policyLoading = false,
  editorDraft,
  editorDirty = false,
  onSubmitted,
}: {
  wsId: string
  pId: string
  agentId: string
  agentName?: string
  /** Live policy text for the agent (`null` = no policy file). */
  livePolicy: string | null
  /** `true` while the live policy is still loading (m-9). */
  policyLoading?: boolean
  /** The raw Cedar editor's unsaved text, if dirty. */
  editorDraft?: string | null
  /**
   * The raw Cedar editor has unsaved edits (I-6). Structured changes are
   * built on the LIVE policy, so submitting now would silently diverge from
   * (and later be overwritten by) the editor draft — block it.
   */
  editorDirty?: boolean
  /** Called after a structured change was accepted by the server. */
  onSubmitted?: () => void
}) {
  const { isAdmin } = useAuth()
  const [adds, setAdds] = useState<ShellChangeItem[]>([])
  const [removes, setRemoves] = useState<string[]>([])
  const [dialogOpen, setDialogOpen] = useState(false)
  // Staged changes clear only when the dialog closes after a successful
  // submit, so the dialog keeps showing what was sent.
  const [submitted, setSubmitted] = useState(false)

  const observedQ = useQuery({
    queryKey: observedCommandsQueryKey(wsId, pId),
    queryFn: () => api.endpointCommands.observed(wsId, pId, { since: "7d" }),
    // U6: 30s matches `EndpointCommandsSection`'s interval for the same
    // query key (`observedCommandsQueryKey`) — was 15s.
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    retry: false,
  })
  const observed = useMemo(
    () => (observedQ.data?.actions ?? []).filter(r => r.agent_id === agentId && r.bin !== null),
    [observedQ.data, agentId],
  )
  const catalogQ = useShellCatalog()
  // R95-9 — tier per action: observed rows first (they carry the effective
  // tier for this agent), then the shell catalog the page already loads, so
  // hand-written / never-observed commands still show their risk badge.
  const tierOf = useMemo(() => {
    const m = new Map<string, { tier: ShellTier; customized: boolean }>()
    for (const e of catalogQ.data?.entries ?? []) {
      m.set(e.action, { tier: e.tier, customized: e.tier_source === "override" })
    }
    for (const r of observed) m.set(r.action, { tier: r.tier, customized: r.tier_source === "override" })
    return m
  }, [observed, catalogQ.data])

  const live = livePolicy ?? ""
  const managed = findAllowedBlock(live, agentId)?.actions ?? []
  const handWritten = handWrittenShellPermits(live, agentId)
  const forbidRules = forbiddenShellRules(live)

  // UX-21: "Allowed now" grouped by shell tool (Bash, bash, exec_command, …),
  // wildcards first within a group so "Any command" leads.
  // An action can be in both the managed block and a hand-written permit. It
  // renders once (as the removable managed row) but keeps the hand-written
  // hint: removing it here only edits the managed block, so the hand-written
  // permit still allows the command.
  const handWrittenSet = new Set(handWritten)
  const allowedRows = [
    ...managed.map(action => ({ action, kind: "managed" as const })),
    ...handWritten.filter(a => !managed.includes(a)).map(action => ({ action, kind: "handwritten" as const })),
  ]
  const allowedGroups: { tool: string | null; rows: typeof allowedRows }[] = []
  for (const row of allowedRows) {
    const tool = describeAction(row.action).tool
    let g = allowedGroups.find(x => x.tool === tool)
    if (!g) {
      g = { tool, rows: [] }
      allowedGroups.push(g)
    }
    g.rows.push(row)
  }
  for (const g of allowedGroups) {
    g.rows.sort((x, y) => Number(isWildcardAction(y.action)) - Number(isWildcardAction(x.action)))
  }
  // A single tool's group needs no header unless it's a wildcard row
  // (the header then says which tool "Any command" is via).
  const showGroupHeaders =
    allowedGroups.length > 1 || allowedRows.some(r => isWildcardAction(r.action))
  const forbidWins = allowForbidOverlap(
    allowedRows.map(r => r.action),
    forbidRules.flatMap(r => r.actions),
  )

  const addSet = new Set(adds.map(a => a.action))
  const allowedNow = new Set([...managed, ...handWritten])
  const removeSet = new Set(removes)
  const quickPicks = observed.filter(r => r.allowable && !addSet.has(r.action))

  const stage = (c: ShellChangeItem) => {
    // m-6: ids the server can't embed in Cedar are never staged.
    if (!isSafeAction(c.action)) return
    setAdds(prev => (prev.some(p => p.action === c.action) ? prev : [...prev, c]))
  }
  const unstage = (action: string) => setAdds(prev => prev.filter(p => p.action !== action))
  const toggleRemove = (action: string) =>
    setRemoves(prev => (prev.includes(action) ? prev.filter(a => a !== action) : [...prev, action]))

  // Draft = live + staged changes (what "With my changes" tests against).
  const stagedDraft = useMemo(() => {
    if (adds.length === 0 && removes.length === 0) return null
    let text = live
    if (removes.length > 0) text = previewRemove(text, agentId, removes)?.proposed ?? text
    if (adds.length > 0) text = previewAllow(text, agentId, adds.map(a => a.action)).proposed
    return text
  }, [live, agentId, adds, removes])

  const observedAllowable = new Set(observed.filter(r => r.allowable).map(r => r.action))
  const via: "allow" | "propose" =
    removes.length === 0 && adds.length > 0 && adds.every(a => observedAllowable.has(a.action)) ? "allow" : "propose"
  const baseShellDenied = (observedQ.data?.actions ?? []).some(
    r => r.agent_id === agentId && r.bin === null && r.current_verdict?.decision === "deny",
  )
  const pendingCount = adds.length + removes.length
  // Staged removals a hand-written permit still allows after submit.
  const stillAllowed = removes.filter(a => handWrittenSet.has(a))

  return (
    <div className="space-y-5" data-testid="shell-commands-tab">
      <p className="text-meta text-muted-foreground">
        Grant shell commands to this agent without writing Cedar. Every change shows its risk and the exact policy
        diff before it is submitted.
      </p>

      {/* Allowed now */}
      <section className="space-y-2" aria-labelledby="shell-allowed-title" data-testid="shell-allowed">
        <Eyebrow>
          <span id="shell-allowed-title">Allowed now</span>
        </Eyebrow>
        {policyLoading ? (
          <div className="h-16 animate-pulse bg-muted/40" data-testid="shell-allowed-loading" aria-busy="true" />
        ) : livePolicy === null ? (
          <p className="text-meta text-muted-foreground">This agent has no policy yet.</p>
        ) : managed.length === 0 && handWritten.length === 0 ? (
          <p className="text-meta text-muted-foreground" data-testid="shell-allowed-empty">
            No individual shell commands are allowed yet.
          </p>
        ) : (
          <ul className="divide-y divide-border/40 border border-border">
            {allowedGroups.map(g => (
              <Fragment key={g.tool ?? "__other"}>
                {showGroupHeaders && (
                  <li
                    className="flex items-center gap-1.5 bg-surface-2 px-3 py-1 text-meta text-fg-secondary"
                    data-testid={`shell-allowed-group-${g.tool ?? "other"}`}
                  >
                    {g.tool ? (
                      <>
                        Via <code className="font-mono text-foreground">{g.tool}</code>
                      </>
                    ) : (
                      "Other"
                    )}
                    <span className="text-fg-tertiary">
                      · {g.rows.length} rule{g.rows.length === 1 ? "" : "s"}
                    </span>
                  </li>
                )}
                {g.rows.map(({ action: a, kind }) => {
                  const d = describeAction(a)
                  const t = tierOf.get(a)
                  // A wildcard grants every command it covers — always High.
                  const badge = d.wildcard ? <TierBadge tier="high" /> : t && <TierBadge tier={t.tier} customized={t.customized} />
                  if (kind === "managed") {
                    const marked = removeSet.has(a)
                    // Also granted by a hand-written permit: Remove only edits
                    // the managed block, so the command stays allowed.
                    const alsoHandWritten = handWrittenSet.has(a)
                    return (
                      <li key={a} className="flex flex-wrap items-center gap-x-2 gap-y-1 px-3 py-1.5" data-testid={`shell-allowed-${a}`}>
                        <ShellActionLabel
                          action={a}
                          short={showGroupHeaders}
                          className={marked && !alsoHandWritten ? "line-through opacity-60" : undefined}
                        />
                        {badge}
                        {marked &&
                          (alsoHandWritten ? (
                            <span
                              className="text-meta"
                              style={{ color: "var(--audit-outcome-flag)" }}
                              data-testid={`shell-remove-still-allowed-${a}`}
                            >
                              leaves the managed list · still allowed by the hand-written rule
                            </span>
                          ) : (
                            <span className="text-meta" style={{ color: "var(--audit-outcome-deny)" }}>
                              will be removed
                            </span>
                          ))}
                        {alsoHandWritten && (
                          <span
                            className="ml-auto flex min-w-0 items-center gap-1 text-meta text-muted-foreground"
                            data-testid={`shell-allowed-handwritten-${a}`}
                          >
                            <Lock className="size-3 shrink-0" aria-hidden /> also a hand-written rule · edit in Cedar
                          </span>
                        )}
                        <PermissionGate minRole="admin">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className={alsoHandWritten ? "h-6 text-meta" : "ml-auto h-6 text-meta"}
                            onClick={() => toggleRemove(a)}
                            aria-label={
                              marked
                                ? `Keep ${d.label}`
                                : alsoHandWritten
                                  ? `Remove ${d.label} from the managed list (a hand-written rule still allows it)`
                                  : `Remove ${d.label}`
                            }
                            title={
                              alsoHandWritten && !marked
                                ? "Removes it from the managed list only. A hand-written rule still allows this command — edit it in Cedar to block it."
                                : undefined
                            }
                            data-testid={`shell-remove-${a}`}
                          >
                            {marked ? <Undo2 className="size-3.5" /> : <Minus className="size-3.5" />}
                            {marked ? "Keep" : "Remove"}
                          </Button>
                        </PermissionGate>
                      </li>
                    )
                  }
                  return (
                    <li key={a} className="flex flex-wrap items-center gap-x-2 gap-y-1 px-3 py-1.5" data-testid={`shell-handwritten-${a}`}>
                      <ShellActionLabel action={a} short={showGroupHeaders} />
                      {badge}
                      <span className="ml-auto flex min-w-0 items-center gap-1 text-meta text-muted-foreground">
                        <Lock className="size-3 shrink-0" aria-hidden /> hand-written rule · edit in Cedar
                      </span>
                    </li>
                  )
                })}
              </Fragment>
            ))}
          </ul>
        )}
        {forbidRules.length > 0 && (
          <div className="space-y-1 text-meta text-muted-foreground" data-testid="shell-forbidden">
            <p>Blocked by a forbid rule:</p>
            <ul className="space-y-1">
              {forbidRules.map((r, i) => {
                const concrete = r.actions.filter(a => !isWildcardAction(a))
                const wild = r.actions.filter(isWildcardAction)
                return (
                  <li key={i} className="flex items-start gap-1.5" data-testid={`shell-forbidden-rule-${i}`}>
                    <Ban aria-hidden className="mt-0.5 size-3 shrink-0" style={{ color: "var(--audit-outcome-deny)" }} />
                    <span>
                      {concrete.map((a, j) => (
                        <Fragment key={a}>
                          <code className="font-mono text-fg-secondary">{humanAction(a)}</code>
                          {j + 1 < concrete.length || wild.length > 0 ? ", " : ""}
                        </Fragment>
                      ))}
                      {wild.length > 0 && (
                        <span className="font-medium text-fg-secondary" title={wild.join(", ")}>
                          {summarizeWildcards(wild)}
                        </span>
                      )}{" "}
                      — {r.reason ?? "always"}
                    </span>
                  </li>
                )
              })}
            </ul>
          </div>
        )}
        {forbidWins && (
          <p className="text-meta text-fg-secondary" data-testid="shell-forbid-wins">
            Forbid rules always win: if an allow and a forbid both match a command, the command is blocked.
          </p>
        )}
      </section>

      {/* Add from observed */}
      <PermissionGate minRole="admin">
        <section className="space-y-2" aria-labelledby="shell-seen-title" data-testid="shell-quick-picks">
          <Eyebrow>
            <span id="shell-seen-title">Seen from this agent · not allowed yet</span>
          </Eyebrow>
          {quickPicks.length === 0 ? (
            <p className="text-meta text-muted-foreground">
              Nothing pending. Commands the agent tries (in Observe, or blocked) show up here.
            </p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {quickPicks.map(r => (
                <button
                  key={r.action}
                  type="button"
                  onClick={() =>
                    stage({ action: r.action, tier: r.tier, customized: r.tier_source === "override", example: r.catalog_example })
                  }
                  data-testid={`shell-pick-${r.action}`}
                  className="inline-flex items-center gap-1.5 border border-border px-2 py-1 text-meta hover:border-foreground/40 focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring"
                >
                  <Plus className="size-3" aria-hidden />
                  <code className="font-mono">{humanAction(r.action)}</code>
                  <TierBadge tier={r.tier} />
                </button>
              ))}
            </div>
          )}
        </section>
      </PermissionGate>

      {/* Catalog browser (H3) */}
      <CatalogBrowser
        catalog={catalogQ.data}
        isLoading={catalogQ.isLoading}
        error={catalogQ.error}
        canStage={isAdmin}
        staged={addSet}
        allowedNow={allowedNow}
        onToggle={e =>
          addSet.has(e.action)
            ? unstage(e.action)
            : stage({ action: e.action, tier: e.tier, customized: e.tier_source === "override", example: e.example_command })
        }
      />

      {/* Lookup / test */}
      <div className="border-t border-border pt-4">
        <TestCommandBox
          wsId={wsId}
          pId={pId}
          agentId={agentId}
          draftPolicy={stagedDraft ?? editorDraft ?? null}
          stagedActions={addSet}
          // m-5: viewers can test commands but never stage grants.
          onStage={
            isAdmin
              ? (c: StageableCommand) => stage({ action: c.action, tier: c.tier, example: c.example })
              : undefined
          }
        />
        <p className="mt-2 text-meta text-muted-foreground">
          Commands outside the catalog show as Unknown and can&apos;t be added here; their flags aren&apos;t checked by
          the parser. Ask a tenant Owner to classify them first.
        </p>
      </div>

      {/* Staged changes */}
      {pendingCount > 0 && (
        <section
          className="sticky bottom-0 space-y-2 border border-foreground/30 bg-card px-3 py-2.5 shadow-sm"
          data-testid="shell-staged"
          aria-label="Staged changes"
        >
          <div className="flex flex-wrap items-center gap-1.5">
            {adds.map(a => (
              <span key={a.action} className="inline-flex items-center gap-1 border border-border px-1.5 py-0.5 text-meta">
                <span style={{ color: "var(--audit-outcome-allow)" }}>+</span>
                <code className="font-mono">{humanAction(a.action)}</code>
                <button
                  type="button"
                  onClick={() => unstage(a.action)}
                  aria-label={`Unstage ${humanAction(a.action)}`}
                  className="text-muted-foreground hover:text-foreground"
                >
                  ×
                </button>
              </span>
            ))}
            {removes.map(a => (
              <span key={a} className="inline-flex items-center gap-1 border border-border px-1.5 py-0.5 text-meta">
                <span style={{ color: "var(--audit-outcome-deny)" }}>−</span>
                <code className={handWrittenSet.has(a) ? "font-mono" : "font-mono line-through"}>{humanAction(a)}</code>
                {handWrittenSet.has(a) && <span className="text-muted-foreground">(managed list only)</span>}
              </span>
            ))}
          </div>
          {stillAllowed.length > 0 && (
            <p className="text-meta" style={{ color: "var(--audit-outcome-flag)" }} data-testid="shell-staged-still-allowed">
              {stillAllowed.map(humanAction).join(", ")} {stillAllowed.length === 1 ? "stays" : "stay"} allowed by a
              hand-written rule after this change — edit the rule in Cedar to block{" "}
              {stillAllowed.length === 1 ? "it" : "them"}.
            </p>
          )}
          <div className="flex items-center justify-between gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setAdds([])
                setRemoves([])
              }}
              data-testid="shell-staged-clear"
            >
              Clear
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={editorDirty}
              aria-describedby={editorDirty ? "shell-staged-editor-dirty" : undefined}
              onClick={() => {
                setSubmitted(false)
                setDialogOpen(true)
              }}
              data-testid="shell-staged-review"
            >
              Review {pendingCount} change{pendingCount === 1 ? "" : "s"}
            </Button>
          </div>
          {editorDirty && (
            <p
              id="shell-staged-editor-dirty"
              className="text-meta"
              style={{ color: "var(--audit-outcome-flag)" }}
              data-testid="shell-staged-editor-dirty"
            >
              Save or discard your Cedar edits first — these changes are built on the live policy.
            </p>
          )}
        </section>
      )}

      {dialogOpen && (
        <ShellChangeDialog
          open={dialogOpen}
          onOpenChange={o => {
            setDialogOpen(o)
            if (!o && submitted) {
              setAdds([])
              setRemoves([])
              setSubmitted(false)
            }
          }}
          wsId={wsId}
          pId={pId}
          agentId={agentId}
          agentName={agentName}
          via={via}
          adds={adds}
          removes={removes}
          baseShellDenied={baseShellDenied}
          editorDirty={editorDirty}
          onDone={() => {
            setSubmitted(true)
            onSubmitted?.()
          }}
        />
      )}
    </div>
  )
}
