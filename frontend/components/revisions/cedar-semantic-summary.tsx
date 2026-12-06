/**
 * Task I — readable review of a Cedar policy change.
 *
 * Renders the server-computed `CedarSemanticDiff` (`GET /revisions/:id/diff`
 * → `semantic`) as plain language FIRST — "This change adds 2 commands for
 * agent 1a2b3c4d: journalctl (Low), systemctl status (Low)" — with a red
 * "Widens access" / green "Narrows access" chip, removed blocks (forbids)
 * called out as dangerous, then the unified Cedar text diff.
 *
 * The server is the source of truth for tiers and direction; this component
 * only formats. An unanalysable change is shown as such, never as "no effect".
 */
"use client"

import { createContext, useContext, type ReactNode } from "react"
import { AlertTriangle, ShieldOff } from "lucide-react"

import { Chip, type ChipTone } from "@/components/chip"
import { AccessChangeChip } from "@/components/revisions/access-change-chip"
import { cn } from "@/lib/utils"
import type {
  CedarActionSummary,
  CedarPolicyChange,
  CedarSemanticDiff,
} from "@/lib/types"

/**
 * `tool:bash:systemctl:status` → `systemctl status`; `*` → `all actions`;
 * `tool:bash` / `tool:bash:*` → `all bash commands`;
 * `tool:bash:git:*` → `git (all subcommands)`.
 */
export function commandLabel(action: string): string {
  if (action === "*") return "all actions"
  const shell = /^tool:([^:*]+)(?::\*)?$/.exec(action)
  if (shell) return `all ${shell[1]} commands`
  const bin = /^tool:[^:*]+:([^:*]+):\*$/.exec(action)
  if (bin) return `${bin[1]} (all subcommands)`
  const m = /^tool:[^:]+:(.+)$/.exec(action)
  if (m) return m[1].split(":").join(" ")
  return action
}

const TIER_LABEL: Record<string, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  unknown: "Unknown",
}

function tierTone(a: CedarActionSummary): ChipTone {
  if (a.hard_floor || a.all_commands) return "danger"
  switch (a.tier) {
    case "low":
      return "ok"
    case "medium":
      return "warn"
    case "high":
    case "unknown":
      return "danger"
    default:
      return "muted"
  }
}

function tierText(a: CedarActionSummary): string | null {
  if (a.all_commands) return "High · all commands"
  if (a.hard_floor) return "hard floor"
  if (!a.tier) return null
  return TIER_LABEL[a.tier] ?? a.tier
}

function actionPhrase(a: CedarActionSummary): string {
  const t = tierText(a)
  return t ? `${commandLabel(a.action)} (${t})` : commandLabel(a.action)
}

/**
 * U2 (R-5) — agent id → name, supplied by the page that knows the project's
 * agents. Absent names fall back to the short id.
 */
const AgentNamesContext = createContext<Record<string, string>>({})

export function AgentNamesProvider({
  names,
  children,
}: {
  names: Record<string, string>
  children: ReactNode
}) {
  return <AgentNamesContext.Provider value={names}>{children}</AgentNamesContext.Provider>
}

export function principalLabel(c: CedarPolicyChange, names: Record<string, string> = {}): string {
  if (c.principal_agent_id) {
    return names[c.principal_agent_id] ?? `agent ${c.principal_agent_id.slice(0, 8)}`
  }
  return c.principal
}

function countActions(changes: CedarPolicyChange[]): number {
  return changes.reduce((n, c) => n + c.actions.length, 0)
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

/** Group phrases per principal: "for agent X: a (Low), b (Low)". */
function perPrincipal(changes: CedarPolicyChange[], names: Record<string, string>): string {
  const by = new Map<string, string[]>()
  for (const c of changes) {
    const key = principalLabel(c, names)
    const list = by.get(key) ?? []
    list.push(...c.actions.map(actionPhrase))
    by.set(key, list)
  }
  return Array.from(by.entries())
    .map(([p, acts]) => `for ${p}: ${acts.join(", ")}`)
    .join("; ")
}

/** Plain-language one-paragraph summary of the semantic diff. */
export function summarySentence(s: CedarSemanticDiff, names: Record<string, string> = {}): string {
  if (s.classification === "unknown") {
    return `This change could not be analysed${
      s.parse_error ? ` (${s.parse_error.replace(/_/g, " ")})` : ""
    } — read the Cedar text below before approving.`
  }
  if (s.classification === "no_effect") {
    return "This change does not alter access (formatting or comments only)."
  }
  const parts: string[] = []
  if (s.added_permits.length) {
    parts.push(
      `adds ${plural(countActions(s.added_permits), "command", "commands")} ${perPrincipal(s.added_permits, names)}`,
    )
  }
  if (s.removed_forbids.length) {
    parts.push(
      `removes ${plural(countActions(s.removed_forbids), "block", "blocks")} ${perPrincipal(s.removed_forbids, names)}`,
    )
  }
  if (s.removed_permits.length) {
    parts.push(
      `revokes ${plural(countActions(s.removed_permits), "command", "commands")} ${perPrincipal(s.removed_permits, names)}`,
    )
  }
  if (s.added_forbids.length) {
    parts.push(
      `blocks ${plural(countActions(s.added_forbids), "command", "commands")} ${perPrincipal(s.added_forbids, names)}`,
    )
  }
  if (s.changed_other > 0) {
    parts.push(
      `changes ${plural(s.changed_other, "other rule", "other rules")} (conditions or annotations — review the text)`,
    )
  }
  return `This change ${parts.join("; and ")}.`
}

function ActionChips({ actions }: { actions: CedarActionSummary[] }) {
  return (
    <span className="flex flex-wrap gap-1.5">
      {actions.map((a) => {
        const t = tierText(a)
        return (
          <span
            key={a.action}
            className="inline-flex items-center gap-1 text-xs"
            data-testid={`semantic-action-${a.action}`}
          >
            <code className="font-mono text-foreground">{commandLabel(a.action)}</code>
            {t && (
              <Chip tone={tierTone(a)} title={a.tier_source === "override" ? "Tenant catalog override" : undefined}>
                {t}
                {a.tier_source === "override" ? " · override" : ""}
              </Chip>
            )}
          </span>
        )
      })}
    </span>
  )
}

function ChangeList({
  title,
  changes,
  tone,
  testId,
  icon,
  note,
}: {
  title: string
  changes: CedarPolicyChange[]
  tone: "danger" | "ok" | "warn"
  testId: string
  icon?: React.ReactNode
  note?: string
}) {
  const names = useContext(AgentNamesContext)
  if (changes.length === 0) return null
  return (
    <div
      data-testid={testId}
      className={cn(
        "rounded-md border px-3 py-2.5 space-y-2",
        tone === "danger" && "border-rose-500/40 bg-rose-500/5",
        tone === "ok" && "border-emerald-500/30 bg-emerald-500/5",
        tone === "warn" && "border-amber-500/30 bg-amber-500/5",
      )}
    >
      <div className="flex items-center gap-2 text-xs font-medium text-foreground">
        {icon}
        {title}
      </div>
      {note && <p className="text-xs text-muted-foreground">{note}</p>}
      <ul className="space-y-1.5">
        {changes.map((c, i) => (
          <li key={i} className="space-y-1">
            <div className="text-xs text-muted-foreground">
              {principalLabel(c, names)}
              {c.modifies_existing && " · existing rule"}
              {c.conditional && " · conditional"}
              {c.resource_constrained && " · resource-scoped"}
            </div>
            <ActionChips actions={c.actions} />
          </li>
        ))}
      </ul>
    </div>
  )
}

const BASELINE_TEXT: Record<string, string> = {
  live_policy: "Compared with the policy that is live now.",
  previous_revision: "Compared with the policy this revision replaced.",
  empty: "There was no policy before this revision.",
  unavailable: "The policy this revision replaced is not available.",
}

export function CedarSemanticSummary({
  semantic,
  baseline,
  liveChangedSinceSubmit,
}: {
  semantic: CedarSemanticDiff
  baseline?: string
  liveChangedSinceSubmit?: boolean
}) {
  const names = useContext(AgentNamesContext)
  return (
    <div data-testid="cedar-semantic-summary" className="space-y-3">
      <div className="flex flex-wrap items-start gap-3">
        <AccessChangeChip value={semantic.classification} testId="semantic-access-chip" />
        <p
          data-testid="semantic-summary-sentence"
          className="flex-1 min-w-[16rem] text-sm text-foreground"
        >
          {summarySentence(semantic, names)}
        </p>
      </div>
      {liveChangedSinceSubmit && (
        <p
          role="alert"
          data-testid="semantic-live-changed"
          className="flex items-center gap-2 text-xs text-amber-700 dark:text-amber-300"
        >
          <AlertTriangle className="size-3.5 shrink-0" />
          The live policy changed after this revision was proposed — applying it will be refused.
          Re-propose the change.
        </p>
      )}
      <ChangeList
        title="Removes blocks (forbid rules) — dangerous"
        changes={semantic.removed_forbids}
        tone="danger"
        testId="semantic-removed-forbids"
        icon={<ShieldOff className="size-3.5 text-rose-600 dark:text-rose-400" />}
        note="These commands were explicitly blocked. After this change they are only governed by the remaining permits."
      />
      <ChangeList
        title="Allows"
        changes={semantic.added_permits}
        tone="danger"
        testId="semantic-added-permits"
      />
      <ChangeList
        title="Revokes"
        changes={semantic.removed_permits}
        tone="ok"
        testId="semantic-removed-permits"
      />
      <ChangeList
        title="Blocks"
        changes={semantic.added_forbids}
        tone="ok"
        testId="semantic-added-forbids"
      />
      {semantic.changed_other > 0 && (
        <p data-testid="semantic-changed-other" className="text-xs text-amber-700 dark:text-amber-300">
          {plural(semantic.changed_other, "rule", "rules")} changed conditions or annotations — the
          effect cannot be summarised; read the diff.
        </p>
      )}
      {baseline && BASELINE_TEXT[baseline] && (
        <p className="text-meta text-muted-foreground">{BASELINE_TEXT[baseline]}</p>
      )}
    </div>
  )
}

/**
 * R95-1 — the API omits `unified` when one side of the block is absent
 * (first revision of a policy: `before: null`; deletion: `after: null`).
 * Synthesize a whole-file add / remove diff so the reviewer still sees the
 * policy text instead of "No text changes."
 */
export function synthesizeUnifiedDiff(
  before: string | null | undefined,
  after: string | null | undefined,
): string | null {
  const hasBefore = typeof before === "string" && before.length > 0
  const hasAfter = typeof after === "string" && after.length > 0
  if (hasBefore === hasAfter) return null
  const body = (hasAfter ? (after as string) : (before as string)).replace(/\n$/, "")
  const lines = body.split("\n")
  const sign = hasAfter ? "+" : "-"
  const header = hasAfter
    ? `--- (none)\n+++ proposed\n@@ -0,0 +1,${lines.length} @@`
    : `--- live\n+++ (none)\n@@ -1,${lines.length} +0,0 @@`
  return `${header}\n${lines.map((l) => `${sign}${l}`).join("\n")}\n`
}

/** Unified Cedar text diff (`--- live` / `+++ proposed`). */
export function UnifiedCedarDiff({
  text: unified,
  before,
  after,
}: {
  text: string | null | undefined
  before?: string | null
  after?: string | null
}) {
  const text = unified || synthesizeUnifiedDiff(before, after)
  if (!text) {
    return (
      <p className="px-3 py-2 text-xs text-muted-foreground" data-testid="unified-cedar-diff-empty">
        No text changes.
      </p>
    )
  }
  const lines = text.replace(/\n$/, "").split("\n")
  return (
    <div className="overflow-x-auto" data-testid="unified-cedar-diff">
      <pre className="text-xs font-mono leading-5 min-w-fit">
        {lines.map((l, i) => (
          <div
            key={i}
            className={cn(
              "px-3 whitespace-pre",
              l.startsWith("@@") && "bg-muted/40 text-muted-foreground",
              l.startsWith("+") && !l.startsWith("+++") && "bg-emerald-50 text-foreground dark:bg-emerald-950/30",
              l.startsWith("-") && !l.startsWith("---") && "bg-rose-50 text-foreground dark:bg-rose-950/30",
              (l.startsWith("+++") || l.startsWith("---")) && "text-muted-foreground",
            )}
          >
            {l || " "}
          </div>
        ))}
      </pre>
    </div>
  )
}
