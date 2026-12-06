"use client"

/**
 * W4-T1 — "What this agent may do": the plain-language summary of a Cedar
 * policy, read straight from the live (or unsaved draft) text.
 *
 * The browser has no Cedar parser; this is the same best-effort statement
 * scan `lib/shell-commands.ts` uses (comments stripped, `permit`/`forbid`
 * statements located, `Action::"…"` ids collected), extended with the
 * `@advice("require_hitl…")` annotation so permits that need an approver land
 * under "Needs approval". The server stays authoritative — a statement the
 * scan can't read is reported, never shown as "nothing".
 */

import { useMemo } from "react"
import { CircleCheck, CircleX, Clock, FileCode2, Info, type LucideIcon } from "lucide-react"

import { Button } from "@/components/ui/button"
import { SectionCard } from "@/components/section-card"
import { humanizeAction } from "@/lib/humanize"
import { parseAction } from "@/lib/shell-commands"
import { intentClasses, type Intent } from "@/lib/status"
import { cn } from "@/lib/utils"

// ── Parsing ──────────────────────────────────────────────────────────────────

export type RuleEffect = "permit" | "forbid"

export interface CedarRuleSummary {
  effect: RuleEffect
  /** Action ids the rule names; `["*"]` when the action is unconstrained. */
  actions: string[]
  /** 1-based line of the `permit` / `forbid` keyword in the ORIGINAL text. */
  line: number
  /** The rule has a `when` / `unless` clause. */
  conditional: boolean
  /** The rule carries `@advice("require_hitl…")`. */
  requiresApproval: boolean
}

/** Blank out `//` comments while keeping every character position (so line numbers survive). */
function blankComments(text: string): string {
  return text.replace(/\/\/[^\n]*/g, (m) => " ".repeat(m.length))
}

function lineOf(text: string, index: number): number {
  let n = 1
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++
  return n
}

/**
 * Statement scan. Each statement is `[@annotation(...)]* (permit|forbid) ( … )
 * [when|unless { … }]* ;`. Annotations are attached to the statement that
 * follows them.
 */
export function parseCedarRules(text: string): CedarRuleSummary[] {
  const src = blankComments(text)
  const rules: CedarRuleSummary[] = []
  const stmtRe = /((?:@[a-z_]+\s*\([^)]*\)\s*)*)\b(permit|forbid)\s*\(([\s\S]*?)\)\s*((?:(?:when|unless)\s*\{[\s\S]*?\}\s*)*);/g
  let m: RegExpExecArray | null
  while ((m = stmtRe.exec(src)) !== null) {
    const annotations = m[1] ?? ""
    const effect = m[2] as RuleEffect
    const head = m[3] ?? ""
    const clauses = m[4] ?? ""
    const keywordIndex = m.index + annotations.length
    const actions: string[] = []
    const actRe = /Action::"([^"]+)"/g
    let a: RegExpExecArray | null
    while ((a = actRe.exec(head)) !== null) actions.push(a[1])
    if (actions.length === 0) {
      // `action` with no constraint, or `action == Something` we don't model.
      actions.push("*")
    }
    rules.push({
      effect,
      actions,
      line: lineOf(text, keywordIndex),
      conditional: /\b(when|unless)\b/.test(clauses),
      requiresApproval: /@advice\(\s*"require_hitl/.test(annotations),
    })
  }
  return rules
}

/** `permit(`/`forbid(` exists but the scan found nothing it could read. */
export function looksLikeCedar(text: string): boolean {
  return /\b(permit|forbid)\s*\(/.test(blankComments(text))
}

// ── Labels ───────────────────────────────────────────────────────────────────

const UMBRELLA_LABELS: Record<string, string> = {
  "*": "Any action",
  prompt: "Send prompts to the model",
  tool: "Use tools",
  mcp: "Use MCP servers",
  "tool:*": "Use any tool",
}

/** Plain label for one action id, shell sub-actions included. */
export function accessLabel(action: string): string {
  const known = UMBRELLA_LABELS[action.toLowerCase()]
  if (known) return known
  const p = parseAction(action)
  if (p?.bin && p.verb) return `${p.bin} ${p.verb} (via ${p.tool})`
  return humanizeAction(action)
}

export interface AccessEntry {
  action: string
  /** Plain label; already carries the "when conditions match" wording for conditional rules. */
  label: string
  line: number
  conditional: boolean
}

export interface AccessSummary {
  allowed: AccessEntry[]
  blocked: AccessEntry[]
  needsApproval: AccessEntry[]
  ruleCount: number
}

/**
 * Wording for a rule that only applies `when` / `unless` something holds.
 * "Any command (via bash)" is honest for an unconditional permit; the same
 * words on a conditional forbid read as a flat contradiction (UX-23), so the
 * umbrella softens to "Some …" and the condition is said out loud.
 */
export function conditionalLabel(label: string): string {
  const softened = label
    .replace(/^Any command \(via (.+)\)$/, "Some commands via $1")
    .replace(/^Any (.+?) command \(via (.+)\)$/, "Some $1 commands via $2")
    .replace(/^Any use of (.+)$/, "Some uses of $1")
    .replace(/^Use any tool$/, "Some tools")
    .replace(/^Any action$/, "Some actions")
  return `${softened} — when conditions match`
}

/**
 * Group rules into the three lists an operator reads. Duplicate ids collapse
 * to their first line — matched by exact id, because Cedar action ids are
 * case-sensitive (`tool:Bash:*` and `tool:bash:*` are two different tools).
 * An unconditional rule outranks a conditional one for the same id.
 */
export function summarizeAccess(rules: CedarRuleSummary[]): AccessSummary {
  const allowed = new Map<string, AccessEntry>()
  const blocked = new Map<string, AccessEntry>()
  const needsApproval = new Map<string, AccessEntry>()
  for (const r of rules) {
    const bucket = r.effect === "forbid" ? blocked : r.requiresApproval ? needsApproval : allowed
    for (const action of r.actions) {
      const existing = bucket.get(action)
      if (existing && !(existing.conditional && !r.conditional)) continue
      const plain = accessLabel(action)
      bucket.set(action, {
        action,
        label: r.conditional ? conditionalLabel(plain) : plain,
        line: r.line,
        conditional: r.conditional,
      })
    }
  }
  return {
    allowed: [...allowed.values()],
    blocked: [...blocked.values()],
    needsApproval: [...needsApproval.values()],
    ruleCount: rules.length,
  }
}

// ── Component ────────────────────────────────────────────────────────────────

const GROUPS: ReadonlyArray<{
  key: keyof Omit<AccessSummary, "ruleCount">
  title: string
  /** Sub-list heading for rules with a `when` / `unless` clause. */
  conditionalTitle: string
  intent: Intent
  icon: LucideIcon
  testId: string
}> = [
  { key: "allowed", title: "Allowed", conditionalTitle: "Allowed only when…", intent: "ok", icon: CircleCheck, testId: "effective-access-allowed" },
  { key: "blocked", title: "Blocked", conditionalTitle: "Blocked when…", intent: "danger", icon: CircleX, testId: "effective-access-blocked" },
  { key: "needsApproval", title: "Needs approval", conditionalTitle: "Needs approval when…", intent: "pending", icon: Clock, testId: "effective-access-approval" },
]

const INTENT_TEXT: Record<Intent, string> = {
  ok: "text-[color:var(--status-ok-fg,theme(colors.emerald.700))]",
  danger: "text-[color:var(--status-danger-fg,theme(colors.rose.700))]",
  pending: "text-[color:var(--status-pending-fg,theme(colors.amber.700))]",
  warn: "text-[color:var(--status-warn-fg,theme(colors.amber.700))]",
  info: "text-[color:var(--status-info-fg,theme(colors.sky.700))]",
  neutral: "text-fg-secondary",
}

export interface EffectiveAccessCardProps {
  /** Policy text to summarise (live, or the unsaved draft). */
  text: string
  /** The text is an unsaved draft rather than the live policy. */
  isDraft?: boolean
  loading?: boolean
  /** Jump to the Cedar view; `line` is 1-based when the caller knows it. */
  onViewInCedar?: (line?: number) => void
  className?: string
}

export function EffectiveAccessCard({ text, isDraft = false, loading = false, onViewInCedar, className }: EffectiveAccessCardProps) {
  const summary = useMemo(() => summarizeAccess(parseCedarRules(text)), [text])
  const unreadable = summary.ruleCount === 0 && looksLikeCedar(text)
  const empty = summary.ruleCount === 0 && !unreadable
  const ruleLabel = `${summary.ruleCount} ${summary.ruleCount === 1 ? "rule" : "rules"}`

  return (
    <SectionCard
      title="What this agent may do"
      icon={FileCode2}
      description={isDraft ? "Summarised from your unsaved changes." : "Summarised from the saved policy."}
      meta={
        <span className="text-meta tabular-nums text-fg-tertiary" data-testid="effective-access-rule-count">
          {ruleLabel}
        </span>
      }
      actions={
        onViewInCedar ? (
          <Button variant="outline" size="sm" onClick={() => onViewInCedar()} data-testid="effective-access-view-cedar">
            View in Cedar
          </Button>
        ) : undefined
      }
      testId="effective-access-card"
      className={className}
    >
      {loading ? (
        <div className="space-y-2" aria-busy data-testid="effective-access-loading">
          <div className="h-4 w-2/3 animate-pulse bg-muted/40" />
          <div className="h-4 w-1/2 animate-pulse bg-muted/40" />
          <div className="h-4 w-3/5 animate-pulse bg-muted/40" />
        </div>
      ) : empty ? (
        <p className="text-body text-fg-secondary" data-testid="effective-access-empty">
          No rules yet. Nothing is allowed until a rule permits it.
        </p>
      ) : unreadable ? (
        <p className="flex items-start gap-2 text-body text-fg-secondary" data-testid="effective-access-unreadable">
          <Info className="mt-0.5 size-4 shrink-0" aria-hidden />
          This policy couldn&apos;t be summarised. Read it in the Cedar view.
        </p>
      ) : (
        <div className="grid gap-4 md:grid-cols-3">
          {GROUPS.map((g) => {
            const entries = summary[g.key]
            const Icon = g.icon
            const unconditional = entries.filter((e) => !e.conditional)
            const conditional = entries.filter((e) => e.conditional)
            const renderEntry = (e: AccessEntry) => (
              <li key={e.action} className="flex min-w-0 items-start gap-2" data-testid={`effective-access-entry-${e.action}`}>
                <Icon className={cn("mt-0.5 size-3.5 shrink-0", INTENT_TEXT[g.intent])} aria-hidden />
                <div className="min-w-0 flex-1">
                  <div className="text-body text-foreground">{e.label}</div>
                  <div className="flex flex-wrap items-center gap-x-2 text-meta">
                    <code className="truncate font-mono text-fg-tertiary">{e.action}</code>
                    {onViewInCedar && (
                      <button
                        type="button"
                        className="text-fg-secondary underline-offset-2 hover:underline"
                        onClick={() => onViewInCedar(e.line)}
                        data-testid={`effective-access-jump-${e.action}`}
                      >
                        Line {e.line}
                      </button>
                    )}
                  </div>
                </div>
              </li>
            )
            return (
              <section key={g.key} data-testid={g.testId} className="min-w-0 space-y-2">
                <h3 className="flex items-center gap-2 text-body font-medium text-foreground">
                  <span
                    aria-hidden
                    className={cn("inline-flex size-5 items-center justify-center rounded-full", intentClasses(entries.length > 0 ? g.intent : "neutral"))}
                  >
                    <Icon className="size-3" />
                  </span>
                  {g.title}
                  {/* W6P-T6: the card header counts RULES (Cedar statements);
                      these count ACTIONS. Name the unit on both so "3 rules"
                      next to "Allowed 8" doesn't read as a contradiction. */}
                  <span className="text-meta font-normal tabular-nums text-fg-tertiary" data-testid={`${g.testId}-count`}>
                    {entries.length} {entries.length === 1 ? "action" : "actions"}
                  </span>
                </h3>
                {entries.length === 0 ? (
                  <p className="text-meta text-fg-tertiary">
                    {g.key === "allowed"
                      ? "Nothing is allowed."
                      : g.key === "blocked"
                        ? "No explicit blocks. Anything not allowed is still denied."
                        : "No rule asks for an approver."}
                  </p>
                ) : (
                  <>
                    {unconditional.length > 0 && (
                      <ul className="space-y-1.5">{unconditional.map(renderEntry)}</ul>
                    )}
                    {conditional.length > 0 && (
                      <div className="space-y-1.5" data-testid={`${g.testId}-conditional`}>
                        <h4 className="text-meta font-medium text-fg-secondary">{g.conditionalTitle}</h4>
                        <ul className="space-y-1.5">{conditional.map(renderEntry)}</ul>
                      </div>
                    )}
                  </>
                )}
              </section>
            )
          })}
        </div>
      )}
    </SectionCard>
  )
}
