"use client"

/**
 * Shared visual primitives for the endpoint shell-command surfaces.
 *
 * Visual language: an instrument panel. Square edges (the Copper-Forge
 * `--radius: 0`), hairline borders, mono eyebrows, and colour reserved for
 * meaning — the risk tier rides as a thin left rail + a tinted tier tag, the
 * verdict as a small outlined chip. Every colour routes through the semantic
 * `--audit-risk-*` / `--audit-outcome-*` tokens so dark/light both hold.
 */

import { useState } from "react"
import { Asterisk, ChevronDown, ChevronUp } from "lucide-react"

import { cn } from "@/lib/utils"
import { TIER_LABEL, TIER_MEANING, TIER_TOKEN, describeAction, type ShellTier } from "@/lib/shell-commands"

export function TierBadge({
  tier,
  customized,
  testId,
}: {
  tier: ShellTier
  customized?: boolean
  testId?: string
}) {
  return (
    <span className="inline-flex items-center gap-1" data-testid={testId}>
      <span
        title={TIER_MEANING[tier]}
        data-tier={tier}
        className="inline-flex items-center gap-1 border px-1.5 py-px text-meta font-medium"
        style={{
          color: TIER_TOKEN[tier],
          borderColor: `color-mix(in oklab, ${TIER_TOKEN[tier]} 40%, transparent)`,
          backgroundColor: `color-mix(in oklab, ${TIER_TOKEN[tier]} 9%, transparent)`,
        }}
      >
        <span aria-hidden className="size-1.5" style={{ backgroundColor: TIER_TOKEN[tier] }} />
        {TIER_LABEL[tier]}
        <span className="sr-only"> risk</span>
      </span>
      {customized && (
        <span
          className="border border-dashed border-border px-1 py-px text-eyebrow uppercase tracking-[0.04em] text-muted-foreground"
          title="An admin changed this command's tier from the catalog default"
        >
          customized
        </span>
      )}
    </span>
  )
}

/**
 * A shell action rendered for people (UX-21): concrete commands as mono
 * literals (`kubectl get`), wildcards as a sentence with a wildcard icon
 * ("Any command (via Bash)") — never a bare `*`. `short` drops the
 * "(via <tool>)" suffix for rows already grouped under their tool.
 */
export function ShellActionLabel({
  action,
  short = false,
  className,
  testId,
}: {
  action: string
  short?: boolean
  className?: string
  testId?: string
}) {
  const d = describeAction(action)
  const text = short ? d.shortLabel : d.label
  if (!d.wildcard) {
    return (
      <code className={cn("font-mono text-body", className)} data-testid={testId} title={action}>
        {text}
      </code>
    )
  }
  return (
    <span
      className={cn("inline-flex items-center gap-1.5 whitespace-nowrap text-body font-medium text-foreground", className)}
      data-testid={testId}
      data-wildcard="true"
      title={`${d.label} — a wildcard rule (${action}) that covers every matching command`}
    >
      <Asterisk aria-hidden className="size-3.5 shrink-0" style={{ color: TIER_TOKEN.high }} />
      <span className="sr-only">Wildcard: </span>
      {text}
    </span>
  )
}

export type StatusKind = "allowed" | "would_block" | "blocked" | "forbidden" | "never"

const STATUS_COPY: Record<StatusKind, { label: string; token: string; hint: string }> = {
  allowed: {
    label: "allowed",
    token: "var(--audit-outcome-allow)",
    hint: "The current policy allows this command.",
  },
  would_block: {
    label: "would be blocked",
    token: "var(--audit-outcome-flag)",
    hint: "Ran because the agent is in Observe mode, where policy denies don't block; Enforce would block it.",
  },
  blocked: {
    label: "blocked",
    token: "var(--audit-outcome-deny)",
    hint: "Not allowed by the current policy (default deny).",
  },
  forbidden: {
    label: "forbidden",
    token: "var(--audit-outcome-deny)",
    hint: "An explicit forbid rule blocks this command in Enforce.",
  },
  never: {
    label: "never allowed",
    token: "var(--audit-outcome-deny)",
    hint: "On the never-allowed list; blocked in Enforce.",
  },
}

export function StatusChip({ kind, testId }: { kind: StatusKind; testId?: string }) {
  const s = STATUS_COPY[kind]
  return (
    <span
      data-testid={testId}
      data-status={kind}
      title={s.hint}
      className="inline-flex items-center whitespace-nowrap border px-1.5 py-px text-meta"
      style={{
        color: s.token,
        borderColor: `color-mix(in oklab, ${s.token} 35%, transparent)`,
      }}
    >
      {s.label}
    </span>
  )
}

/** Monospace, single-line command text that expands in place on demand. */
export function CommandText({
  text,
  max = 64,
  testId,
}: {
  text: string
  max?: number
  testId?: string
}) {
  const [open, setOpen] = useState(false)
  const long = text.length > max
  return (
    <span className="inline-flex min-w-0 max-w-full items-start gap-1" data-testid={testId}>
      <code
        className={cn(
          "min-w-0 font-mono text-meta text-fg-secondary",
          open ? "whitespace-pre-wrap break-all" : "truncate",
        )}
        title={long && !open ? text : undefined}
      >
        {open || !long ? text : `${text.slice(0, max)}…`}
      </code>
      {long && (
        <button
          type="button"
          onClick={() => setOpen(v => !v)}
          aria-expanded={open}
          aria-label={open ? "Collapse command" : "Show full command"}
          className="shrink-0 text-muted-foreground hover:text-foreground focus-visible:outline focus-visible:outline-1 focus-visible:outline-ring"
        >
          {open ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
        </button>
      )}
    </span>
  )
}

/**
 * Line-level diff rows, in original line ORDER (H-3). A naive "every
 * removed line, then every added/unchanged line" pass puts every deletion
 * at the top of the hunk regardless of where it actually sits — for a
 * mostly-unchanged block (e.g. one trailing comma plus an appended entry)
 * that renders the removed line above unrelated context it has nothing to
 * do with. This walks both sides together via an LCS so a removed line
 * renders next to the added line it actually pairs with.
 */
function diffLines(before: string[], after: string[]): { sign: " " | "+" | "-"; text: string }[] {
  const n = before.length
  const m = after.length
  // dp[i][j] = length of the LCS of before[i:] and after[j:].
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0))
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] =
        before[i] === after[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
    }
  }
  const rows: { sign: " " | "+" | "-"; text: string }[] = []
  let i = 0
  let j = 0
  while (i < n && j < m) {
    if (before[i] === after[j]) {
      rows.push({ sign: " ", text: before[i] })
      i++
      j++
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      rows.push({ sign: "-", text: before[i] })
      i++
    } else {
      rows.push({ sign: "+", text: after[j] })
      j++
    }
  }
  while (i < n) rows.push({ sign: "-", text: before[i++] })
  while (j < m) rows.push({ sign: "+", text: after[j++] })
  return rows
}

/** Line diff view for a removed/added Cedar block pair. */
export function CedarDiffView({
  removed,
  added,
  testId,
  source,
}: {
  removed: string | null | undefined
  added: string | null | undefined
  testId?: string
  /** "server" = the server's exact diff; "preview" = a client placeholder. */
  source?: "server" | "preview"
}) {
  const before = removed ? removed.split("\n") : []
  const after = added ? added.split("\n") : []
  const rows = diffLines(before, after)
  return (
    <div
      className={source === "preview" ? "overflow-x-auto border border-dashed border-border bg-muted/20 opacity-70" : "overflow-x-auto border border-border bg-muted/30"}
      data-testid={testId}
      data-source={source}
    >
      <pre className="min-w-max py-2 font-mono text-meta leading-relaxed" aria-label="Policy change">
        {rows.map((r, i) => (
          <div
            key={i}
            className="px-3"
            data-row-kind={r.sign === "+" ? "add" : r.sign === "-" ? "remove" : "context"}
            style={
              r.sign === "+"
                ? {
                    color: "var(--audit-outcome-allow)",
                    backgroundColor: "color-mix(in oklab, var(--audit-outcome-allow) 8%, transparent)",
                  }
                : r.sign === "-"
                  ? {
                      color: "var(--audit-outcome-deny)",
                      backgroundColor: "color-mix(in oklab, var(--audit-outcome-deny) 8%, transparent)",
                    }
                  : undefined
            }
          >
            <span aria-hidden className="mr-3 select-none opacity-60">{r.sign}</span>
            {r.sign === "+" && <span className="sr-only">added: </span>}
            {r.sign === "-" && <span className="sr-only">removed: </span>}
            {r.text || " "}
          </div>
        ))}
      </pre>
    </div>
  )
}

export function Eyebrow({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        "text-eyebrow uppercase tracking-[0.04em] text-muted-foreground",
        className,
      )}
    >
      {children}
    </span>
  )
}
