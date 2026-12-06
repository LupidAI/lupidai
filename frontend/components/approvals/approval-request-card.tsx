"use client"

/**
 * ApprovalRequestCard (UX overhaul W3-T6, UX-39) — one tool call a policy is
 * holding for a human decision.
 *
 *   * Headline: the agent's **name** (falls back to the short id only when the
 *     name lookup failed) and the project it lives in. Never a bare UUID.
 *   * The action as a sentence around the **literal** tool name — "wants to
 *     run `tool:bash` on `build/` from laptop-7" — with the resource and, when
 *     the request carries one, the device it would run on. The action is one
 *     held call, never a pattern, so it is shown verbatim in mono rather than
 *     through `humanizeAction` (which describes policy rules and would turn
 *     `tool:bash` into a blanket-sounding "Any command").
 *   * A live countdown to the request's timeout (`context.hitl_timeout_secs`,
 *     else the 300s server default): warn, then danger under 25%.
 *   * The requesting policy rule (link to `policies?rule=<id>`), user and
 *     session when the request context carries them.
 *   * Approve / Deny go through `ConfirmActionDialog`, naming the agent.
 *
 * Shared by the project Approvals page and the workspace Approvals inbox.
 * Test-ids: `<prefix>-<id>`, `<prefix>-approve-<id>`, `<prefix>-deny-<id>`
 * (prefix defaults to `approvals-hitl`) and `hitl-args-<id>` for the
 * arguments disclosure.
 */

import * as React from "react"
import Link from "next/link"
import { Check, X, Users, ChevronRight } from "lucide-react"

import { Button } from "@/components/ui/button"
import { StatusBadge } from "@/components/ui/status-badge"
import { KeyValueList, type KeyValueItem } from "@/components/ui/key-value-list"
import { EntityLink } from "@/components/entity-link"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { humanizeIdentifier } from "@/lib/humanize"
import { formatWithTz } from "@/lib/time"
import type { Intent } from "@/lib/status"
import { cn } from "@/lib/utils"
import type { HitlRequest } from "@/lib/types"

// ── Timeout ────────────────────────────────────────────────────────────────

/** Server default when the request carries no `hitl_timeout_secs`
 *  (`agentum-core/src/config.rs` `hitl_timeout_seconds: 300`). */
export const DEFAULT_APPROVAL_TIMEOUT_SECS = 300

/** Below this share of the window left, the countdown turns to danger. */
export const COUNTDOWN_DANGER_FRACTION = 0.25

function contextNumber(ctx: Record<string, unknown> | null | undefined, key: string): number | null {
  const v = ctx?.[key]
  if (typeof v === "number" && Number.isFinite(v)) return v
  if (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v))) return Number(v)
  return null
}

function contextString(
  ctx: Record<string, unknown> | null | undefined,
  keys: readonly string[],
): string | null {
  for (const key of keys) {
    const v = ctx?.[key]
    if (typeof v === "string" && v.trim() !== "") return v.trim()
    if (typeof v === "number") return String(v)
  }
  return null
}

/** Seconds the request may wait before the server times it out. */
export function approvalTimeoutSecs(request: Pick<HitlRequest, "context">): number {
  const secs = contextNumber(request.context, "hitl_timeout_secs")
  return secs != null && secs > 0 ? secs : DEFAULT_APPROVAL_TIMEOUT_SECS
}

export interface ApprovalCountdown {
  /** "4m 12s left", "Past timeout". */
  label: string
  intent: Intent
  /** Share of the window still left, 0..1. */
  fraction: number
  expired: boolean
}

function formatRemaining(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000))
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  if (h > 0) return `${h}h ${m}m left`
  if (m > 0) return `${m}m ${s.toString().padStart(2, "0")}s left`
  return `${s}s left`
}

/** Countdown state for a request at instant `now` (ms since epoch). */
export function approvalCountdown(
  request: Pick<HitlRequest, "context" | "created_at">,
  now: number = Date.now(),
): ApprovalCountdown {
  const windowMs = approvalTimeoutSecs(request) * 1000
  const created = new Date(request.created_at).getTime()
  if (!Number.isFinite(created)) {
    return { label: "Waiting", intent: "warn", fraction: 1, expired: false }
  }
  const remaining = created + windowMs - now
  if (remaining <= 0) {
    return { label: "Past timeout", intent: "danger", fraction: 0, expired: true }
  }
  const fraction = Math.min(1, remaining / windowMs)
  return {
    label: formatRemaining(remaining),
    intent: fraction < COUNTDOWN_DANGER_FRACTION ? "danger" : "warn",
    fraction,
    expired: false,
  }
}

/** Ticks once a second while `enabled`; a fixed `override` (tests) never ticks. */
function useNow(enabled: boolean, override?: number): number {
  const [now, setNow] = React.useState(() => override ?? Date.now())
  React.useEffect(() => {
    if (override != null || !enabled) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [enabled, override])
  return override ?? now
}

// ── Context fields ─────────────────────────────────────────────────────────

const RULE_KEYS = ["rule_id", "policy_rule_id", "policy_id", "rule"] as const
const USER_KEYS = ["user_id", "end_user_id", "user", "principal_user"] as const
const SESSION_KEYS = ["session_id", "session"] as const
const DEVICE_KEYS = ["hostname", "device_name", "device_id", "device"] as const

/** Context keys that are metadata, not the arguments being approved. */
const META_KEYS = new Set<string>([
  "hitl_timeout_secs",
  "arguments",
  ...RULE_KEYS,
  ...USER_KEYS,
  ...SESSION_KEYS,
  ...DEVICE_KEYS,
])

/** The arguments the approver is authorising: `context.arguments` when the
 *  backend folded them in, else whatever is left once metadata is removed. */
export function approvalArguments(
  context: Record<string, unknown> | null | undefined,
): Record<string, unknown> | null {
  if (!context || typeof context !== "object") return null
  const explicit = context.arguments
  if (explicit && typeof explicit === "object") {
    return Object.keys(explicit as Record<string, unknown>).length > 0
      ? (explicit as Record<string, unknown>)
      : null
  }
  const rest: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(context)) if (!META_KEYS.has(k)) rest[k] = v
  return Object.keys(rest).length > 0 ? rest : null
}

/** The held call's action, verbatim and mono, exactly as the PDP sent it
 *  (`tool:bash`, `stripe.charges.create`). Never re-cased or paraphrased. */
function ActionLiteral({ action, testId }: { action: string; testId?: string }) {
  return (
    <code
      className="rounded bg-muted px-1.5 py-0.5 font-mono text-meta text-foreground break-all"
      data-testid={testId}
    >
      {action}
    </code>
  )
}

/** Optional ` on <resource>` tail shared by the sentence and the confirm copy. */
function ResourceTail({ resource }: { resource: string | null | undefined }) {
  if (!resource) return null
  return (
    <>
      {" "}
      on{" "}
      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-meta break-all">{resource}</code>
    </>
  )
}

// ── Card ───────────────────────────────────────────────────────────────────

const RULE_CLASS: Record<Intent, string> = {
  ok: "border-l-[color:var(--status-ok-fg)]",
  warn: "border-l-[color:var(--status-warn-fg)]",
  danger: "border-l-[color:var(--status-danger-fg)]",
  info: "border-l-[color:var(--status-info-fg)]",
  neutral: "border-l-[color:var(--status-neutral-fg)]",
  pending: "border-l-[color:var(--status-pending-fg,var(--status-warn-fg))]",
}

const DECIDED_BADGE: Partial<Record<HitlRequest["status"], { intent: Intent; label: string }>> = {
  approved: { intent: "ok", label: "Approved" },
  denied: { intent: "danger", label: "Denied" },
  timeout: { intent: "neutral", label: "Timed out" },
}

export interface ApprovalRequestCardProps {
  request: HitlRequest
  /** Resolved agent name; the short id is shown when missing. */
  agentName?: string | null
  agentHref?: string
  projectName?: string | null
  projectHref?: string
  /** Base of the project's Policies page; the rule link appends `?rule=`. */
  policiesHref?: string
  onDecide: (approved: boolean) => Promise<unknown>
  /** `false` hides the buttons and shows `decideHint` instead. Default true. */
  canDecide?: boolean
  decideHint?: React.ReactNode
  /** Fixed clock for tests; omit for a live countdown. */
  now?: number
  testIdPrefix?: string
  className?: string
}

export function ApprovalRequestCard({
  request,
  agentName,
  agentHref,
  projectName,
  projectHref,
  policiesHref,
  onDecide,
  canDecide = true,
  decideHint,
  now: nowOverride,
  testIdPrefix = "approvals-hitl",
  className,
}: ApprovalRequestCardProps) {
  const id = request.request_id
  const pending = request.status === "pending" || request.status == null
  const now = useNow(pending, nowOverride)
  const countdown = approvalCountdown(request, now)

  const name = agentName?.trim() || humanizeIdentifier(request.agent_id).slice(0, 8)
  const ruleId = contextString(request.context, RULE_KEYS)
  const user = contextString(request.context, USER_KEYS)
  const session = contextString(request.context, SESSION_KEYS)
  const device = contextString(request.context, DEVICE_KEYS)
  const args = approvalArguments(request.context)

  const required = request.required_approvals ?? 1
  const approvers = React.useMemo(
    () => (request.approvals_received ?? []).filter((d) => d.approved).map((d) => d.decided_by),
    [request.approvals_received],
  )
  const isMulti = required > 1

  const [confirming, setConfirming] = React.useState<"approve" | "deny" | null>(null)
  const [pendingDecision, setPendingDecision] = React.useState(false)

  const decide = React.useCallback(
    async (approved: boolean) => {
      setPendingDecision(true)
      try {
        await onDecide(approved)
      } finally {
        setPendingDecision(false)
      }
    },
    [onDecide],
  )

  const details: KeyValueItem[] = [
    { label: "Requested", value: formatWithTz(request.created_at) },
  ]
  if (ruleId) {
    details.push({
      label: "Rule",
      value: policiesHref ? (
        <Link
          href={`${policiesHref}?rule=${encodeURIComponent(ruleId)}`}
          className="inline-flex items-center gap-0.5 font-mono text-meta text-foreground underline-offset-4 hover:underline"
          data-testid={`${testIdPrefix}-rule-${id}`}
        >
          {ruleId}
          <ChevronRight aria-hidden className="size-3" />
        </Link>
      ) : (
        ruleId
      ),
      mono: !policiesHref,
    })
  }
  if (user) details.push({ label: "User", value: user, mono: true, copy: true })
  if (session) details.push({ label: "Session", value: session, mono: true, copy: true })

  return (
    <article
      data-testid={`${testIdPrefix}-${id}`}
      data-countdown-intent={countdown.intent}
      className={cn(
        "flex flex-col rounded-lg border border-border border-l-2 bg-card shadow-card",
        RULE_CLASS[countdown.intent],
        className,
      )}
    >
      <header className="flex items-start justify-between gap-3 px-4 pt-4">
        <div className="min-w-0 space-y-0.5">
          <EntityLink
            kind="agent"
            id={request.agent_id}
            name={agentName}
            href={agentHref}
            copyable
            testId={`${testIdPrefix}-agent-${id}`}
          />
          {projectName && (
            <p className="truncate pl-6 text-meta text-fg-secondary">
              in{" "}
              {projectHref ? (
                <Link href={projectHref} className="text-foreground underline-offset-4 hover:underline">
                  {projectName}
                </Link>
              ) : (
                <span className="text-foreground">{projectName}</span>
              )}
            </p>
          )}
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
          {isMulti && (
            <StatusBadge
              intent="info"
              variant="soft"
              label={`${approvers.length}/${required} approvals`}
              title={`${approvers.length} of ${required} approvals received`}
            />
          )}
          {pending ? (
            <StatusBadge
              intent={countdown.intent}
              variant="soft"
              label={countdown.label}
              title={`Times out after ${approvalTimeoutSecs(request)} seconds without a decision`}
              data-testid={`${testIdPrefix}-countdown-${id}`}
            />
          ) : (
            <StatusBadge
              intent={DECIDED_BADGE[request.status]?.intent ?? "neutral"}
              variant="soft"
              label={DECIDED_BADGE[request.status]?.label ?? request.status}
            />
          )}
        </div>
      </header>

      <div className="space-y-3 px-4 pb-4 pt-3">
        <p className="text-body text-foreground" data-testid={`${testIdPrefix}-sentence-${id}`}>
          wants to run{" "}
          <ActionLiteral action={request.action} testId={`${testIdPrefix}-action-${id}`} />
          <ResourceTail resource={request.resource} />
          {device && (
            <>
              {" "}
              from <span className="font-medium">{humanizeIdentifier(device)}</span>
            </>
          )}
        </p>

        <KeyValueList items={details} layout="horizontal" columns={1} className="text-meta" />

        {/* Grants are keyed by `(tool, args_hash)`, so the approver must see
            what is being authorised. The backend folds the structured request
            payload into `context`; a verbatim `arguments` key wins when present. */}
        {args && (
          <details className="group" data-testid={`hitl-args-${id}`}>
            <summary className="flex cursor-pointer list-none select-none items-center gap-1 text-meta text-fg-secondary hover:text-foreground">
              <ChevronRight aria-hidden className="size-3 transition-transform group-open:rotate-90" />
              Arguments to be approved
            </summary>
            <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-muted p-3 font-mono text-meta text-fg-secondary">
              {JSON.stringify(args, null, 2)}
            </pre>
          </details>
        )}

        {isMulti && approvers.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-meta">
            <span className="inline-flex items-center gap-1 text-fg-secondary">
              <Users aria-hidden className="size-3" /> Approved by
            </span>
            {approvers.map((email) => (
              <StatusBadge key={email} intent="ok" variant="soft" label={email} />
            ))}
          </div>
        )}
      </div>

      <footer className="mt-auto border-t border-border px-4 py-3">
        {canDecide ? (
          <div className="flex gap-2">
            <Button
              size="sm"
              className="flex-1 gap-1.5"
              onClick={() => setConfirming("approve")}
              disabled={pendingDecision}
              data-testid={`${testIdPrefix}-approve-${id}`}
            >
              <Check aria-hidden className="size-3.5" /> Approve
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="flex-1 gap-1.5"
              onClick={() => setConfirming("deny")}
              disabled={pendingDecision}
              data-testid={`${testIdPrefix}-deny-${id}`}
            >
              <X aria-hidden className="size-3.5" /> Deny
            </Button>
          </div>
        ) : (
          <p className="text-meta text-fg-secondary" data-testid={`${testIdPrefix}-decide-hint-${id}`}>
            {decideHint ?? "You can't decide this request."}
          </p>
        )}
      </footer>

      <ConfirmActionDialog
        open={confirming === "approve"}
        onOpenChange={(open) => setConfirming(open ? "approve" : null)}
        title={`Approve ${name}'s request?`}
        consequence={[
          <>
            <span className="font-medium">{name}</span> will be allowed to run{" "}
            <ActionLiteral action={request.action} />
            <ResourceTail resource={request.resource} />.
          </>,
          "This releases the held call. It does not change the policy.",
        ]}
        confirmLabel="Approve"
        cancelLabel="Don't approve"
        tone="warning"
        applies={isMulti && approvers.length + 1 < required ? "queued" : "now"}
        pending={pendingDecision}
        onConfirm={() => decide(true)}
        testId={`${testIdPrefix}-approve-dialog-${id}`}
      />
      <ConfirmActionDialog
        open={confirming === "deny"}
        onOpenChange={(open) => setConfirming(open ? "deny" : null)}
        title={`Deny ${name}'s request?`}
        consequence={[
          <>
            <span className="font-medium">{name}</span> gets a refusal instead of running{" "}
            <ActionLiteral action={request.action} />
            <ResourceTail resource={request.resource} />.
          </>,
          "The agent can ask again; the refusal is recorded in Activity.",
        ]}
        confirmLabel="Deny"
        cancelLabel="Leave waiting"
        tone="danger"
        pending={pendingDecision}
        onConfirm={() => decide(false)}
        testId={`${testIdPrefix}-deny-dialog-${id}`}
      />
    </article>
  )
}
