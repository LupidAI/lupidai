"use client"
import { useState, useMemo, useEffect, useRef } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Search, X, Rows3, AlignJustify, RefreshCw, Network, Wrench, Zap,
  CheckCircle2, XCircle, Copy, Check, ExternalLink, ChevronDown, ChevronRight,
  Ban, Radar,
} from "lucide-react"
import { LastRefreshed } from "@/components/last-refreshed"
import { PermissionGate } from "@/components/permission-gate"
import { PageHeader } from "@/components/page-header"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { StatTile, resolveStatIntent, safeRatio } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent } from "@/components/ui/sheet"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { api } from "@/lib/api"
import { isApiStatus } from "@/lib/errors"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { McpSession, McpToolCall } from "@/lib/types"
import { isDenyOutcome, isObserveOutcome } from "@/lib/audit-outcome"
import { cn } from "@/lib/utils"
import { fmtDateTime } from "@/lib/format"
import { useProjectContext } from "@/contexts/project-context"
import { McpScopeAllowlistPanel } from "@/components/agent/mcp-scope-allowlist-panel"

/** Sans, sentence-case column header (Principle 2 — no mono/uppercase on labels). */
const TH_LABEL = "text-meta font-medium text-fg-secondary"
/** Sans, sentence-case drawer section heading. */
const SECTION_LABEL = "text-meta font-semibold text-fg-secondary"
/** Drawer key-value term. */
const DT_LABEL = "text-meta text-fg-tertiary mb-0.5"

// ─── State config ──────────────────────────────────────────────────────────────

const SESSION_STATE_CFG = {
  active:     { text: "text-emerald-500", dot: "bg-emerald-500", label: "Active",     pulse: false,  badge: "bg-emerald-500/[0.12] text-emerald-600 dark:text-emerald-400 border border-emerald-500/30" },
  terminated: { text: "text-zinc-500",    dot: "bg-zinc-600",    label: "Terminated", pulse: false, badge: "bg-zinc-500/[0.10]    text-zinc-500    dark:text-zinc-400    border border-zinc-500/25"    },
} as const

const OUTCOME_CFG = {
  allow:   { text: "text-emerald-500", dot: "bg-emerald-500", label: "Allow",    badge: "bg-emerald-500/[0.10] text-emerald-600 dark:text-emerald-400 border border-emerald-500/25" },
  deny:    { text: "text-rose-500",    dot: "bg-rose-500",    label: "Deny",     badge: "bg-rose-500/[0.10]    text-rose-600    dark:text-rose-400    border border-rose-500/25"    },
  // Observe-mode counterfactual (`outcome=would_block` / `observed`): the policy
  // WOULD deny this in enforce mode, but observe posture permitted (monitored)
  // it. Rendering it as a green "Allow" is dishonest — it gets its own amber
  // badge so an ungranted tool in observe posture never masquerades as allowed.
  observe: { text: "text-amber-500",   dot: "bg-amber-500",   label: "Observed", badge: "bg-amber-500/[0.10]   text-amber-600   dark:text-amber-400   border border-amber-500/25"   },
} as const

const TRANSPORT_BADGE: Record<string, string> = {
  stdio: "bg-violet-500/[0.10] text-violet-600 dark:text-violet-400 border border-violet-500/25",
  http:  "bg-sky-500/[0.10]    text-sky-600    dark:text-sky-400    border border-sky-500/25",
  sse:   "bg-teal-500/[0.10]   text-teal-600   dark:text-teal-400   border border-teal-500/25",
  ws:    "bg-cyan-500/[0.10]   text-cyan-600   dark:text-cyan-400   border border-cyan-500/25",
}
function transportStyle(t: string) {
  const k = t.toLowerCase()
  return TRANSPORT_BADGE[k] ?? "bg-muted/[0.10] text-fg-tertiary border border-border/[0.20]"
}

type SessionFilter = "all" | "active" | "terminated"
type ToolCallFilter = "all" | "allow" | "deny"
type Density = "compact" | "comfortable"
type Tab = "sessions" | "tool-calls"

const PAGE_SIZE = 50
const TOOL_CALL_FETCH = 200

// ─── Relative time ─────────────────────────────────────────────────────────────

function relativeTime(ts: string | undefined): { label: string; stale: boolean } | null {
  if (!ts) return null
  const ms = Date.now() - new Date(ts).getTime()
  if (ms < 0) return null
  const s = ms / 1000
  if (s < 60) return { label: `${Math.floor(s)}s`, stale: false }
  const m = s / 60
  if (m < 60) return { label: `${Math.floor(m)}m`, stale: false }
  const h = m / 60
  if (h < 24) return { label: `${Math.floor(h)}h`, stale: false }
  const d = h / 24
  return { label: `${Math.floor(d)}d`, stale: d > 1 }
}

// ─── Header status (replaces the old "MCP Idle / Nominal" attention bar) ──────

function McpStatus({
  activeSessions,
  denyCount,
  totalCalls,
  onJumpToToolCalls,
}: {
  activeSessions: number
  denyCount: number
  totalCalls: number
  onJumpToToolCalls: () => void
}) {
  const denyRate = safeRatio(denyCount, totalCalls) ?? 0
  const denySpike = denyCount >= 5 && denyRate >= 0.1

  if (denySpike) {
    return (
      <button
        type="button"
        onClick={onJumpToToolCalls}
        data-testid="mcp-deny-spike"
        className="rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        aria-live="polite"
      >
        <StatusBadge
          intent="danger"
          label={`${denyCount.toLocaleString()} denied ${denyCount === 1 ? "call" : "calls"} · ${Math.round(denyRate * 100)}% of calls`}
        />
      </button>
    )
  }
  if (activeSessions > 0) {
    return (
      <span role="status">
        <StatusBadge
          intent="ok"
          variant="dot"
          label={`${activeSessions.toLocaleString()} active session${activeSessions !== 1 ? "s" : ""}`}
        />
      </span>
    )
  }
  return (
    <span role="status">
      <StatusBadge intent="neutral" variant="dot" label="Idle — no active sessions" />
    </span>
  )
}

// ─── KPI strip (honest zeros: every tile shows a count) ────────────────────────
//
// Every tile renders the same way for empty data: a known zero is "0" in
// neutral grey, and "—" appears only when the number is unavailable (its query
// failed). The allow rate lives in the "Allowed calls" caption and drives that
// tile's colour, so 0 calls is never a green "100%" and never a lone "—".

/** Allow rate (0–100) at or below which the "Allowed calls" tile turns warn / danger. */
const ALLOW_RATE_THRESHOLDS = { warn: 94, danger: 79, direction: "below" } as const

function McpKpis({
  totalCalls,
  allowCount,
  denyCount,
  activeSessions,
  terminatedSessions,
  callsLoading,
  sessionsLoading,
  callsUnavailable = false,
  sessionsUnavailable = false,
  review,
}: {
  totalCalls: number
  allowCount: number
  denyCount: number
  activeSessions: number
  terminatedSessions: number
  callsLoading: boolean
  sessionsLoading: boolean
  /** The tool-calls query failed: the call tiles show "—" instead of a count. */
  callsUnavailable?: boolean
  /** The sessions query failed: the sessions tile shows "—" instead of a count. */
  sessionsUnavailable?: boolean
  /** Pending custom-server review queue; omitted when the project has no agent. */
  review?: { count: number | null; loading: boolean; href: string }
}) {
  const allowRatio = safeRatio(allowCount, totalCalls)
  const denyRatio = safeRatio(denyCount, totalCalls)
  const callsWord = (n: number) => `${n.toLocaleString()} call${n !== 1 ? "s" : ""}`
  // Neutral when healthy (or no traffic); warn/danger only when the allow rate drops.
  const allowIntent =
    callsUnavailable || allowRatio == null
      ? "neutral"
      : resolveStatIntent({ value: Math.round(allowRatio * 100), thresholds: ALLOW_RATE_THRESHOLDS })

  return (
    <StatGrid testId="mcp-posture">
      <StatTile
        testId="mcp-kpi-allowed"
        label="Allowed calls"
        icon={CheckCircle2}
        value={callsUnavailable ? null : allowCount}
        intent={allowIntent}
        caption={
          callsUnavailable
            ? "Couldn't load tool calls"
            : allowRatio == null
              ? "No traffic yet"
              : `${Math.round(allowRatio * 100)}% of ${callsWord(totalCalls)}`
        }
        loading={callsLoading}
      />
      <StatTile
        testId="mcp-kpi-denied"
        label="Denied calls"
        icon={Ban}
        value={callsUnavailable ? null : denyCount}
        positiveIntent="danger"
        caption={
          callsUnavailable
            ? "Couldn't load tool calls"
            : denyRatio == null
              ? "No traffic yet"
              : `${Math.round(denyRatio * 100)}% of ${callsWord(totalCalls)}`
        }
        loading={callsLoading}
      />
      <StatTile
        testId="mcp-kpi-sessions"
        label="Active sessions"
        icon={Network}
        value={sessionsUnavailable ? null : activeSessions}
        positiveIntent="info"
        caption={
          sessionsUnavailable
            ? "Couldn't load sessions"
            : activeSessions + terminatedSessions === 0
              ? "No sessions yet"
              : `${terminatedSessions.toLocaleString()} terminated`
        }
        loading={sessionsLoading}
      />
      {review && (
        <StatTile
          testId="mcp-review-queue-link"
          label="Servers to review"
          icon={Radar}
          value={review.count}
          positiveIntent="warn"
          href={review.href}
          caption={
            review.count == null
              ? "Couldn't load the review queue"
              : review.count > 0
                ? "Open the review queue →"
                : "Nothing waiting · open queue →"
          }
          loading={review.loading}
        />
      )}
    </StatGrid>
  )
}

/**
 * Pending custom-MCP proposals for the project agent. Shares the query key
 * (and the 404 → empty mapping) with `McpProposalReviewPanel`, so the count
 * here and the queue on the Servers page read one cache entry.
 */
function usePendingProposalCount(wsId: string, pId: string, agentId: string | null) {
  const q = useQuery({
    queryKey: ["mcp", "proposals", wsId, pId, agentId ?? "", "pending"],
    queryFn: async () => {
      try {
        return await api.mcp.proposals(wsId, pId, agentId ?? "", { status: "pending" })
      } catch (e) {
        if (isApiStatus(e, 404)) return { proposals: [] }
        throw e
      }
    },
    enabled: !!agentId,
    retry: false,
    refetchInterval: (query) => (query.state.status === "error" ? false : 30_000),
    staleTime: 15_000,
  })
  return {
    count: q.isError ? null : q.data ? q.data.proposals.length : null,
    loading: q.isLoading,
  }
}

// ─── Filter strip (segmented pills + search) ───────────────────────────────────

function FilterStrip({
  tab,
  sessionFilter,
  onSessionFilterChange,
  callFilter,
  onCallFilterChange,
  search,
  onSearch,
  searchRef,
  counts,
}: {
  tab: Tab
  sessionFilter: SessionFilter
  onSessionFilterChange: (f: SessionFilter) => void
  callFilter: ToolCallFilter
  onCallFilterChange: (f: ToolCallFilter) => void
  search: string
  onSearch: (s: string) => void
  searchRef: React.RefObject<HTMLInputElement | null>
  counts: {
    sessions: { all: number; active: number; terminated: number }
    calls:    { all: number; allow: number; deny: number }
  }
}) {
  const sessionPills = [
    { key: "all" as const,        label: "All",        count: counts.sessions.all,        dot: null },
    { key: "active" as const,     label: "Active",     count: counts.sessions.active,     dot: SESSION_STATE_CFG.active.dot },
    { key: "terminated" as const, label: "Terminated", count: counts.sessions.terminated, dot: SESSION_STATE_CFG.terminated.dot },
  ]
  const callPills = [
    { key: "all" as const,   label: "All",   count: counts.calls.all,   dot: null,                isUrgent: false },
    { key: "allow" as const, label: "Allow", count: counts.calls.allow, dot: OUTCOME_CFG.allow.dot, isUrgent: false },
    { key: "deny" as const,  label: "Deny",  count: counts.calls.deny,  dot: OUTCOME_CFG.deny.dot,  isUrgent: counts.calls.deny > 0 },
  ]
  const placeholder = tab === "sessions"
    ? "Search session id, agent, server… (F)"
    : "Search tool, agent, resource… (F)"

  return (
    <div className="flex items-center gap-2 flex-wrap" data-testid="mcp-filter-strip">
      <div className="flex items-center gap-1 flex-wrap">
        {tab === "sessions" && sessionPills.map(({ key, label, count, dot }) => {
          const active = sessionFilter === key
          return (
            <button
              key={key}
              onClick={() => onSessionFilterChange(key)}
              aria-pressed={active}
              className={cn(
                "inline-flex items-center gap-1.5 h-7 px-2.5 text-body font-medium rounded-sm border transition-all",
                active
                  ? "bg-foreground/[0.09] border-border/[0.35] text-fg-secondary"
                  : "bg-transparent border-transparent text-fg-secondary hover:text-foreground hover:bg-muted/[0.08] hover:border-border/[0.20]"
              )}
            >
              {dot && <span className={cn("size-1.5 rounded-full shrink-0", dot, !active && "opacity-50")} />}
              {label}
              <span className={cn("tabular-nums text-body", active ? "text-fg-secondary" : "text-fg-tertiary")}>
                {count.toLocaleString()}
              </span>
            </button>
          )
        })}
        {tab === "tool-calls" && callPills.map(({ key, label, count, dot, isUrgent }) => {
          const active = callFilter === key
          return (
            <button
              key={key}
              onClick={() => onCallFilterChange(key)}
              aria-pressed={active}
              className={cn(
                "inline-flex items-center gap-1.5 h-7 px-2.5 text-body font-medium rounded-sm border transition-all",
                active
                  ? isUrgent
                    ? "bg-rose-500/[0.08] border-rose-500/[0.28] text-rose-400"
                    : "bg-foreground/[0.09] border-border/[0.35] text-fg-secondary"
                  : "bg-transparent border-transparent text-fg-secondary hover:text-foreground hover:bg-muted/[0.08] hover:border-border/[0.20]"
              )}
            >
              {dot && <span className={cn("size-1.5 rounded-full shrink-0", dot, !active && "opacity-50")} />}
              {label}
              <span className={cn("tabular-nums text-body", active ? "text-fg-secondary" : "text-fg-tertiary")}>
                {count.toLocaleString()}
              </span>
            </button>
          )
        })}
      </div>

      <div className="flex-1" />

      <div className="flex items-center gap-1.5 h-7 bg-muted/[0.08] border border-border/[0.22] rounded-sm px-2.5 focus-within:border-border/[0.45] transition-colors">
        <Search className="size-3 text-fg-tertiary shrink-0" />
        <input
          ref={searchRef}
          type="text"
          id="mcp-search"
          name="mcp-search"
          placeholder={placeholder}
          value={search}
          onChange={e => onSearch(e.target.value)}
          aria-label="Search MCP"
          className="bg-transparent text-body text-foreground placeholder:text-fg-tertiary outline-none w-56"
        />
        {search && (
          <button
            onClick={() => onSearch("")}
            className="text-fg-tertiary hover:text-fg-secondary transition-colors leading-none shrink-0"
            aria-label="Clear search"
          >
            <X className="size-3" />
          </button>
        )}
      </div>
    </div>
  )
}

// ─── Tabs (Sessions / Tool Calls) ──────────────────────────────────────────────

function TabSwitcher({
  tab,
  onChange,
  sessionsCount,
  callsCount,
}: {
  tab: Tab
  onChange: (t: Tab) => void
  sessionsCount: number
  callsCount: number
}) {
  const items: { key: Tab; label: string; count: number; icon: typeof Network }[] = [
    { key: "sessions",   label: "Sessions",   count: sessionsCount, icon: Network },
    { key: "tool-calls", label: "Tool calls", count: callsCount,    icon: Wrench  },
  ]
  return (
    <div className="flex items-center gap-0.5 border-b border-border/[0.10]" role="tablist">
      {items.map(({ key, label, count, icon: Icon }) => {
        const active = tab === key
        return (
          <button
            key={key}
            role="tab"
            aria-selected={active}
            onClick={() => onChange(key)}
            className={cn(
              "inline-flex items-center gap-1.5 px-3 h-9 text-body font-medium border-b-2 -mb-px transition-colors",
              active
                ? "border-foreground/85 text-fg-secondary"
                : "border-transparent text-fg-tertiary hover:text-fg-secondary"
            )}
          >
            <Icon className="size-3.5" />
            {label}
            <span className="tabular-nums text-body text-fg-tertiary">
              {count.toLocaleString()}
            </span>
          </button>
        )
      })}
    </div>
  )
}

// ─── Session row ───────────────────────────────────────────────────────────────

function SessionRow({
  session,
  density,
  isFocused,
  isOpen,
  onOpen,
}: {
  session: McpSession
  density: Density
  isFocused: boolean
  isOpen: boolean
  onOpen: (id: string) => void
}) {
  const cfg = SESSION_STATE_CFG[session.status]
  const rt = relativeTime(session.connected_at)
  const transportCls = transportStyle(session.transport)
  const isTerminated = session.status === "terminated"

  const borderAccent = session.status === "active"
    ? "border-l-[3px] border-l-emerald-500/55"
    : "border-l-[3px] border-l-transparent"

  const py = density === "compact" ? "py-1.5" : "py-3"

  return (
    <tr
      className={cn(
        "group border-b transition-colors cursor-pointer",
        borderAccent,
        isOpen     ? "bg-muted/[0.12]"
        : isFocused ? "bg-muted/[0.10] ring-1 ring-inset ring-border/[0.30]"
        : isTerminated ? "border-border/[0.08] opacity-50 hover:opacity-75 hover:bg-muted/[0.04]"
        : "border-border/[0.15] hover:bg-muted/[0.07]"
      )}
      onClick={() => onOpen(session.session_id)}
      data-testid={`mcp-session-row-${session.session_id}`}
    >
      <td className={cn("pl-3 pr-2 w-px whitespace-nowrap", py)}>
        <span className={cn("inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-body font-semibold leading-none", cfg.badge)}>
          {cfg.pulse ? (
            <span className="relative inline-flex size-1.5 shrink-0">
              <span className={cn("animate-ping absolute inline-flex size-full rounded-full opacity-60", cfg.dot)} />
              <span className={cn("relative inline-flex rounded-full size-1.5", cfg.dot)} />
            </span>
          ) : (
            <span className={cn("size-1.5 rounded-full shrink-0", cfg.dot)} />
          )}
          {cfg.label}
        </span>
      </td>

      <td className={cn("px-3", py)}>
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-body font-mono font-semibold text-fg-secondary truncate">
              {session.session_id.slice(0, 12)}…
            </span>
            <span className={cn("text-body font-medium px-1.5 py-0.5 leading-[1.6]", transportCls)}>
              {session.transport}
            </span>
          </div>
          <div className="flex items-center gap-2 mt-0.5 text-body text-fg-tertiary">
            <span className="truncate max-w-[260px]" title={session.mcp_server_url}>{session.mcp_server_url}</span>
          </div>
        </div>
      </td>

      <td className={cn("px-3 whitespace-nowrap hidden md:table-cell", py)}>
        <span className="text-body font-mono text-fg-tertiary" title={session.agent_id}>
          {session.agent_id.slice(0, 8)}…
        </span>
      </td>

      <td className={cn("px-3 whitespace-nowrap hidden lg:table-cell", py)}>
        <span className="text-body tabular-nums font-mono text-fg-tertiary">
          {session.tools_called.toLocaleString()}
        </span>
      </td>

      <td className={cn("px-3 whitespace-nowrap", py)}>
        {rt ? (
          <span className={cn("text-body tabular-nums font-mono", rt.stale ? "text-amber-500/80" : "text-fg-tertiary")}>
            {rt.label}
          </span>
        ) : <span className="text-body text-fg-tertiary">—</span>}
      </td>
    </tr>
  )
}

// ─── Tool-call row ─────────────────────────────────────────────────────────────

function ToolCallRow({
  call,
  density,
  isFocused,
  isExpanded,
  onToggleExpand,
  grantedTools,
}: {
  call: McpToolCall
  density: Density
  isFocused: boolean
  isExpanded: boolean
  onToggleExpand: (id: string) => void
  /** Set of tool names the operator GRANTED for this project (incl. "*" wildcard). */
  grantedTools: Set<string>
}) {
  const isDeny = isDenyOutcome(call.outcome)
  // Observe-mode would-block: NOT an enforced deny, but NOT a real allow either.
  // The R22/PDP plane emits `event_type=llm_tool_call_observed` with
  // `outcome=would_block`; `isObserveOutcome` classifies that (+ `observed` /
  // `allow_would_block`) off the row's existing `outcome` field — no backend
  // shape change needed.
  const isObserve = !isDeny && isObserveOutcome(call.outcome)
  const outcome = isDeny ? OUTCOME_CFG.deny : isObserve ? OUTCOME_CFG.observe : OUTCOME_CFG.allow
  const rt = relativeTime(call.ts)

  // A denial of a tool the operator explicitly GRANTED is the most dangerous
  // omission (the engine blocks a tool you said was allowed). Flag it.
  const grantedButBlocked =
    isDeny && !!call.tool && (grantedTools.has(call.tool) || grantedTools.has("*"))

  const borderAccent = isDeny
    ? "border-l-[3px] border-l-rose-500/65"
    : isObserve
    ? "border-l-[3px] border-l-amber-500/50"
    : "border-l-[3px] border-l-emerald-500/30"

  const py = density === "compact" ? "py-1.5" : "py-3"

  // Pretty-print the detail JSON deterministically. Backend returns
  // detail as `Record<string, unknown>`, never null.
  const hasDetail = call.detail && Object.keys(call.detail).length > 0
  const prettyDetail = hasDetail ? JSON.stringify(call.detail, null, 2) : ""

  return (
    <>
      <tr
        className={cn(
          "group border-b transition-colors cursor-pointer",
          borderAccent,
          isExpanded ? "bg-muted/[0.10]"
          : isFocused ? "bg-muted/[0.10] ring-1 ring-inset ring-border/[0.30]"
          : "border-border/[0.15] hover:bg-muted/[0.07]"
        )}
        onClick={() => onToggleExpand(call.event_id)}
        data-testid={`mcp-call-row-${call.event_id}`}
      >
        <td className={cn("pl-3 pr-2 w-px whitespace-nowrap", py)}>
          <span
            data-testid={isObserve ? `mcp-observe-badge-${call.event_id}` : undefined}
            title={isObserve ? "Observe-mode would-block: policy would DENY this in enforce mode, but observe posture permitted (monitored) the call — it was not actually blocked." : undefined}
            className={cn("inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-body font-semibold leading-none", outcome.badge)}
          >
            <span className={cn("size-1.5 rounded-full shrink-0", outcome.dot)} />
            {isObserve ? "Observed (would-block)" : outcome.label}
          </span>
        </td>

        <td className={cn("px-3", py)}>
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-fg-tertiary shrink-0">
              {isExpanded ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 min-w-0">
                <span className="text-body font-mono font-semibold text-fg-secondary truncate">
                  {call.tool || "—"}
                </span>
                {grantedButBlocked && (
                  <span
                    data-testid={`mcp-granted-blocked-${call.event_id}`}
                    title="This tool was GRANTED to the agent but the call was denied — the grant is not taking effect on the enforcing plane."
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-meta font-semibold leading-none shrink-0 bg-amber-500/[0.12] text-amber-600 dark:text-amber-400 border border-amber-500/30"
                  >
                    Granted · blocked
                  </span>
                )}
              </div>
              {call.resource && (
                <div className="text-body text-fg-tertiary truncate max-w-[360px] mt-0.5" title={call.resource}>
                  {call.resource}
                </div>
              )}
            </div>
          </div>
        </td>

        <td className={cn("px-3 whitespace-nowrap hidden md:table-cell", py)}>
          <span className="text-body font-mono text-fg-tertiary" title={call.agent_id}>
            {call.agent_id.slice(0, 8)}…
          </span>
        </td>

        <td className={cn("px-3 whitespace-nowrap hidden lg:table-cell", py)}>
          <span className="text-body font-mono text-fg-tertiary" title={call.session_id}>
            {call.session_id.slice(0, 8)}…
          </span>
        </td>

        <td className={cn("px-3 whitespace-nowrap", py)}>
          {rt ? (
            <span className="text-body tabular-nums font-mono text-fg-tertiary">{rt.label}</span>
          ) : <span className="text-body text-fg-tertiary">—</span>}
        </td>
      </tr>

      {isExpanded && (
        <tr className={cn("border-b border-border/[0.10]", borderAccent, "bg-muted/[0.04]")}>
          <td colSpan={5} className="px-4 py-3">
            <div className="space-y-2">
              <div className="flex items-center gap-3 flex-wrap text-body">
                <span className="text-fg-tertiary">
                  <span className="font-medium text-fg-secondary mr-1">Event</span>
                  <span className="font-mono text-fg-tertiary">{call.event_id}</span>
                </span>
                <span className="text-fg-tertiary">
                  <span className="font-medium text-fg-secondary mr-1">Time</span>
                  <span className="font-mono text-fg-tertiary">{call.ts}</span>
                </span>
                <span className="text-fg-tertiary">
                  <span className="font-medium text-fg-secondary mr-1">Agent</span>
                  <span className="font-mono text-fg-tertiary break-all">{call.agent_id}</span>
                </span>
                <span className="text-fg-tertiary">
                  <span className="font-medium text-fg-secondary mr-1">Session</span>
                  <span className="font-mono text-fg-tertiary break-all">{call.session_id}</span>
                </span>
              </div>

              {hasDetail ? (
                <div>
                  <div className={cn(SECTION_LABEL, "mb-1")}>
                    Detail
                  </div>
                  <pre className="text-meta font-mono leading-relaxed text-fg-tertiary bg-background/50 border border-border/30 rounded-sm p-2.5 overflow-x-auto whitespace-pre-wrap break-words">
                    {prettyDetail}
                  </pre>
                </div>
              ) : (
                <p className="text-body text-fg-tertiary">No detail recorded for this event.</p>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

// ─── Sessions table ────────────────────────────────────────────────────────────

function SessionsTable({
  sessions,
  isLoading,
  isError,
  onRetry,
  search,
  filter,
  density,
  setDensity,
  openSessionId,
  onOpen,
}: {
  sessions: McpSession[]
  isLoading: boolean
  isError: boolean
  onRetry: () => void
  search: string
  filter: SessionFilter
  density: Density
  setDensity: (d: Density) => void
  openSessionId: string | null
  onOpen: (id: string) => void
}) {
  const [pageCount, setPageCount] = useState(1)
  const [focusedIdx, setFocusedIdx] = useState(-1)

  const filtered = useMemo(() => {
    let list = sessions
    if (filter !== "all") list = list.filter(s => s.status === filter)
    if (search.trim()) {
      const q = search.toLowerCase()
      list = list.filter(s =>
        s.session_id.toLowerCase().includes(q) ||
        s.agent_id.toLowerCase().includes(q) ||
        s.mcp_server_url.toLowerCase().includes(q) ||
        s.transport.toLowerCase().includes(q)
      )
    }
    return list
  }, [sessions, search, filter])

  // Reset paging + focus when underlying slice changes
  useEffect(() => { setPageCount(1); setFocusedIdx(-1) }, [search, filter, sessions.length])

  // Keyboard nav (J/K/Enter)
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return
      if (e.key === "j" || e.key === "J") {
        e.preventDefault()
        setFocusedIdx(i => Math.min(i + 1, filtered.length - 1))
      } else if (e.key === "k" || e.key === "K") {
        e.preventDefault()
        setFocusedIdx(i => Math.max(i - 1, 0))
      } else if (e.key === "Enter" && focusedIdx >= 0 && focusedIdx < filtered.length) {
        e.preventDefault()
        onOpen(filtered[focusedIdx].session_id)
      }
    }
    window.addEventListener("keydown", handler)
    return () => window.removeEventListener("keydown", handler)
  }, [filtered, focusedIdx, onOpen])

  const visible = filtered.slice(0, pageCount * PAGE_SIZE)
  const hasMore = filtered.length > visible.length
  const remaining = filtered.length - visible.length

  const colHeaders = (
    <thead>
      <tr className="border-b border-border/[0.20] bg-muted/[0.06]">
        <th className="py-2.5 pl-3 pr-2 text-left w-px whitespace-nowrap">
          <span className={TH_LABEL}>Status</span>
        </th>
        <th className="py-2.5 px-3 text-left">
          <span className={TH_LABEL}>Session and server</span>
        </th>
        <th className="py-2.5 px-3 text-left hidden md:table-cell">
          <span className={TH_LABEL}>Agent</span>
        </th>
        <th className="py-2.5 px-3 text-left hidden lg:table-cell">
          <span className={TH_LABEL}>Calls</span>
        </th>
        <th className="py-2.5 px-3 text-left">
          <DensityToggle density={density} setDensity={setDensity} label="Connected" />
        </th>
      </tr>
    </thead>
  )

  if (isLoading) return <TableSkeleton headers={colHeaders} rows={6} />
  if (isError)   return <TableErrorState onRetry={onRetry} message="Failed to load sessions." />
  if (filtered.length === 0) return <TableEmptyState search={search} totalUnfiltered={sessions.length} kind="sessions" />

  return (
    <div className="rounded-sm border border-border/[0.22] overflow-hidden">
      <table className="w-full">
        {colHeaders}
        <tbody>
          {visible.map((s, idx) => (
            <SessionRow
              key={s.session_id}
              session={s}
              density={density}
              isFocused={focusedIdx === idx}
              isOpen={openSessionId === s.session_id}
              onOpen={onOpen}
            />
          ))}
        </tbody>
      </table>
      <TableFooter
        visible={visible.length}
        total={filtered.length}
        hasMore={hasMore}
        remaining={remaining}
        onLoadMore={() => setPageCount(p => p + 1)}
        noun="session"
      />
    </div>
  )
}

// ─── Tool calls table ──────────────────────────────────────────────────────────

function ToolCallsTable({
  calls,
  isLoading,
  isError,
  onRetry,
  search,
  filter,
  density,
  setDensity,
  grantedTools,
}: {
  calls: McpToolCall[]
  isLoading: boolean
  isError: boolean
  onRetry: () => void
  search: string
  filter: ToolCallFilter
  density: Density
  setDensity: (d: Density) => void
  grantedTools: Set<string>
}) {
  const [pageCount, setPageCount] = useState(1)
  const [focusedIdx, setFocusedIdx] = useState(-1)
  const [expandedId, setExpandedId] = useState<string | null>(null)

  const toggleExpand = (id: string) => setExpandedId(prev => prev === id ? null : id)

  const filtered = useMemo(() => {
    let list = calls
    if (filter === "deny") list = list.filter(c => isDenyOutcome(c.outcome))
    else if (filter === "allow") list = list.filter(c => !isDenyOutcome(c.outcome))
    if (search.trim()) {
      const q = search.toLowerCase()
      list = list.filter(c =>
        (c.tool || "").toLowerCase().includes(q) ||
        (c.resource || "").toLowerCase().includes(q) ||
        c.agent_id.toLowerCase().includes(q) ||
        c.session_id.toLowerCase().includes(q)
      )
    }
    return list
  }, [calls, search, filter])

  useEffect(() => { setPageCount(1); setFocusedIdx(-1); setExpandedId(null) }, [search, filter, calls.length])

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return
      if (e.key === "j" || e.key === "J") {
        e.preventDefault()
        setFocusedIdx(i => Math.min(i + 1, filtered.length - 1))
      } else if (e.key === "k" || e.key === "K") {
        e.preventDefault()
        setFocusedIdx(i => Math.max(i - 1, 0))
      } else if (e.key === "Enter" && focusedIdx >= 0 && focusedIdx < filtered.length) {
        e.preventDefault()
        toggleExpand(filtered[focusedIdx].event_id)
      } else if (e.key === "Escape" && expandedId) {
        setExpandedId(null)
      }
    }
    window.addEventListener("keydown", handler)
    return () => window.removeEventListener("keydown", handler)
  }, [filtered, focusedIdx, expandedId])

  const visible = filtered.slice(0, pageCount * PAGE_SIZE)
  const hasMore = filtered.length > visible.length
  const remaining = filtered.length - visible.length

  const colHeaders = (
    <thead>
      <tr className="border-b border-border/[0.20] bg-muted/[0.06]">
        <th className="py-2.5 pl-3 pr-2 text-left w-px whitespace-nowrap">
          <span className={TH_LABEL}>Outcome</span>
        </th>
        <th className="py-2.5 px-3 text-left">
          <span className={TH_LABEL}>Tool and resource</span>
        </th>
        <th className="py-2.5 px-3 text-left hidden md:table-cell">
          <span className={TH_LABEL}>Agent</span>
        </th>
        <th className="py-2.5 px-3 text-left hidden lg:table-cell">
          <span className={TH_LABEL}>Session</span>
        </th>
        <th className="py-2.5 px-3 text-left">
          <DensityToggle density={density} setDensity={setDensity} label="When" />
        </th>
      </tr>
    </thead>
  )

  if (isLoading) return <TableSkeleton headers={colHeaders} rows={8} />
  if (isError)   return <TableErrorState onRetry={onRetry} message="Failed to load tool calls." />
  if (filtered.length === 0) return <TableEmptyState search={search} totalUnfiltered={calls.length} kind="tool-calls" />

  return (
    <div className="rounded-sm border border-border/[0.22] overflow-hidden">
      <table className="w-full">
        {colHeaders}
        <tbody>
          {visible.map((c, idx) => (
            <ToolCallRow
              key={c.event_id}
              call={c}
              density={density}
              isFocused={focusedIdx === idx}
              isExpanded={expandedId === c.event_id}
              onToggleExpand={toggleExpand}
              grantedTools={grantedTools}
            />
          ))}
        </tbody>
      </table>
      <TableFooter
        visible={visible.length}
        total={filtered.length}
        hasMore={hasMore}
        remaining={remaining}
        onLoadMore={() => setPageCount(p => p + 1)}
        noun="tool call"
      />
    </div>
  )
}

// ─── Density toggle (column header inline) ────────────────────────────────────

function DensityToggle({ density, setDensity, label }: { density: Density; setDensity: (d: Density) => void; label: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className={TH_LABEL}>{label}</span>
      <div className="flex-1" />
      <div className="flex items-center gap-0.5">
        <button
          onClick={() => setDensity("comfortable")}
          title="Comfortable density"
          className={cn(
            "size-5 flex items-center justify-center rounded transition-colors",
            density === "comfortable" ? "text-fg-tertiary" : "text-fg-tertiary hover:text-fg-secondary"
          )}
        >
          <AlignJustify className="size-2.5" />
        </button>
        <button
          onClick={() => setDensity("compact")}
          title="Compact density"
          className={cn(
            "size-5 flex items-center justify-center rounded transition-colors",
            density === "compact" ? "text-fg-tertiary" : "text-fg-tertiary hover:text-fg-secondary"
          )}
        >
          <Rows3 className="size-2.5" />
        </button>
      </div>
    </div>
  )
}

// ─── Shared table footer / states ──────────────────────────────────────────────

function TableFooter({
  visible, total, hasMore, remaining, onLoadMore, noun,
}: {
  visible: number; total: number; hasMore: boolean; remaining: number; onLoadMore: () => void; noun: string
}) {
  return (
    <div className="px-4 py-2 border-t border-border/[0.08] bg-muted/[0.02] flex items-center gap-4 flex-wrap">
      <span className="text-body text-fg-tertiary tabular-nums">
        {visible.toLocaleString()} / {total.toLocaleString()} {noun}{total !== 1 ? "s" : ""}
      </span>
      <div className="flex-1" />
      {hasMore && (
        <button
          onClick={onLoadMore}
          className="text-body font-medium text-fg-tertiary hover:text-fg-secondary transition-colors"
        >
          Load {Math.min(remaining, PAGE_SIZE)} more ↓
        </button>
      )}
      <span className="text-body text-fg-tertiary hidden sm:block">
        J/K navigate · F search
      </span>
    </div>
  )
}

function TableSkeleton({ headers, rows }: { headers: React.ReactNode; rows: number }) {
  return (
    <div className="rounded-sm border border-border/[0.22] overflow-hidden">
      <table className="w-full">
        {headers}
        <tbody>
          {Array.from({ length: rows }).map((_, i) => (
            <tr key={i} className="border-b border-border/[0.05]">
              <td className="py-3 pl-3 pr-2"><div className="h-3 w-16 bg-muted/15 rounded animate-pulse" /></td>
              <td className="py-3 px-3">
                <div className="space-y-1.5">
                  <div className="h-3 w-44 bg-muted/20 rounded animate-pulse" />
                  <div className="h-2.5 w-32 bg-muted/12 rounded animate-pulse" />
                </div>
              </td>
              <td className="py-3 px-3 hidden md:table-cell"><div className="h-2.5 w-14 bg-muted/12 rounded animate-pulse" /></td>
              <td className="py-3 px-3 hidden lg:table-cell"><div className="h-2.5 w-10 bg-muted/10 rounded animate-pulse" /></td>
              <td className="py-3 px-3"><div className="h-2.5 w-8 bg-muted/10 rounded animate-pulse" /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function TableErrorState({ onRetry, message }: { onRetry: () => void; message: string }) {
  return (
    <ErrorState
      title={message}
      description="The MCP activity feed didn't load. Try again in a moment."
      onRetry={onRetry}
    />
  )
}

function TableEmptyState({ search, totalUnfiltered, kind }: {
  search: string; totalUnfiltered: number; kind: "sessions" | "tool-calls"
}) {
  const { project } = useProjectContext()
  const serversHref = `/workspaces/${project.workspace_id}/projects/${project.project_id}/mcp-servers`
  if (totalUnfiltered === 0 && !search) {
    return (
      <div className="rounded-lg border border-border" data-testid={`mcp-${kind}-empty`}>
        <EmptyState
          icon={kind === "sessions" ? Network : Wrench}
          title={kind === "sessions" ? "No MCP sessions yet" : "No MCP tool calls yet"}
          description={
            kind === "sessions"
              ? "Sessions appear here when your agent connects to an MCP server through Lupid."
              : "Every tool call your agent makes through a registered MCP server shows up here, allowed or denied."
          }
          primaryAction={{ label: "Set up MCP servers", href: serversHref, icon: ENTITY_ICONS.mcp_server, testId: `mcp-${kind}-empty-servers` }}
        />
      </div>
    )
  }
  if (search) {
    return (
      <div className="rounded-lg border border-border">
        <EmptyState
          variant="inline"
          icon={Search}
          title={`No matches for “${search}”`}
          description="Try a different identifier or tool name."
        />
      </div>
    )
  }
  return (
    <div className="rounded-lg border border-border">
      <EmptyState
        variant="inline"
        title={`No ${kind === "sessions" ? "sessions" : "tool calls"} in this group`}
      />
    </div>
  )
}

// ─── Session detail drawer ─────────────────────────────────────────────────────

function CopyId({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      onClick={async (e) => {
        e.stopPropagation()
        try {
          await navigator.clipboard.writeText(value)
          setCopied(true)
          setTimeout(() => setCopied(false), 1200)
        } catch { /* clipboard API may be unavailable in non-secure contexts */ }
      }}
      className="inline-flex items-center gap-1 text-body font-mono text-fg-tertiary hover:text-fg-secondary transition-colors break-all text-left"
      aria-label={`Copy ${label ?? "value"}`}
      title="Copy"
    >
      <span className="break-all">{value}</span>
      {copied
        ? <Check className="size-3 shrink-0 text-emerald-500" />
        : <Copy className="size-3 shrink-0 opacity-50 group-hover:opacity-100" />
      }
    </button>
  )
}

function SessionDrawer({
  sessionId,
  sessions,
  toolCalls,
  onClose,
}: {
  sessionId: string | null
  sessions: McpSession[]
  toolCalls: McpToolCall[]
  onClose: () => void
}) {
  const session = sessionId ? (sessions.find(s => s.session_id === sessionId) ?? null) : null
  const qc = useQueryClient()
  const { project } = useProjectContext()
  const [terminateOpen, setTerminateOpen] = useState(false)

  const terminate = useMutation({
    mutationFn: () => api.mcp.terminate(project.workspace_id, project.project_id, session?.session_id ?? ""),
    onSuccess: () => {
      toast.success("Session terminated")
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "mcp-sessions"] })
    },
    onError: (e: Error) => {
      toast.error(e.message)
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "mcp-sessions"] })
    },
  })

  const sessionCalls = useMemo(() => {
    if (!session) return []
    return toolCalls.filter(c => c.session_id === session.session_id).slice(0, 20)
  }, [session, toolCalls])

  return (
    <>
      <Sheet open={sessionId !== null} onOpenChange={(open: boolean) => { if (!open) onClose() }}>
        <SheetContent
          side="right"
          className="w-[480px] sm:max-w-[480px] p-0 overflow-y-auto flex flex-col gap-0"
          showCloseButton={false}
        >
          {session && (() => {
            const cfg = SESSION_STATE_CFG[session.status]
            const transportCls = transportStyle(session.transport)
            const rt = relativeTime(session.connected_at)

            return (
              <>
                {/* Header */}
                <div className="flex items-start gap-3 px-4 pt-4 pb-3 border-b border-border/[0.10]">
                  <span className="size-10 flex items-center justify-center shrink-0 select-none bg-emerald-500/[0.14] text-emerald-500">
                    <Network className="size-5" />
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-body font-semibold text-fg-secondary truncate leading-snug">
                        MCP session
                      </span>
                      {cfg.pulse ? (
                        <span className="relative inline-flex size-1.5 shrink-0">
                          <span className={cn("animate-ping absolute inline-flex size-full rounded-full opacity-50", cfg.dot)} />
                          <span className={cn("relative inline-flex rounded-full size-1.5", cfg.dot)} />
                        </span>
                      ) : (
                        <span className={cn("size-1.5 rounded-full shrink-0", cfg.dot)} />
                      )}
                      <span className={cn("text-body font-semibold", cfg.text)}>{cfg.label}</span>
                    </div>
                    <div className="flex items-center gap-2 mt-1 flex-wrap">
                      <span className={cn("text-body font-medium px-1.5 py-0.5 leading-[1.6]", transportCls)}>
                        {session.transport}
                      </span>
                      <span className="text-body text-fg-tertiary tabular-nums font-mono">
                        {session.tools_called.toLocaleString()} call{session.tools_called !== 1 ? "s" : ""}
                      </span>
                    </div>
                  </div>
                  <button
                    onClick={onClose}
                    className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.10] transition-all shrink-0 mt-0.5"
                    aria-label="Close preview"
                  >
                    <X className="size-3.5" />
                  </button>
                </div>

                {/* Quick actions */}
                <div className="px-4 py-3 border-b border-border/[0.08]">
                  <p className={cn(SECTION_LABEL, "mb-2")}>Actions</p>
                  <PermissionGate minRole="operator">
                    {session.status === "active" ? (
                      <button
                        onClick={() => setTerminateOpen(true)}
                        disabled={terminate.isPending}
                        className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-rose-500/[0.22] text-body font-medium text-destructive hover:bg-rose-500/[0.06] transition-colors disabled:opacity-40"
                      >
                        <Zap className="size-3" />
                        Mark terminated
                      </button>
                    ) : (
                      <span className="text-body text-fg-tertiary">Session already terminated.</span>
                    )}
                  </PermissionGate>
                </div>

                {/* Details */}
                <div className="px-4 py-3 border-b border-border/[0.08]">
                  <p className={cn(SECTION_LABEL, "mb-2.5")}>Details</p>
                  <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
                    <div>
                      <dt className={DT_LABEL}>Connected</dt>
                      <dd className={cn("text-body font-mono tabular-nums", rt?.stale ? "text-amber-500/70" : "text-fg-tertiary")}>
                        {rt ? rt.label + " ago" : "—"}
                      </dd>
                    </div>
                    <div>
                      <dt className={DT_LABEL}>Started</dt>
                      <dd className="text-body text-fg-tertiary font-mono tabular-nums">
                        {fmtDateTime(session.connected_at)}
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className={DT_LABEL}>Server URL</dt>
                      <dd className="text-body text-fg-tertiary font-mono break-all">{session.mcp_server_url}</dd>
                    </div>
                    <div className="col-span-2">
                      <dt className={DT_LABEL}>Session ID</dt>
                      <dd className="group">
                        <CopyId value={session.session_id} label="session id" />
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className={DT_LABEL}>Agent ID</dt>
                      <dd className="group">
                        <CopyId value={session.agent_id} label="agent id" />
                      </dd>
                    </div>
                  </dl>
                </div>

                {/* Recent tool calls in this session */}
                <div className="px-4 py-3 flex-1">
                  <p className={cn(SECTION_LABEL, "mb-2")}>
                    Recent tool calls
                    {sessionCalls.length > 0 && (
                      <span className="ml-2 font-normal text-fg-tertiary tabular-nums">
                        {sessionCalls.length}
                      </span>
                    )}
                  </p>
                  {sessionCalls.length === 0 ? (
                    <p className="text-body text-fg-tertiary">No recent calls captured for this session.</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {sessionCalls.map(c => {
                        const ok = !isDenyOutcome(c.outcome)
                        const rtc = relativeTime(c.ts)
                        return (
                          <li key={c.event_id} className="flex items-center gap-2 text-body">
                            {ok
                              ? <CheckCircle2 className="size-3 text-emerald-500/80 shrink-0" />
                              : <XCircle className="size-3 text-rose-500/80 shrink-0" />}
                            <span className="font-mono truncate text-fg-tertiary flex-1" title={c.tool}>{c.tool || "—"}</span>
                            {c.resource && (
                              <span className="text-fg-tertiary truncate max-w-[120px] hidden sm:inline" title={c.resource}>
                                {c.resource}
                              </span>
                            )}
                            <span className="text-fg-tertiary tabular-nums font-mono shrink-0">
                              {rtc?.label ?? ""}
                            </span>
                          </li>
                        )
                      })}
                    </ul>
                  )}
                </div>

                {/* Footer */}
                <div className="px-4 py-3 border-t border-border/[0.08] flex items-center justify-end">
                  <a
                    href={session.mcp_server_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm text-body font-medium text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.06] transition-colors"
                  >
                    Open server
                    <ExternalLink className="size-3" />
                  </a>
                </div>
              </>
            )
          })()}
        </SheetContent>
      </Sheet>

      <AlertDialog open={terminateOpen} onOpenChange={setTerminateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Mark session terminated?</AlertDialogTitle>
            <AlertDialogDescription>
              Marks this session terminated — stops tracking it and clears it from the active
              list. This does not force-close an already-open MCP connection: a web agent can keep
              using a connection it already established. It is a visibility and bookkeeping action,
              not a live-connection kill.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => { terminate.mutate(); setTerminateOpen(false) }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              Mark terminated
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── Page ──────────────────────────────────────────────────────────────────────

function McpPageInner() {
  const { project } = useProjectContext()
  const [tab, setTab] = useState<Tab>("sessions")
  const [sessionFilter, setSessionFilter] = useState<SessionFilter>("all")
  const [callFilter, setCallFilter] = useState<ToolCallFilter>("all")
  const [search, setSearch] = useState("")
  const [openSessionId, setOpenSessionId] = useState<string | null>(null)
  const [density, setDensity] = useState<Density>("comfortable")
  const searchRef = useRef<HTMLInputElement | null>(null)

  // Persist density across sessions
  useEffect(() => {
    const saved = localStorage.getItem("mcp-table-density") as Density | null
    if (saved === "compact" || saved === "comfortable") setDensity(saved)
  }, [])
  useEffect(() => { localStorage.setItem("mcp-table-density", density) }, [density])

  const sessionsQuery = useQuery({
    queryKey: ["project", project.project_id, "mcp-sessions"],
    queryFn: () => api.mcp.sessions(project.workspace_id, project.project_id),
    refetchInterval: 30_000,
    staleTime: 20_000,
  })

  const callsQuery = useQuery({
    queryKey: ["project", project.project_id, "mcp-tool-calls", TOOL_CALL_FETCH],
    queryFn: () => api.mcp.toolCalls(project.workspace_id, project.project_id, { limit: TOOL_CALL_FETCH }),
    refetchInterval: 30_000,
    staleTime: 20_000,
  })

  // Cross-reference granted tools so the Tool-Calls table can flag a denial of a
  // tool the operator GRANTED ("granted but blocked" — the grant isn't taking
  // effect on the enforcing plane). The registry + access grants live on the
  // Servers side; fetch them here to reconcile against deny rows.
  const grantsQuery = useQuery({
    queryKey: ["project", project.project_id, "mcp-granted-tools"],
    queryFn: async () => {
      const { servers } = await api.mcp.servers.list(project.workspace_id, project.project_id)
      const access = await Promise.all(
        servers.map(s =>
          api.mcp.servers
            .listAccess(project.workspace_id, project.project_id, s.server_id)
            .then(r => r.access)
            .catch(() => [])
        )
      )
      const tools = new Set<string>()
      for (const grants of access) {
        for (const g of grants) {
          for (const t of g.allowed_tools) tools.add(t)
        }
      }
      return tools
    },
    staleTime: 60_000,
    refetchInterval: 60_000,
  })
  const grantedTools = grantsQuery.data ?? new Set<string>()

  const sessions = sessionsQuery.data?.sessions ?? []
  const calls = callsQuery.data?.tool_calls ?? []
  const totalCalls = callsQuery.data?.total ?? 0
  const allowCount = callsQuery.data?.allow_count ?? 0
  const denyCount = callsQuery.data?.deny_count ?? 0

  const pendingReview = usePendingProposalCount(project.workspace_id, project.project_id, project.agent_id)

  const activeSessions = sessions.filter(s => s.status === "active").length
  const terminatedSessions = sessions.filter(s => s.status === "terminated").length

  const dataUpdatedAt = Math.max(sessionsQuery.dataUpdatedAt ?? 0, callsQuery.dataUpdatedAt ?? 0)
  const isRefetching = sessionsQuery.isRefetching || callsQuery.isRefetching
  const refetch = () => { sessionsQuery.refetch(); callsQuery.refetch() }

  // Reset search when switching tabs (each list has its own scope)
  useEffect(() => { setSearch("") }, [tab])

  // Global Escape (closes drawer) + F (focuses search)
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape" && openSessionId) setOpenSessionId(null)
      if ((e.key === "f" || e.key === "F") &&
          !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) {
        e.preventDefault()
        searchRef.current?.focus()
      }
    }
    window.addEventListener("keydown", handler)
    return () => window.removeEventListener("keydown", handler)
  }, [openSessionId])

  const counts = {
    sessions: { all: sessions.length, active: activeSessions, terminated: terminatedSessions },
    calls:    {
      all:   calls.length,
      allow: calls.filter(c => !isDenyOutcome(c.outcome)).length,
      deny:  calls.filter(c => isDenyOutcome(c.outcome)).length,
    },
  }

  const serversHref = `/workspaces/${project.workspace_id}/projects/${project.project_id}/mcp-servers`

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        icon={ENTITY_ICONS.mcp}
        title="MCP tool calls"
        description="Live MCP sessions and every tool call your agent makes through them, allowed or denied."
        status={
          <McpStatus
            activeSessions={activeSessions}
            denyCount={denyCount}
            totalCalls={totalCalls}
            onJumpToToolCalls={() => { setTab("tool-calls"); setCallFilter("deny") }}
          />
        }
        meta={
          dataUpdatedAt > 0 ? (
            <LastRefreshed dataUpdatedAt={dataUpdatedAt} onRefresh={refetch} isRefetching={isRefetching} />
          ) : undefined
        }
        secondaryActions={
          <Button
            variant="outline"
            size="icon"
            onClick={refetch}
            disabled={isRefetching}
            aria-label="Refresh"
          >
            <RefreshCw className={cn("size-3.5", isRefetching && "animate-spin")} aria-hidden />
          </Button>
        }
        testId="mcp-tool-calls-header"
      />

      <McpKpis
        totalCalls={totalCalls}
        allowCount={allowCount}
        denyCount={denyCount}
        activeSessions={activeSessions}
        terminatedSessions={terminatedSessions}
        callsLoading={callsQuery.isLoading}
        sessionsLoading={sessionsQuery.isLoading}
        callsUnavailable={callsQuery.isError && !callsQuery.data}
        sessionsUnavailable={sessionsQuery.isError && !sessionsQuery.data}
        review={
          project.agent_id
            ? { count: pendingReview.count, loading: pendingReview.loading, href: `${serversHref}#review-queue` }
            : undefined
        }
      />

      <div className="space-y-4">
      <TabSwitcher
        tab={tab}
        onChange={setTab}
        sessionsCount={sessions.length}
        callsCount={calls.length}
      />

      <FilterStrip
        tab={tab}
        sessionFilter={sessionFilter}
        onSessionFilterChange={setSessionFilter}
        callFilter={callFilter}
        onCallFilterChange={setCallFilter}
        search={search}
        onSearch={setSearch}
        searchRef={searchRef}
        counts={counts}
      />

      {tab === "sessions" ? (
        <SessionsTable
          sessions={sessions}
          isLoading={sessionsQuery.isLoading}
          isError={sessionsQuery.isError}
          onRetry={() => sessionsQuery.refetch()}
          search={search}
          filter={sessionFilter}
          density={density}
          setDensity={setDensity}
          openSessionId={openSessionId}
          onOpen={setOpenSessionId}
        />
      ) : (
        <ToolCallsTable
          calls={calls}
          isLoading={callsQuery.isLoading}
          isError={callsQuery.isError}
          onRetry={() => callsQuery.refetch()}
          search={search}
          filter={callFilter}
          density={density}
          setDensity={setDensity}
          grantedTools={grantedTools}
        />
      )}
      </div>

      {/* US-8 / R5 — operator MCP control surface: per-scope allowlist config.
          The observed custom-MCP review queue moved to the top of the Servers
          page (UX W5-T3); the "Servers to review" KPI above links there. Only
          rendered once the project has an onboarded agent (project.agent_id). */}
      {project.agent_id && (
        <div className="space-y-4" data-testid="mcp-operator-control">
          <McpScopeAllowlistPanel
            wsId={project.workspace_id}
            pId={project.project_id}
            agentId={project.agent_id}
          />
        </div>
      )}

      <SessionDrawer
        sessionId={openSessionId}
        sessions={sessions}
        toolCalls={calls}
        onClose={() => setOpenSessionId(null)}
      />
    </div>
  )
}

export default function McpPage() {
  // The "agent not onboarded → /onboard" guard is gone — every
  // project is created with its agent atomically.
  return <McpPageInner />
}
