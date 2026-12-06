"use client"
import { useState, useMemo, useEffect, useRef } from "react"
import Link from "next/link"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Search, X, Rows3, AlignJustify, RefreshCw, Server, Power, PowerOff, Trash2,
  Upload, Copy, Check, ExternalLink, ShieldOff, KeyRound, Lock, UserPlus, UserMinus,
  Pencil, AlertTriangle, Cloud, Database, Radar, Plus,
} from "lucide-react"
import { LastRefreshed } from "@/components/last-refreshed"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { StatTile, resolveStatIntent, safeRatio } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { Button } from "@/components/ui/button"
import { McpProposalReviewPanel } from "@/components/agent/mcp-proposal-review-panel"
import { BrandIcon } from "@/components/brand/brand-icon"
import { PermissionGate } from "@/components/permission-gate"
import { AgentChip } from "@/components/agent-chip"
import { RegisterServerDialog } from "@/components/register-server-dialog"
import { EditServerDialog } from "@/components/edit-server-dialog"
import { Sheet, SheetContent } from "@/components/ui/sheet"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { api } from "@/lib/api"
import { isApiStatus } from "@/lib/errors"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { EnforcementState } from "@/lib/api"
import type { McpServer } from "@/lib/types"
import { cn } from "@/lib/utils"
import { fmtDateTime } from "@/lib/format"
import { useProjectContext } from "@/contexts/project-context"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"

/** Sans, sentence-case column header (Principle 2 — no mono/uppercase on labels). */
const TH_LABEL = "text-meta font-medium text-fg-secondary"
/** Sans, sentence-case drawer section heading. */
const SECTION_LABEL = "text-meta font-semibold text-fg-secondary"
/** Drawer key-value term. */
const DT_LABEL = "text-meta text-fg-tertiary mb-0.5"

// ─── Status config ─────────────────────────────────────────────────────────────

const SERVER_STATE_CFG = {
  active:   { text: "text-emerald-500", dot: "bg-emerald-500", label: "Active",   pulse: false,  badge: "bg-emerald-500/[0.12] text-emerald-600 dark:text-emerald-400 border border-emerald-500/30" },
  disabled: { text: "text-zinc-500",    dot: "bg-zinc-600",    label: "Disabled", pulse: false, badge: "bg-zinc-500/[0.10]    text-zinc-500    dark:text-zinc-400    border border-zinc-500/25"    },
} as const

const AUTH_BADGE: Record<string, { cls: string; icon: typeof KeyRound }> = {
  none:     { cls: "bg-zinc-500/[0.08]    text-zinc-500    dark:text-zinc-400    border border-zinc-500/20",    icon: ShieldOff },
  bearer:   { cls: "bg-sky-500/[0.10]     text-sky-600     dark:text-sky-400     border border-sky-500/25",     icon: KeyRound  },
  header:   { cls: "bg-teal-500/[0.10]    text-teal-600    dark:text-teal-400    border border-teal-500/25",    icon: KeyRound  },
  oauth2_cc:{ cls: "bg-violet-500/[0.10]  text-violet-600  dark:text-violet-400  border border-violet-500/25",  icon: Lock      },
}
function authStyle(t: string) {
  return AUTH_BADGE[t.toLowerCase()] ?? AUTH_BADGE.none
}

// Credential source badges. Mirrors the four-value gate in
// crates/agentum-api/src/routes/mcp_servers.rs:237.
const CREDENTIAL_SOURCE_CFG: Record<string, { label: string; cls: string; icon: typeof KeyRound }> = {
  static:    { label: "Static",       cls: "bg-zinc-500/[0.08]    text-zinc-500    dark:text-zinc-400    border border-zinc-500/20",    icon: KeyRound },
  aws_sm:    { label: "AWS SM",       cls: "bg-orange-500/[0.10]  text-orange-600  dark:text-orange-400  border border-orange-500/25",  icon: Cloud    },
  hashicorp: { label: "Vault",        cls: "bg-amber-500/[0.10]   text-amber-600   dark:text-amber-400   border border-amber-500/25",   icon: Database },
  azure_kv:  { label: "Azure KV",     cls: "bg-sky-500/[0.10]    text-blue-600    dark:text-sky-700 dark:text-sky-400    border border-sky-500/25",    icon: Cloud    },
}
function credentialStyle(s: string | null | undefined) {
  return CREDENTIAL_SOURCE_CFG[s ?? "static"] ?? CREDENTIAL_SOURCE_CFG.static
}

/**
 * OAuth token expiry status.
 *
 * Per migration 047 (`047_mcp_oauth.sql`), the gateway refreshes when current
 * time is within 60s of `oauth_expires_at`, and serves stale for up to 5
 * minutes after expiry (grace window) before returning 503 + emitting
 * `mcp_token_refresh_failed`. We surface those thresholds in the UI so
 * operators can act before agents see 503s.
 */
type OAuthStatus = "expired" | "grace" | "soon" | "ok" | "unknown"
function oauthExpiry(ts: string | null | undefined): {
  status: OAuthStatus
  label: string
  cls: string
  hint: string
} {
  if (!ts) return { status: "unknown", label: "—", cls: "text-fg-tertiary", hint: "Token has not been minted yet; the gateway refreshes on first agent request." }
  const ms = new Date(ts).getTime() - Date.now()
  if (Number.isNaN(ms)) return { status: "unknown", label: "—", cls: "text-fg-tertiary", hint: "" }
  const abs = Math.abs(ms)
  const formatDelta = (m: number) => {
    const s = m / 1000
    if (s < 60)  return `${Math.round(s)}s`
    const mins = s / 60
    if (mins < 60) return `${Math.round(mins)}m`
    const h = mins / 60
    if (h < 24) return `${Math.round(h)}h`
    return `${Math.round(h / 24)}d`
  }
  // Past expiry within 5min grace
  if (ms < 0 && abs <= 5 * 60_000) {
    return {
      status: "grace",
      label: `expired ${formatDelta(abs)} ago · grace`,
      cls: "text-amber-500",
      hint: "Past expiry but inside the 5-min grace window — gateway is serving the stale token while the next refresh attempt runs.",
    }
  }
  if (ms < 0) {
    return {
      status: "expired",
      label: `expired ${formatDelta(abs)} ago`,
      cls: "text-rose-500",
      hint: "Past the 5-min grace window. Next agent request will receive 503 and an `mcp_token_refresh_failed` audit event will fire.",
    }
  }
  if (ms <= 60 * 60_000) {
    return {
      status: "soon",
      label: `refreshes in ${formatDelta(ms)}`,
      cls: "text-amber-500",
      hint: "Gateway refreshes when within 60s of expiry. If the token endpoint is broken, refresh will fail.",
    }
  }
  return {
    status: "ok",
    label: `valid for ${formatDelta(ms)}`,
    cls: "text-emerald-500",
    hint: "OAuth token healthy; gateway will auto-refresh near expiry.",
  }
}

type StatusFilter = "all" | "active" | "disabled"
type Density = "compact" | "comfortable"
const PAGE_SIZE = 50

// ─── Relative time ─────────────────────────────────────────────────────────────

function relativeTime(ts: string | undefined): { label: string; stale: boolean } | null {
  if (!ts) return null
  const ms = Date.now() - new Date(ts).getTime()
  if (ms < 0) return null
  const m = ms / 60_000
  if (m < 60) return { label: `${Math.floor(m)}m`, stale: false }
  const h = m / 60
  if (h < 24) return { label: `${Math.floor(h)}h`, stale: false }
  const d = h / 24
  return { label: `${Math.floor(d)}d`, stale: d > 7 }
}

// ─── Header status (replaces the old "Registry Nominal" attention bar) ────────

function RegistryStatus({
  total, active, disabled, onFilterChange,
}: {
  total: number
  active: number
  disabled: number
  onFilterChange: (f: StatusFilter) => void
}) {
  if (total === 0) {
    return <StatusBadge intent="neutral" variant="dot" label="No servers yet" />
  }
  if (disabled === 0) {
    return (
      <span role="status">
        <StatusBadge
          intent="ok"
          variant="dot"
          label={`${active.toLocaleString()} server${active !== 1 ? "s" : ""} active`}
        />
      </span>
    )
  }
  return (
    <button
      type="button"
      onClick={() => onFilterChange("disabled")}
      data-testid="registry-disabled-filter"
      className="rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      aria-live="polite"
    >
      <StatusBadge intent="warn" label={`${disabled.toLocaleString()} disabled · review`} />
    </button>
  )
}

// ─── KPI strip (honest zeros: every tile shows a count) ────────────────────────
//
// Every tile renders the same way for empty data: a known zero is "0" in
// neutral grey, and "—" appears only when the number is unavailable (its query
// failed). The active share lives in the "Active servers" caption and drives
// that tile's colour, so an empty registry is never a red "0% active".

/** Active share (0–100) at or below which the "Active servers" tile turns warn / danger. */
const ACTIVE_RATE_THRESHOLDS = { warn: 89, danger: 69, direction: "below" } as const

function RegistryKpis({
  total, active, disabled, totalGrants, grantsLoading, serversLoading, serversUnavailable = false,
}: {
  total: number
  active: number
  disabled: number
  /** `null` while the per-server fan-out is unknown; `0` for an empty registry. */
  totalGrants: number | null
  grantsLoading: boolean
  serversLoading: boolean
  /** The servers query failed: the server tiles show "—" instead of a count. */
  serversUnavailable?: boolean
}) {
  const activeRatio = safeRatio(active, total)
  const serversWord = `${total.toLocaleString()} server${total !== 1 ? "s" : ""}`
  const activeIntent =
    serversUnavailable || activeRatio == null
      ? "neutral"
      : resolveStatIntent({ value: Math.round(activeRatio * 100), thresholds: ACTIVE_RATE_THRESHOLDS })
  return (
    <StatGrid testId="registry-posture">
      <StatTile
        testId="registry-kpi-active"
        label="Active servers"
        icon={Power}
        value={serversUnavailable ? null : active}
        intent={activeIntent}
        caption={
          serversUnavailable
            ? "Couldn't load servers"
            : activeRatio == null
              ? "No servers registered yet"
              : `${Math.round(activeRatio * 100)}% of ${serversWord}`
        }
        loading={serversLoading}
      />
      <StatTile
        testId="registry-kpi-disabled"
        label="Disabled servers"
        icon={PowerOff}
        value={serversUnavailable ? null : disabled}
        positiveIntent="warn"
        caption={
          serversUnavailable
            ? "Couldn't load servers"
            : total === 0
              ? "No servers registered yet"
              : disabled > 0
                ? "Agent calls to these are denied"
                : "None disabled"
        }
        loading={serversLoading}
      />
      <StatTile
        testId="registry-kpi-grants"
        label="Agent grants"
        icon={UserPlus}
        value={serversUnavailable ? null : totalGrants}
        intent="neutral"
        caption={
          serversUnavailable
            ? "Couldn't load servers"
            : totalGrants == null
              ? "Couldn't count grants"
              : total === 0
                ? "Register a server to grant tools"
                : `Across ${serversWord}`
        }
        loading={serversLoading || grantsLoading}
      />
    </StatGrid>
  )
}

/**
 * Pending custom-MCP proposals for the project agent. Shares the query key
 * (and the 404 → empty mapping) with `McpProposalReviewPanel`, so the queue
 * count in the card header and the panel's rows read one cache entry.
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

// ─── Filter strip ──────────────────────────────────────────────────────────────

function FilterStrip({
  current, onChange, search, onSearch, searchRef, counts,
}: {
  current: StatusFilter
  onChange: (f: StatusFilter) => void
  search: string
  onSearch: (s: string) => void
  searchRef: React.RefObject<HTMLInputElement | null>
  counts: { all: number; active: number; disabled: number }
}) {
  const pills = [
    { key: "all" as const,      label: "All",      count: counts.all,      dot: null },
    { key: "active" as const,   label: "Active",   count: counts.active,   dot: SERVER_STATE_CFG.active.dot },
    { key: "disabled" as const, label: "Disabled", count: counts.disabled, dot: SERVER_STATE_CFG.disabled.dot },
  ]

  return (
    <div className="flex items-center gap-2 flex-wrap" data-testid="filter-strip">
      <div className="flex items-center gap-1 flex-wrap">
        {pills.map(({ key, label, count, dot }) => {
          const active = current === key
          return (
            <button
              key={key}
              onClick={() => onChange(key)}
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
      </div>

      <div className="flex-1" />

      <div className="flex items-center gap-1.5 h-7 bg-muted/[0.08] border border-border/[0.22] rounded-sm px-2.5 focus-within:border-border/[0.45] transition-colors">
        <Search className="size-3 text-fg-tertiary shrink-0" />
        <input
          ref={searchRef}
          type="text"
          id="mcp-servers-search"
          name="mcp-servers-search"
          placeholder="Search name, URL, auth… (F)"
          value={search}
          onChange={e => onSearch(e.target.value)}
          aria-label="Search servers"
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

// ─── Server row ────────────────────────────────────────────────────────────────

function ServerRow({
  server, density, isFocused, isOpen, onOpen,
}: {
  server: McpServer
  density: Density
  isFocused: boolean
  isOpen: boolean
  onOpen: (id: string) => void
}) {
  const cfg = SERVER_STATE_CFG[server.status]
  const auth = authStyle(server.auth_type)
  const AuthIcon = auth.icon
  const isDisabled = server.status === "disabled"

  const borderAccent =
    server.status === "active"
      ? "border-l-[3px] border-l-emerald-500/55"
      : "border-l-[3px] border-l-zinc-500/30"

  const py = density === "compact" ? "py-1.5" : "py-3"

  return (
    <tr
      className={cn(
        "group border-b transition-colors cursor-pointer",
        borderAccent,
        isOpen     ? "bg-muted/[0.12]"
        : isFocused ? "bg-muted/[0.10] ring-1 ring-inset ring-border/[0.30]"
        : isDisabled ? "border-border/[0.08] opacity-55 hover:opacity-80 hover:bg-muted/[0.04]"
        : "border-border/[0.15] hover:bg-muted/[0.07]"
      )}
      onClick={() => onOpen(server.server_id)}
      data-testid={`mcp-server-row-${server.server_id}`}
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
        <div className="flex items-center gap-2.5 min-w-0">
          {/* Brand-aware avatar.  BrandIcon detects known providers
              (github / notion / linear / stripe / ...) from the URL or
              name; falls back to a generic Server glyph in the same
              tone-tinted square so unknown servers stay visually
              consistent with branded ones. */}
          <span className="size-6 flex items-center justify-center shrink-0 select-none bg-emerald-500/[0.14] text-emerald-500">
            <BrandIcon name={server.name} url={server.url} size={14} className="shrink-0" />
          </span>
          <div className="min-w-0">
            <div className={cn("text-body font-semibold leading-snug truncate", isDisabled ? "text-fg-tertiary" : "text-fg-secondary")}>
              {server.name}
            </div>
            <div className="text-body text-fg-tertiary truncate max-w-[320px] mt-0.5" title={server.url}>
              {server.url}
            </div>
          </div>
        </div>
      </td>

      <td className={cn("px-3 whitespace-nowrap hidden md:table-cell", py)}>
        <span className={cn("inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6]", auth.cls)}>
          <AuthIcon className="size-2.5" />
          {server.auth_type}
        </span>
      </td>

      <td className={cn("px-3 whitespace-nowrap hidden lg:table-cell", py)}>
        {(() => {
          // Credential strategy precedence (mirrors backend): external > oauth > static api_key > none.
          if (server.has_external_credential) {
            const c = credentialStyle(server.credential_source)
            const Icon = c.icon
            return (
              <span className={cn("inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6]", c.cls)} title={`Credential resolved from ${c.label} on demand`}>
                <Icon className="size-2.5" />
                {c.label}
              </span>
            )
          }
          if (server.has_oauth_config) {
            return (
              <span className="inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6] bg-violet-500/[0.10] text-violet-600 dark:text-violet-400 border border-violet-500/25">
                <Lock className="size-2.5" />
                OAuth
              </span>
            )
          }
          if (server.has_api_key) {
            return (
              <span className="inline-flex items-center gap-1 text-body font-medium text-amber-500/80">
                <KeyRound className="size-2.5" />
                stored
              </span>
            )
          }
          return <span className="text-body text-fg-tertiary">—</span>
        })()}
      </td>

      <td className={cn("px-3 whitespace-nowrap", py)}>
        {server.created_at ? (
          <span className="text-body tabular-nums font-mono text-fg-tertiary">
            {relativeTime(server.created_at)?.label ?? "—"}
          </span>
        ) : <span className="text-body text-fg-tertiary">—</span>}
      </td>
    </tr>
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

// ─── Server table ──────────────────────────────────────────────────────────────

function ServerTable({
  servers, isLoading, isError, onRetry,
  search, filter, density, setDensity, openServerId, onOpen,
  onRegister, importHref,
}: {
  /** Opens the Register server dialog (empty-state primary action). */
  onRegister: () => void
  importHref: string
  servers: McpServer[]
  isLoading: boolean
  isError: boolean
  onRetry: () => void
  search: string
  filter: StatusFilter
  density: Density
  setDensity: (d: Density) => void
  openServerId: string | null
  onOpen: (id: string) => void
}) {
  const [pageCount, setPageCount] = useState(1)
  const [focusedIdx, setFocusedIdx] = useState(-1)

  const filtered = useMemo(() => {
    let list = servers
    if (filter !== "all") list = list.filter(s => s.status === filter)
    if (search.trim()) {
      const q = search.toLowerCase()
      list = list.filter(s =>
        s.name.toLowerCase().includes(q) ||
        s.url.toLowerCase().includes(q) ||
        s.auth_type.toLowerCase().includes(q) ||
        (s.description ?? "").toLowerCase().includes(q)
      )
    }
    return list
  }, [servers, filter, search])

  useEffect(() => { setPageCount(1); setFocusedIdx(-1) }, [search, filter, servers.length])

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
        onOpen(filtered[focusedIdx].server_id)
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
          <span className={TH_LABEL}>Server</span>
        </th>
        <th className="py-2.5 px-3 text-left hidden md:table-cell">
          <span className={TH_LABEL}>Auth</span>
        </th>
        <th className="py-2.5 px-3 text-left hidden lg:table-cell">
          <span className={TH_LABEL}>Secret</span>
        </th>
        <th className="py-2.5 px-3 text-left">
          <DensityToggle density={density} setDensity={setDensity} label="Added" />
        </th>
      </tr>
    </thead>
  )

  if (isLoading) {
    return (
      <div className="rounded-sm border border-border/[0.22] overflow-hidden">
        <table className="w-full">
          {colHeaders}
          <tbody>
            {[...Array(5)].map((_, i) => (
              <tr key={i} className="border-b border-border/[0.05]">
                <td className="py-3 pl-3 pr-2"><div className="h-3 w-16 bg-muted/15 rounded animate-pulse" /></td>
                <td className="py-3 px-3">
                  <div className="flex items-center gap-2.5">
                    <div className="size-6 bg-muted/15 animate-pulse shrink-0" />
                    <div className="space-y-1.5">
                      <div className="h-3 w-32 bg-muted/20 rounded animate-pulse" />
                      <div className="h-2.5 w-44 bg-muted/12 rounded animate-pulse" />
                    </div>
                  </div>
                </td>
                <td className="py-3 px-3 hidden md:table-cell"><div className="h-2.5 w-14 bg-muted/12 rounded animate-pulse" /></td>
                <td className="py-3 px-3 hidden lg:table-cell"><div className="h-2.5 w-12 bg-muted/10 rounded animate-pulse" /></td>
                <td className="py-3 px-3"><div className="h-2.5 w-10 bg-muted/10 rounded animate-pulse" /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )
  }

  if (isError) {
    return (
      <ErrorState
        title="Couldn't load MCP servers"
        description="The server registry didn't load. Try again in a moment."
        onRetry={onRetry}
      />
    )
  }

  if (filtered.length === 0) {
    if (servers.length === 0 && !search) {
      return (
        <div className="rounded-lg border border-border" data-testid="mcp-servers-empty">
          <EmptyState
            icon={ENTITY_ICONS.mcp_server}
            title="No MCP servers yet"
            description="Register a server so every tool call your agent makes to it goes through Lupid's policies."
            primaryAction={
              <PermissionGate minRole="admin">
                <Button size="sm" onClick={onRegister} data-testid="mcp-servers-empty-register">
                  <Plus className="size-3.5" aria-hidden />
                  Register server
                </Button>
              </PermissionGate>
            }
            secondaryAction={
              <PermissionGate minRole="admin">
                <Button
                  variant="outline"
                  size="sm"
                  nativeButton={false}
                  render={<Link href={importHref} />}
                  data-testid="mcp-servers-empty-import"
                >
                  <Upload className="size-3.5" aria-hidden />
                  Import from config
                </Button>
              </PermissionGate>
            }
          />
          <div className="border-t border-border px-6 py-4 text-center" data-testid="mcp-servers-empty-cli">
            <p className="text-meta text-fg-secondary">Prefer the CLI?</p>
            <pre className="mt-1.5 inline-block rounded-md border border-border bg-surface-2 px-2.5 py-1 font-mono text-meta text-fg-secondary">
              lupid mcp server create --name &lt;name&gt; --url &lt;url&gt;
            </pre>
          </div>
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
            description="Try a different name, URL, or auth type."
          />
        </div>
      )
    }
    return (
      <div className="rounded-lg border border-border">
        <EmptyState variant="inline" title="No servers in this group" />
      </div>
    )
  }

  return (
    <div className="rounded-sm border border-border/[0.22] overflow-hidden">
      <table className="w-full">
        {colHeaders}
        <tbody>
          {visible.map((s, idx) => (
            <ServerRow
              key={s.server_id}
              server={s}
              density={density}
              isFocused={focusedIdx === idx}
              isOpen={openServerId === s.server_id}
              onOpen={onOpen}
            />
          ))}
        </tbody>
      </table>

      <div className="px-4 py-2 border-t border-border/[0.08] bg-muted/[0.02] flex items-center gap-4 flex-wrap">
        <span className="text-body text-fg-tertiary tabular-nums">
          {visible.length.toLocaleString()} / {filtered.length.toLocaleString()} server{filtered.length !== 1 ? "s" : ""}
          {search && <> · filtered</>}
        </span>
        <div className="flex-1" />
        {hasMore && (
          <button
            onClick={() => setPageCount(p => p + 1)}
            className="text-body font-medium text-fg-tertiary hover:text-fg-secondary transition-colors"
          >
            Load {Math.min(remaining, PAGE_SIZE)} more ↓
          </button>
        )}
        <span className="text-body text-fg-tertiary hidden sm:block">
          J/K navigate · Enter open · F search
        </span>
      </div>
    </div>
  )
}

// ─── Copy ID helper ────────────────────────────────────────────────────────────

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
        } catch { /* clipboard API unavailable */ }
      }}
      className="inline-flex items-center gap-1 text-body font-mono text-fg-tertiary hover:text-fg-secondary transition-colors text-left"
      aria-label={`Copy ${label ?? "value"}`}
      title="Copy"
    >
      <span className="break-all">{value}</span>
      {copied
        ? <Check className="size-3 shrink-0 text-emerald-500" />
        : <Copy className="size-3 shrink-0 opacity-50" />
      }
    </button>
  )
}

// ─── Access grants panel (inside drawer) ───────────────────────────────────────

function AccessGrantsPanel({ server }: { server: McpServer }) {
  const qc = useQueryClient()
  const { project } = useProjectContext()
  // One project = one agent: the grant target is the fixed project agent,
  // not an operator-entered UUID.
  const agentId = project.agent_id ?? ""
  const [tools, setTools] = useState("*")

  const { data, isLoading } = useQuery({
    queryKey: ["project", project.project_id, "mcp-server-access", server.server_id],
    queryFn: () => api.mcp.servers.listAccess(project.workspace_id, project.project_id, server.server_id),
  })
  const grants = data?.access ?? []

  // Resolve the project agent's display name for the read-only chip.
  // Single-agent fetch (the project has exactly one).
  const { data: agent } = useQuery({
    queryKey: ["project", project.project_id, "agent", agentId],
    queryFn: () => api.agents.get(project.workspace_id, project.project_id, agentId),
    enabled: !!agentId,
    staleTime: 5 * 60_000,
  })

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["project", project.project_id, "mcp-server-access", server.server_id] })
    qc.invalidateQueries({ queryKey: ["project", project.project_id, "mcp-server-access-totals"] })
  }

  const grant = useMutation({
    mutationFn: () => api.mcp.servers.grantAccess(project.workspace_id, project.project_id, server.server_id, {
      agent_id: agentId.trim(),
      allowed_tools: tools.trim() === "*" ? ["*"] : tools.split(",").map(t => t.trim()).filter(Boolean),
    }),
    onSuccess: () => { toast.success("Access granted"); setTools("*"); invalidate() },
    onError: (e: Error) => toast.error(e.message),
  })

  const revoke = useMutation({
    mutationFn: (aid: string) => api.mcp.servers.revokeAccess(project.workspace_id, project.project_id, server.server_id, aid),
    onSuccess: () => { toast.success("Access revoked"); invalidate() },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <div className="px-4 py-3 border-t border-border/[0.08]">
      <p className={cn(SECTION_LABEL, "mb-2.5")}>
        Access grants
        {!isLoading && grants.length > 0 && (
          <span className="ml-2 font-normal text-fg-tertiary tabular-nums">
            {grants.length}
          </span>
        )}
      </p>

      {isLoading ? (
        <div className="space-y-2">
          {[...Array(2)].map((_, i) => <div key={i} className="h-6 bg-muted/12 rounded animate-pulse" />)}
        </div>
      ) : grants.length === 0 ? (
        <p className="text-body text-fg-tertiary">No agents have access yet.</p>
      ) : (
        <ul className="space-y-1.5">
          {grants.map(g => (
            <li key={g.agent_id} className="flex items-center gap-2 text-body">
              <span className="font-mono text-fg-tertiary truncate" title={g.agent_id}>
                {g.agent_id.slice(0, 12)}…
              </span>
              <div className="flex flex-wrap gap-1 flex-1 min-w-0">
                {g.allowed_tools.map(t => (
                  <span
                    key={t}
                    className="text-body font-mono px-1.5 py-0.5 bg-muted/[0.10] text-fg-tertiary border border-border/[0.14]"
                  >
                    {t}
                  </span>
                ))}
              </div>
              <PermissionGate minRole="admin">
                <button
                  onClick={() => revoke.mutate(g.agent_id)}
                  disabled={revoke.isPending}
                  className="size-6 flex items-center justify-center rounded-sm text-rose-400/60 hover:text-rose-400 hover:bg-rose-500/[0.06] transition-colors disabled:opacity-40 shrink-0"
                  aria-label={`Revoke access for ${g.agent_id}`}
                  title="Revoke"
                >
                  <UserMinus className="size-3" />
                </button>
              </PermissionGate>
            </li>
          ))}
        </ul>
      )}

      <PermissionGate minRole="admin">
        <div className="flex items-end gap-2 pt-3 mt-3 border-t border-border/[0.06] flex-wrap">
          <div className="flex-1 min-w-[180px] space-y-1">
            <label className="text-body text-fg-tertiary">Agent</label>
            <AgentChip
              agentId={agentId}
              agentName={agent?.name}
              data-testid="mcp-grant-agent-chip"
              className="h-7 sm:w-full"
            />
          </div>
          <div className="w-32 space-y-1">
            <label htmlFor={`mcp-grant-tools-${server.server_id}`} className="text-body text-fg-tertiary">Tools</label>
            <input
              id={`mcp-grant-tools-${server.server_id}`}
              name="mcp-grant-tools"
              value={tools}
              onChange={e => setTools(e.target.value)}
              placeholder="* or t1,t2"
              className="w-full h-7 px-2 rounded-sm border border-border bg-muted/[0.10] text-body font-mono text-fg-secondary placeholder:text-fg-tertiary outline-none focus:border-border/80 transition-colors"
            />
          </div>
          <button
            onClick={() => grant.mutate()}
            disabled={grant.isPending || !agentId.trim()}
            className="inline-flex items-center gap-1 h-7 px-2.5 rounded-sm border border-emerald-500/30 bg-emerald-500/[0.06] text-body font-medium text-emerald-400/85 hover:bg-emerald-500/[0.12] transition-colors disabled:opacity-40"
          >
            <UserPlus className="size-3" />
            Grant
          </button>
        </div>
        {/* Grant-drives-fence: the listed tools ARE the policy. The MCP fence
            enforces these names directly from the grant — there is no separate
            Cedar text to write. */}
        <p
          data-testid="mcp-tool-grant-hint"
          className="text-body text-fg-tertiary leading-relaxed pt-2"
        >
          The listed tools are the <span className="font-medium text-fg-secondary">only</span> tools
          this agent may call on this server. Leave it as <span className="font-mono">*</span> (or{" "}
          <span className="font-mono">[&quot;*&quot;]</span>) to allow all tools.
        </p>
      </PermissionGate>
    </div>
  )
}

// ─── Recent failures (audit-driven) ────────────────────────────────────────────

/**
 * Pulls the last few `mcp_token_refresh_failed` and `mcp_credential_fetch_failed`
 * events scoped to this server. Audit emit sites set `resource_id = server.server_id`
 * (see `crates/agentum-mcp/src/gateway.rs:881, 920`), so the standard audit query's
 * `resource_id` filter is the right join key.
 */
function RecentFailuresPanel({ serverId }: { serverId: string }) {
  const { project } = useProjectContext()
  const { data: refresh, isLoading: refreshLoading } = useQuery({
    queryKey: ["project", project.project_id, "mcp-server-failures", serverId, "mcp_token_refresh_failed"],
    queryFn: () => api.audit.list(project.workspace_id, project.project_id, { event_type: "mcp_token_refresh_failed", resource_id: serverId, limit: 5 }),
    refetchInterval: 60_000,
    staleTime: 30_000,
  })
  const { data: cred, isLoading: credLoading } = useQuery({
    queryKey: ["project", project.project_id, "mcp-server-failures", serverId, "mcp_credential_fetch_failed"],
    queryFn: () => api.audit.list(project.workspace_id, project.project_id, { event_type: "mcp_credential_fetch_failed", resource_id: serverId, limit: 5 }),
    refetchInterval: 60_000,
    staleTime: 30_000,
  })

  const events = useMemo(() => {
    const all = [...(refresh?.events ?? []), ...(cred?.events ?? [])]
    all.sort((a, b) => (b.ts ?? "").localeCompare(a.ts ?? ""))
    return all.slice(0, 5)
  }, [refresh, cred])

  if (refreshLoading || credLoading) return null
  if (events.length === 0) return null

  return (
    <div className="px-4 py-3 border-t border-border/[0.08]">
      <div className="flex items-center gap-1.5 mb-2">
        <AlertTriangle className="size-3 text-rose-500" />
        <p className={cn(SECTION_LABEL, "text-destructive")}>
          Recent failures
          <span className="ml-2 font-normal tabular-nums">{events.length}</span>
        </p>
      </div>
      <ul className="space-y-1.5">
        {events.map(e => {
          const last = (e.detail as { last_error?: string })?.last_error ?? ""
          const rel = relativeTime(e.ts)
          const isOauth = e.event_type === "mcp_token_refresh_failed"
          return (
            <li key={e.event_id} className="flex items-start gap-2 text-body">
              <span className={cn(
                "inline-flex items-center px-1.5 py-0.5 text-body font-medium leading-[1.6] shrink-0 mt-px",
                isOauth
                  ? "bg-violet-500/[0.10] text-violet-600 dark:text-violet-400 border border-violet-500/25"
                  : "bg-orange-500/[0.10] text-orange-600 dark:text-orange-400 border border-orange-500/25"
              )}>
                {isOauth ? "OAuth" : "Cred"}
              </span>
              <span className="flex-1 min-w-0 text-fg-secondary truncate" title={last}>
                {last || "(no detail recorded)"}
              </span>
              <span className="text-fg-tertiary tabular-nums font-mono shrink-0">
                {rel?.label ?? ""}
              </span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

// ─── Reach panel (declared-vs-governed reconciliation) ─────────────────────────

// Enforcement-state badge styling for the Reach table. The verdicts come from
// `api.ts` (`EnforcementState`): `granted` (declared AND authorized — fully
// governed), `observed-ungoverned` (the agent declared a server we never
// authorized — reach drift), `revoked` (grant removed but still declared),
// `unknown` (forward-compat backend value). There is NO generated-Cedar
// callout: granting tools IS the policy (grant-drives-fence), so the badge
// simply reflects the reconciliation verdict.
const REACH_STATE_CFG: Record<EnforcementState, { label: string; cls: string }> = {
  granted:              { label: "Governed",   cls: "bg-emerald-500/[0.12] text-emerald-600 dark:text-emerald-400 border border-emerald-500/30" },
  "observed-ungoverned":{ label: "Ungoverned", cls: "bg-amber-500/[0.10]  text-amber-600   dark:text-amber-400   border border-amber-500/25"  },
  revoked:              { label: "Revoked",    cls: "bg-rose-500/[0.10]   text-rose-600    dark:text-rose-400    border border-rose-500/25"   },
  unknown:              { label: "Unknown",    cls: "bg-zinc-500/[0.10]   text-zinc-500    dark:text-zinc-400    border border-zinc-500/25"   },
}

/**
 * Read-only Reach view (MCP-REDESIGN Phase 3). Shows the project agent's
 * SELF-DECLARED MCP inventory reconciled against the grant tables, so the
 * operator can SEE which declared servers are governed vs drifting
 * (`observed-ungoverned`). Uses the existing `api.mcp.servers.listDeclared`
 * (Zod-validated — it throws on a malformed envelope, so we render an explicit
 * error state instead of white-screening the drawer). Mirrors the read-only
 * pattern of `RecentFailuresPanel`.
 */
function ReachPanel({ agentId }: { agentId: string }) {
  const { project } = useProjectContext()
  const { data, isLoading, isError } = useQuery({
    queryKey: ["project", project.project_id, "mcp-declared-reach", agentId],
    queryFn: () => api.mcp.servers.listDeclared(agentId),
    enabled: !!agentId,
    refetchInterval: 60_000,
    staleTime: 30_000,
  })

  if (!agentId) return null

  const declared = data?.declared ?? []

  return (
    <div className="px-4 py-3 border-t border-border/[0.08]">
      <div className="flex items-center gap-1.5 mb-2.5">
        <Radar className="size-3 text-sky-500" />
        <p className={SECTION_LABEL}>
          Declared MCP servers
          {!isLoading && !isError && declared.length > 0 && (
            <span className="ml-2 font-normal text-fg-tertiary tabular-nums">
              {declared.length}
            </span>
          )}
        </p>
      </div>

      {isLoading ? (
        <div className="space-y-2">
          {[...Array(2)].map((_, i) => <div key={i} className="h-6 bg-muted/12 rounded animate-pulse" />)}
        </div>
      ) : isError ? (
        <p className="text-body text-destructive">Could not load the agent&rsquo;s declared inventory.</p>
      ) : declared.length === 0 ? (
        <p className="text-body text-fg-tertiary">This agent has not declared any MCP servers yet.</p>
      ) : (
        <ul className="space-y-1.5" data-testid="mcp-reach-list">
          {declared.map(d => {
            const cfg = REACH_STATE_CFG[d.enforcement_state]
            return (
              <li
                key={`${d.server_name}:${d.upstream}`}
                className="flex items-center gap-2 text-body"
                data-testid={`mcp-reach-row-${d.server_name}`}
              >
                <div className="min-w-0 flex-1">
                  <div className="font-medium text-fg-secondary truncate" title={d.server_name}>
                    {d.server_name}
                  </div>
                  <div className="text-fg-tertiary font-mono truncate" title={d.upstream}>
                    {d.upstream}
                  </div>
                  {d.mcp_server_id ? (
                    <div
                      className="text-fg-tertiary font-mono truncate text-body"
                      title={`Reconciles to server_id ${d.mcp_server_id}`}
                    >
                      → {d.mcp_server_id}
                    </div>
                  ) : null}
                </div>
                <span className={cn("inline-flex items-center px-1.5 py-0.5 text-body font-medium leading-[1.6] shrink-0", cfg.cls)}>
                  {cfg.label}
                </span>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

// ─── Server detail drawer ─────────────────────────────────────────────────────

function ServerDrawer({
  serverId, servers, onClose,
}: {
  serverId: string | null
  servers: McpServer[]
  onClose: () => void
}) {
  const fromList = serverId ? (servers.find(s => s.server_id === serverId) ?? null) : null
  const qc = useQueryClient()
  const { project } = useProjectContext()
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [toggleOpen, setToggleOpen] = useState(false)
  const [editOpen, setEditOpen] = useState(false)

  // GET /mcp/servers/:id returns more fields than the list (auth_header_name,
  // oauth_client_id, oauth_expires_at). The drawer fetches detail on open and
  // merges over the list payload so the OAuth-expiry badge and edit form have
  // the data they need. See crates/agentum-api/src/routes/mcp_servers.rs:392.
  const detailQuery = useQuery({
    queryKey: ["project", project.project_id, "mcp-server", serverId],
    queryFn: () => api.mcp.servers.get(project.workspace_id, project.project_id, serverId!),
    enabled: serverId !== null,
    refetchInterval: serverId !== null ? 30_000 : false,
    staleTime: 15_000,
  })
  const detail = detailQuery.data ?? null
  const server: McpServer | null = detail ?? fromList

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["project", project.project_id, "mcp-servers"] })
    qc.invalidateQueries({ queryKey: ["project", project.project_id, "mcp-server", serverId] })
  }

  // Z27-FE — both PUT and DELETE route through Revisions and return a
  // `ProposalOutcome` envelope. Use the shared helper for the toast and
  // gate cache invalidation on the applied path.
  const toggle = useMutation({
    mutationFn: () => api.mcp.servers.update(project.workspace_id, project.project_id, server?.server_id ?? "", {
      status: server?.status === "active" ? "disabled" : "active",
    }),
    onSuccess: (raw) => {
      const verb = server?.status === "active" ? "disabled" : "enabled"
      handleProposalOutcome(raw, {
        wsId: project.workspace_id,
        pId: project.project_id,
        verbApplied: `MCP server ${verb}`,
        verbQueued: `MCP server change submitted for approval`,
        onApplied: invalidate,
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const del = useMutation({
    mutationFn: () => api.mcp.servers.delete(project.workspace_id, project.project_id, server?.server_id ?? ""),
    onSuccess: (raw) => {
      const name = server?.name ?? "server"
      handleProposalOutcome(raw, {
        wsId: project.workspace_id,
        pId: project.project_id,
        verbApplied: `MCP server "${name}" deleted`,
        verbQueued: `MCP server "${name}" delete submitted for approval`,
        onApplied: () => {
          invalidate()
          onClose()
        },
        onQueued: () => {
          // Close the sheet so the operator isn't stuck on a stale view
          // while their delete waits for approval; the server row is
          // still live until the revision applies.
          onClose()
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <>
      <Sheet open={serverId !== null} onOpenChange={(open: boolean) => { if (!open) onClose() }}>
        <SheetContent
          side="right"
          className="w-[480px] sm:max-w-[480px] p-0 overflow-y-auto flex flex-col gap-0"
          showCloseButton={false}
        >
          {server && (() => {
            const cfg = SERVER_STATE_CFG[server.status]
            const auth = authStyle(server.auth_type)
            const AuthIcon = auth.icon

            return (
              <>
                {/* Header */}
                <div className="flex items-start gap-3 px-4 pt-4 pb-3 border-b border-border/[0.10]">
                  <span className="size-10 flex items-center justify-center shrink-0 select-none bg-emerald-500/[0.14] text-emerald-500">
                    <Server className="size-5" />
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-body font-semibold text-fg-secondary truncate leading-snug">
                        {server.name}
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
                      <span className={cn("inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6]", auth.cls)}>
                        <AuthIcon className="size-2.5" />
                        {server.auth_type}
                      </span>
                      {server.has_external_credential && (() => {
                        const c = credentialStyle(server.credential_source)
                        const Icon = c.icon
                        return (
                          <span className={cn("inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6]", c.cls)}>
                            <Icon className="size-2.5" />
                            {c.label}
                          </span>
                        )
                      })()}
                      {server.has_api_key && !server.has_external_credential && !server.has_oauth_config && (
                        <span className="inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6] bg-amber-500/[0.10] text-amber-500/85 border border-amber-500/25">
                          <KeyRound className="size-2.5" />
                          secret stored
                        </span>
                      )}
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
                  <div className="flex flex-wrap gap-1.5">
                    <PermissionGate minRole="admin">
                      <button
                        onClick={() => setEditOpen(true)}
                        className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-border/[0.20] text-body font-medium text-fg-secondary hover:text-foreground hover:bg-muted/[0.07] transition-colors"
                      >
                        <Pencil className="size-3" />
                        Edit
                      </button>
                      <button
                        onClick={() => setToggleOpen(true)}
                        disabled={toggle.isPending}
                        className={cn(
                          "inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border text-body font-medium transition-colors disabled:opacity-40",
                          server.status === "active"
                            ? "border-amber-500/[0.22] text-amber-400/80 hover:bg-amber-500/[0.06]"
                            : "border-emerald-500/[0.22] text-emerald-400/80 hover:bg-emerald-500/[0.06]"
                        )}
                      >
                        {server.status === "active" ? <PowerOff className="size-3" /> : <Power className="size-3" />}
                        {server.status === "active" ? "Disable" : "Enable"}
                      </button>
                      <button
                        onClick={() => setDeleteOpen(true)}
                        disabled={del.isPending}
                        className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-rose-500/[0.20] text-body font-medium text-rose-400/75 hover:bg-rose-500/[0.06] transition-colors disabled:opacity-40"
                      >
                        <Trash2 className="size-3" />
                        Delete
                      </button>
                    </PermissionGate>
                  </div>
                </div>

                {/* Details */}
                <div className="px-4 py-3 border-b border-border/[0.08]">
                  <p className={cn(SECTION_LABEL, "mb-2.5")}>Details</p>
                  <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
                    <div className="col-span-2">
                      <dt className={DT_LABEL}>URL</dt>
                      <dd className="text-body text-fg-tertiary font-mono break-all">{server.url}</dd>
                    </div>
                    <div>
                      <dt className={DT_LABEL}>Registered</dt>
                      <dd className="text-body text-fg-tertiary font-mono tabular-nums">
                        {fmtDateTime(server.created_at)}
                      </dd>
                    </div>
                    <div>
                      <dt className={DT_LABEL}>Updated</dt>
                      <dd className="text-body text-fg-tertiary font-mono tabular-nums">
                        {fmtDateTime(server.updated_at)}
                      </dd>
                    </div>
                    {server.auth_header_name && (
                      <div className="col-span-2">
                        <dt className={DT_LABEL}>Auth header</dt>
                        <dd className="text-body text-fg-tertiary font-mono">{server.auth_header_name}</dd>
                      </div>
                    )}
                    <div className="col-span-2">
                      <dt className={DT_LABEL}>Server ID</dt>
                      <dd>
                        <CopyId value={server.server_id} label="server id" />
                      </dd>
                    </div>
                  </dl>

                  {server.description && (
                    <div className="mt-4">
                      <p className={cn(SECTION_LABEL, "mb-1.5")}>Description</p>
                      <p className="text-body text-fg-tertiary leading-relaxed">{server.description}</p>
                    </div>
                  )}
                </div>

                {/* OAuth — only visible when configured. oauth_expires_at + oauth_client_id */}
                {/* require detail-fetch (list endpoint omits them) — see api comment above. */}
                {server.has_oauth_config && (() => {
                  const e = oauthExpiry(server.oauth_expires_at)
                  const detailLoaded = detail !== null
                  return (
                    <div className="px-4 py-3 border-b border-border/[0.08]">
                      <p className={cn(SECTION_LABEL, "mb-2.5")}>
                        OAuth 2.0 (client credentials)
                      </p>
                      <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
                        <div className="col-span-2">
                          <dt className={DT_LABEL}>Token status</dt>
                          <dd className="flex items-center gap-2">
                            {detailLoaded ? (
                              <>
                                <span className={cn("size-1.5 rounded-full shrink-0",
                                  e.status === "ok"      ? "bg-emerald-500" :
                                  e.status === "soon"    ? "bg-amber-500"   :
                                  e.status === "grace"   ? "bg-amber-500"   :
                                  e.status === "expired" ? "bg-rose-500"    :
                                                           "bg-zinc-500"
                                )} />
                                <span className={cn("text-body font-medium tabular-nums", e.cls)} title={e.hint}>
                                  {e.label}
                                </span>
                              </>
                            ) : (
                              <span className="text-body text-fg-tertiary">Loading…</span>
                            )}
                          </dd>
                        </div>
                        {server.oauth_token_url && (
                          <div className="col-span-2">
                            <dt className={DT_LABEL}>Token URL</dt>
                            <dd className="text-body text-fg-tertiary font-mono break-all">{server.oauth_token_url}</dd>
                          </div>
                        )}
                        {server.oauth_client_id && (
                          <div className="col-span-2">
                            <dt className={DT_LABEL}>Client ID</dt>
                            <dd>
                              <CopyId value={server.oauth_client_id} label="oauth client id" />
                            </dd>
                          </div>
                        )}
                        {server.oauth_scopes && (
                          <div className="col-span-2">
                            <dt className={DT_LABEL}>Scopes</dt>
                            <dd className="flex flex-wrap gap-1">
                              {server.oauth_scopes.split(/\s+/).filter(Boolean).map(s => (
                                <span
                                  key={s}
                                  className="text-body font-mono px-1.5 py-0.5 bg-violet-500/[0.08] text-violet-600 dark:text-violet-400 border border-violet-500/20"
                                >
                                  {s}
                                </span>
                              ))}
                            </dd>
                          </div>
                        )}
                      </dl>
                    </div>
                  )
                })()}

                {/* External credential — visible when credential_source != "static" */}
                {server.has_external_credential && (() => {
                  const c = credentialStyle(server.credential_source)
                  const Icon = c.icon
                  const ttl = server.credential_cache_ttl_seconds ?? 300
                  return (
                    <div className="px-4 py-3 border-b border-border/[0.08]">
                      <p className={cn(SECTION_LABEL, "mb-2.5")}>
                        External credential
                      </p>
                      <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
                        <div>
                          <dt className={DT_LABEL}>Source</dt>
                          <dd>
                            <span className={cn("inline-flex items-center gap-1 text-body font-medium px-1.5 py-0.5 leading-[1.6]", c.cls)}>
                              <Icon className="size-2.5" />
                              {c.label}
                            </span>
                          </dd>
                        </div>
                        <div>
                          <dt className={DT_LABEL}>Cache TTL</dt>
                          <dd className="text-body text-fg-tertiary font-mono tabular-nums" title="Gateway re-fetches when cache expires; serves stale up to 2× TTL on fetch failure.">
                            {ttl}s
                          </dd>
                        </div>
                        {server.credential_ref && (
                          <div className="col-span-2">
                            <dt className={DT_LABEL}>Reference</dt>
                            <dd>
                              <CopyId value={server.credential_ref} label="credential ref" />
                            </dd>
                          </div>
                        )}
                      </dl>
                    </div>
                  )
                })()}

                {/* Recent failures — pulled from /audit, scoped by resource_id. */}
                <RecentFailuresPanel serverId={server.server_id} />

                {/* Access grants */}
                <AccessGrantsPanel server={server} />

                {/* Declared MCP servers — the agent's declared inventory reconciled against grants */}
                <ReachPanel agentId={project.agent_id ?? ""} />

                {/* Footer */}
                <div className="px-4 py-3 border-t border-border/[0.08] flex items-center justify-end mt-auto">
                  <a
                    href={server.url}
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

      {/* Disable/enable confirm — disable is the destructive direction (cuts in-flight agents) */}
      <AlertDialog open={toggleOpen} onOpenChange={setToggleOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {server?.status === "active" ? `Disable "${server?.name}"?` : `Enable "${server?.name}"?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {server?.status === "active"
                ? "Active agent connections to this server will be denied. Existing access grants are preserved and re-enabling is non-destructive."
                : "Agents with active grants will immediately be able to connect again."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{server?.status === "active" ? "Keep enabled" : "Keep disabled"}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => { toggle.mutate(); setToggleOpen(false) }}
              className={server?.status === "active" ? "bg-amber-600 text-white hover:bg-amber-600/90" : ""}
            >
              {server?.status === "active" ? "Disable" : "Enable"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete confirm */}
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete &quot;{server?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Removes all agent access grants and stored secrets. This cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep server</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => { del.mutate(); setDeleteOpen(false) }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Edit dialog — mounted only when we have a server in scope so the form
          can pre-fill from the latest detail/list payload without a flicker. */}
      {server && (
        <EditServerDialog
          server={server}
          open={editOpen}
          onOpenChange={setEditOpen}
          wsId={project.workspace_id}
          pId={project.project_id}
        />
      )}
    </>
  )
}

// ─── Page ──────────────────────────────────────────────────────────────────────

function McpServersPageInner() {
  const { project } = useProjectContext()
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all")
  const [search, setSearch] = useState("")
  const [openServerId, setOpenServerId] = useState<string | null>(null)
  const [density, setDensity] = useState<Density>("comfortable")
  const searchRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    const saved = localStorage.getItem("mcp-servers-density") as Density | null
    if (saved === "compact" || saved === "comfortable") setDensity(saved)
  }, [])
  useEffect(() => { localStorage.setItem("mcp-servers-density", density) }, [density])

  const serversQuery = useQuery({
    queryKey: ["project", project.project_id, "mcp-servers"],
    queryFn: () => api.mcp.servers.list(project.workspace_id, project.project_id),
    refetchInterval: 60_000,
    staleTime: 30_000,
  })

  const servers = serversQuery.data?.servers ?? []
  const activeCount = servers.filter(s => s.status === "active").length
  const disabledCount = servers.filter(s => s.status === "disabled").length

  // Aggregate access-grant total. We don't have a single endpoint for this, so we fan-out.
  // Cheap on small registries; a backend aggregate would be a nice future optimization.
  const accessTotalsQuery = useQuery({
    queryKey: ["project", project.project_id, "mcp-server-access-totals", servers.map(s => s.server_id).sort().join(",")],
    queryFn: async () => {
      const totals = await Promise.all(
        servers.map(s => api.mcp.servers.listAccess(project.workspace_id, project.project_id, s.server_id).then(r => r.total).catch(() => 0))
      )
      return totals.reduce((a, b) => a + b, 0)
    },
    enabled: servers.length > 0,
    staleTime: 60_000,
  })

  // Global F-to-focus / Escape-to-close drawer
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape" && openServerId) setOpenServerId(null)
      if ((e.key === "f" || e.key === "F") &&
          !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) {
        e.preventDefault()
        searchRef.current?.focus()
      }
    }
    window.addEventListener("keydown", handler)
    return () => window.removeEventListener("keydown", handler)
  }, [openServerId])

  const pendingReview = usePendingProposalCount(project.workspace_id, project.project_id, project.agent_id)
  const importHref = `/workspaces/${project.workspace_id}/projects/${project.project_id}/mcp-servers/import`

  // The empty state's "Register server" opens the one RegisterServerDialog in
  // the header (the dialog owns its trigger, so we click it rather than mount
  // a second dialog with a duplicate `register-server-trigger` test-id).
  const registerWrapRef = useRef<HTMLSpanElement | null>(null)
  const openRegister = () => {
    registerWrapRef.current
      ?.querySelector<HTMLButtonElement>('[data-testid="register-server-trigger"]')
      ?.click()
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        icon={ENTITY_ICONS.mcp_server}
        title="MCP servers"
        status={
          <RegistryStatus
            total={servers.length}
            active={activeCount}
            disabled={disabledCount}
            onFilterChange={setStatusFilter}
          />
        }
        // MCP-REDESIGN Phase 3 — the registry is PROJECT-scoped:
        // `api.mcp.servers.list()` passes `?project_id`, so the servers below
        // are exactly the ones this project's agent is authorized to reach.
        description={
          <span data-testid="mcp-registry-scope-banner">
            Servers registered for this project&rsquo;s agent. Granting a server&rsquo;s tools authorizes the agent to call them.
          </span>
        }
        meta={
          (serversQuery.dataUpdatedAt ?? 0) > 0 ? (
            <LastRefreshed
              dataUpdatedAt={serversQuery.dataUpdatedAt}
              onRefresh={() => serversQuery.refetch()}
              isRefetching={serversQuery.isRefetching}
            />
          ) : undefined
        }
        secondaryActions={
          <>
            <Button
              variant="outline"
              size="icon"
              onClick={() => serversQuery.refetch()}
              disabled={serversQuery.isRefetching}
              aria-label="Refresh"
            >
              <RefreshCw className={cn("size-3.5", serversQuery.isRefetching && "animate-spin")} aria-hidden />
            </Button>
            <PermissionGate minRole="admin">
              <Button
                variant="outline"
                size="sm"
                nativeButton={false}
                render={<Link href={importHref} />}
                data-testid="mcp-servers-import-link"
              >
                <Upload className="size-3.5" aria-hidden />
                Import from config
              </Button>
            </PermissionGate>
          </>
        }
        primaryAction={
          <PermissionGate minRole="admin">
            <span ref={registerWrapRef} className="contents">
              <RegisterServerDialog wsId={project.workspace_id} pId={project.project_id} />
            </span>
          </PermissionGate>
        }
        testId="mcp-servers-header"
      />

      {/* Review queue — custom MCP servers a user configured inside the agent
          that the engine observed. Moved here from the tool-calls page (UX
          W5-T3) so every server decision lives on one page. Only rendered
          once the project has an onboarded agent (project.agent_id). */}
      {project.agent_id && (
        <section id="review-queue" className="scroll-mt-20">
          <SectionCard
            testId="mcp-review-queue"
            icon={Radar}
            title={
              pendingReview.count != null && pendingReview.count > 0
                ? `Review queue (${pendingReview.count})`
                : "Review queue"
            }
            description="Servers your agent's users added that Lupid saw but you haven't approved."
            info={
              <>
                These are custom MCP servers a user configured inside the agent, observed by
                the engine &mdash; not servers you registered. Approve one to add it to the
                governed allowlist, or deny it (the reason is kept for the audit trail).
              </>
            }
            // The panel brings its own card chrome and title; inside this
            // SectionCard only its rows, states and dialog are wanted.
            contentClassName="[&>[data-testid=mcp-proposal-review-panel]]:border-0 [&>[data-testid=mcp-proposal-review-panel]]:bg-transparent [&>[data-testid=mcp-proposal-review-panel]]:p-0 [&>[data-testid=mcp-proposal-review-panel]>div:first-child]:hidden"
          >
            <McpProposalReviewPanel
              wsId={project.workspace_id}
              pId={project.project_id}
              agentId={project.agent_id}
            />
          </SectionCard>
        </section>
      )}

      <RegistryKpis
        total={servers.length}
        active={activeCount}
        disabled={disabledCount}
        // An empty registry has 0 grants — never an endless skeleton.
        totalGrants={servers.length === 0 ? 0 : accessTotalsQuery.data ?? null}
        grantsLoading={servers.length > 0 && accessTotalsQuery.isLoading}
        serversLoading={serversQuery.isLoading}
        serversUnavailable={serversQuery.isError && !serversQuery.data}
      />

      <div className="space-y-4">
      <FilterStrip
        current={statusFilter}
        onChange={setStatusFilter}
        search={search}
        onSearch={setSearch}
        searchRef={searchRef}
        counts={{ all: servers.length, active: activeCount, disabled: disabledCount }}
      />

      <ServerTable
        servers={servers}
        isLoading={serversQuery.isLoading}
        isError={serversQuery.isError}
        onRetry={() => serversQuery.refetch()}
        search={search}
        filter={statusFilter}
        density={density}
        setDensity={setDensity}
        openServerId={openServerId}
        onOpen={setOpenServerId}
        onRegister={openRegister}
        importHref={importHref}
      />
      </div>

      <ServerDrawer
        serverId={openServerId}
        servers={servers}
        onClose={() => setOpenServerId(null)}
      />
    </div>
  )
}

export default function McpServersPage() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically.
  return <McpServersPageInner />
}
