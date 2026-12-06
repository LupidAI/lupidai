"use client"

/**
 * Project API keys (UX-55, W5-T7).
 *
 * - Gated on `ProjectKeyManage` at project scope — the same action the
 *   backend route layer requires (`admin_keys.rs`, `require_action(
 *   ProjectKeyManage)`) and the nav item uses. Denied operators get the
 *   same "This needs the … permission" copy as the access-denied panel.
 * - Rows lead with the key's label (or "Key 1a2b3c4d…" when unlabelled);
 *   the key ID is secondary, mono, with a copy button.
 * - Expiry is relative ("Expires in 6 days"), with a warn chip under 7 days
 *   and "Expired" once past. Expired keys don't count as active.
 * - Revoke lives in a row ⋯ menu (destructive) behind ConfirmActionDialog;
 *   the drawer keeps its own Revoke / Rotate actions.
 */

import { useState, useMemo, useEffect, useRef, Suspense } from "react"
import Link from "next/link"
import { useRouter, useSearchParams, usePathname } from "next/navigation"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  KeyRound, Search, X, Plus,
  Copy, Check, Trash2, RefreshCcw, ShieldAlert,
  MoreHorizontal, PanelRightOpen, Clock,
} from "lucide-react"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel,
  AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import {
  Dialog, DialogContent, DialogTitle, DialogDescription,
} from "@/components/ui/dialog"
import {
  Sheet, SheetContent, SheetHeader, SheetTitle,
} from "@/components/ui/sheet"
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { CopyValueButton } from "@/components/ui/key-value-list"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageHeader, EYEBROW_CLASS } from "@/components/page-header"
import { describeRequired } from "@/components/access-denied-panel"
import { api } from "@/lib/api"
import type { ApiKeyRecord } from "@/lib/types"
import type { Intent } from "@/lib/status"
import { useAuth } from "@/hooks/use-auth"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { humanizeRole } from "@/lib/humanize"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"
import { Pagination, usePagination } from "@/components/pagination"
import { useProjectContext } from "@/contexts/project-context"

type Role = ApiKeyRecord["role"]

/** The action that gates this page (backend route layer + nav item). */
const KEY_ACTION = "ProjectKeyManage" as const

// ─── Time helpers ──────────────────────────────────────────────────────────

const DAY_MS = 86_400_000
/** Keys expiring sooner than this get the warn chip. */
const EXPIRY_WARN_MS = 7 * DAY_MS

/**
 * Parse a backend timestamp. Postgres text timestamps such as
 * `2026-11-12 17:52:13.45+00` are not ISO-8601, so normalise the space and
 * the bare `+00` offset before giving up.
 */
function parseTs(value: string | null | undefined): Date | null {
  if (!value) return null
  const direct = new Date(value)
  if (!Number.isNaN(direct.getTime())) return direct
  const iso = value.trim().replace(" ", "T").replace(/([+-]\d{2})$/, "$1:00")
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? null : d
}

/** "in 58 min", "in 6 days", "58 min ago", "3 days ago". */
function relativeDistance(target: Date, now: number = Date.now()): string {
  const diff = target.getTime() - now
  const abs = Math.abs(diff)
  let unit: string
  if (abs < 60_000) unit = "less than a minute"
  else if (abs < 3_600_000) unit = `${Math.round(abs / 60_000)} min`
  else if (abs < DAY_MS) {
    const h = Math.round(abs / 3_600_000)
    unit = `${h} hr`
  } else {
    // Floor so a key with 6.5 days left reads "in 6 days", inside the
    // 7-day warning window rather than "in 7 days".
    const d = Math.floor(abs / DAY_MS)
    unit = d === 1 ? "1 day" : `${d} days`
  }
  return diff >= 0 ? `in ${unit}` : `${unit} ago`
}

interface ExpiryInfo {
  /** "Expires in 6 days" / "Expired 2 hr ago" / "No expiry". */
  label: string
  intent: Intent
  expired: boolean
  /** True while live and expiring within EXPIRY_WARN_MS. */
  soon: boolean
}

function expiryOf(k: ApiKeyRecord, now: number = Date.now()): ExpiryInfo {
  const at = parseTs(k.expires_at)
  if (!at) return { label: "No expiry", intent: "neutral", expired: false, soon: false }
  if (at.getTime() <= now) {
    return { label: `Expired ${relativeDistance(at, now)}`, intent: "neutral", expired: true, soon: false }
  }
  const soon = at.getTime() - now < EXPIRY_WARN_MS
  return {
    label: `Expires ${relativeDistance(at, now)}`,
    intent: soon ? "warn" : "neutral",
    expired: false,
    soon,
  }
}

// ─── Status ────────────────────────────────────────────────────────────────

type KeyState = "revoked" | "expired" | "grace" | "active"

function keyState(k: ApiKeyRecord, now: number = Date.now()): KeyState {
  if (k.revoked_at) return "revoked"
  if (expiryOf(k, now).expired) return "expired"
  const grace = parseTs(k.grace_until)
  if (grace && grace.getTime() > now) return "grace"
  return "active"
}

const STATE_BADGE: Record<KeyState, { label: string; intent: Intent }> = {
  revoked: { label: "Revoked", intent: "neutral" },
  expired: { label: "Expired", intent: "neutral" },
  grace: { label: "Rotating", intent: "info" },
  active: { label: "Active", intent: "ok" },
}

/** Human title for a key: its label, else the short key ID. */
function keyTitle(k: ApiKeyRecord): string {
  const label = k.label?.trim()
  return label ? label : `Key ${k.id.slice(0, 8)}…`
}

function parseJsonList(raw: string | null | undefined): string {
  if (!raw) return "Any"
  try {
    const arr = JSON.parse(raw)
    return Array.isArray(arr) && arr.length > 0 ? arr.join(", ") : "Any"
  } catch { return raw }
}

type StatusFilter = "all" | "active" | "expired" | "revoked"

// ─── Posture Stats ─────────────────────────────────────────────────────────

function KeyPosture({
  total, active, expiringSoon, expired, revoked, isLoading,
}: {
  total: number; active: number; expiringSoon: number; expired: number
  revoked: number; isLoading: boolean
}) {
  if (isLoading) {
    /* Shape-of-content skeleton — echoes the actual KeyPosture layout so
       the load-to-paint transition has zero visual jump. */
    return (
      <div className="flex items-baseline gap-4 flex-wrap">
        <Skeleton className="h-5 w-16" />
        <Skeleton className="h-4 w-16" />
        <Skeleton className="h-4 w-20" />
      </div>
    )
  }

  return (
    <div className="flex items-center gap-x-4 gap-y-2 flex-wrap text-body" data-testid="api-keys-posture">
      <span className="text-fg-secondary">
        <span className="text-subhead font-semibold tabular-nums text-foreground">{total}</span>{" "}
        {total === 1 ? "key" : "keys"}
      </span>
      <span className="text-fg-secondary">
        <span className="font-semibold tabular-nums text-foreground">{active}</span> active
      </span>
      {expiringSoon > 0 && (
        <StatusBadge
          intent="warn"
          icon={Clock}
          label={`${expiringSoon} expiring within 7 days`}
          testId="api-keys-expiring-soon"
        />
      )}
      {expired > 0 && (
        <span className="text-fg-tertiary">
          <span className="tabular-nums">{expired}</span> expired
        </span>
      )}
      {revoked > 0 && (
        <span className="text-fg-tertiary">
          <span className="tabular-nums">{revoked}</span> revoked
        </span>
      )}
    </div>
  )
}

// ─── Filter Strip ──────────────────────────────────────────────────────────

function KeyFilterStrip({
  filter, onFilterChange, search, onSearch, counts,
}: {
  filter: StatusFilter; onFilterChange: (f: StatusFilter) => void
  search: string; onSearch: (s: string) => void
  counts: Record<StatusFilter, number>
}) {
  const searchRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && document.activeElement?.tagName !== "INPUT") {
        e.preventDefault()
        searchRef.current?.focus()
      }
    }
    document.addEventListener("keydown", handler)
    return () => document.removeEventListener("keydown", handler)
  }, [])

  const pills: { key: StatusFilter; label: string }[] = [
    { key: "all", label: "All" },
    { key: "active", label: "Active" },
    { key: "expired", label: "Expired" },
    { key: "revoked", label: "Revoked" },
  ]

  return (
    <div className="flex items-center gap-3 flex-wrap">
      <div className="flex items-center gap-1 rounded-md border border-border bg-surface-2 p-0.5">
        {pills.map(p => (
          <button
            key={p.key}
            type="button"
            onClick={() => onFilterChange(p.key)}
            aria-pressed={filter === p.key}
            data-testid={`api-keys-filter-${p.key}`}
            className={cn(
              "px-2.5 py-1 text-body font-medium rounded-sm transition-all",
              filter === p.key
                ? "bg-background text-foreground shadow-sm"
                : "text-fg-secondary hover:text-foreground",
            )}
          >
            {p.label}
            <span className="ml-1.5 text-meta tabular-nums text-fg-tertiary">
              {counts[p.key]}
            </span>
          </button>
        ))}
      </div>

      <div className="relative flex-1 min-w-[200px] max-w-xs">
        <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-fg-tertiary" aria-hidden />
        <input
          ref={searchRef}
          type="text"
          placeholder="Search label, email or key ID  /"
          aria-label="Search keys"
          value={search}
          onChange={e => onSearch(e.target.value)}
          data-testid="api-keys-search-input"
          className={cn(
            "w-full h-8 pl-8 pr-8 rounded-md border border-border bg-background",
            "text-body text-foreground placeholder:text-fg-tertiary",
            "focus:outline-none focus:ring-1 focus:ring-ring/50",
            "transition-colors",
          )}
        />
        {search && (
          <button
            type="button"
            onClick={() => onSearch("")}
            aria-label="Clear search"
            className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-tertiary hover:text-foreground"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
    </div>
  )
}

// ─── Key Row ───────────────────────────────────────────────────────────────

function KeyRow({
  record, now, onOpen, onRevoke, isSelected,
}: {
  record: ApiKeyRecord
  /** Reference time for expiry (the list's last fetch). */
  now: number
  onOpen: () => void
  onRevoke: () => void
  isSelected: boolean
}) {
  const state = keyState(record, now)
  const badge = STATE_BADGE[state]
  const expiry = expiryOf(record, now)
  const dimmed = state === "revoked" || state === "expired"
  const canRevoke = state !== "revoked"

  return (
    <div
      data-testid={`api-key-row-${record.id}`}
      onClick={onOpen}
      className={cn(
        "w-full flex items-center gap-3 px-4 py-2.5 text-left border-b border-border last:border-b-0",
        "transition-colors group cursor-pointer",
        isSelected ? "bg-surface-2" : "hover:bg-muted/40",
      )}
    >
      <div className={cn(
        "flex items-center justify-center size-8 rounded-md shrink-0 bg-surface-2",
        dimmed ? "text-fg-tertiary" : "text-fg-secondary",
      )}>
        <KeyRound className="h-4 w-4" aria-hidden />
      </div>

      {/* Label first (names, not IDs); email + key ID secondary. */}
      <div className="flex-1 min-w-0">
        <button
          type="button"
          onClick={e => { e.stopPropagation(); onOpen() }}
          data-testid={`api-key-row-title-${record.id}`}
          className={cn(
            "block max-w-full truncate text-left text-body font-medium focus-visible:outline-none focus-visible:underline",
            dimmed ? "text-fg-secondary" : "text-foreground",
            state === "revoked" && "line-through",
          )}
        >
          {keyTitle(record)}
        </button>
        <div className="flex items-center gap-1.5 mt-0.5 min-w-0 text-meta text-fg-tertiary">
          <span className="truncate">{record.email}</span>
          <span aria-hidden>·</span>
          <span className="shrink-0">
            {record.last_used_at ? `Used ${fmtRelative(record.last_used_at)}` : "Never used"}
          </span>
          <span aria-hidden>·</span>
          <span className="font-mono shrink-0" title={record.id}>{record.id.slice(0, 8)}…</span>
          <CopyValueButton
            value={record.id}
            label="Copy key ID"
            className="size-5"
            testId={`api-key-row-copy-${record.id}`}
          />
        </div>
      </div>

      {/* Expiry: relative, warn chip under 7 days. */}
      <div className="hidden md:flex shrink-0 justify-end w-40" data-testid={`api-key-row-expiry-${record.id}`}>
        {state === "revoked" ? null : expiry.soon ? (
          <StatusBadge intent="warn" icon={Clock} label={expiry.label} />
        ) : (
          <span className="text-meta text-fg-tertiary" title={record.expires_at ? fmtDateTime(parseTs(record.expires_at) ?? record.expires_at) : undefined}>
            {expiry.label}
          </span>
        )}
      </div>

      <span className="hidden sm:inline-flex shrink-0 text-meta text-fg-secondary w-20 justify-end">
        {humanizeRole(record.role)}
      </span>

      <StatusBadge
        intent={badge.intent}
        label={badge.label}
        variant="dot"
        className="w-20 justify-end"
        testId={`api-key-row-status-${record.id}`}
      />

      <div onClick={e => e.stopPropagation()} className="shrink-0">
        <DropdownMenu>
          <DropdownMenuTrigger
            render={
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Actions for ${keyTitle(record)}`}
                data-testid={`api-key-row-menu-${record.id}`}
              />
            }
          >
            <MoreHorizontal aria-hidden />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-auto min-w-44">
            <DropdownMenuItem onClick={onOpen} data-testid={`api-key-row-details-${record.id}`}>
              <PanelRightOpen aria-hidden />
              View details
            </DropdownMenuItem>
            {canRevoke && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  variant="destructive"
                  className="text-destructive"
                  onClick={onRevoke}
                  data-testid={`api-key-row-revoke-${record.id}`}
                >
                  <Trash2 aria-hidden />
                  Revoke…
                </DropdownMenuItem>
              </>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </div>
  )
}

// ─── Key Drawer ────────────────────────────────────────────────────────────

function KeyDrawer({
  record, open, onClose, onRevoked, onRotated, wsId, projectId,
}: {
  record: ApiKeyRecord | null; open: boolean; onClose: () => void
  onRevoked: () => void; onRotated: () => void
  wsId: string; projectId: string
}) {
  const [copied, setCopied] = useState<string | null>(null)
  const [confirmRevoke, setConfirmRevoke] = useState(false)
  const [showRotate, setShowRotate] = useState(false)
  const [graceHours, setGraceHours] = useState(24)
  const [rotatePlaintext, setRotatePlaintext] = useState<string | null>(null)

  const revokeMut = useMutation({
    mutationFn: () => api.projectKeys.revoke(wsId, projectId, record!.id),
    onSuccess: () => {
      toast.success("API key revoked")
      setConfirmRevoke(false)
      onRevoked()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const rotateMut = useMutation({
    mutationFn: () => api.projectKeys.rotate(wsId, projectId, record!.id, { grace_seconds: graceHours * 3600 }),
    onSuccess: (data) => {
      toast.success("Key rotated — copy the new plaintext")
      setRotatePlaintext(data.new_key_plaintext)
      onRotated()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(label)
      setTimeout(() => setCopied(null), 1500)
    } catch { toast.error("Clipboard not available") }
  }

  if (!record) return null

  const state = keyState(record)
  const badge = STATE_BADGE[state]
  const expiry = expiryOf(record)
  const isRevoked = !!record.revoked_at
  const isRotated = !!record.rotated_to_id
  const expiresAt = parseTs(record.expires_at)

  const details: [string, string][] = [
    ["Label", record.label?.trim() || "No label"],
    ["Email", record.email],
    ["Role", humanizeRole(record.role)],
    ["Tenant", record.tenant_id],
  ]
  if (record.created_by) details.push(["Created by", record.created_by.replace(/^admin:/, "")])
  details.push(["Created", fmtDateTime(record.created_at)])
  details.push(["Last used", record.last_used_at ? fmtRelative(record.last_used_at) : "Never"])
  details.push([
    "Expires",
    expiresAt ? `${expiry.label.replace(/^Expires /, "")} · ${fmtDateTime(expiresAt)}` : "No expiry",
  ])
  if (record.agent_scope) details.push(["Agent scope", record.agent_scope])
  if (record.ip_allow_cidrs) details.push(["IP allowlist", parseJsonList(record.ip_allow_cidrs)])
  if (record.scope_features) details.push(["Features", parseJsonList(record.scope_features)])
  details.push(["Key ID", record.id])
  if (record.revoked_at) details.push(["Revoked", fmtDateTime(record.revoked_at)])
  if (record.rotated_to_id) details.push(["Rotated to", record.rotated_to_id.slice(0, 12) + "…"])
  if (record.grace_until) details.push(["Old key valid until", fmtDateTime(parseTs(record.grace_until) ?? record.grace_until)])

  return (
    <>
      <Sheet open={open} onOpenChange={o => {
        if (!o) { onClose(); setShowRotate(false); setRotatePlaintext(null) }
      }}>
        <SheetContent className="sm:max-w-md overflow-y-auto">
          <SheetHeader className="pb-4 border-b border-border">
            <div className="flex items-center gap-3">
              <div className={cn(
                "flex items-center justify-center size-10 rounded-md shrink-0 bg-surface-2",
                isRevoked ? "text-fg-tertiary" : "text-fg-secondary",
              )}>
                <KeyRound className="h-5 w-5" aria-hidden />
              </div>
              <div className="flex-1 min-w-0">
                <SheetTitle className="text-subhead font-semibold truncate">
                  {keyTitle(record)}
                </SheetTitle>
                <div className="flex flex-wrap items-center gap-2 mt-1">
                  <StatusBadge intent={badge.intent} label={badge.label} variant="dot" />
                  <span className="text-meta text-fg-secondary">{humanizeRole(record.role)}</span>
                  {expiry.soon && !isRevoked && (
                    <StatusBadge intent="warn" icon={Clock} label={expiry.label} />
                  )}
                </div>
              </div>
            </div>
          </SheetHeader>

          <div className="space-y-5 px-4 pt-4 pb-6">
            {/* Actions — only for live keys that haven't been rotated */}
            {!isRevoked && !isRotated && (
              <div>
                <h3 className={cn(EYEBROW_CLASS, "mb-2")}>
                  Actions
                </h3>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => copyText(record.id, "id")}
                    data-testid="api-key-action-copy-id"
                    className="flex items-center gap-1.5 px-2.5 py-1.5 text-body rounded-none border border-border text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors"
                  >
                    {copied === "id"
                      ? <Check className="h-3 w-3 text-emerald-500" />
                      : <Copy className="h-3 w-3" />}
                    Copy ID
                  </button>
                  <button
                    onClick={() => setShowRotate(true)}
                    data-testid="api-key-action-rotate"
                    className="flex items-center gap-1.5 px-2.5 py-1.5 text-body rounded-none border border-border text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors"
                  >
                    <RefreshCcw className="h-3 w-3" />
                    Rotate
                  </button>
                  <button
                    onClick={() => setConfirmRevoke(true)}
                    data-testid="api-key-action-revoke"
                    className="flex items-center gap-1.5 px-2.5 py-1.5 text-body rounded-none border border-rose-500/20 text-rose-700 dark:text-rose-400 hover:bg-rose-500/[0.06] transition-colors"
                  >
                    <Trash2 className="h-3 w-3" />
                    Revoke
                  </button>
                </div>
              </div>
            )}

            {/* Rotate — new key plaintext */}
            {rotatePlaintext && (
              <div className="rounded-none border border-emerald-500/30 bg-emerald-500/[0.04] p-3">
                <p className="text-body font-semibold text-status-ok-fg mb-2">
                  New key — copy it now
                </p>
                <div className="flex items-center gap-2 rounded bg-background/80 border border-border px-2 py-1.5">
                  <code className="flex-1 text-meta font-mono break-all select-all text-foreground">
                    {rotatePlaintext}
                  </code>
                  <button
                    onClick={() => copyText(rotatePlaintext, "rotated")}
                    className="shrink-0 p-1"
                  >
                    {copied === "rotated"
                      ? <Check className="h-3 w-3 text-emerald-500" />
                      : <Copy className="h-3 w-3 text-muted-foreground hover:text-foreground transition-colors" />}
                  </button>
                </div>
                <p className="text-meta text-fg-tertiary mt-1.5">
                  Old key stays valid during the grace period.
                </p>
              </div>
            )}

            {/* Rotate — form */}
            {showRotate && !rotatePlaintext && (
              <div className="rounded-none border border-border bg-muted/20 p-3 space-y-3">
                <p className="text-body text-muted-foreground">
                  Mints a new key inheriting this key&apos;s role, tenant, and scope.
                  The old key stays valid during the grace period.
                </p>
                <div className="flex items-center gap-2">
                  <label className="text-body text-muted-foreground shrink-0">Grace period</label>
                  <select
                    value={graceHours}
                    onChange={e => setGraceHours(Number(e.target.value))}
                    className="h-7 px-2 text-body rounded-none border border-border bg-background text-foreground"
                  >
                    <option value={1}>1 hour</option>
                    <option value={6}>6 hours</option>
                    <option value={24}>24 hours</option>
                    <option value={72}>3 days</option>
                    <option value={168}>7 days</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => setShowRotate(false)}
                    data-testid="api-key-rotate-cancel"
                    className="px-3 py-1.5 text-body rounded-none border border-border text-muted-foreground hover:text-foreground transition-colors"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={() => rotateMut.mutate()}
                    disabled={rotateMut.isPending}
                    data-testid="api-key-rotate-confirm"
                    className="px-3 py-1.5 text-body rounded-none bg-primary text-primary-foreground hover:opacity-90 transition-opacity disabled:opacity-50"
                  >
                    {rotateMut.isPending ? "Rotating…" : "Rotate key"}
                  </button>
                </div>
              </div>
            )}

            {/* Details */}
            <div>
              <h3 className={cn(EYEBROW_CLASS, "mb-2")}>
                Details
              </h3>
              <div className="space-y-0">
                {details.map(([label, value]) => (
                  <div
                    key={label}
                    className="flex items-start gap-3 py-1.5 border-b border-border/20 last:border-0"
                  >
                    <span className="text-meta text-fg-tertiary w-24 shrink-0 pt-0.5">
                      {label}
                    </span>
                    <span className={cn(
                      "text-body break-all min-w-0",
                      label === "Key ID" || label === "Tenant" || label === "Rotated to"
                        ? "font-mono text-meta text-muted-foreground"
                        : "text-fg-secondary",
                    )}>
                      {value}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      {/* Revoke confirmation */}
      <AlertDialog open={confirmRevoke} onOpenChange={setConfirmRevoke}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this API key?</AlertDialogTitle>
            <AlertDialogDescription>
              Any clients using this key will receive 401 immediately.
              This action cannot be undone — the key will remain listed
              with a revoked timestamp for audit purposes.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel data-testid="api-key-revoke-cancel">Keep key</AlertDialogCancel>
            <AlertDialogAction onClick={() => revokeMut.mutate()} data-testid="api-key-revoke-confirm">
              Revoke
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── Mint Dialog ───────────────────────────────────────────────────────────

// Use-case is purely UI affordance — the backend mints the same shape of key
// regardless of how it will be consumed (admin_keys.rs::create_api_key has no
// use-case discriminator).  The toggle exists to make the dialog honest about
// which kind of caller the operator has in mind, swap copy + placeholders, and
// hide the agent-scope picker for launchers (a launcher key enrolls devices
// that may run multiple agents, so binding to one agent is meaningless).
type UseCase = "sdk" | "launcher" | "service"

const USE_CASES: readonly UseCase[] = ["sdk", "launcher", "service"] as const

interface UseCasePreset {
  label: string
  description: string
  emailPlaceholder: string
  labelPlaceholder: string
  /** Whether the agent-scope picker is meaningful in this context. */
  showAgentScope: boolean
  /** Help copy under the agent-scope picker (when shown).  Empty string when hidden. */
  scopeHelp: string
  /** Reveal-state copy: where the operator should paste the plaintext. */
  revealHint: string
}

const USE_CASE_PRESETS: Record<UseCase, UseCasePreset> = {
  sdk: {
    label: "SDK",
    description:
      "Plaintext is shown exactly once — store it in your SDK config or secret manager immediately.",
    emailPlaceholder: "sdk@example.com",
    labelPlaceholder: "my-sdk-key",
    showAgentScope: true,
    scopeHelp:
      "Scoping a key to one agent prevents it from being used to address other agents in your tenant — recommended for production agents.",
    revealHint: "Paste this into your SDK initializer (LUPID_API_KEY env var or constructor option).",
  },
  launcher: {
    label: "Launcher",
    description:
      "Plaintext is shown exactly once — paste it into the lupid-launcher enroll command on the target host.",
    emailPlaceholder: "launcher@example.com",
    labelPlaceholder: "prod-launchers",
    showAgentScope: false,
    scopeHelp: "",
    revealHint:
      "Run on the target host:  lupid-launcher enroll --api-key <this key>.  The launcher will negotiate per-device session JWTs from this key.",
  },
  service: {
    label: "Service",
    description:
      "Plaintext is shown exactly once — store it in your service's secret manager immediately.",
    emailPlaceholder: "ci-runner@example.com",
    labelPlaceholder: "ci-bot",
    showAgentScope: true,
    scopeHelp:
      "For CI bots, audit shippers, or backend services.  Scope to a single agent only if the service exclusively addresses that agent.",
    revealHint: "Inject as an environment variable in your service runtime — never check it into git.",
  },
}

function isUseCase(v: string | null | undefined): v is UseCase {
  return v === "sdk" || v === "launcher" || v === "service"
}

type MintState =
  | { kind: "closed" }
  | { kind: "form"; useCase: UseCase; email: string; role: Role; tenantId: string; label: string; agentScope: string }
  | { kind: "reveal"; useCase: UseCase; plaintext: string; record: ApiKeyRecord }

function MintKeyDialog({
  state, setState, onMinted, isSuperAdmin, callerTenantId, wsId, projectId,
}: {
  state: MintState; setState: (s: MintState) => void; onMinted: () => void
  isSuperAdmin: boolean; callerTenantId: string; wsId: string; projectId: string
}) {
  const [copied, setCopied] = useState(false)

  const createMut = useMutation({
    // Project-scoped create: the server pins the tenant to the project's
    // tenant and derives `agent_scope` from `use_case` (sdk/service → this
    // project's agent; launcher → unscoped, bound to the project for device
    // enrol), so the body carries neither `agent_scope`, `tenant_id`, nor `role`.
    mutationFn: (body: { email: string; label?: string; use_case: UseCase }) =>
      api.projectKeys.create(wsId, projectId, body),
    onSuccess: (rec) => {
      const { plaintext_key, ...record } = rec
      // Carry useCase forward so the reveal hint matches the form choice.
      // If submission happened on a non-form state somehow, default to sdk.
      const useCase: UseCase = state.kind === "form" ? state.useCase : "sdk"
      setState({ kind: "reveal", useCase, plaintext: plaintext_key, record })
      onMinted()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (state.kind !== "form") return
    const email = state.email.trim()
    if (!email || !email.includes("@")) {
      toast.error("Enter a valid email address")
      return
    }
    // Only email, label and the use case are caller-supplied; the server
    // derives tenant and agent_scope from the project + use case.
    createMut.mutate({
      email,
      label: state.label.trim() || undefined,
      use_case: state.useCase,
    })
  }

  const handleCopy = async () => {
    if (state.kind !== "reveal") return
    try {
      await navigator.clipboard.writeText(state.plaintext)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch { toast.error("Clipboard not available — select and copy manually") }
  }

  return (
    <Dialog
      open={state.kind !== "closed"}
      onOpenChange={o => { if (!o) setState({ kind: "closed" }) }}
    >
      <DialogContent>
        {state.kind === "form" && (() => {
          const preset = USE_CASE_PRESETS[state.useCase]
          return (
          <form onSubmit={onSubmit} className="space-y-4">
            <div>
              <DialogTitle className="text-base font-semibold">
                {isSuperAdmin ? "Mint API key" : "Mint a key for your tenant"}
              </DialogTitle>
              <DialogDescription className="text-body text-muted-foreground mt-1">
                {preset.description}
              </DialogDescription>
            </div>

            {/* Use-case segmented control — purely UX affordance.  The backend
                mints the same shape of key regardless; this decides which
                copy + placeholders the operator sees and whether the
                agent-scope picker is meaningful. */}
            <fieldset className="space-y-1.5">
              <legend className="text-body font-medium text-fg-secondary">
                Use case
              </legend>
              <div role="radiogroup" aria-label="Key use case" className="inline-flex border border-border divide-x divide-border/60">
                {USE_CASES.map(uc => {
                  const ucPreset = USE_CASE_PRESETS[uc]
                  const selected = state.useCase === uc
                  return (
                    <button
                      key={uc}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      data-testid={`mint-usecase-${uc}`}
                      onClick={() => setState({ ...state, useCase: uc })}
                      className={cn(
                        "px-3 py-1.5 text-meta font-medium transition-colors focus:outline-none focus-visible:bg-muted/40",
                        selected
                          ? "bg-foreground/[0.08] text-foreground"
                          : "text-muted-foreground hover:text-foreground hover:bg-foreground/[0.04]"
                      )}
                    >
                      {ucPreset.label}
                    </button>
                  )
                })}
              </div>
            </fieldset>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <label htmlFor="mk-email" className="text-body font-medium text-fg-secondary">
                  Email
                </label>
                <input
                  id="mk-email"
                  type="email"
                  placeholder={preset.emailPlaceholder}
                  value={state.email}
                  onChange={e => setState({ ...state, email: e.target.value })}
                  autoFocus
                  required
                  data-testid="mint-email"
                  className="w-full h-9 px-3 rounded-none border border-border bg-background text-body text-foreground placeholder:text-fg-tertiary focus:outline-none focus:ring-1 focus:ring-primary/40"
                />
              </div>

              {/* Role + tenant are server-forced for project-scoped keys: the
                  R55 route mints an `operator` key in this project's tenant,
                  scoped to its agent. No role/tenant pickers here. */}
              <p className="text-meta text-fg-secondary">
                Minted as an <span className="font-mono text-fg-tertiary">operator</span>{" "}
                key in your tenant{" "}
                <span className="font-mono text-fg-tertiary">{callerTenantId}</span>,
                scoped to this project&apos;s agent.
              </p>

              <div className="space-y-1.5">
                <label htmlFor="mk-label" className="text-body font-medium text-fg-secondary">
                  Label{" "}
                  <span className="text-fg-tertiary font-normal">(optional)</span>
                </label>
                <input
                  id="mk-label"
                  placeholder={preset.labelPlaceholder}
                  value={state.label}
                  onChange={e => setState({ ...state, label: e.target.value })}
                  data-testid="mint-label"
                  className="w-full h-9 px-3 rounded-none border border-border bg-background text-body text-foreground placeholder:text-fg-tertiary focus:outline-none focus:ring-1 focus:ring-primary/40"
                />
              </div>

              {/* Agent scope is server-forced to this project's agent — no
                  picker. Launcher keys (which enroll multi-agent devices) keep
                  their explanatory note; SDK/service keys note the binding. */}
              {preset.showAgentScope ? (
                <p className="text-meta text-fg-secondary border-l-2 border-border pl-3">
                  This key is automatically scoped to this project&apos;s agent —
                  it can only address that agent.
                </p>
              ) : (
                <p className="text-meta text-fg-secondary border-l-2 border-border pl-3">
                  {preset.label} keys aren&apos;t bound to a single agent — the launcher
                  enrolls devices that may run multiple agents, each receiving their
                  own per-device session JWT after enrollment.
                </p>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setState({ kind: "closed" })}
                data-testid="mint-cancel"
                className="px-3 py-1.5 text-body rounded-none border border-border text-muted-foreground hover:text-foreground transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={createMut.isPending}
                data-testid="mint-submit"
                className="px-4 py-1.5 text-body rounded-none bg-primary text-primary-foreground hover:opacity-90 transition-opacity disabled:opacity-50"
              >
                {createMut.isPending ? "Minting…" : "Mint key"}
              </button>
            </div>
          </form>
          )
        })()}

        {state.kind === "reveal" && (
          <div className="space-y-4">
            <div>
              <DialogTitle className="text-base font-semibold">
                Key minted — copy it now
              </DialogTitle>
              <DialogDescription className="text-body text-muted-foreground mt-1">
                This is the only time the plaintext key will be visible.
                It cannot be recovered from the server.
              </DialogDescription>
            </div>

            <div className="rounded-none border border-border bg-muted/40 px-3 py-2 flex items-center gap-2">
              <code className="flex-1 text-meta font-mono break-all select-all text-foreground">
                {state.plaintext}
              </code>
              <button
                onClick={handleCopy}
                data-testid="mint-copy-plaintext"
                className="shrink-0 p-1 rounded hover:bg-muted/60 transition-colors"
                title={copied ? "Copied" : "Copy to clipboard"}
              >
                {copied
                  ? <Check className="h-3.5 w-3.5 text-emerald-500" />
                  : <Copy className="h-3.5 w-3.5 text-muted-foreground" />}
              </button>
            </div>

            <p className="text-meta text-muted-foreground">
              Minted for{" "}
              <span className="font-mono text-fg-tertiary">{state.record.email}</span>{" "}
              ({state.record.role}) in tenant{" "}
              <span className="font-mono text-fg-tertiary">{state.record.tenant_id}</span>.
            </p>

            <p className="text-meta text-fg-secondary border-l-2 border-border pl-3">
              {USE_CASE_PRESETS[state.useCase].revealHint}
            </p>

            <div className="flex justify-end">
              <button
                onClick={() => setState({ kind: "closed" })}
                data-testid="mint-reveal-done"
                className="px-4 py-1.5 text-body rounded-none bg-primary text-primary-foreground hover:opacity-90 transition-opacity"
              >
                I&apos;ve saved it
              </button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

// ─── Main Page ─────────────────────────────────────────────────────────────

/** Header copy shared by the allowed and denied states. */
const PAGE_DESCRIPTION =
  "Keys that let this project's SDKs, launchers and services call Lupid. The secret is shown once, when you create a key."

function ApiKeysPageInner() {
  const { project } = useProjectContext()
  const { isSuperAdmin, user } = useAuth()
  const callerTenantId = user?.tenant_id ?? ""
  const qc = useQueryClient()
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const [mint, setMint] = useState<MintState>({ kind: "closed" })
  const [filter, setFilter] = useState<StatusFilter>("all")
  const [search, setSearch] = useState("")
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<ApiKeyRecord | null>(null)

  // UX-55: the page is gated on the same action the backend route layer
  // and the nav item use (`ProjectKeyManage` at project scope) — not the
  // coarse tenant-admin role, which contradicted the agent Credentials tab.
  const { actions } = useEffectiveActions({ kind: "project", id: project.project_id })
  const permissionKnown = actions !== undefined
  const canManage = actions?.has(KEY_ACTION) ?? false

  // Helper that opens the mint dialog, optionally pre-selecting a use case.
  // Hoisted as a closure so deep-link autofocus and the header button share
  // the same form-seed shape.
  const openMintDialog = (initialUseCase: UseCase = "sdk") => {
    setMint({
      kind: "form",
      useCase: initialUseCase,
      email: "",
      role: "operator",
      tenantId: isSuperAdmin ? "" : callerTenantId,
      label: "",
      agentScope: "",
    })
  }

  // Deep-link auto-open: when the page is visited with ?usecase=launcher
  // (e.g., from the Devices enroll dialog), open the mint dialog with that
  // use case pre-selected. Strip the query param once consumed so a refresh
  // doesn't re-open the dialog and a back-nav lands cleanly.
  //
  // Under the nested route the page is SSR'd by the project layout server
  // component, so `window` is undefined on first render — hence
  // `useSearchParams()` rather than reading `window.location.search`. The
  // Suspense boundary lives in `ApiKeysPage` below per the Next.js 16
  // prerender contract.
  useEffect(() => {
    const u = searchParams.get("usecase")
    if (isUseCase(u)) {
      openMintDialog(u)
      // Strip the param without a full navigation so a refresh / back-nav
      // lands clean. `router.replace` keeps the pathname intact.
      router.replace(pathname, { scroll: false })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const queryKey = ["project", project.workspace_id, project.project_id, "project-api-keys"]
  const { data, isLoading, error, refetch, isFetching, dataUpdatedAt } = useQuery({
    queryKey,
    queryFn: () => api.projectKeys.list(project.workspace_id, project.project_id),
    refetchInterval: 60_000,
    enabled: canManage,
  })

  // The project route returns only this project agent's keys (server-side
  // isolation by `agent_scope`); no client-side filtering is required.
  const keys = useMemo(() => data?.keys ?? [], [data])
  // Expiry is judged against the last fetch time (refetched every minute),
  // which keeps render pure.
  const now = dataUpdatedAt
  const states = useMemo(
    () => new Map(keys.map(k => [k.id, keyState(k, now)] as const)),
    [keys, now],
  )
  const counts: Record<StatusFilter, number> = useMemo(() => {
    const c = { all: keys.length, active: 0, expired: 0, revoked: 0 }
    for (const s of states.values()) {
      if (s === "revoked") c.revoked++
      else if (s === "expired") c.expired++
      else c.active++
    }
    return c
  }, [keys, states])
  const expiringSoon = useMemo(
    () => keys.filter(k => !k.revoked_at && expiryOf(k, now).soon).length,
    [keys, now],
  )

  const filtered = useMemo(() => {
    let result = keys
    if (filter !== "all") {
      result = result.filter(k => {
        const s = states.get(k.id)
        return filter === "active" ? s === "active" || s === "grace" : s === filter
      })
    }
    if (search.trim()) {
      const q = search.toLowerCase()
      result = result.filter(k =>
        k.email.toLowerCase().includes(q) ||
        k.role.toLowerCase().includes(q) ||
        (k.label ?? "").toLowerCase().includes(q) ||
        k.id.toLowerCase().includes(q)
      )
    }
    return result
  }, [keys, states, filter, search])

  const pagination = usePagination({
    defaultPageSize: 25,
    resetOn: `${filter}|${search}`,
  })
  const pagedKeys = useMemo(() => pagination.paginate(filtered), [pagination, filtered])

  // Resolve selected key from live data so drawer reflects updates
  const selectedKey = selectedId ? (keys.find(k => k.id === selectedId) ?? null) : null

  const invalidate = () => qc.invalidateQueries({ queryKey })

  const rowRevokeM = useMutation({
    mutationFn: (id: string) => api.projectKeys.revoke(project.workspace_id, project.project_id, id),
    onSuccess: () => {
      toast.success("API key revoked")
      invalidate()
    },
  })

  const tenantLink = (
    <Link
      href="/tenant/settings/api-keys"
      className="text-primary underline-offset-4 hover:underline"
      data-testid="project-api-keys-tenant-link"
    >
      Tenant-wide keys
    </Link>
  )

  // All hooks above — conditional returns below are safe.
  if (!permissionKnown) {
    return (
      <div className="space-y-5" data-testid="project-api-keys-loading">
        <PageHeader icon={ENTITY_ICONS.api_key} title="API keys" description={PAGE_DESCRIPTION} />
        <Skeleton className="h-40 w-full" />
      </div>
    )
  }

  if (!canManage) {
    return (
      <div className="space-y-5" data-testid="project-api-keys-denied">
        <PageHeader
          icon={ENTITY_ICONS.api_key}
          title="API keys"
          description={PAGE_DESCRIPTION}
          meta={tenantLink}
        />
        <div className="rounded-lg border border-border">
          <EmptyState
            icon={ShieldAlert}
            tone="locked"
            variant="page"
            title="You can't manage this project's API keys"
            description={`${describeRequired(KEY_ACTION) ?? "This needs permission to manage API keys."} Ask a project admin or workspace owner to grant it.`}
            testId="project-api-keys-denied-state"
          />
        </div>
      </div>
    )
  }

  const hasFilters = search.trim() !== "" || filter !== "all"

  return (
    // The page-level wrapper carries `project-api-keys-page` so the e2e
    // harness can scope queries to this surface.
    <div className="space-y-5" data-testid="project-api-keys-page">
      <PageHeader
        icon={ENTITY_ICONS.api_key}
        title="API keys"
        description={PAGE_DESCRIPTION}
        meta={<span>{tenantLink} are managed in tenant settings.</span>}
        primaryAction={
          <Button onClick={() => openMintDialog("sdk")} data-testid="api-keys-mint-cta">
            <Plus aria-hidden />
            Mint key
          </Button>
        }
      />

      <KeyPosture
        total={keys.length}
        active={counts.active}
        expiringSoon={expiringSoon}
        expired={counts.expired}
        revoked={counts.revoked}
        isLoading={isLoading}
      />

      {keys.length > 0 && (
        <KeyFilterStrip
          filter={filter}
          onFilterChange={setFilter}
          search={search}
          onSearch={setSearch}
          counts={counts}
        />
      )}

      {/* Table */}
      <div className="rounded-lg border border-border overflow-hidden">
        {isLoading ? (
          <div className="space-y-0" data-testid="api-keys-loading">
            {Array.from({ length: 4 }).map((_, i) => (
              <div
                key={i}
                className="flex items-center gap-3 px-4 py-3 border-b border-border last:border-0"
              >
                <Skeleton className="size-8 rounded-md" />
                <div className="flex-1 space-y-1.5">
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-3 w-24" />
                </div>
                <Skeleton className="h-5 w-16" />
              </div>
            ))}
          </div>
        ) : error ? (
          <div className="py-12">
            <ErrorState
              title="Couldn't load API keys"
              description={(error as Error).message}
              onRetry={refetch}
            />
          </div>
        ) : keys.length === 0 ? (
          <EmptyState
            icon={KeyRound}
            variant="panel"
            title="No API keys yet"
            description="Mint a key so an SDK, launcher or service can call Lupid for this project."
            primaryAction={{ label: "Mint key", onClick: () => openMintDialog("sdk"), icon: Plus, testId: "api-keys-empty-mint" }}
            testId="api-keys-empty"
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={Search}
            variant="panel"
            title="No keys match"
            description="No keys match this search or filter."
            primaryAction={
              hasFilters
                ? { label: "Clear filters", onClick: () => { setSearch(""); setFilter("all") }, testId: "api-keys-clear-filters" }
                : undefined
            }
            testId="api-keys-no-match"
          />
        ) : (
          <div>
            {pagedKeys.map(k => (
              <KeyRow
                key={k.id}
                record={k}
                now={now}
                onOpen={() => setSelectedId(k.id)}
                onRevoke={() => setRevokeTarget(k)}
                isSelected={selectedId === k.id}
              />
            ))}
          </div>
        )}

        {/* Footer */}
        {!isLoading && !error && keys.length > 0 && (
          <div className="flex items-center justify-between gap-3 px-4 py-2 border-t border-border bg-surface-2">
            <Pagination
              page={pagination.page}
              pageSize={pagination.pageSize}
              totalItems={filtered.length}
              onPageChange={pagination.setPage}
              onPageSizeChange={pagination.setPageSize}
              labelSingular="key"
              labelPlural="keys"
              className="bg-transparent border-t-0 px-0 flex-1"
            />
            <button
              type="button"
              onClick={() => refetch()}
              disabled={isFetching}
              className="text-meta text-fg-secondary hover:text-foreground transition-colors disabled:opacity-40"
            >
              {isFetching ? "Refreshing…" : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {/* Drawer */}
      <KeyDrawer
        record={selectedKey}
        open={!!selectedKey}
        onClose={() => setSelectedId(null)}
        onRevoked={() => { invalidate(); setSelectedId(null) }}
        onRotated={invalidate}
        wsId={project.workspace_id}
        projectId={project.project_id}
      />

      {/* Row-menu revoke */}
      <ConfirmActionDialog
        open={revokeTarget !== null}
        onOpenChange={o => { if (!o) setRevokeTarget(null) }}
        title={revokeTarget ? `Revoke ${keyTitle(revokeTarget)}?` : "Revoke key?"}
        consequence={[
          "Anything using this key gets 401 Unauthorized from now on. Mint a replacement first if a running agent, launcher or service depends on it.",
          "The key stays listed as revoked for the audit trail. This can't be undone.",
        ]}
        confirmLabel="Revoke key"
        cancelLabel="Keep key"
        tone="danger"
        applies="now"
        pending={rowRevokeM.isPending}
        onConfirm={async () => {
          if (revokeTarget) await rowRevokeM.mutateAsync(revokeTarget.id)
        }}
        testId="api-key-row-revoke-dialog"
      />

      {/* Mint dialog */}
      <MintKeyDialog
        state={mint}
        setState={setMint}
        onMinted={invalidate}
        isSuperAdmin={isSuperAdmin}
        callerTenantId={callerTenantId}
        wsId={project.workspace_id}
        projectId={project.project_id}
      />
    </div>
  )
}

function ApiKeysGate() {
  // The "agent not onboarded → /onboard" guard is gone — every project
  // is created with its agent atomically.
  return <ApiKeysPageInner />
}

export default function ApiKeysPage() {
  // `useSearchParams()` inside ApiKeysPageInner forces a Suspense
  // boundary at the route level per Next.js 16's prerender contract.
  return (
    <Suspense>
      <ApiKeysGate />
    </Suspense>
  )
}
