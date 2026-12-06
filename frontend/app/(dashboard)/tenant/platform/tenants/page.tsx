"use client"

import { useState, useMemo, useEffect, useRef, useCallback } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { useRouter } from "next/navigation"
import {
  Building2, Plus, Search, X, ChevronRight, Lock, Pencil,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Pagination, usePagination } from "@/components/pagination"
import { PageOpener } from "@/components/page-opener"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle, DialogTrigger,
} from "@/components/ui/dialog"
import { EmptyState } from "@/components/empty-state"
import { PermissionGate } from "@/components/permission-gate"
import { useAuth } from "@/hooks/use-auth"
import { apiFetch, cn, STAGGER } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"

// ─── Types ──────────────────────────────────────────────────────────────────

interface Tenant {
  tenant_id: string
  name: string
  tier: string
  created_at: string
  updated_at: string
}

const VALID_TIERS = ["free", "starter", "pro", "enterprise"] as const
type Tier = typeof VALID_TIERS[number]
type TierFilter = "all" | Tier

// ─── Tier styling ───────────────────────────────────────────────────────────

const TIER_CFG = {
  free: {
    label: "Free",
    dot: "bg-zinc-500",
    bar: "bg-zinc-500",
    text: "text-zinc-600 dark:text-zinc-400",
    icon: "bg-zinc-500/[0.12] text-zinc-600 dark:text-zinc-400",
  },
  starter: {
    label: "Starter",
    dot: "bg-sky-500",
    bar: "bg-sky-500",
    text: "text-sky-600 dark:text-sky-400",
    icon: "bg-sky-500/[0.12] text-sky-600 dark:text-sky-400",
  },
  pro: {
    label: "Pro",
    dot: "bg-violet-500",
    bar: "bg-violet-500",
    text: "text-violet-600 dark:text-violet-400",
    icon: "bg-violet-500/[0.12] text-violet-600 dark:text-violet-400",
  },
  enterprise: {
    label: "Enterprise",
    dot: "bg-amber-500",
    bar: "bg-amber-500",
    text: "text-amber-600 dark:text-amber-400",
    icon: "bg-amber-500/[0.12] text-amber-600 dark:text-amber-400",
  },
} as const

function tierCfg(tier: string) {
  return TIER_CFG[tier as Tier] ?? TIER_CFG.free
}

// ─── Initials avatar ────────────────────────────────────────────────────────

function getInitials(name: string): string {
  return name.trim().split(/\s+/).filter(Boolean).map(w => w[0]).join("").toUpperCase().slice(0, 2)
}

// ─── Tenant Posture (waffle chart — proportional grid) ───────────────────────

function TenantPosture({
  tenants,
  currentFilter,
  onFilterChange,
}: {
  tenants: Tenant[]
  currentFilter: TierFilter
  onFilterChange: (t: TierFilter) => void
}) {
  const total = tenants.length
  const counts = useMemo(() => {
    const result: Record<Tier, number> = { free: 0, starter: 0, pro: 0, enterprise: 0 }
    for (const t of tenants) {
      const tier = t.tier as Tier
      if (tier in result) result[tier]++
    }
    return result
  }, [tenants])

  const groups = VALID_TIERS.filter(t => counts[t] > 0).map(t => ({
    key: t,
    count: counts[t],
    cfg: TIER_CFG[t],
  }))

  // Waffle: cap rendered cells, distribute proportionally
  const MAX_CELLS = 60
  const cellCount = Math.min(total, MAX_CELLS)

  // Hooks must run unconditionally and before any early return (rules-of-hooks).
  const cellAlloc = useMemo(() => {
    if (total === 0) return []
    const raw = groups.map(g => ({ ...g, cells: Math.max(1, Math.round((g.count / total) * cellCount)) }))
    const sum = raw.reduce((s, g) => s + g.cells, 0)
    if (sum !== cellCount && raw.length > 0) {
      const largest = raw.reduce((a, b) => a.cells > b.cells ? a : b)
      largest.cells = Math.max(1, largest.cells + (cellCount - sum))
    }
    return raw
  }, [groups, total, cellCount])

  // Build flat cell array with tier key for filtering highlight
  const cells = useMemo(() => {
    const result: { color: string; tier: Tier }[] = []
    for (const g of cellAlloc) {
      for (let i = 0; i < g.cells; i++) result.push({ color: g.cfg.dot, tier: g.key })
    }
    return result
  }, [cellAlloc])

  if (groups.length === 0) return null

  // Grid sizing based on rendered cell count
  const cols = cellCount <= 5 ? cellCount : cellCount <= 20 ? 5 : cellCount <= 40 ? 8 : 10
  const dotPx = cellCount <= 20 ? 7 : cellCount <= 40 ? 6 : 5
  const gapPx = cellCount <= 40 ? 3 : 2

  return (
    <div data-testid="tenant-posture" className="flex gap-7 items-start">
      {/* Big number */}
      <div className="shrink-0 pt-0.5">
        <div className="font-mono text-[2.1rem] font-black tabular-nums leading-none text-fg-secondary">
          {total}
        </div>
        <div className="text-body font-bold tracking-mono uppercase text-fg-tertiary mt-0.5">
          tenants
        </div>
      </div>

      {/* Waffle grid + interactive legend */}
      <div className="flex-1 pt-1">
        <div
          className="grid"
          style={{
            gridTemplateColumns: `repeat(${cols}, ${dotPx}px)`,
            gap: `${gapPx}px`,
          }}
        >
          {cells.map((cell, i) => {
            const dimmed = currentFilter !== "all" && cell.tier !== currentFilter
            return (
              <div
                key={i}
                className={cn("rounded-none transition-opacity duration-200", cell.color)}
                style={{
                  width: dotPx,
                  height: dotPx,
                  opacity: dimmed ? 0.1 : currentFilter === cell.tier ? 0.9 : 0.55,
                }}
              />
            )
          })}
        </div>
        {/* Clickable legend */}
        <div className="flex items-center gap-4 mt-2.5">
          {groups.map(({ key, count, cfg }) => {
            const isSelected = currentFilter === key
            const dimmed = currentFilter !== "all" && !isSelected
            return (
              <button
                key={key}
                onClick={() => onFilterChange(isSelected ? "all" : key)}
                className={cn(
                  "flex items-center gap-1.5 transition-all duration-200",
                  dimmed ? "opacity-30" : "hover:opacity-80"
                )}
              >
                <span className={cn("size-[7px] rounded-none", cfg.dot)} style={{ opacity: isSelected ? 0.9 : 0.55 }} />
                <span className={cn(
                  "text-meta font-semibold uppercase tracking-mono",
                  isSelected ? cfg.text : "text-fg-tertiary"
                )}>
                  {cfg.label}
                </span>
                <span className={cn(
                  "text-meta tabular-nums font-mono",
                  isSelected ? "text-fg-tertiary" : "text-fg-tertiary"
                )}>
                  {count}
                </span>
              </button>
            )
          })}
        </div>
      </div>
    </div>
  )
}

// ─── Create Tenant Dialog ───────────────────────────────────────────────────

function CreateTenantDialog() {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState("")
  const [tier, setTier] = useState<Tier>("free")

  const create = useMutation({
    mutationFn: () =>
      apiFetch("/api/v1/tenants", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, tier }),
      }),
    onSuccess: (data: Tenant) => {
      toast.success(`Tenant "${data.name}" created`)
      qc.invalidateQueries({ queryKey: ["tenants"] })
      setOpen(false)
      setName("")
      setTier("free")
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const canSubmit = name.trim().length > 0 && !create.isPending

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={
        <button
          data-testid="create-tenant-btn"
          className="inline-flex items-center gap-1.5 shrink-0 px-3 h-8 text-body font-semibold rounded-none bg-foreground/[0.08] border border-border/55 text-fg-secondary hover:text-foreground hover:bg-foreground/[0.14] hover:border-border/80 transition-all"
        />
      }>
        <Plus className="h-3.5 w-3.5" /> New Tenant
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Provision a new tenant</DialogTitle>
          <DialogDescription>
            A tenant is a fully isolated workspace — separate agents, operators, audit log, and policy bundles.  Tier dictates seat counts and retention windows.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label htmlFor="create-tenant-name">Tenant Name</Label>
            <Input
              id="create-tenant-name"
              data-testid="create-tenant-name"
              placeholder="Acme Corp"
              value={name}
              onChange={e => setName(e.target.value)}
              className="rounded-none"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="create-tenant-tier">Tier</Label>
            <Select value={tier} onValueChange={v => v && setTier(v as Tier)}>
              <SelectTrigger id="create-tenant-tier" data-testid="create-tenant-tier" className="rounded-none">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {VALID_TIERS.map(t => {
                  const cfg = TIER_CFG[t]
                  return (
                    <SelectItem key={t} value={t}>
                      <span className="flex items-center gap-2">
                        <span className={cn("size-1.5 rounded-full", cfg.dot)} />
                        {cfg.label}
                      </span>
                    </SelectItem>
                  )
                })}
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} className="rounded-none">Discard</Button>
          <Button
            data-testid="create-tenant-submit"
            onClick={() => create.mutate()}
            disabled={!canSubmit}
            className="rounded-none"
          >
            {create.isPending ? "Creating…" : "Create Tenant"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Edit Tenant Dialog ─────────────────────────────────────────────────────

function EditTenantDialog({ tenant, onDone }: { tenant: Tenant; onDone?: () => void }) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState(tenant.name)
  const [tier, setTier] = useState<Tier>(tenant.tier as Tier)

  const update = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/tenants/${tenant.tenant_id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name !== tenant.name ? name : undefined,
          tier: tier !== tenant.tier ? tier : undefined,
        }),
      }),
    onSuccess: () => {
      toast.success("Tenant updated")
      qc.invalidateQueries({ queryKey: ["tenants"] })
      setOpen(false)
      onDone?.()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const isDirty = name !== tenant.name || tier !== tenant.tier
  const canSubmit = name.trim().length > 0 && isDirty && !update.isPending

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={
        <button className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/15 transition-all" aria-label="Edit tenant" />
      }>
        <Pencil className="h-3.5 w-3.5" />
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Update {tenant.name}</DialogTitle>
          <DialogDescription>
            Rename the tenant or change its billing tier.  Tier changes take effect on save and feed into the billing pipeline overnight.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label htmlFor="edit-tenant-name">Tenant Name</Label>
            <Input
              id="edit-tenant-name"
              value={name}
              onChange={e => setName(e.target.value)}
              className="rounded-none"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="edit-tenant-tier">Tier</Label>
            <Select value={tier} onValueChange={v => v && setTier(v as Tier)}>
              <SelectTrigger id="edit-tenant-tier" className="rounded-none">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {VALID_TIERS.map(t => {
                  const cfg = TIER_CFG[t]
                  return (
                    <SelectItem key={t} value={t}>
                      <span className="flex items-center gap-2">
                        <span className={cn("size-1.5 rounded-full", cfg.dot)} />
                        {cfg.label}
                      </span>
                    </SelectItem>
                  )
                })}
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} className="rounded-none">Keep current</Button>
          <Button onClick={() => update.mutate()} disabled={!canSubmit} className="rounded-none">
            {update.isPending ? "Saving…" : "Save Changes"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Filter Strip ───────────────────────────────────────────────────────────

function FilterStrip({
  current,
  onChange,
  search,
  onSearch,
  tenants,
}: {
  current: TierFilter
  onChange: (t: TierFilter) => void
  search: string
  onSearch: (s: string) => void
  tenants: Tenant[]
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

  const counts = useMemo(() => {
    const result: Record<TierFilter, number> = {
      all: tenants.length,
      free: 0, starter: 0, pro: 0, enterprise: 0,
    }
    for (const t of tenants) {
      const tier = t.tier as Tier
      if (tier in result) result[tier]++
    }
    return result
  }, [tenants])

  const pills: { key: TierFilter; label: string; dot: string | null }[] = [
    { key: "all", label: "All", dot: null },
    ...VALID_TIERS.filter(t => counts[t] > 0).map(t => ({
      key: t as TierFilter,
      label: TIER_CFG[t].label,
      dot: TIER_CFG[t].dot,
    })),
  ]

  return (
    <div className="flex items-center gap-2">
      <div className="flex items-center gap-1 flex-wrap">
        {pills.map(({ key, label, dot }) => {
          const active = current === key
          const count = counts[key]
          return (
            <button
              key={key}
              onClick={() => onChange(key)}
              aria-pressed={active}
              className={cn(
                "inline-flex items-center gap-1.5 h-7 px-2.5 text-body font-medium rounded-none border transition-all",
                active
                  ? "bg-foreground/[0.08] border-border/55 text-foreground"
                  : "bg-transparent border-transparent text-fg-secondary hover:text-foreground hover:bg-foreground/[0.04] hover:border-border/30"
              )}
            >
              {dot && (
                <span className={cn("size-1.5 rounded-full shrink-0", dot, !active && "opacity-50")} />
              )}
              {label}
              <span className={cn("tabular-nums text-body font-mono", active ? "opacity-60" : "text-fg-tertiary")}>
                {count}
              </span>
            </button>
          )
        })}
      </div>

      <div className="flex-1" />

      {/* Search */}
      <div className="flex items-center gap-1.5 h-8 bg-background border border-border rounded-none px-2.5 focus-within:border-foreground/25 transition-colors sm:w-56">
        <Search className="size-3.5 text-muted-foreground shrink-0" />
        <input
          ref={searchRef}
          type="text"
          placeholder="Search tenants... (/)"
          value={search}
          onChange={e => onSearch(e.target.value)}
          aria-label="Search tenants"
          className="flex-1 bg-transparent text-body text-foreground outline-none placeholder:text-fg-tertiary"
        />
        {search && (
          <button onClick={() => onSearch("")} aria-label="Clear search" className="text-muted-foreground hover:text-foreground transition-colors">
            <X className="size-3" />
          </button>
        )}
      </div>
    </div>
  )
}

// ─── Tenant Row ─────────────────────────────────────────────────────────────

function TenantRow({
  tenant,
  onClick,
  idx,
}: {
  tenant: Tenant
  onClick: () => void
  idx: number
}) {
  const cfg = tierCfg(tenant.tier)

  return (
    <div
      data-testid="tenant-card"
      onClick={onClick}
      className={cn(
        "flex items-center gap-4 px-4 py-3 border-b border-border/30",
        "transition-colors duration-100 hover:bg-muted/30 cursor-pointer group",
        "animate-fade-in-up",
        STAGGER[Math.min(idx, 9)],
      )}
    >
      {/* Avatar */}
      <div className={cn("size-9 rounded-none flex items-center justify-center shrink-0 text-xs font-bold", cfg.icon)}>
        {getInitials(tenant.name) || <Building2 className="size-4" />}
      </div>

      {/* Info */}
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium text-foreground truncate">{tenant.name}</p>
        <p className="text-body text-fg-tertiary font-mono truncate">{tenant.tenant_id}</p>
      </div>

      {/* Tier — vertical bar accent */}
      <div className="flex items-center gap-1.5 shrink-0">
        <span className={cn("w-0.5 h-3", cfg.bar)} />
        <span className={cn("text-body font-medium capitalize", cfg.text)}>{cfg.label}</span>
      </div>

      {/* Created */}
      <span className="text-body text-fg-tertiary tabular-nums shrink-0 hidden sm:block w-20 text-right">
        {fmtRelative(tenant.created_at)}
      </span>

      {/* Actions (hover reveal) */}
      <div className="flex items-center gap-1 shrink-0 opacity-0 group-hover:opacity-100 transition-opacity">
        <span onClick={e => e.stopPropagation()}>
          <EditTenantDialog tenant={tenant} />
        </span>
      </div>

      {/* Chevron */}
      <ChevronRight className="size-3.5 text-fg-tertiary shrink-0 group-hover:text-fg-secondary transition-colors" />
    </div>
  )
}

// ─── Posture Skeleton ───────────────────────────────────────────────────────

function PostureSkeleton() {
  return (
    <div className="flex gap-7 items-start">
      <div className="space-y-1 shrink-0">
        <div className="h-10 w-16 rounded-sm bg-muted/15 animate-pulse" />
        <div className="h-2.5 w-12 rounded-sm bg-muted/10 animate-pulse" />
      </div>
      <div className="flex-1 space-y-1.5 pt-1">
        {[...Array(3)].map((_, i) => (
          <div key={i} className="flex items-center gap-2">
            <div className="h-2 w-16 bg-muted/12 rounded animate-pulse" />
            <div className="h-2 w-8 bg-muted/10 rounded animate-pulse" />
            <div className="h-1.5 w-20 bg-muted/8 rounded animate-pulse" />
          </div>
        ))}
      </div>
    </div>
  )
}

// ─── Page ───────────────────────────────────────────────────────────────────

export default function TenantsPage() {
  const router = useRouter()
  const { isSuperAdmin } = useAuth()
  const [tierFilter, setTierFilter] = useState<TierFilter>("all")
  const [search, setSearch] = useState("")

  const { data, isLoading } = useQuery({
    queryKey: ["tenants"],
    queryFn: () => apiFetch<{ tenants: Tenant[]; total: number }>("/api/v1/tenants?limit=500"),
    enabled: isSuperAdmin,
  })

  const tenants: Tenant[] = data?.tenants ?? []

  // Client-side filter + search
  const filtered = useMemo(() => {
    let result = tenants
    if (tierFilter !== "all") {
      result = result.filter(t => t.tier === tierFilter)
    }
    if (search.trim()) {
      const q = search.toLowerCase()
      result = result.filter(t =>
        t.name.toLowerCase().includes(q) ||
        t.tenant_id.toLowerCase().includes(q)
      )
    }
    return result
  }, [tenants, tierFilter, search])

  const pagination = usePagination({ defaultPageSize: 25, resetOn: `${tierFilter}|${search}` })
  const pagedTenants = useMemo(() => pagination.paginate(filtered), [pagination, filtered])

  const handleFilterChange = useCallback((f: TierFilter) => {
    setTierFilter(f)
  }, [])

  const handleSearchChange = useCallback((q: string) => {
    setSearch(q)
  }, [])

  return (
    <PermissionGate
      minRole="superadmin"
      fallback={
        // Permission-denied state — neutral surface, not destructive.  An
        // access-required state is informational, not a security incident.
        // Lock describes the user's situation; ShieldAlert read as alarm.
        <div className="flex flex-col items-center justify-center gap-3 rounded-none border border-border bg-card p-10 text-center">
          <Lock className="h-8 w-8 text-fg-tertiary" />
          <p className="text-sm font-medium text-fg-secondary">Super Admin access required</p>
          <p className="text-xs text-muted-foreground">Tenant management is restricted to platform super administrators.</p>
        </div>
      }
    >
      <div className="space-y-5">
        <PageOpener
          eyebrow={["platform"]}
          title="Tenants"
          meta={tenants.length > 0 ? [{ kind: "chip", tone: "neutral", label: `${tenants.length} active` }] : undefined}
          description="Customer organizations.  Tier dictates seat counts, feature gates, and audit retention windows."
          actions={<CreateTenantDialog />}
        />

        {/* Posture — tier distribution */}
        {isLoading ? (
          <PostureSkeleton />
        ) : tenants.length > 0 ? (
          <TenantPosture
            tenants={tenants}
            currentFilter={tierFilter}
            onFilterChange={handleFilterChange}
          />
        ) : null}

        {/* Filter strip */}
        {tenants.length > 0 && (
          <FilterStrip
            current={tierFilter}
            onChange={handleFilterChange}
            search={search}
            onSearch={handleSearchChange}
            tenants={tenants}
          />
        )}

        {/* Tenant list */}
        {isLoading ? (
          <div className="rounded-none border border-border overflow-hidden">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="flex items-center gap-4 px-4 py-3 border-b border-border/30">
                <Skeleton className="size-9 rounded-none" />
                <div className="flex-1 space-y-1.5">
                  <Skeleton className="h-4 w-32" />
                  <Skeleton className="h-3 w-48" />
                </div>
                <Skeleton className="h-4 w-16" />
              </div>
            ))}
          </div>
        ) : filtered.length === 0 ? (
          search.trim() || tierFilter !== "all" ? (
            <EmptyState
              icon={Building2}
              title="No matching tenants"
              description={search ? `No tenants match "${search}".` : `No ${tierFilter} tier tenants.`}
            />
          ) : (
            <EmptyState
              icon={Building2}
              title="No tenants yet"
              description={'Create one using the "New Tenant" button above.'}
            />
          )
        ) : (
          <>
            <div className="rounded-none border border-border overflow-hidden">
              {pagedTenants.map((tenant, idx) => (
                <TenantRow
                  key={tenant.tenant_id}
                  tenant={tenant}
                  idx={idx}
                  onClick={() => router.push(`/tenant/platform/tenants/${tenant.tenant_id}`)}
                />
              ))}
            </div>

            <Pagination
              page={pagination.page}
              pageSize={pagination.pageSize}
              totalItems={filtered.length}
              onPageChange={pagination.setPage}
              onPageSizeChange={pagination.setPageSize}
              labelSingular="tenant"
              labelPlural="tenants"
              className="bg-transparent border-t-0 px-0"
            />
          </>
        )}
      </div>
    </PermissionGate>
  )
}
