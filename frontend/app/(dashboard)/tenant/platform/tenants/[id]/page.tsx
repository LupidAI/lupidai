"use client"

import { use, useState, useMemo, useEffect, useRef, useCallback } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { useRouter } from "next/navigation"
import {
  ArrowLeft, Building2, Plus, Pencil, Search, X, MoreHorizontal,
  Lock, UserCheck, UserX, KeyRound, Trash2,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import {
  Dialog, DialogContent, DialogDescription,
  DialogFooter, DialogHeader, DialogTitle, DialogTrigger,
} from "@/components/ui/dialog"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel,
  AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Sheet, SheetContent, SheetHeader, SheetTitle,
} from "@/components/ui/sheet"
import { EmptyState } from "@/components/empty-state"
import { PermissionGate } from "@/components/permission-gate"
import { TenantLimitsPanel } from "@/components/tenant-limits-panel"
import { api } from "@/lib/api"
import { apiFetch, cn, STAGGER } from "@/lib/utils"
import type { Operator, OperatorRole, CreateOperatorRequest } from "@/lib/types"

// ─── Role config ────────────────────────────────────────────────────────────

const ROLE_CFG = {
  superadmin:    { label: "Superadmin",    dot: "bg-violet-500", bar: "bg-violet-500", text: "text-violet-600 dark:text-violet-400", description: "Full system access including tenant management" },
  owner:         { label: "Owner",         dot: "bg-fuchsia-500",bar: "bg-fuchsia-500",text: "text-fuchsia-600 dark:text-fuchsia-400", description: "Tenant root account; one per tenant" },
  admin:         { label: "Admin",         dot: "bg-rose-500",   bar: "bg-rose-500",   text: "text-rose-600 dark:text-rose-400",     description: "Full access including user management" },
  operator:      { label: "Operator",      dot: "bg-amber-500",  bar: "bg-amber-500",  text: "text-amber-600 dark:text-amber-400",   description: "Approve/deny HITL, manage agents, ack alerts" },
  // Read-only cross-workspace audit role (no operator-tier writes).
  tenantauditor: { label: "Tenant Auditor",dot: "bg-teal-500",   bar: "bg-teal-500",   text: "text-teal-600 dark:text-teal-400",     description: "Read-only cross-workspace audit access" },
  viewer:        { label: "Viewer",        dot: "bg-sky-500",    bar: "bg-sky-500",    text: "text-sky-600 dark:text-sky-400",       description: "Read-only access to all pages" },
  // RBAC-03c — orthogonal platform-plane roles (read-only). Not assignable as
  // tenant operators (absent from ROLE_OPTIONS); configured here so the role→
  // label map stays exhaustive over DashboardRole.
  support:       { label: "Support",       dot: "bg-indigo-500", bar: "bg-indigo-500", text: "text-indigo-600 dark:text-indigo-400", description: "Platform Support — read-only cross-tenant access" },
  auditor:       { label: "Auditor",       dot: "bg-cyan-500",   bar: "bg-cyan-500",   text: "text-cyan-600 dark:text-cyan-400",     description: "Platform Auditor — read-only cross-tenant access" },
} as const

const AVATAR_BG: Record<string, string> = {
  superadmin:    "bg-violet-500/[0.18]  text-violet-600  dark:text-violet-400",
  owner:         "bg-fuchsia-500/[0.18] text-fuchsia-600 dark:text-fuchsia-400",
  admin:         "bg-rose-500/[0.18]    text-rose-600    dark:text-rose-400",
  operator:      "bg-amber-500/[0.18]   text-amber-600   dark:text-amber-400",
  tenantauditor: "bg-teal-500/[0.18]    text-teal-600    dark:text-teal-400",
  viewer:        "bg-sky-500/[0.18]     text-sky-600     dark:text-sky-400",
}

const ROLE_OPTIONS: OperatorRole[] = ["admin", "operator", "viewer"]

type RoleFilter = "all" | OperatorRole | "inactive"

function getInitials(name: string): string {
  return name.trim().split(/\s+/).filter(Boolean).map(w => w[0]).join("").toUpperCase().slice(0, 2)
}

// ─── Tier config ────────────────────────────────────────────────────────────

const TIER_CFG: Record<string, { label: string; bar: string; text: string }> = {
  free:       { label: "Free",       bar: "bg-zinc-500",   text: "text-zinc-600 dark:text-zinc-400" },
  starter:    { label: "Starter",    bar: "bg-sky-500",    text: "text-sky-600 dark:text-sky-400" },
  pro:        { label: "Pro",        bar: "bg-violet-500", text: "text-violet-600 dark:text-violet-400" },
  enterprise: { label: "Enterprise", bar: "bg-amber-500",  text: "text-amber-600 dark:text-amber-400" },
}

// ─── Password policy ────────────────────────────────────────────────────────

const PW_RULES = [
  { key: "length", label: "8+ characters",    test: (p: string) => p.length >= 8 },
  { key: "upper",  label: "Uppercase letter", test: (p: string) => /[A-Z]/.test(p) },
  { key: "lower",  label: "Lowercase letter", test: (p: string) => /[a-z]/.test(p) },
  { key: "number", label: "Number",           test: (p: string) => /[0-9]/.test(p) },
  { key: "symbol", label: "Symbol (!@#...)",  test: (p: string) => /[^A-Za-z0-9]/.test(p) },
]

function passwordMeetsPolicy(p: string) { return PW_RULES.every(r => r.test(p)) }

function PasswordStrengthBar({ password }: { password: string }) {
  if (!password) return null
  const passed = PW_RULES.filter(r => r.test(password)).length
  const bars = ["", "bg-destructive", "bg-amber-500", "bg-amber-500", "bg-emerald-500", "bg-emerald-500"]
  const labels = ["", "Very weak", "Weak", "Fair", "Good", "Strong"]
  return (
    <div className="space-y-2">
      <div className="flex gap-1">
        {[1, 2, 3, 4, 5].map(i => (
          <div key={i} className={cn("h-1 flex-1 rounded-full transition-all duration-300", i <= passed ? bars[passed] : "bg-muted")} />
        ))}
      </div>
      {passed > 0 && (
        <p className={cn("text-body font-medium", passed >= 5 ? "text-emerald-600 dark:text-emerald-400" : passed >= 3 ? "text-amber-600 dark:text-amber-400" : "text-destructive")}>
          {labels[passed]}
        </p>
      )}
      <div className="grid grid-cols-2 gap-x-4 gap-y-0.5">
        {PW_RULES.map(r => {
          const ok = r.test(password)
          return (
            <p key={r.key} className={cn("text-body flex items-center gap-1.5 transition-colors", ok ? "text-emerald-600 dark:text-emerald-400" : "text-fg-tertiary")}>
              <span className={cn("h-1.5 w-1.5 rounded-full shrink-0 transition-colors", ok ? "bg-emerald-500" : "bg-muted-foreground/45")} />
              {r.label}
            </p>
          )
        })}
      </div>
    </div>
  )
}

// ─── Role Posture (waffle chart — proportional grid) ────────────────────────

function RolePosture({ operators }: { operators: Operator[] }) {
  const total = operators.length
  const active = operators.filter(o => o.is_active).length
  const inactive = total - active

  const roleCounts = useMemo(() => {
    const result: Record<string, number> = { admin: 0, operator: 0, viewer: 0 }
    for (const o of operators) {
      if (o.is_active && o.role in result) result[o.role]++
    }
    return result
  }, [operators])

  const groups = (["admin", "operator", "viewer"] as const)
    .filter(r => roleCounts[r] > 0)
    .map(r => ({ key: r, count: roleCounts[r], cfg: ROLE_CFG[r] }))

  // Waffle: cap rendered cells, distribute proportionally
  const MAX_CELLS = 60
  const cellCount = Math.min(active, MAX_CELLS)

  const cellAlloc = useMemo(() => {
    if (active === 0) return []
    // Proportionally allocate cells to each group, minimum 1
    const raw = groups.map(g => ({ ...g, cells: Math.max(1, Math.round((g.count / active) * cellCount)) }))
    // Fix rounding error: adjust largest group
    const sum = raw.reduce((s, g) => s + g.cells, 0)
    if (sum !== cellCount && raw.length > 0) {
      const largest = raw.reduce((a, b) => a.cells > b.cells ? a : b)
      largest.cells = Math.max(1, largest.cells + (cellCount - sum))
    }
    return raw
  }, [groups, active, cellCount])

  // Build flat cell array (colored in group order)
  const cells = useMemo(() => {
    const result: string[] = []
    for (const g of cellAlloc) {
      for (let i = 0; i < g.cells; i++) result.push(g.cfg.dot)
    }
    return result
  }, [cellAlloc])

  // Grid sizing based on rendered cell count
  const cols = cellCount <= 5 ? cellCount : cellCount <= 20 ? 5 : cellCount <= 40 ? 8 : 10
  const dotPx = cellCount <= 20 ? 7 : cellCount <= 40 ? 6 : 5
  const gapPx = cellCount <= 40 ? 3 : 2

  if (active === 0) return null

  return (
    <div data-testid="role-posture" className="flex gap-7 items-start">
      {/* Big number */}
      <div className="shrink-0 pt-0.5">
        <div className="font-mono text-[2.1rem] font-black tabular-nums leading-none text-fg-secondary">
          {active}
        </div>
        <div className="text-body font-bold tracking-mono uppercase text-fg-tertiary mt-0.5">
          active
        </div>
        {inactive > 0 && (
          <div className="text-body tabular-nums text-fg-tertiary mt-0.5">
            {inactive} inactive
          </div>
        )}
      </div>

      {/* Waffle grid + legend */}
      <div className="flex-1 pt-1">
        <div
          className="grid"
          style={{
            gridTemplateColumns: `repeat(${cols}, ${dotPx}px)`,
            gap: `${gapPx}px`,
          }}
        >
          {cells.map((color, i) => (
            <div
              key={i}
              className={cn("rounded-none", color)}
              style={{ width: dotPx, height: dotPx, opacity: 0.65 }}
            />
          ))}
        </div>
        {/* Legend */}
        <div className="flex items-center gap-4 mt-2.5">
          {groups.map(({ key, count, cfg }) => (
            <div key={key} className="flex items-center gap-1.5">
              <span className={cn("size-[7px] rounded-none", cfg.dot)} style={{ opacity: 0.65 }} />
              <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary">
                {cfg.label}
              </span>
              <span className="text-meta tabular-nums font-mono text-fg-tertiary">
                {count}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

// ─── Add User Dialog ────────────────────────────────────────────────────────

function AddUserDialog({ tenantId }: { tenantId: string }) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState<{ email: string; full_name: string; password: string; role: OperatorRole }>({
    email: "", full_name: "", password: "", role: "operator",
  })

  const create = useMutation({
    mutationFn: () => {
      const body: CreateOperatorRequest = { ...form, tenant_id: tenantId }
      return api.tenant.operators.create(body)
    },
    onSuccess: (op) => {
      toast.success(`User "${op.email}" added to tenant`)
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
      setOpen(false)
      setForm({ email: "", full_name: "", password: "", role: "operator" })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const canSubmit =
    form.email.trim().length > 0 &&
    form.full_name.trim().length > 0 &&
    passwordMeetsPolicy(form.password) &&
    !create.isPending

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={
        <button
          data-testid="add-user-btn"
          className="inline-flex items-center gap-1.5 shrink-0 px-3 h-8 text-body font-semibold rounded-none bg-foreground/[0.08] border border-border/55 text-fg-secondary hover:text-foreground hover:bg-foreground/[0.14] hover:border-border/80 transition-all"
        />
      }>
        <Plus className="h-3.5 w-3.5" /> Add User
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Invite an operator</DialogTitle>
          <DialogDescription>
            Issues a password and seeds an operator account scoped to this tenant.  The new operator can sign in with the credentials shown after creation.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label htmlFor="add-email">Email</Label>
            <Input id="add-email" data-testid="add-user-email" type="email" placeholder="user@example.com" value={form.email} onChange={e => setForm(f => ({ ...f, email: e.target.value }))} className="rounded-none" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="add-name">Full Name</Label>
            <Input id="add-name" data-testid="add-user-name" placeholder="Jane Smith" value={form.full_name} onChange={e => setForm(f => ({ ...f, full_name: e.target.value }))} className="rounded-none" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="add-password">Password</Label>
            <Input id="add-password" data-testid="add-user-password" type="password" placeholder="Min 8 characters" value={form.password} onChange={e => setForm(f => ({ ...f, password: e.target.value }))} className="rounded-none" />
            <PasswordStrengthBar password={form.password} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="add-role">Role</Label>
            <Select value={form.role} onValueChange={v => v && setForm(f => ({ ...f, role: v as OperatorRole }))}>
              <SelectTrigger id="add-role" data-testid="add-user-role" className="rounded-none"><SelectValue /></SelectTrigger>
              <SelectContent>
                {ROLE_OPTIONS.map(r => {
                  const cfg = ROLE_CFG[r]
                  return (
                    <SelectItem key={r} value={r}>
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
          <Button data-testid="add-user-submit" onClick={() => create.mutate()} disabled={!canSubmit} className="rounded-none">
            {create.isPending ? "Adding…" : "Add User"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Edit User Dialog ───────────────────────────────────────────────────────

function EditUserDialog({ op, tenantId, open, onOpenChange }: { op: Operator; tenantId: string; open: boolean; onOpenChange: (v: boolean) => void }) {
  const qc = useQueryClient()
  const [fullName, setFullName] = useState(op.full_name)
  const [role, setRole] = useState<OperatorRole>(op.role)

  const update = useMutation({
    mutationFn: () => api.tenant.operators.update(op.operator_id, {
      full_name: fullName !== op.full_name ? fullName : undefined,
      role: role !== op.role ? role : undefined,
    }),
    onSuccess: () => {
      toast.success("User updated")
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
      onOpenChange(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const isDirty = fullName !== op.full_name || role !== op.role
  const canSubmit = fullName.trim().length > 0 && isDirty && !update.isPending

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Update {op.email}</DialogTitle>
          <DialogDescription>Change the operator&apos;s display name or role.  Role downgrades take effect on next request.</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label htmlFor="edit-name">Full Name</Label>
            <Input id="edit-name" value={fullName} onChange={e => setFullName(e.target.value)} className="rounded-none" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="edit-role">Role</Label>
            <Select value={role} onValueChange={v => v && setRole(v as OperatorRole)}>
              <SelectTrigger id="edit-role" className="rounded-none"><SelectValue /></SelectTrigger>
              <SelectContent>
                {ROLE_OPTIONS.map(r => {
                  const cfg = ROLE_CFG[r]
                  return (
                    <SelectItem key={r} value={r}>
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
          <Button variant="outline" onClick={() => onOpenChange(false)} className="rounded-none">Keep current role</Button>
          <Button onClick={() => update.mutate()} disabled={!canSubmit} className="rounded-none">
            {update.isPending ? "Saving…" : "Save Changes"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Reset Password Dialog ──────────────────────────────────────────────────

function ResetPasswordDialog({ op, tenantId, open, onOpenChange }: { op: Operator; tenantId: string; open: boolean; onOpenChange: (v: boolean) => void }) {
  const qc = useQueryClient()
  const [password, setPassword] = useState("")

  const reset = useMutation({
    mutationFn: () => api.tenant.operators.resetPassword(op.operator_id, password),
    onSuccess: () => {
      toast.success("Password reset successfully")
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
      onOpenChange(false)
      setPassword("")
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const canSubmit = passwordMeetsPolicy(password) && !reset.isPending

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Reset Password</DialogTitle>
          <DialogDescription>Set a new password for {op.email}.</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label htmlFor="new-password">New Password</Label>
            <Input id="new-password" type="password" placeholder="Min 8 characters" value={password} onChange={e => setPassword(e.target.value)} className="rounded-none" />
            <PasswordStrengthBar password={password} />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} className="rounded-none">Keep current password</Button>
          <Button onClick={() => reset.mutate()} disabled={!canSubmit} className="rounded-none">
            {reset.isPending ? "Resetting…" : "Reset Password"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── User Detail Drawer ─────────────────────────────────────────────────────

function UserDrawer({
  op, tenantId, open, onOpenChange,
}: { op: Operator | null; tenantId: string; open: boolean; onOpenChange: (v: boolean) => void }) {
  const qc = useQueryClient()
  const [editOpen, setEditOpen] = useState(false)
  const [resetPwOpen, setResetPwOpen] = useState(false)
  const [deactivateOpen, setDeactivateOpen] = useState(false)
  const [removeOpen, setRemoveOpen] = useState(false)

  const toggle = useMutation({
    mutationFn: () => api.tenant.operators.update(op!.operator_id, { is_active: !op!.is_active }),
    onSuccess: () => {
      toast.success(op!.is_active ? "User deactivated" : "User reactivated")
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
      setDeactivateOpen(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const del = useMutation({
    mutationFn: () => api.tenant.operators.delete(op!.operator_id),
    onSuccess: () => {
      toast.success(`User "${op!.email}" removed`)
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
      onOpenChange(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  if (!op) return null

  const roleCfg = ROLE_CFG[op.role] ?? ROLE_CFG.viewer
  const avatarBg = AVATAR_BG[op.role] ?? AVATAR_BG.viewer
  const initials = getInitials(op.full_name)

  return (
    <>
      <Sheet open={open} onOpenChange={onOpenChange}>
        <SheetContent
          side="right"
          className="w-[420px] sm:max-w-[420px] p-0 overflow-y-auto flex flex-col gap-0"
          showCloseButton={false}
        >
          <SheetHeader className="sr-only"><SheetTitle>{op.full_name}</SheetTitle></SheetHeader>

          {/* Header */}
          <div className="flex items-start gap-3 px-5 pt-5 pb-4 border-b border-border/25">
            <span className="relative shrink-0">
              <span className={cn("size-10 flex items-center justify-center text-body font-bold select-none", avatarBg)}>
                {initials}
              </span>
              <span className={cn(
                "absolute -bottom-0.5 -right-0.5 size-2.5 rounded-full ring-2 ring-background",
                op.is_active ? "bg-emerald-500" : "bg-zinc-400 dark:bg-zinc-500"
              )} />
            </span>
            <div className="flex-1 min-w-0">
              <span className="text-body font-semibold text-foreground truncate leading-snug block">
                {op.full_name}
              </span>
              <div className="flex items-center gap-2 mt-1">
                <span className={cn("inline-flex items-center gap-1.5 text-body font-medium", roleCfg.text)}>
                  <span className={cn("w-0.5 h-3", roleCfg.dot)} />
                  {roleCfg.label}
                </span>
                <span className="text-fg-tertiary">&middot;</span>
                <span className={cn(
                  "text-body font-medium",
                  op.is_active ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"
                )}>
                  {op.is_active ? "Active" : "Inactive"}
                </span>
              </div>
            </div>
            <button
              onClick={() => onOpenChange(false)}
              className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/20 transition-all shrink-0 mt-0.5"
              aria-label="Close"
            >
              <X className="size-3.5" />
            </button>
          </div>

          {/* Actions */}
          <div className="px-5 py-3.5 border-b border-border/25">
            <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary mb-2">Actions</p>
            <div className="flex flex-wrap gap-1.5">
              <button onClick={() => setEditOpen(true)}
                className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-border/30 text-body font-medium text-fg-tertiary hover:text-foreground hover:bg-muted/15 transition-colors">
                <Pencil className="size-3" /> Edit
              </button>
              <button onClick={() => setResetPwOpen(true)}
                className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-border/30 text-body font-medium text-fg-tertiary hover:text-foreground hover:bg-muted/15 transition-colors">
                <KeyRound className="size-3" /> Reset Password
              </button>
              {op.is_active ? (
                <button onClick={() => setDeactivateOpen(true)}
                  className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-rose-500/[0.25] text-body font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.06] transition-colors">
                  <UserX className="size-3" /> Deactivate
                </button>
              ) : (
                <button onClick={() => toggle.mutate()} disabled={toggle.isPending}
                  className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-emerald-500/[0.25] text-body font-medium text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/[0.06] transition-colors disabled:opacity-40">
                  <UserCheck className="size-3" /> Reactivate
                </button>
              )}
              <button onClick={() => setRemoveOpen(true)}
                className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-rose-500/[0.25] text-body font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.06] transition-colors">
                <Trash2 className="size-3" /> Remove
              </button>
            </div>
          </div>

          {/* Details */}
          <div className="px-5 py-3.5 flex-1">
            <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary mb-2.5">Details</p>
            <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
              <div className="col-span-2">
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Email</dt>
                <dd className="text-body text-foreground truncate">{op.email}</dd>
              </div>
              <div>
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Role</dt>
                <dd className={cn("text-body font-medium", roleCfg.text)}>{roleCfg.label}</dd>
              </div>
              <div>
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Status</dt>
                <dd className={cn("text-body font-medium", op.is_active ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground")}>
                  {op.is_active ? "Active" : "Inactive"}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Permissions</dt>
                <dd className="text-body text-fg-secondary leading-relaxed">{roleCfg.description}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Operator ID</dt>
                <dd className="text-body text-muted-foreground font-mono break-all select-all">{op.operator_id}</dd>
              </div>
            </dl>
          </div>
        </SheetContent>
      </Sheet>

      {op && <EditUserDialog op={op} tenantId={tenantId} open={editOpen} onOpenChange={setEditOpen} />}
      {op && <ResetPasswordDialog op={op} tenantId={tenantId} open={resetPwOpen} onOpenChange={setResetPwOpen} />}

      <AlertDialog open={deactivateOpen} onOpenChange={setDeactivateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Deactivate {op.full_name}?</AlertDialogTitle>
            <AlertDialogDescription>
              This immediately blocks all future logins. You can reactivate this account at any time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep active</AlertDialogCancel>
            <AlertDialogAction onClick={() => toggle.mutate()} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
              {toggle.isPending ? "Deactivating…" : "Deactivate"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={removeOpen} onOpenChange={setRemoveOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke {op.full_name}&apos;s access?</AlertDialogTitle>
            <AlertDialogDescription>
              The operator account is deleted permanently.  Active sessions remain valid until natural expiry (max 8h); existing API keys minted by this operator are not revoked.  The action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep operator</AlertDialogCancel>
            <AlertDialogAction onClick={() => del.mutate()} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
              {del.isPending ? "Removing…" : "Remove User"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── Operator Row (table row — matches Users page pattern) ──────────────────

function OperatorRow({
  op, tenantId, idx, isOpen, onOpenDrawer,
}: {
  op: Operator; tenantId: string; idx: number; isOpen: boolean; onOpenDrawer: () => void
}) {
  const qc = useQueryClient()
  const roleCfg = ROLE_CFG[op.role] ?? ROLE_CFG.viewer
  const avatarBg = AVATAR_BG[op.role] ?? AVATAR_BG.viewer
  const initials = getInitials(op.full_name)
  const isDeactivated = !op.is_active

  const [editOpen, setEditOpen] = useState(false)
  const [resetPwOpen, setResetPwOpen] = useState(false)
  const [deactivateOpen, setDeactivateOpen] = useState(false)

  const toggle = useMutation({
    mutationFn: () => api.tenant.operators.update(op.operator_id, { is_active: !op.is_active }),
    onSuccess: () => {
      toast.success(op.is_active ? "User deactivated" : "User reactivated")
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
      setDeactivateOpen(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const del = useMutation({
    mutationFn: () => api.tenant.operators.delete(op.operator_id),
    onSuccess: () => {
      toast.success(`User "${op.email}" removed`)
      qc.invalidateQueries({ queryKey: ["tenant-operators", tenantId] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <>
      <tr
        data-testid="operator-row"
        onClick={onOpenDrawer}
        className={cn(
          "group border-b transition-colors cursor-pointer animate-fade-in-up",
          STAGGER[Math.min(idx, 9)],
          isOpen
            ? "bg-muted/18"
            : isDeactivated
              ? "border-border/25 opacity-40 hover:opacity-60 hover:bg-muted/10"
              : "border-border/30 hover:bg-muted/12"
        )}
      >
        {/* Identity */}
        <td className="pl-3 pr-2 py-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="relative shrink-0">
              <span className={cn("size-7 flex items-center justify-center text-meta font-bold select-none", avatarBg)}>
                {initials}
              </span>
              <span className={cn(
                "absolute -bottom-0.5 -right-0.5 size-2 rounded-full ring-2 ring-background",
                op.is_active ? "bg-emerald-500" : "bg-zinc-400 dark:bg-zinc-500"
              )} />
            </span>
            <div className="min-w-0">
              <span className={cn(
                "text-body font-semibold truncate leading-snug block",
                isDeactivated ? "line-through text-fg-tertiary" : "text-fg-secondary"
              )}>
                {op.full_name}
              </span>
              <span className="text-body text-fg-tertiary truncate block mt-0.5">
                {op.email}
              </span>
            </div>
          </div>
        </td>

        {/* Role */}
        <td className="px-3 py-3 whitespace-nowrap hidden md:table-cell">
          <span className={cn("inline-flex items-center gap-1.5 text-body font-medium leading-none", roleCfg.text)}>
            <span className={cn("w-0.5 h-3", roleCfg.dot)} />
            {roleCfg.label}
          </span>
        </td>

        {/* Status */}
        <td className="px-3 py-3 whitespace-nowrap hidden lg:table-cell">
          <span className={cn(
            "text-body font-medium",
            op.is_active ? "text-emerald-600 dark:text-emerald-400" : "text-fg-tertiary"
          )}>
            {op.is_active ? "Active" : "Inactive"}
          </span>
        </td>

        {/* Actions dropdown */}
        <td className="pl-1 pr-3 py-3 w-px" onClick={e => e.stopPropagation()}>
          <DropdownMenu>
            <DropdownMenuTrigger render={
              <button
                data-testid="row-actions-trigger"
                className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/15 opacity-0 group-hover:opacity-100 focus:opacity-100 transition-all"
                aria-label={`Actions for ${op.full_name}`}
              />
            }>
              <MoreHorizontal className="size-3.5" />
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="min-w-44">
              <DropdownMenuItem onClick={onOpenDrawer}>Quick Preview</DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => setEditOpen(true)}>Edit User</DropdownMenuItem>
              <DropdownMenuItem onClick={() => setResetPwOpen(true)}>Reset Password</DropdownMenuItem>
              <DropdownMenuSeparator />
              {op.is_active ? (
                <DropdownMenuItem variant="destructive" onClick={() => setDeactivateOpen(true)}>
                  Deactivate
                </DropdownMenuItem>
              ) : (
                <DropdownMenuItem onClick={() => toggle.mutate()} disabled={toggle.isPending}
                  className="text-emerald-600 dark:text-emerald-400">
                  Reactivate
                </DropdownMenuItem>
              )}
              <DropdownMenuItem variant="destructive" onClick={() => del.mutate()} disabled={del.isPending}>
                Remove User
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </td>
      </tr>

      <EditUserDialog op={op} tenantId={tenantId} open={editOpen} onOpenChange={setEditOpen} />
      <ResetPasswordDialog op={op} tenantId={tenantId} open={resetPwOpen} onOpenChange={setResetPwOpen} />

      <AlertDialog open={deactivateOpen} onOpenChange={setDeactivateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Deactivate {op.full_name}?</AlertDialogTitle>
            <AlertDialogDescription>
              This immediately blocks all future logins. You can reactivate this account at any time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep active</AlertDialogCancel>
            <AlertDialogAction onClick={() => toggle.mutate()} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
              {toggle.isPending ? "Deactivating…" : "Deactivate"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── Operator Filter Strip ──────────────────────────────────────────────────

function OperatorFilterStrip({
  current, onChange, search, onSearch, operators,
}: {
  current: RoleFilter; onChange: (r: RoleFilter) => void; search: string; onSearch: (s: string) => void; operators: Operator[]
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
    const result: Record<RoleFilter, number> = { all: operators.filter(o => o.is_active).length, owner: 0, admin: 0, operator: 0, viewer: 0, superadmin: 0, tenantauditor: 0, support: 0, auditor: 0, inactive: operators.filter(o => !o.is_active).length }
    for (const o of operators) {
      if (o.is_active && o.role in result) result[o.role as OperatorRole]++
    }
    return result
  }, [operators])

  const pills: { key: RoleFilter; label: string; dot: string | null }[] = [
    { key: "all", label: "All", dot: null },
    { key: "admin", label: "Admin", dot: ROLE_CFG.admin.dot },
    { key: "operator", label: "Operator", dot: ROLE_CFG.operator.dot },
    { key: "viewer", label: "Viewer", dot: ROLE_CFG.viewer.dot },
    ...(counts.inactive > 0 ? [{ key: "inactive" as RoleFilter, label: "Inactive", dot: "bg-zinc-500" }] : []),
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
              {dot && <span className={cn("size-1.5 rounded-full shrink-0", dot, !active && "opacity-50")} />}
              {label}
              <span className={cn("tabular-nums text-body font-mono", active ? "opacity-60" : "text-fg-tertiary")}>{count}</span>
            </button>
          )
        })}
      </div>

      <div className="flex-1" />

      <div className="flex items-center gap-1.5 h-8 bg-background border border-border rounded-none px-2.5 focus-within:border-foreground/25 transition-colors sm:w-56">
        <Search className="size-3.5 text-muted-foreground shrink-0" />
        <input
          ref={searchRef}
          type="text"
          placeholder="Search users... (/)"
          value={search}
          onChange={e => onSearch(e.target.value)}
          aria-label="Search users"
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

// ─── Page ───────────────────────────────────────────────────────────────────

export default function TenantUsersPage({ params }: { params: Promise<{ id: string }> }) {
  const { id: tenantId } = use(params)
  const router = useRouter()
  const [roleFilter, setRoleFilter] = useState<RoleFilter>("all")
  const [search, setSearch] = useState("")
  const [selectedOp, setSelectedOp] = useState<Operator | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const { data: tenantData, isLoading: tenantLoading } = useQuery({
    queryKey: ["tenant", tenantId],
    queryFn: () => apiFetch<{ tenant_id: string; name: string; tier: string }>(`/api/v1/tenants/${tenantId}`),
  })

  const { data, isLoading } = useQuery({
    queryKey: ["tenant-operators", tenantId],
    queryFn: () => api.tenant.operators.list({ tenant_id: tenantId, active_only: false, limit: 200 }),
  })

  const operators: Operator[] = data?.operators ?? []

  const filtered = useMemo(() => {
    let result = operators
    if (roleFilter === "inactive") {
      result = result.filter(o => !o.is_active)
    } else if (roleFilter !== "all") {
      result = result.filter(o => o.role === roleFilter && o.is_active)
    }
    if (search.trim()) {
      const q = search.toLowerCase()
      result = result.filter(o =>
        o.full_name.toLowerCase().includes(q) ||
        o.email.toLowerCase().includes(q)
      )
    }
    return result
  }, [operators, roleFilter, search])

  const handleFilterChange = useCallback((r: RoleFilter) => setRoleFilter(r), [])
  const handleSearchChange = useCallback((q: string) => setSearch(q), [])
  const handleOpenDrawer = useCallback((op: Operator) => {
    setSelectedOp(op)
    setDrawerOpen(true)
  }, [])

  const tierCfg = TIER_CFG[tenantData?.tier ?? "free"] ?? TIER_CFG.free

  return (
    <PermissionGate
      minRole="superadmin"
      fallback={
        // Permission-denied state — neutral surface, not destructive.
        // See sibling tenants/page.tsx for rationale.
        <div className="flex flex-col items-center justify-center gap-3 rounded-none border border-border bg-card p-10 text-center">
          <Lock className="h-8 w-8 text-fg-tertiary" />
          <p className="text-sm font-medium text-fg-secondary">Super Admin access required</p>
        </div>
      }
    >
      <div className="space-y-5">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="flex items-center gap-3">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 rounded-none"
              aria-label="Back to tenants"
              onClick={() => router.push("/tenant/platform/tenants")}
            >
              <ArrowLeft className="h-4 w-4" />
            </Button>
            <div>
              <div className="flex items-center gap-2.5">
                {tenantLoading ? (
                  <Skeleton className="h-6 w-32" />
                ) : (
                  <h1 className="text-xl font-semibold tracking-tight">{tenantData?.name ?? tenantId}</h1>
                )}
                {tenantData?.tier && (
                  <div className="flex items-center gap-1.5">
                    <span className={cn("w-0.5 h-3", tierCfg.bar)} />
                    <span className={cn("text-body font-medium capitalize", tierCfg.text)}>{tierCfg.label}</span>
                  </div>
                )}
              </div>
              <span className="text-body text-fg-tertiary font-mono mt-0.5 block">{tenantId}</span>
            </div>
          </div>
          <AddUserDialog tenantId={tenantId} />
        </div>

        {/* Role posture */}
        {!isLoading && operators.length > 0 && (
          <RolePosture operators={operators} />
        )}

        {/* Plan & limits — SuperAdmin override panel */}
        <TenantLimitsPanel tenantId={tenantId} />

        {/* Filter strip */}
        {operators.length > 0 && (
          <OperatorFilterStrip
            current={roleFilter}
            onChange={handleFilterChange}
            search={search}
            onSearch={handleSearchChange}
            operators={operators}
          />
        )}

        {/* Operator table */}
        {isLoading ? (
          <div className="border border-border/30 rounded-sm overflow-hidden">
            <table className="w-full">
              <tbody>
                {Array.from({ length: 4 }).map((_, i) => (
                  <tr key={i} className="border-b border-border/25">
                    <td className="pl-3 pr-2 py-3">
                      <div className="flex items-center gap-2.5">
                        <div className="size-7 bg-muted/15 animate-pulse" />
                        <div className="space-y-1.5">
                          <div className="h-3 w-28 rounded bg-muted/15 animate-pulse" />
                          <div className="h-2.5 w-40 rounded bg-muted/10 animate-pulse" />
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-3 hidden md:table-cell"><div className="h-4 w-16 rounded bg-muted/10 animate-pulse" /></td>
                    <td className="px-3 py-3 hidden lg:table-cell"><div className="h-4 w-12 rounded bg-muted/10 animate-pulse" /></td>
                    <td className="pl-1 pr-3 py-3 w-px" />
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : filtered.length === 0 ? (
          search.trim() || roleFilter !== "all" ? (
            <EmptyState
              icon={Search}
              title="No matching users"
              description={search ? `No users match "${search}".` : "No users match this filter."}
            />
          ) : (
            <EmptyState
              icon={Building2}
              title="No users in this tenant"
              description={'Add one using the "Add User" button above.'}
            />
          )
        ) : (
          <>
            <div className="border border-border/30 rounded-sm overflow-hidden">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-border/30">
                    <th className="pl-3 pr-2 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary">User</th>
                    <th className="px-3 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary hidden md:table-cell">Role</th>
                    <th className="px-3 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary hidden lg:table-cell">Status</th>
                    <th className="pl-1 pr-3 py-2 w-px" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((op, idx) => (
                    <OperatorRow
                      key={op.operator_id}
                      op={op}
                      tenantId={tenantId}
                      idx={idx}
                      isOpen={selectedOp?.operator_id === op.operator_id && drawerOpen}
                      onOpenDrawer={() => handleOpenDrawer(op)}
                    />
                  ))}
                </tbody>
              </table>
            </div>

            {/* Footer count */}
            <p className="text-body text-fg-tertiary tabular-nums font-mono text-right">
              {filtered.length === operators.length
                ? `${operators.length} user${operators.length !== 1 ? "s" : ""}`
                : `Showing ${filtered.length} of ${operators.length} users`
              }
            </p>
          </>
        )}

        {/* User detail drawer */}
        <UserDrawer
          op={selectedOp}
          tenantId={tenantId}
          open={drawerOpen}
          onOpenChange={setDrawerOpen}
        />
      </div>
    </PermissionGate>
  )
}
