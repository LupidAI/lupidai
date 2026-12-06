"use client"

import { useState, useMemo, useCallback, useRef, useEffect } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Users, UserPlus, Eye, EyeOff, RefreshCw, KeyRound,
  MoreHorizontal, Pencil, UserX, UserCheck, Search,
  CheckCircle2, X, Lock, Mail, Copy, Check,
} from "lucide-react"
import { Label } from "@/components/ui/label"
import { Pagination, usePagination } from "@/components/pagination"
import { Input } from "@/components/ui/input"
import { Separator } from "@/components/ui/separator"
import Link from "next/link"
import { PageHeader } from "@/components/page-header"
import { ErrorState } from "@/components/error-state"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle, DialogTrigger,
} from "@/components/ui/dialog"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Sheet, SheetContent, SheetHeader, SheetTitle,
} from "@/components/ui/sheet"
import { Button } from "@/components/ui/button"
import { PermissionGate } from "@/components/permission-gate"
import { useAuth } from "@/hooks/use-auth"
import { apiFetch, cn, formatDistanceToNow } from "@/lib/utils"
import { api } from "@/lib/api"
import { grantRoleAfterProvision } from "@/lib/operator-grants"
import type { UserActionWithTarget } from "@/lib/zitadel"

// ─── PASS2-FE-02 Item 12 (VERIFIED — no source switch) ───────────────────────
// This page reads/writes dashboard operators via the Zitadel BFF
// (`/api/auth/users`, backed by `lib/zitadel.ts`), NOT the Rust
// `api.tenant.operators.*` API (Postgres `operators` table, gated
// `require_role(Admin)` in `crates/agentum-api/src/routes/operators.rs:152`).
//
// Decision: keep Zitadel as the source for THIS surface. Rationale:
//   - Dashboard operators authenticate via Zitadel OIDC (NextAuth + Zitadel
//     primary provider; see frontend/CLAUDE.md §Authentication Flow). Login
//     identity + role mapping is governed by Zitadel project roles, so the
//     "who can log in here" list this page manages is authoritative IN Zitadel.
//   - The Rust `operators` table and the Zitadel directory are two distinct
//     stores. They are NOT guaranteed to be in lockstep on the read path:
//     switching this page to `api.tenant.operators.list()` would risk showing
//     operators with no Zitadel login identity (or hiding Zitadel users not
//     mirrored to Postgres).
//   - The `tenant/platform/tenants/[id]` surface deliberately uses the Rust
//     `operators` API because it is the superadmin tenant-PROVISIONING view
//     (creating tenants + their seed operator rows), a different concern.
// A reconciliation between the two stores is a backend-coordinated change
// (sync-on-write + a single canonical read), out of scope for this UI batch.
// Documented here per the spec's "note findings if unsure; don't make a large
// change without certainty" instruction.

// ─── Types ────────────────────────────────────────────────────────────────────

interface DashUser {
  user_id: string
  email: string
  full_name: string
  role: "superadmin" | "admin" | "operator" | "viewer"
  is_active: boolean
  last_login?: string
  created_at?: string
}

type RoleFilter = "all" | DashUser["role"] | "inactive"

// ─── Role styling (light/dark aware) ─────────────────────────────────────────

const ROLE_CFG = {
  superadmin: {
    label: "Superadmin",
    dot: "bg-violet-500",
    text: "text-violet-600 dark:text-violet-400",
    badge: "bg-violet-500/[0.12] text-violet-600 dark:text-violet-400 border border-violet-500/30",
    description: "Full system access including tenant management",
  },
  admin: {
    label: "Admin",
    dot: "bg-rose-500",
    text: "text-rose-600 dark:text-rose-400",
    badge: "bg-rose-500/[0.12] text-rose-600 dark:text-rose-400 border border-rose-500/30",
    description: "Full access including user management",
  },
  operator: {
    label: "Operator",
    dot: "bg-amber-500",
    text: "text-amber-600 dark:text-amber-400",
    badge: "bg-amber-500/[0.12] text-amber-600 dark:text-amber-400 border border-amber-500/30",
    description: "Approve tool calls, manage agents, acknowledge alerts",
  },
  viewer: {
    label: "Viewer",
    dot: "bg-sky-500",
    text: "text-sky-600 dark:text-sky-400",
    badge: "bg-sky-500/[0.12] text-sky-600 dark:text-sky-400 border border-sky-500/30",
    description: "Read-only access to all pages",
  },
} as const

// ─── Avatar ──────────────────────────────────────────────────────────────────

const AVATAR_BG: Record<string, string> = {
  superadmin: "bg-violet-500/[0.18] text-violet-600 dark:text-violet-400",
  admin:      "bg-rose-500/[0.18]   text-rose-600   dark:text-rose-400",
  operator:   "bg-amber-500/[0.18]  text-amber-600  dark:text-amber-400",
  viewer:     "bg-sky-500/[0.18]    text-sky-600    dark:text-sky-400",
}

function getInitials(name: string): string {
  return name.trim().split(/\s+/).filter(Boolean).map(w => w[0]).join("").toUpperCase().slice(0, 2)
}

// ─── User Action Log Types ───────────────────────────────────────────────────

const ACTION_LABELS: Record<string, string> = {
  user_created: "Teammate added",
  role_changed: "Role changed",
  deactivated: "Deactivated",
  reactivated: "Reactivated",
  password_reset: "Password reset",
  login: "Login",
}

const ACTION_DOT: Record<string, string> = {
  user_created: "bg-emerald-500",
  role_changed: "bg-amber-500",
  deactivated: "bg-rose-500",
  reactivated: "bg-emerald-500",
  password_reset: "bg-violet-500",
  login: "bg-sky-500",
}

// ─── Password policy ─────────────────────────────────────────────────────────

const PW_RULES = [
  { key: "length", label: "8+ characters",   test: (p: string) => p.length >= 8 },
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

// ─── Filter Strip ────────────────────────────────────────────────────────────

function FilterStrip({
  current, onChange, search, onSearch, users,
}: {
  current: RoleFilter; onChange: (s: RoleFilter) => void; search: string; onSearch: (s: string) => void; users: DashUser[]
}) {
  const searchRef = useRef<HTMLInputElement>(null)

  // Keyboard shortcut: F to focus search
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "f" && !e.metaKey && !e.ctrlKey && document.activeElement?.tagName !== "INPUT") {
        e.preventDefault()
        searchRef.current?.focus()
      }
    }
    document.addEventListener("keydown", handler)
    return () => document.removeEventListener("keydown", handler)
  }, [])

  const counts: Record<RoleFilter, number> = {
    all:        users.filter(u => u.is_active).length,
    superadmin: users.filter(u => u.role === "superadmin" && u.is_active).length,
    admin:      users.filter(u => u.role === "admin" && u.is_active).length,
    operator:   users.filter(u => u.role === "operator" && u.is_active).length,
    viewer:     users.filter(u => u.role === "viewer" && u.is_active).length,
    inactive:   users.filter(u => !u.is_active).length,
  }

  const pills: { key: RoleFilter; label: string; dot: string | null }[] = [
    { key: "all",        label: "All",      dot: null },
    { key: "admin",      label: "Admin",    dot: ROLE_CFG.admin.dot },
    { key: "operator",   label: "Operator", dot: ROLE_CFG.operator.dot },
    { key: "viewer",     label: "Viewer",   dot: ROLE_CFG.viewer.dot },
    { key: "inactive",   label: "Inactive", dot: "bg-zinc-500" },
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

      {/* Search — matches Agents page search bar */}
      <div className="flex items-center gap-1.5 h-8 bg-background border border-border rounded-none px-2.5 focus-within:border-foreground/25 transition-colors sm:w-56">
        <Search className="size-3.5 text-muted-foreground shrink-0" />
        <input
          ref={searchRef}
          type="text"
          placeholder="Search users... (F)"
          value={search}
          onChange={e => onSearch(e.target.value)}
          aria-label="Search users"
          className="bg-transparent text-body text-foreground placeholder:text-fg-tertiary outline-none flex-1 min-w-0"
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

// ─── Add Teammate Dialog ─────────────────────────────────────────────────────
// One add flow (UX-57, W6-T2) replacing the old "Add User" + "Provision
// Login" pair. Two ways to hand over the first password:
//   * "Invite by email" — a one-time password is generated on submit and the
//     sign-in details are shown once afterwards, ready to copy into an email.
//     The console does not send the email itself; the copy says so.
//   * "Set a temporary password" — the admin types (or generates) it.
// Routing (both endpoints create the login through `createZitadelUser`):
//   * own tenant → `POST /api/auth/users`, then the N28 tenant role grant
//     (`grantRoleAfterProvision`) so the new teammate has effective actions;
//   * another tenant (superadmin only — e.g. the first admin of an
//     SDK-onboarded tenant) → `POST /api/operator-mgmt/by-email/provision-login`,
//     which is idempotent on an existing login. The role grant is not run
//     there: it would land in the caller's tenant, not the target one.

/** Path sentinel for provision-login when there is no pending operator id. */
const PROVISION_SENTINEL = "by-email"

function generateTempPassword(): string {
  const sets = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789", "!@#$%^&*"]
  const all = sets.join("")
  const r = new Uint32Array(16)
  crypto.getRandomValues(r)
  const chars: string[] = []
  sets.forEach((s, i) => chars.push(s[r[i] % s.length]))
  for (let i = sets.length; i < 16; i++) chars.push(all[r[i] % all.length])
  // Fisher–Yates shuffle so the guaranteed chars aren't always leading.
  const sr = new Uint32Array(chars.length)
  crypto.getRandomValues(sr)
  for (let i = chars.length - 1; i > 0; i--) {
    const j = sr[i] % (i + 1)
    ;[chars[i], chars[j]] = [chars[j], chars[i]]
  }
  return chars.join("")
}

type AddMode = "invite" | "password"
type GrantableDashRole = Exclude<DashUser["role"], "superadmin">

const ADD_MODES: { key: AddMode; label: string; description: string; icon: typeof Mail }[] = [
  {
    key: "invite",
    label: "Invite by email",
    description: "We generate a one-time password for you to email them.",
    icon: Mail,
  },
  {
    key: "password",
    label: "Set a temporary password",
    description: "You choose it and share it with them.",
    icon: KeyRound,
  },
]

function RolePicker({ value, onChange }: { value: GrantableDashRole; onChange: (r: GrantableDashRole) => void }) {
  return (
    <div className="grid gap-2" role="radiogroup" aria-label="Role">
      {(["viewer", "operator", "admin"] as const).map(r => {
        const cfg = ROLE_CFG[r]
        const selected = value === r
        return (
          <button
            key={r}
            type="button"
            role="radio"
            aria-checked={selected}
            data-testid={`add-teammate-role-${r}`}
            onClick={() => onChange(r)}
            className={cn(
              "flex items-start gap-3 rounded-lg border px-3 py-2.5 text-left transition-all duration-150",
              selected ? "border-primary bg-primary/5 shadow-sm" : "border-border hover:border-muted-foreground/40 hover:bg-muted/30"
            )}
          >
            <span className={cn("mt-1 h-2 w-2 rounded-full shrink-0", cfg.dot)} />
            <div className="flex-1 min-w-0">
              <p className={cn("text-body font-medium", selected && "text-primary")}>{cfg.label}</p>
              <p className="text-meta text-fg-secondary mt-0.5">{cfg.description}</p>
            </div>
            {selected && <CheckCircle2 className="h-4 w-4 shrink-0 text-primary mt-0.5" />}
          </button>
        )
      })}
    </div>
  )
}

function TenantPicker({ value, onChange, ownTenantId, enabled }: {
  value: string; onChange: (v: string) => void; ownTenantId: string; enabled: boolean
}) {
  const tenantsQ = useQuery({
    queryKey: ["platform-tenants"],
    queryFn: () => api.tenant.platform.tenants(),
    enabled,
    staleTime: 60_000,
    retry: false,
  })
  const tenants = tenantsQ.data?.tenants ?? []
  const labelFor = (id: string) => {
    const t = tenants.find(x => x.tenant_id === id)
    const name = t?.name ?? id
    return id === ownTenantId ? `${name} (your tenant)` : name
  }

  return (
    <div className="space-y-1.5">
      <Label htmlFor="add-teammate-tenant">Tenant</Label>
      {tenants.length > 0 ? (
        <Select value={value} onValueChange={(v) => { if (typeof v === "string") onChange(v) }}>
          <SelectTrigger id="add-teammate-tenant" className="w-full" data-testid="add-teammate-tenant">
            <SelectValue>{(v: string) => labelFor(v)}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            {tenants.map(t => (
              <SelectItem key={t.tenant_id} value={t.tenant_id}>
                {labelFor(t.tenant_id)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : (
        <Input
          id="add-teammate-tenant"
          data-testid="add-teammate-tenant"
          placeholder="Tenant ID"
          value={value}
          onChange={e => onChange(e.target.value)}
          className="font-mono"
          autoComplete="off"
        />
      )}
      <p className="text-meta text-fg-secondary">
        Defaults to your tenant. Pick another tenant to set up its first admin.
      </p>
    </div>
  )
}

interface IssuedCredentials { email: string; password: string; name: string }

function AddTeammateDialog() {
  const qc = useQueryClient()
  const { user, isSuperAdmin } = useAuth()
  const ownTenantId = user?.tenant_id ?? ""
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState<AddMode>("invite")
  const [fullName, setFullName] = useState("")
  const [email, setEmail] = useState("")
  const [role, setRole] = useState<GrantableDashRole>("viewer")
  const [password, setPassword] = useState("")
  const [showPw, setShowPw] = useState(false)
  // null = untouched → the caller's own tenant. "" = cleared by the user.
  const [tenantId, setTenantId] = useState<string | null>(null)
  const [issued, setIssued] = useState<IssuedCredentials | null>(null)
  const [copied, setCopied] = useState(false)

  const effectiveTenant = (tenantId ?? ownTenantId).trim()
  const otherTenant = isSuperAdmin && effectiveTenant !== "" && effectiveTenant !== ownTenantId

  const reset = () => {
    setMode("invite"); setFullName(""); setEmail(""); setRole("viewer"); setPassword("")
    setShowPw(false); setTenantId(null); setIssued(null); setCopied(false)
  }

  const create = useMutation({
    mutationFn: async (pw: string) => {
      const trimmedEmail = email.trim()
      if (otherTenant) {
        const res = await apiFetch<{ already_provisioned?: boolean }>(
          `/api/operator-mgmt/${PROVISION_SENTINEL}/provision-login`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email: trimmedEmail, full_name: fullName.trim(), tenant_id: effectiveTenant, role, password: pw }),
          },
        )
        return { kind: "provisioned" as const, alreadyExisted: Boolean(res?.already_provisioned), pw }
      }
      // Step 1 — create the sign-in (BFF route).
      await apiFetch("/api/auth/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ full_name: fullName.trim(), email: trimmedEmail, password: pw, role }),
      })
      // Step 2 (N28) — tenant role grant in the Rust RBAC authority so the
      // teammate has EFFECTIVE actions. Never throws; the outcome is
      // surfaced because the sign-in already exists at this point.
      const grant = await grantRoleAfterProvision({ email: trimmedEmail, role }, (req) =>
        api.operatorGrants.create(req),
      )
      return { kind: "created" as const, grant, pw }
    },
    onSuccess: (result) => {
      const name = fullName.trim()
      const trimmedEmail = email.trim()
      const roleLabel = ROLE_CFG[role].label
      if (result.kind === "provisioned" && result.alreadyExisted) {
        toast.info(`${trimmedEmail} already has a sign-in for that tenant. Nothing was changed.`)
        qc.invalidateQueries({ queryKey: ["dashboard-users"] })
        setOpen(false); reset()
        return
      }
      if (result.kind === "created" && result.grant.status === "failed") {
        toast.error(
          `${trimmedEmail} can sign in, but their ${roleLabel} access couldn't be applied: ${result.grant.message}`,
          { duration: 12_000 },
        )
      } else {
        toast.success(`${name} added to the team as ${roleLabel}`)
      }
      qc.invalidateQueries({ queryKey: ["dashboard-users"] })
      if (mode === "invite") {
        setIssued({ email: trimmedEmail, password: result.pw, name })
      } else {
        setOpen(false); reset()
      }
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const pwOk = mode === "invite" || passwordMeetsPolicy(password)
  const canSubmit = Boolean(fullName.trim() && email.trim() && effectiveTenant && pwOk && !create.isPending)

  const submit = () => {
    if (!canSubmit) return
    create.mutate(mode === "invite" ? generateTempPassword() : password)
  }

  const copyDetails = async () => {
    if (!issued) return
    const text = `Sign in at ${window.location.origin}/login\nEmail: ${issued.email}\nOne-time password: ${issued.password}`
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
    } catch {
      toast.error("Couldn't copy. Select the details and copy them manually.")
    }
  }

  return (
    <Dialog open={open} onOpenChange={(v) => { if (create.isPending) return; setOpen(v); if (!v) reset() }}>
      <DialogTrigger render={<Button data-testid="add-user-btn" />}>
        <UserPlus className="h-3.5 w-3.5" aria-hidden /> Add teammate
      </DialogTrigger>
      <DialogContent className="sm:max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto" data-testid="invite-dialog">
        {issued ? (
          <>
            <DialogHeader>
              <DialogTitle>Send {issued.name} their sign-in details</DialogTitle>
              <DialogDescription>
                The console doesn&apos;t send email. Copy these details and send them to {issued.email}. The password is shown only once.
              </DialogDescription>
            </DialogHeader>
            <dl className="rounded-lg border border-border bg-surface-2 px-3 py-2.5 space-y-2" data-testid="add-teammate-credentials">
              <div>
                <dt className="text-meta text-fg-secondary">Email</dt>
                <dd className="text-body text-foreground break-all">{issued.email}</dd>
              </div>
              <div>
                <dt className="text-meta text-fg-secondary">One-time password</dt>
                <dd className="text-body text-foreground font-mono break-all select-all" data-testid="add-teammate-issued-password">{issued.password}</dd>
              </div>
            </dl>
            <DialogFooter className="gap-2">
              <Button variant="outline" onClick={copyDetails} data-testid="add-teammate-copy">
                {copied ? <><Check className="h-3.5 w-3.5 mr-1.5" aria-hidden />Copied</> : <><Copy className="h-3.5 w-3.5 mr-1.5" aria-hidden />Copy details</>}
              </Button>
              <Button onClick={() => { setOpen(false); reset() }} data-testid="add-teammate-done">Done</Button>
            </DialogFooter>
          </>
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>Add a teammate</DialogTitle>
              <DialogDescription>
                Creates a console sign-in for them with the role you pick.
              </DialogDescription>
            </DialogHeader>

            <form
              className="space-y-4 py-1"
              onSubmit={(e) => { e.preventDefault(); submit() }}
              data-testid="add-teammate-form"
            >
              <div className="space-y-1.5">
                <Label htmlFor="inv-name">Full name</Label>
                <Input id="inv-name" placeholder="Jane Smith" value={fullName} onChange={e => setFullName(e.target.value)} autoComplete="name" />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="inv-email">Email address</Label>
                <Input id="inv-email" type="email" placeholder="jane@example.com" value={email} onChange={e => setEmail(e.target.value)} autoComplete="off" />
              </div>
              {isSuperAdmin && (
                <TenantPicker
                  value={tenantId ?? ownTenantId}
                  onChange={setTenantId}
                  ownTenantId={ownTenantId}
                  enabled={open}
                />
              )}
              <div className="space-y-1.5">
                <Label>Role</Label>
                <RolePicker value={role} onChange={setRole} />
              </div>
              <div className="space-y-1.5">
                <Label>How they get their password</Label>
                <div className="grid gap-2 sm:grid-cols-2" role="radiogroup" aria-label="How they get their password">
                  {ADD_MODES.map(m => {
                    const selected = mode === m.key
                    const Icon = m.icon
                    return (
                      <button
                        key={m.key}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        data-testid={`add-teammate-mode-${m.key}`}
                        onClick={() => setMode(m.key)}
                        className={cn(
                          "flex items-start gap-3 rounded-lg border px-3 py-2.5 text-left transition-all duration-150",
                          selected ? "border-primary bg-primary/5 shadow-sm" : "border-border hover:border-muted-foreground/40 hover:bg-muted/30"
                        )}
                      >
                        <Icon className={cn("mt-0.5 h-4 w-4 shrink-0", selected ? "text-primary" : "text-fg-tertiary")} aria-hidden />
                        <div className="flex-1 min-w-0">
                          <p className={cn("text-body font-medium", selected && "text-primary")}>{m.label}</p>
                          <p className="text-meta text-fg-secondary mt-0.5">{m.description}</p>
                        </div>
                      </button>
                    )
                  })}
                </div>
              </div>
              {mode === "password" && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <Label htmlFor="inv-pw">Temporary password</Label>
                    <button
                      type="button"
                      data-testid="provision-generate-pw"
                      onClick={() => { setPassword(generateTempPassword()); setShowPw(true) }}
                      className="text-meta font-medium text-fg-secondary hover:text-foreground transition-colors"
                    >
                      Generate
                    </button>
                  </div>
                  <div className="relative">
                    <Input id="inv-pw" type={showPw ? "text" : "password"} placeholder="Set a temporary password" value={password} onChange={e => setPassword(e.target.value)} className="pr-9" autoComplete="new-password" />
                    <button type="button" className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors" onClick={() => setShowPw(v => !v)} tabIndex={-1} aria-label={showPw ? "Hide password" : "Show password"}>
                      {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  <PasswordStrengthBar password={password} />
                </div>
              )}
              {/* Hidden submit so Enter in a field submits the form. */}
              <button type="submit" hidden aria-hidden tabIndex={-1} />
            </form>

            <DialogFooter className="gap-2">
              <Button variant="outline" onClick={() => { setOpen(false); reset() }} disabled={create.isPending}>Cancel</Button>
              <Button data-testid="invite-submit-btn" onClick={submit} disabled={!canSubmit}>
                {create.isPending
                  ? <><RefreshCw className="h-3.5 w-3.5 animate-spin mr-1.5" aria-hidden />Adding…</>
                  : <><UserPlus className="h-3.5 w-3.5 mr-1.5" aria-hidden />Add teammate</>
                }
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

// ─── Edit Role Dialog ────────────────────────────────────────────────────────

function EditRoleDialog({
  user, open, onOpenChange,
}: { user: DashUser; open: boolean; onOpenChange: (v: boolean) => void }) {
  const qc = useQueryClient()
  const [role, setRole] = useState<DashUser["role"]>(user.role)

  const update = useMutation({
    mutationFn: () => apiFetch(`/api/auth/users/${user.user_id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ role }),
    }),
    onSuccess: () => {
      toast.success(`Role updated to ${ROLE_CFG[role]?.label ?? role}`)
      qc.invalidateQueries({ queryKey: ["dashboard-users"] })
      onOpenChange(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm" data-testid="edit-role-dialog">
        <DialogHeader>
          <DialogTitle>Change Role</DialogTitle>
          <DialogDescription>
            Update access level for <span className="font-semibold text-foreground">{user.full_name}</span>.
          </DialogDescription>
        </DialogHeader>
        <div className="py-2 grid gap-2">
          {(["admin", "operator", "viewer"] as const).map(r => {
            const cfg = ROLE_CFG[r]
            return (
              <button key={r} type="button" onClick={() => setRole(r)}
                className={cn(
                  "flex items-start gap-3 rounded-lg border px-3 py-2.5 text-left transition-all duration-150",
                  role === r ? "border-primary bg-primary/5 shadow-sm" : "border-border hover:border-muted-foreground/40 hover:bg-muted/30"
                )}
              >
                <span className={cn("mt-1 h-2 w-2 rounded-full shrink-0", cfg.dot)} />
                <div className="flex-1 min-w-0">
                  <p className={cn("text-sm font-medium capitalize", role === r && "text-primary")}>{r}</p>
                  <p className="text-xs text-muted-foreground mt-0.5">{cfg.description}</p>
                </div>
                {role === r && <CheckCircle2 className="h-4 w-4 shrink-0 text-primary mt-0.5" />}
              </button>
            )
          })}
        </div>
        <DialogFooter className="gap-2">
          <Button variant="outline" onClick={() => onOpenChange(false)}>Keep current role</Button>
          <Button data-testid="edit-role-save-btn" onClick={() => update.mutate()} disabled={role === user.role || update.isPending}>
            {update.isPending ? <><RefreshCw className="h-3.5 w-3.5 animate-spin mr-1.5" />Saving...</> : "Save Changes"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Change / Reset Password Dialog ──────────────────────────────────────────

function ChangePasswordDialog({
  user, isSelf, open, onOpenChange,
}: { user: DashUser; isSelf: boolean; open: boolean; onOpenChange: (v: boolean) => void }) {
  const [currentPw, setCurrentPw] = useState("")
  const [newPw, setNewPw] = useState("")
  const [confirmPw, setConfirmPw] = useState("")
  const [showNew, setShowNew] = useState(false)
  const [showConfirm, setShowConfirm] = useState(false)

  const reset = () => { setCurrentPw(""); setNewPw(""); setConfirmPw(""); setShowNew(false); setShowConfirm(false) }

  const change = useMutation({
    mutationFn: () => apiFetch(`/api/auth/users/${user.user_id}/password`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ new_password: newPw, ...(isSelf ? { current_password: currentPw } : {}) }),
    }),
    onSuccess: () => {
      toast.success(isSelf ? "Password changed successfully" : `Password reset for ${user.full_name}`)
      onOpenChange(false); reset()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const matchError = confirmPw.length > 0 && newPw !== confirmPw
  const matchOk = !matchError && confirmPw.length > 0 && newPw === confirmPw
  const canSubmit = passwordMeetsPolicy(newPw) && newPw === confirmPw && (!isSelf || currentPw.length > 0) && !change.isPending

  return (
    <Dialog open={open} onOpenChange={(v) => { onOpenChange(v); if (!v) reset() }}>
      <DialogContent className="sm:max-w-sm" data-testid="change-pw-dialog">
        <DialogHeader>
          <DialogTitle>{isSelf ? "Change Password" : "Reset Password"}</DialogTitle>
          <DialogDescription>
            {isSelf ? "Enter your current password and choose a new one."
              : <>Set a new password for <span className="font-semibold text-foreground">{user.full_name}</span>.</>}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-1">
          {isSelf && (
            <div className="space-y-1.5">
              <Label htmlFor="chpw-current">Current Password</Label>
              <Input id="chpw-current" type="password" value={currentPw} onChange={e => setCurrentPw(e.target.value)} placeholder="Your current password" autoComplete="current-password" />
            </div>
          )}
          {isSelf && <Separator />}
          <div className="space-y-1.5">
            <Label htmlFor="chpw-new">New Password</Label>
            <div className="relative">
              <Input id="chpw-new" type={showNew ? "text" : "password"} value={newPw} onChange={e => setNewPw(e.target.value)} placeholder="Choose a strong password" className="pr-9" autoComplete="new-password" />
              <button type="button" className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors" onClick={() => setShowNew(v => !v)} tabIndex={-1}>
                {showNew ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            <PasswordStrengthBar password={newPw} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="chpw-confirm">Confirm Password</Label>
            <div className="relative">
              <Input id="chpw-confirm" type={showConfirm ? "text" : "password"} value={confirmPw} onChange={e => setConfirmPw(e.target.value)} placeholder="Repeat new password" className={cn("pr-9", matchError && "border-destructive")} autoComplete="new-password" />
              <button type="button" className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors" onClick={() => setShowConfirm(v => !v)} tabIndex={-1}>
                {showConfirm ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {matchError && <p className="text-body text-destructive">Passwords don&apos;t match</p>}
            {matchOk && <p className="text-body text-emerald-600 dark:text-emerald-400 flex items-center gap-1"><CheckCircle2 className="h-3 w-3" /> Passwords match</p>}
          </div>
        </div>
        <DialogFooter className="gap-2">
          <Button variant="outline" onClick={() => { onOpenChange(false); reset() }}>Keep current password</Button>
          <Button data-testid="change-pw-submit-btn" onClick={() => change.mutate()} disabled={!canSubmit}>
            {change.isPending ? <><RefreshCw className="h-3.5 w-3.5 animate-spin mr-1.5" />Saving...</> : isSelf ? "Change Password" : "Reset Password"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── User Detail Drawer ──────────────────────────────────────────────────────

function UserDrawer({
  user, currentUserId, open, onOpenChange,
}: { user: DashUser | null; currentUserId: string; open: boolean; onOpenChange: (v: boolean) => void }) {
  const qc = useQueryClient()
  const [editRoleOpen, setEditRoleOpen] = useState(false)
  const [changePwOpen, setChangePwOpen] = useState(false)
  const [deactivateOpen, setDeactivateOpen] = useState(false)

  const { isAdmin } = useAuth()
  const isSelf = user?.user_id === currentUserId
  const cfg = user ? (ROLE_CFG[user.role] ?? ROLE_CFG.viewer) : ROLE_CFG.viewer

  // Per-user activity from the aggregated endpoint (reuses page-level cache)
  const activityQuery = useQuery<{ actions: UserActionWithTarget[] }>({
    queryKey: ["user-activity"],
    queryFn: () => apiFetch("/api/auth/users/activity"),
    enabled: isAdmin,
    staleTime: 30_000,
  })
  const userActions = useMemo(() =>
    (activityQuery.data?.actions ?? []).filter(a => a.target_user_id === user?.user_id).slice(0, 15),
    [activityQuery.data, user?.user_id]
  )

  const toggle = useMutation({
    mutationFn: () => apiFetch(`/api/auth/users/${user!.user_id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ is_active: !user!.is_active }),
    }),
    onSuccess: () => {
      toast.success(`${user!.full_name} ${user!.is_active ? "deactivated" : "reactivated"}`)
      qc.invalidateQueries({ queryKey: ["dashboard-users"] })
      setDeactivateOpen(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  if (!user) return null

  const initials = getInitials(user.full_name)
  const avatarBg = AVATAR_BG[user.role] ?? AVATAR_BG.viewer
  const statusActive = user.is_active

  return (
    <>
      <Sheet open={open} onOpenChange={onOpenChange}>
        <SheetContent
          side="right"
          className="w-[420px] sm:max-w-[420px] p-0 overflow-y-auto flex flex-col gap-0"
          showCloseButton={false}
        >
          <SheetHeader className="sr-only"><SheetTitle>{user.full_name}</SheetTitle></SheetHeader>

          {/* Header */}
          <div className="flex items-start gap-3 px-5 pt-5 pb-4 border-b border-border/25">
            <span className="relative shrink-0">
              <span className={cn(
                "size-10 flex items-center justify-center text-body font-bold select-none",
                avatarBg
              )}>
                {initials}
              </span>
              <span className={cn(
                "absolute -bottom-0.5 -right-0.5 size-2.5 rounded-full ring-2 ring-background",
                statusActive ? "bg-emerald-500" : "bg-zinc-400 dark:bg-zinc-500"
              )} />
            </span>
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-body font-semibold text-foreground truncate leading-snug">
                  {user.full_name}
                </span>
                {isSelf && (
                  <span className="text-eyebrow font-bold uppercase tracking-[0.04em] px-1 py-0.5 rounded-none bg-primary/10 text-primary leading-none shrink-0">
                    you
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 mt-1">
                <span className={cn("inline-flex items-center gap-1.5 text-body font-medium", cfg.text)}>
                  <span className={cn("w-0.5 h-3", cfg.dot)} />
                  {cfg.label}
                </span>
                <span className="text-fg-tertiary">·</span>
                <span className={cn(
                  "text-body font-medium",
                  statusActive ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"
                )}>
                  {statusActive ? "Active" : "Inactive"}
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
          <PermissionGate minRole="admin">
            <div className="px-5 py-3.5 border-b border-border/25">
              <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary mb-2">Actions</p>
              <div className="flex flex-wrap gap-1.5">
                {!isSelf && (
                  <button onClick={() => setEditRoleOpen(true)}
                    className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-border/30 text-body font-medium text-fg-tertiary hover:text-foreground hover:bg-muted/15 transition-colors">
                    <Pencil className="size-3" /> Edit Role
                  </button>
                )}
                <button onClick={() => setChangePwOpen(true)}
                  className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-border/30 text-body font-medium text-fg-tertiary hover:text-foreground hover:bg-muted/15 transition-colors">
                  <KeyRound className="size-3" /> {isSelf ? "Change Password" : "Reset Password"}
                </button>
                {!isSelf && (
                  statusActive ? (
                    <button onClick={() => setDeactivateOpen(true)}
                      className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-rose-500/[0.25] text-body font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.06] transition-colors">
                      <UserX className="size-3" /> Deactivate
                    </button>
                  ) : (
                    <button onClick={() => toggle.mutate()} disabled={toggle.isPending}
                      className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-emerald-500/[0.25] text-body font-medium text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/[0.06] transition-colors disabled:opacity-40">
                      <UserCheck className="size-3" /> Reactivate
                    </button>
                  )
                )}
              </div>
            </div>
          </PermissionGate>

          {/* Details */}
          <div className="px-5 py-3.5 flex-1">
            <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary mb-2.5">Details</p>
            <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
              <div className="col-span-2">
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Email</dt>
                <dd className="text-body text-foreground truncate">{user.email}</dd>
              </div>
              <div>
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Last Login</dt>
                <dd className="text-body text-foreground font-mono tabular-nums">
                  {user.last_login ? formatDistanceToNow(user.last_login) : "—"}
                </dd>
              </div>
              <div>
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Member Since</dt>
                <dd className="text-body text-foreground font-mono tabular-nums">
                  {user.created_at
                    ? new Date(user.created_at).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" })
                    : "—"}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">Permissions</dt>
                <dd className="text-body text-fg-secondary leading-relaxed">{cfg.description}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-meta font-semibold uppercase tracking-mono text-muted-foreground mb-0.5">User ID</dt>
                <dd className="text-body text-muted-foreground font-mono break-all select-all">{user.user_id}</dd>
              </div>
            </dl>
          </div>

          {/* Activity Log — admin/superadmin only */}
          <PermissionGate minRole="admin">
            <div className="px-5 py-3.5 border-t border-border/25">
              <p className="text-body font-bold tracking-mono uppercase text-fg-tertiary mb-2.5">Activity</p>
              {activityQuery.isLoading ? (
                <div className="space-y-2">
                  {[0, 1, 2].map(i => (
                    <div key={i} className="h-10 bg-muted/15 rounded-sm animate-pulse" />
                  ))}
                </div>
              ) : userActions.length === 0 ? (
                <p className="text-body text-muted-foreground">No activity recorded</p>
              ) : (
                <div className="space-y-0">
                  {userActions.map((evt, i) => {
                    const dot = ACTION_DOT[evt.action] ?? "bg-muted-foreground"
                    const label = ACTION_LABELS[evt.action] ?? evt.action.replace(/_/g, " ")
                    return (
                      <div
                        key={`${evt.ts}-${i}`}
                        className="flex items-start gap-2.5 py-2 border-b border-border/20 last:border-0"
                      >
                        <span className={cn("size-1.5 rounded-full shrink-0 mt-1.5", dot)} />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-baseline justify-between gap-2">
                            <span className="text-body font-medium text-foreground truncate">
                              {label}
                            </span>
                            <span className="text-meta font-mono tabular-nums text-muted-foreground shrink-0">
                              {formatDistanceToNow(evt.ts)}
                            </span>
                          </div>
                          <span className="text-meta text-muted-foreground truncate block mt-0.5">
                            by {evt.actor}{evt.detail ? ` · ${evt.detail}` : ""}
                          </span>
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </PermissionGate>
        </SheetContent>
      </Sheet>

      {user && <EditRoleDialog user={user} open={editRoleOpen} onOpenChange={setEditRoleOpen} />}
      {user && <ChangePasswordDialog user={user} isSelf={!!isSelf} open={changePwOpen} onOpenChange={setChangePwOpen} />}

      <AlertDialog open={deactivateOpen} onOpenChange={setDeactivateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Deactivate {user.full_name}?</AlertDialogTitle>
            <AlertDialogDescription>
              This immediately blocks all future logins. Existing sessions remain valid until they expire (max 8h). You can reactivate this account at any time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep active</AlertDialogCancel>
            <AlertDialogAction onClick={() => toggle.mutate()} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
              {toggle.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : "Deactivate"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── User Row (matches Agent Row pattern) ────────────────────────────────────

function UserRow({ user, isSelf, isOpen, onOpenDrawer }: {
  user: DashUser; isSelf: boolean; isOpen: boolean; onOpenDrawer: () => void
}) {
  const qc = useQueryClient()
  const [editRoleOpen, setEditRoleOpen] = useState(false)
  const [changePwOpen, setChangePwOpen] = useState(false)
  const [deactivateOpen, setDeactivateOpen] = useState(false)

  const cfg = ROLE_CFG[user.role] ?? ROLE_CFG.viewer
  const avatarBg = AVATAR_BG[user.role] ?? AVATAR_BG.viewer
  const initials = getInitials(user.full_name)
  const isDeactivated = !user.is_active

  const toggle = useMutation({
    mutationFn: () => apiFetch(`/api/auth/users/${user.user_id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ is_active: !user.is_active }),
    }),
    onSuccess: () => {
      toast.success(`${user.full_name} ${user.is_active ? "deactivated" : "reactivated"}`)
      qc.invalidateQueries({ queryKey: ["dashboard-users"] })
      setDeactivateOpen(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  // Left-border accent for "you" row
  const borderAccent = isSelf
    ? "border-l-[3px] border-l-primary/50"
    : "border-l-[3px] border-l-transparent"

  return (
    <>
      <tr
        data-testid={`user-row-${user.user_id}`}
        onClick={onOpenDrawer}
        className={cn(
          "group border-b transition-colors cursor-pointer",
          borderAccent,
          isOpen
            ? "bg-muted/18"
            : isDeactivated
              ? "border-border/25 opacity-40 hover:opacity-60 hover:bg-muted/10"
              : "border-border/30 hover:bg-muted/12"
        )}
      >
        {/* Identity — avatar with inline status dot */}
        <td className="pl-3 pr-2 py-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="relative shrink-0">
              <span className={cn(
                "size-7 flex items-center justify-center text-meta font-bold select-none",
                avatarBg
              )}>
                {initials}
              </span>
              {/* Status dot on avatar corner */}
              <span className={cn(
                "absolute -bottom-0.5 -right-0.5 size-2 rounded-full ring-2 ring-background",
                user.is_active ? "bg-emerald-500" : "bg-zinc-400 dark:bg-zinc-500"
              )} />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className={cn(
                  "text-body font-semibold truncate leading-snug",
                  isDeactivated ? "line-through text-fg-tertiary" : "text-fg-secondary"
                )}>
                  {user.full_name}
                </span>
                {isSelf && (
                  <span className="text-eyebrow font-bold uppercase tracking-[0.04em] px-1 py-0.5 rounded-none bg-primary/10 text-primary leading-none shrink-0">
                    you
                  </span>
                )}
              </div>
              <span className="text-body text-fg-tertiary truncate block mt-0.5">
                {user.email}
              </span>
            </div>
          </div>
        </td>

        {/* Role — plain text with left color accent */}
        <td className="px-3 py-3 whitespace-nowrap hidden md:table-cell">
          <span className={cn("inline-flex items-center gap-1.5 text-body font-medium leading-none", cfg.text)}>
            <span className={cn("w-0.5 h-3", cfg.dot)} />
            {cfg.label}
          </span>
        </td>

        {/* Last seen */}
        <td className="px-3 py-3 whitespace-nowrap hidden lg:table-cell">
          {user.last_login ? (
            <span className="text-body tabular-nums font-mono text-fg-tertiary">
              {formatDistanceToNow(user.last_login)}
            </span>
          ) : (
            <span className="text-body text-fg-tertiary">—</span>
          )}
        </td>

        {/* Actions */}
        <td className="pl-1 pr-3 py-3 w-px" onClick={e => e.stopPropagation()}>
          <PermissionGate minRole="admin">
            <DropdownMenu>
              <DropdownMenuTrigger render={
                <button
                  data-testid="row-actions-trigger"
                  className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/15 opacity-0 group-hover:opacity-100 focus:opacity-100 transition-all"
                  aria-label={`Actions for ${user.full_name}`}
                />
              }>
                <MoreHorizontal className="size-3.5" />
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="min-w-44">
                <DropdownMenuItem onClick={onOpenDrawer}>Quick Preview</DropdownMenuItem>
                {!isSelf && (
                  <>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem onClick={() => setEditRoleOpen(true)}>Edit Role</DropdownMenuItem>
                  </>
                )}
                <DropdownMenuItem onClick={() => setChangePwOpen(true)}>
                  {isSelf ? "Change Password" : "Reset Password"}
                </DropdownMenuItem>
                {!isSelf && (
                  <>
                    <DropdownMenuSeparator />
                    {user.is_active ? (
                      <DropdownMenuItem variant="destructive" onClick={() => setDeactivateOpen(true)}>
                        Deactivate
                      </DropdownMenuItem>
                    ) : (
                      <DropdownMenuItem onClick={() => toggle.mutate()} disabled={toggle.isPending}
                        className="text-emerald-600 dark:text-emerald-400">
                        Reactivate
                      </DropdownMenuItem>
                    )}
                  </>
                )}
              </DropdownMenuContent>
            </DropdownMenu>
          </PermissionGate>
        </td>
      </tr>

      <EditRoleDialog user={user} open={editRoleOpen} onOpenChange={setEditRoleOpen} />
      <ChangePasswordDialog user={user} isSelf={isSelf} open={changePwOpen} onOpenChange={setChangePwOpen} />

      <AlertDialog open={deactivateOpen} onOpenChange={setDeactivateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Deactivate {user.full_name}?</AlertDialogTitle>
            <AlertDialogDescription>
              This immediately blocks all future logins. Existing sessions remain valid until they expire (max 8h). You can reactivate this account at any time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep active</AlertDialogCancel>
            <AlertDialogAction onClick={() => toggle.mutate()} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
              {toggle.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : "Deactivate"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── Loading skeleton ────────────────────────────────────────────────────────

function TableSkeleton() {
  return (
    <div className="border border-border/30 rounded-sm overflow-hidden">
      <table className="w-full">
        <tbody>
          {[0, 1, 2, 3].map(i => (
            <tr key={i} className="border-b border-border/25 border-l-[3px] border-l-transparent">
              <td className="pl-3 pr-2 py-3 w-px"><div className="h-5 w-16 rounded-full bg-muted/15 animate-pulse" /></td>
              <td className="px-3 py-3">
                <div className="flex items-center gap-2.5">
                  <div className="size-6 bg-muted/15 animate-pulse" />
                  <div className="space-y-1.5">
                    <div className="h-3 w-28 rounded bg-muted/15 animate-pulse" />
                    <div className="h-2.5 w-40 rounded bg-muted/10 animate-pulse" />
                  </div>
                </div>
              </td>
              <td className="px-3 py-3 hidden md:table-cell"><div className="h-5 w-16 rounded-full bg-muted/10 animate-pulse" /></td>
              <td className="px-3 py-3 hidden lg:table-cell"><div className="h-3 w-10 rounded bg-muted/10 animate-pulse" /></td>
              <td className="pl-1 pr-3 py-3 w-px" />
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ─── Team load error ─────────────────────────────────────────────────────────
// `/api/auth/users` answers 502 with `code: "idp_unreachable"` ("Can't reach
// the identity provider") or `code: "idp_error"` when the IdP answered with
// an error. `apiFetch` surfaces only the `error` string, so classify on it.

const IDP_UNREACHABLE_MESSAGE = "Can't reach the identity provider"

function classifyTeamLoadError(message: string): "idp_unreachable" | "idp_error" | "other" {
  if (message === IDP_UNREACHABLE_MESSAGE) return "idp_unreachable"
  if (/zitadel|identity provider/i.test(message)) return "idp_error"
  return "other"
}

function TeamLoadError({ error, onRetry, retrying }: { error: Error; onRetry: () => void; retrying: boolean }) {
  const { isSuperAdmin } = useAuth()
  const kind = classifyTeamLoadError(error.message)
  const idpHint = isSuperAdmin ? (
    <>
      People who already have access can still sign in. Retry, or check{" "}
      <Link href="/tenant/platform/identity-provider" className="underline underline-offset-4 hover:text-foreground" data-testid="team-idp-settings-link">
        Platform → Identity provider
      </Link>.
    </>
  ) : (
    "People who already have access can still sign in. Retry, or ask a platform admin to check Platform → Identity provider."
  )
  const title =
    kind === "idp_unreachable"
      ? IDP_UNREACHABLE_MESSAGE
      : kind === "idp_error"
        ? "The identity provider returned an error"
        : "Couldn't load your team"
  return (
    <div className="rounded-lg border border-border" data-testid="team-load-error" aria-busy={retrying || undefined}>
      <ErrorState
        title={title}
        description={kind === "other" ? "Retry in a moment." : idpHint}
        // The raw message only adds something when it differs from the title.
        details={error.message === title ? undefined : error}
        onRetry={onRetry}
      />
    </div>
  )
}

// ─── Team Page ───────────────────────────────────────────────────────────────

function TeamList({ currentUserId }: { currentUserId: string }) {
  const [search, setSearch] = useState("")
  const [tab, setTab] = useState<RoleFilter>("all")
  const [selectedUser, setSelectedUser] = useState<DashUser | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const { data, isLoading, error, refetch, isFetching } = useQuery<DashUser[]>({
    queryKey: ["dashboard-users"],
    queryFn: async () => {
      const json = await apiFetch<{ users: DashUser[] }>("/api/auth/users")
      return json.users
    },
    staleTime: 30_000,
    // An IdP outage won't heal in the retry window; fail fast to the
    // ErrorState (which has its own Retry) instead of four slow calls.
    retry: false,
  })

  const users = useMemo(() => data ?? [], [data])

  // Sort: "you" first, then alphabetical
  const sorted = useMemo(() => {
    return [...users].sort((a, b) => {
      if (a.user_id === currentUserId) return -1
      if (b.user_id === currentUserId) return 1
      return a.full_name.localeCompare(b.full_name)
    })
  }, [users, currentUserId])

  const filtered = useMemo(() => {
    let list = sorted
    if (tab === "inactive") list = list.filter(u => !u.is_active)
    else if (tab !== "all") list = list.filter(u => u.role === tab && u.is_active)
    else list = list.filter(u => u.is_active)

    if (search.trim()) {
      const q = search.toLowerCase()
      list = list.filter(u =>
        u.full_name.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.role.includes(q)
      )
    }
    return list
  }, [sorted, tab, search])

  const pagination = usePagination({ defaultPageSize: 25, resetOn: `${tab}|${search}` })
  const pagedUsers = useMemo(() => pagination.paginate(filtered), [pagination, filtered])

  const handleOpenDrawer = useCallback((user: DashUser) => {
    setSelectedUser(user)
    setDrawerOpen(true)
  }, [])

  if (isLoading) return <TableSkeleton />

  if (error) {
    return <TeamLoadError error={error} onRetry={() => refetch()} retrying={isFetching} />
  }

  return (
    <div className="space-y-5">
      {/* Filter strip */}
      <FilterStrip
        current={tab}
        onChange={setTab}
        search={search}
        onSearch={setSearch}
        users={users}
      />

      {/* Table */}
      <div className="border border-border/30 rounded-sm overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="border-b border-border/30 border-l-[3px] border-l-transparent">
              <th className="pl-3 pr-2 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary">User</th>
              <th className="px-3 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary hidden md:table-cell">Role</th>
              <th className="px-3 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary hidden lg:table-cell">Last Seen</th>
              <th className="pl-1 pr-3 py-2 w-px" />
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-16 text-center">
                  <div className="flex flex-col items-center gap-2">
                    {/* Entity-icon: Users matches the missing thing.  Shield
                        here implied a security console; the actual content
                        is a directory of operators. */}
                    <Users className="h-7 w-7 text-fg-tertiary" />
                    <p className="text-sm text-muted-foreground">
                      {search ? `No users matching "${search}"` : "No users in this category"}
                    </p>
                    {search && (
                      <button onClick={() => setSearch("")}
                        className="text-xs text-fg-tertiary hover:text-foreground transition-colors mt-1">
                        Clear search
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ) : (
              pagedUsers.map(u => (
                <UserRow
                  key={u.user_id}
                  user={u}
                  isSelf={u.user_id === currentUserId}
                  isOpen={selectedUser?.user_id === u.user_id && drawerOpen}
                  onOpenDrawer={() => handleOpenDrawer(u)}
                />
              ))
            )}
          </tbody>
        </table>
      </div>

      {filtered.length > 0 && (
        <Pagination
          page={pagination.page}
          pageSize={pagination.pageSize}
          totalItems={filtered.length}
          onPageChange={pagination.setPage}
          onPageSizeChange={pagination.setPageSize}
          labelSingular="user"
          labelPlural="users"
          className="bg-transparent border-t-0 px-0"
        />
      )}

      {/* Drawer */}
      <UserDrawer
        user={selectedUser}
        currentUserId={currentUserId}
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
      />
    </div>
  )
}

// ─── Audit Log View ──────────────────────────────────────────────────────────

function AuditLogView() {
  const { isAdmin } = useAuth()
  const [auditSearch, setAuditSearch] = useState("")

  const { data, isLoading, error, refetch } = useQuery<{ actions: UserActionWithTarget[] }>({
    queryKey: ["user-activity"],
    queryFn: () => apiFetch("/api/auth/users/activity"),
    enabled: isAdmin,
    staleTime: 15_000,
    retry: false,
  })

  const actions = useMemo(() => data?.actions ?? [], [data])

  const filtered = useMemo(() => {
    if (!auditSearch.trim()) return actions
    const q = auditSearch.toLowerCase()
    return actions.filter(a =>
      a.action.toLowerCase().includes(q) ||
      a.actor.toLowerCase().includes(q) ||
      a.target_email.toLowerCase().includes(q) ||
      a.detail?.toLowerCase().includes(q) ||
      (ACTION_LABELS[a.action] ?? "").toLowerCase().includes(q)
    )
  }, [actions, auditSearch])

  if (isLoading) {
    return (
      <div className="border border-border/30 rounded-sm overflow-hidden">
        <div className="p-4 space-y-3">
          {[0, 1, 2, 3, 4].map(i => (
            <div key={i} className="flex items-center gap-3">
              <div className="size-1.5 rounded-full bg-muted/20 animate-pulse" />
              <div className="flex-1 space-y-1">
                <div className="h-3 w-48 rounded bg-muted/15 animate-pulse" />
                <div className="h-2.5 w-32 rounded bg-muted/10 animate-pulse" />
              </div>
              <div className="h-2.5 w-16 rounded bg-muted/10 animate-pulse" />
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="rounded-lg border border-border" data-testid="team-audit-error">
        <ErrorState
          title="Couldn't load the audit log"
          description="Retry in a moment."
          details={error as Error}
          onRetry={() => refetch()}
        />
      </div>
    )
  }

  return (
    <div className="space-y-3">
      {/* Search */}
      <div className="flex items-center gap-1.5 h-8 bg-background border border-border rounded-none px-2.5 focus-within:border-foreground/25 transition-colors sm:w-64">
        <Search className="size-3.5 text-muted-foreground shrink-0" />
        <input
          type="text"
          placeholder="Filter activity..."
          value={auditSearch}
          onChange={e => setAuditSearch(e.target.value)}
          className="bg-transparent text-body text-foreground placeholder:text-fg-tertiary outline-none flex-1 min-w-0"
        />
        {auditSearch && (
          <button onClick={() => setAuditSearch("")} className="text-fg-tertiary hover:text-fg-secondary transition-colors shrink-0">
            <X className="size-3" />
          </button>
        )}
      </div>

      {/* Event list */}
      <div className="border border-border/30 rounded-sm overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="border-b border-border/30">
              <th className="pl-3 pr-2 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary">Action</th>
              <th className="px-3 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary hidden md:table-cell">Performed By</th>
              <th className="px-3 py-2 text-left text-meta font-bold uppercase tracking-mono text-fg-tertiary hidden lg:table-cell">Target User</th>
              <th className="px-3 py-2 text-right text-meta font-bold uppercase tracking-mono text-fg-tertiary">Time</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-12 text-center">
                  <p className="text-sm text-muted-foreground">
                    {auditSearch ? `No activity matching "${auditSearch}"` : "No user activity recorded yet"}
                  </p>
                  {!auditSearch && (
                    <p className="text-xs text-fg-tertiary mt-1">
                      Actions like user creation, role changes, and logins will appear here.
                    </p>
                  )}
                </td>
              </tr>
            ) : (
              filtered.map((evt, i) => {
                const dot = ACTION_DOT[evt.action] ?? "bg-muted-foreground"
                const label = ACTION_LABELS[evt.action] ?? evt.action.replace(/_/g, " ")
                return (
                  <tr key={`${evt.ts}-${i}`} className="border-b border-border/25 hover:bg-muted/10 transition-colors">
                    <td className="pl-3 pr-2 py-2.5">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={cn("size-1.5 rounded-full shrink-0", dot)} />
                        <div className="min-w-0">
                          <span className="text-body font-medium text-foreground truncate block">
                            {label}
                          </span>
                          {evt.detail && (
                            <span className="text-meta text-muted-foreground truncate block">
                              {evt.detail}
                            </span>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 hidden md:table-cell">
                      <span className="text-body text-muted-foreground truncate block max-w-[200px]">
                        {evt.actor}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 hidden lg:table-cell">
                      <span className="text-body text-fg-secondary truncate block max-w-[200px]">
                        {evt.target_email}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <span className="text-meta font-mono tabular-nums text-muted-foreground">
                        {formatDistanceToNow(evt.ts)}
                      </span>
                    </td>
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Footer */}
      <p className="text-body text-fg-tertiary tabular-nums font-mono text-right">
        {filtered.length} event{filtered.length !== 1 ? "s" : ""}
      </p>
    </div>
  )
}

// ─── Page ────────────────────────────────────────────────────────────────────

type PageView = "members" | "audit"

export default function UsersPage() {
  const { isAdmin } = useAuth()
  const [view, setView] = useState<PageView>("members")

  const { data: meData } = useQuery<{ user_id: string }>({
    queryKey: ["me"],
    queryFn: async () => {
      const json = await apiFetch("/api/auth/me")
      return json.user
    },
    staleTime: Infinity,
  })
  const currentUserId = meData?.user_id ?? ""

  return (
    <div className="space-y-6">
      <PageHeader
        icon={ENTITY_ICONS.people}
        title="Team"
        description="People who can sign in to this console. Roles build on each other: Admin includes Operator, and Operator includes Viewer."
        testId="team-header"
        primaryAction={
          <PermissionGate minRole="admin">
            <AddTeammateDialog />
          </PermissionGate>
        }
        tabs={
          isAdmin ? (
            <Tabs value={view} onValueChange={(v) => setView(v as PageView)}>
              <TabsList aria-label="Team views">
                <TabsTrigger value="members" data-testid="team-tab-members">Members</TabsTrigger>
                <TabsTrigger value="audit" data-testid="team-tab-audit">Audit log</TabsTrigger>
              </TabsList>
            </Tabs>
          ) : undefined
        }
      />

      {/* Protected content */}
      <PermissionGate
        minRole="admin"
        fallback={
          <div className="rounded-sm border px-4 py-16 text-center">
            {/* Permission-gated state: Lock describes the user's situation
                (locked out by RBAC) more honestly than Shield, which read
                as a fortress trophy. */}
            <Lock className="h-9 w-9 mx-auto text-fg-tertiary mb-3" />
            <p className="text-sm font-medium text-muted-foreground">Admin role required</p>
            <p className="text-xs text-fg-tertiary mt-1">
              Contact your administrator to access user management.
            </p>
          </div>
        }
      >
        {view === "members" ? (
          <TeamList currentUserId={currentUserId} />
        ) : (
          <AuditLogView />
        )}
      </PermissionGate>
    </div>
  )
}
