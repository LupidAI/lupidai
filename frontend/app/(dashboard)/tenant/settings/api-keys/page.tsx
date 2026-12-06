"use client"

/**
 * M4 — Tenant › Settings › API Keys.
 *
 * Tenant-wide operator API keys (the `ak_…` keys that CLIs, launchers, CI and
 * service integrations present as `Authorization: Bearer`). The project-scoped
 * API Keys page links here for keys that are not bound to a single project
 * agent.
 *
 * Backend (`crates/agentum-api/src/routes/admin_keys.rs`, Admin+):
 *   - GET    /api/v1/tenant/api-keys             list
 *   - POST   /api/v1/tenant/api-keys             mint  {email, role, label?, agent_scope?, expires_at?}
 *   - DELETE /api/v1/tenant/api-keys/:id         revoke
 *   - POST   /api/v1/tenant/api-keys/:id/rotate  rotate {grace_seconds?}
 *
 * The server refuses to mint a role above the caller's own, so the role picker
 * only offers roles up to the caller's. Plaintext is shown exactly once (mint
 * and rotate) and is never recoverable from the server.
 *
 * UX-55: keys are split into "Your integration keys" and a collapsed
 * "System-managed keys" group (device, engine and SDK keys the platform mints
 * itself); each row leads with a friendly label (UUID in a tooltip), resolves
 * the owning agent / device to a linked name, shows expiry relatively with a
 * warn chip inside 7 days, and puts Revoke in a destructive row menu (with an
 * extra warning for system keys). UX-17: the page waits for
 * `useAuth().isLoading` before any "requires Admin" message.
 */

import { useMemo, useState } from "react"
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Check,
  Copy,
  KeyRound,
  MoreHorizontal,
  Plus,
  RotateCw,
  ShieldCheck,
  Trash2,
  TriangleAlert,
} from "lucide-react"

import { api } from "@/lib/api"
import type { ApiKeyRecord } from "@/lib/types"
import { useAuth } from "@/hooks/use-auth"
import { formatWithTz } from "@/lib/time"
import { fmtRelative } from "@/lib/format"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { humanizeRole } from "@/lib/humanize"
import { intentClasses } from "@/lib/status"
import { cn } from "@/lib/utils"
import { Chip, type ChipTone } from "@/components/chip"
import { EmptyState } from "@/components/empty-state"
import { EntityLink } from "@/components/entity-link"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

type Role = ApiKeyRecord["role"]

/** Rank-ordered; the server rejects minting a role above the caller's. */
const ROLE_ORDER: Role[] = ["viewer", "operator", "admin", "owner", "superadmin"]

/** Roles the caller may mint (≤ their own role). Unknown role → viewer only. */
export function mintableRoles(callerRole: string | undefined): Role[] {
  const idx = ROLE_ORDER.indexOf((callerRole ?? "") as Role)
  return idx < 0 ? ["viewer"] : ROLE_ORDER.slice(0, idx + 1)
}

export function keyStatus(k: ApiKeyRecord, now: number = Date.now()): { label: string; tone: ChipTone } {
  if (k.revoked_at) return { label: "Revoked", tone: "muted" }
  if (k.expires_at && Date.parse(k.expires_at) < now) return { label: "Expired", tone: "warn" }
  if (k.grace_until && Date.parse(k.grace_until) > now) return { label: "Grace", tone: "info" }
  return { label: "Active", tone: "ok" }
}

type Reveal = { plaintext: string; title: string; detail: string }

type MintForm = { email: string; role: Role; label: string; agentScope: string; expiresOn: string }

// ─── Plaintext reveal (shown once) ─────────────────────────────────────────

function RevealDialog({ reveal, onClose }: { reveal: Reveal | null; onClose: () => void }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    if (!reveal) return
    try {
      await navigator.clipboard.writeText(reveal.plaintext)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      toast.error("Clipboard not available — select and copy manually")
    }
  }
  return (
    <Dialog open={reveal !== null} onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent data-testid="tenant-api-key-reveal">
        {reveal && (
          <div className="space-y-4">
            <div>
              <DialogTitle className="text-base font-semibold">{reveal.title}</DialogTitle>
              <DialogDescription className="text-body text-muted-foreground mt-1">
                This is the only time the plaintext key is shown. It cannot be
                recovered from the server.
              </DialogDescription>
            </div>
            <div className="border border-border bg-muted/40 px-3 py-2 flex items-center gap-2">
              <code
                className="flex-1 text-meta font-mono break-all select-all text-foreground"
                data-testid="tenant-api-key-plaintext"
              >
                {reveal.plaintext}
              </code>
              <Button
                variant="ghost"
                size="sm"
                onClick={copy}
                data-testid="tenant-api-key-copy"
                title={copied ? "Copied" : "Copy to clipboard"}
              >
                {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              </Button>
            </div>
            <p className="text-meta text-muted-foreground">{reveal.detail}</p>
            <div className="flex justify-end">
              <Button onClick={onClose} data-testid="tenant-api-key-reveal-done">
                I&apos;ve saved it
              </Button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

// ─── Mint dialog ───────────────────────────────────────────────────────────

function MintDialog({
  open,
  onOpenChange,
  defaultEmail,
  roles,
  onMinted,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  defaultEmail: string
  roles: Role[]
  onMinted: (r: ApiKeyRecord & { plaintext_key: string }) => void
}) {
  const initial = (): MintForm => ({
    email: defaultEmail,
    role: roles.includes("operator") ? "operator" : roles[0],
    label: "",
    agentScope: "",
    expiresOn: "",
  })
  const [form, setForm] = useState<MintForm>(initial)

  const mintMut = useMutation({
    mutationFn: () =>
      api.adminKeys.create({
        email: form.email.trim(),
        role: form.role,
        ...(form.label.trim() ? { label: form.label.trim() } : {}),
        ...(form.agentScope.trim() ? { agent_scope: form.agentScope.trim() } : {}),
        // Date input → end of that day, UTC.
        ...(form.expiresOn ? { expires_at: new Date(`${form.expiresOn}T23:59:59Z`).toISOString() } : {}),
      }),
    onSuccess: (rec) => {
      onOpenChange(false)
      setForm(initial())
      onMinted(rec)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-testid="tenant-api-key-mint-dialog">
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            mintMut.mutate()
          }}
        >
          <div>
            <DialogTitle className="text-base font-semibold">Mint tenant API key</DialogTitle>
            <DialogDescription className="text-body text-muted-foreground mt-1">
              A tenant-wide key acts with the chosen role across this tenant. Prefer
              a project-scoped key when the key only drives one project&apos;s agent.
            </DialogDescription>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="tak-email">Email</Label>
            <Input
              id="tak-email"
              type="email"
              required
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
              data-testid="tenant-api-key-email"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="tak-role">Role</Label>
            <select
              id="tak-role"
              value={form.role}
              onChange={(e) => setForm({ ...form, role: e.target.value as Role })}
              data-testid="tenant-api-key-role"
              className="w-full h-9 px-3 border border-input bg-background text-body text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
            >
              {roles.map((r) => (
                <option key={r} value={r}>{humanizeRole(r)}</option>
              ))}
            </select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="tak-label">
              Label <span className="text-muted-foreground font-normal">(optional)</span>
            </Label>
            <Input
              id="tak-label"
              placeholder="e.g. CI deploy pipeline"
              value={form.label}
              onChange={(e) => setForm({ ...form, label: e.target.value })}
              data-testid="tenant-api-key-label"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="tak-agent">
                Agent scope <span className="text-muted-foreground font-normal">(optional)</span>
              </Label>
              <Input
                id="tak-agent"
                placeholder="agent id"
                value={form.agentScope}
                onChange={(e) => setForm({ ...form, agentScope: e.target.value })}
                data-testid="tenant-api-key-agent-scope"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="tak-expires">
                Expires <span className="text-muted-foreground font-normal">(optional)</span>
              </Label>
              <Input
                id="tak-expires"
                type="date"
                value={form.expiresOn}
                onChange={(e) => setForm({ ...form, expiresOn: e.target.value })}
                data-testid="tenant-api-key-expires"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              data-testid="tenant-api-key-mint-cancel"
            >
              Cancel
            </Button>
            <Button type="submit" disabled={mintMut.isPending} data-testid="tenant-api-key-mint-submit">
              {mintMut.isPending ? "Minting…" : "Mint key"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

// ─── Key identity (UX-55) ──────────────────────────────────────────────────

/**
 * Who a key belongs to. Integration keys are the ones a person minted for a
 * CLI / CI / service; the rest are minted by the platform itself for an
 * enrolled device, an engine's audit uploader or an SDK agent, and are
 * grouped (collapsed) separately so they don't bury the human keys.
 */
export type KeyKind = "integration" | "device" | "engine" | "sdk"

export interface KeyIdentity {
  kind: KeyKind
  /** Friendly label ("Device key", "CI pipeline"). Never the raw UUID. */
  title: string
  /** Device the key belongs to (by id when known, else by hostname). */
  deviceId?: string
  deviceName?: string
  /** Agent the key belongs to (by id when known, else by name). */
  agentId?: string
  agentName?: string
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const SYSTEM_EMAIL_DOMAIN = "@agentum.local"

export const KEY_KIND_LABEL: Record<KeyKind, string> = {
  integration: "Integration key",
  device: "Device key",
  engine: "Engine audit key",
  sdk: "SDK key",
}

/** Classify a key by its platform-minted label / system email. */
export function classifyKey(k: ApiKeyRecord): KeyIdentity {
  const label = (k.label ?? "").trim()
  const agentScope = k.agent_scope?.trim() || undefined
  const email = k.email.trim().toLowerCase()

  const engine = /^engine-audit[:\s]\s*(.+)$/i.exec(label)
  if (engine) {
    const ref = engine[1].trim()
    return {
      kind: "engine",
      title: KEY_KIND_LABEL.engine,
      agentId: UUID_RE.test(ref) ? ref : agentScope,
      agentName: UUID_RE.test(ref) ? undefined : ref,
    }
  }
  // `device:<uuid>` (enrolled device) or `device · <hostname>` (enrollment).
  const device = /^device\s*[:·]\s*(.+)$/i.exec(label)
  if (device) {
    const ref = device[1].trim()
    return {
      kind: "device",
      title: KEY_KIND_LABEL.device,
      deviceId: UUID_RE.test(ref) ? ref : undefined,
      deviceName: UUID_RE.test(ref) ? undefined : ref,
      agentId: agentScope,
    }
  }
  const sdk = /^sdk\s*:\s*(.+)$/i.exec(label)
  if (sdk) {
    return {
      kind: "sdk",
      title: KEY_KIND_LABEL.sdk,
      agentId: agentScope,
      agentName: sdk[1].trim(),
    }
  }
  if (email.endsWith(SYSTEM_EMAIL_DOMAIN)) {
    const kind: KeyKind = email.startsWith("device")
      ? "device"
      : email.startsWith("engine")
        ? "engine"
        : "sdk"
    return { kind, title: KEY_KIND_LABEL[kind], agentId: agentScope }
  }
  return { kind: "integration", title: label || k.email, agentId: agentScope }
}

export function isSystemKey(k: ApiKeyRecord): boolean {
  return classifyKey(k).kind !== "integration"
}

const DAY_MS = 86_400_000
/** Keys expiring within this window get a warn chip. */
export const EXPIRY_WARN_DAYS = 7

function relSpan(ms: number): string {
  const abs = Math.abs(ms)
  if (abs < 3_600_000) {
    const m = Math.max(1, Math.round(abs / 60_000))
    return `${m} minute${m === 1 ? "" : "s"}`
  }
  if (abs < DAY_MS) {
    const h = Math.round(abs / 3_600_000)
    return `${h} hour${h === 1 ? "" : "s"}`
  }
  const d = Math.round(abs / DAY_MS)
  return `${d} day${d === 1 ? "" : "s"}`
}

/** Relative expiry: "Never", "In 5 days", "Expired 2 hours ago". */
export function expiryInfo(
  expiresAt: string | null | undefined,
  now: number = Date.now(),
): { text: string; soon: boolean; expired: boolean } {
  if (!expiresAt) return { text: "Never", soon: false, expired: false }
  const t = Date.parse(expiresAt)
  if (Number.isNaN(t)) return { text: "—", soon: false, expired: false }
  const delta = t - now
  if (delta <= 0) return { text: `Expired ${relSpan(delta)} ago`, soon: false, expired: true }
  return { text: `In ${relSpan(delta)}`, soon: delta < EXPIRY_WARN_DAYS * DAY_MS, expired: false }
}

function relativePast(ts: string | null | undefined): string {
  if (!ts) return "Never"
  return fmtRelative(ts)
}

// ─── Name resolution ───────────────────────────────────────────────────────

type AgentLocation = { name: string; workspaceId: string | null; projectId: string | null }

/**
 * Resolve agent + device names for the keys on screen. Failures degrade to
 * the short id (EntityLink) — never block the inventory.
 */
function useKeyEntityNames(identities: KeyIdentity[]) {
  const agentIds = useMemo(
    () => Array.from(new Set(identities.map((i) => i.agentId).filter((x): x is string => !!x))).sort(),
    [identities],
  )
  const needDevices = identities.some((i) => i.kind === "device")

  const agentQs = useQueries({
    queries: agentIds.map((id) => ({
      queryKey: ["agent-locate", id],
      queryFn: () => api.agents.getById(id),
      retry: false,
      staleTime: 60_000,
    })),
  })
  const devicesQ = useQuery({
    queryKey: ["devices", "tenant"],
    queryFn: () => api.devices.list(),
    enabled: needDevices,
    retry: false,
    staleTime: 60_000,
  })

  const agents = new Map<string, AgentLocation>()
  agentQs.forEach((q, i) => {
    if (q.data?.name) {
      agents.set(agentIds[i], {
        name: q.data.name,
        workspaceId: q.data.workspace_id ?? null,
        projectId: q.data.project_id ?? null,
      })
    }
  })
  const devicesById = new Map<string, string>()
  const devicesByHost = new Map<string, string>()
  for (const d of devicesQ.data?.devices ?? []) {
    devicesById.set(d.device_id, d.machine_hostname)
    devicesByHost.set(d.machine_hostname, d.device_id)
  }
  return { agents, devicesById, devicesByHost }
}

/** Device agents are named `device:<hostname>`; show the hostname. */
function agentDisplayName(name: string): string {
  return name.startsWith("device:") ? name.slice("device:".length) : name
}

// ─── Inventory ─────────────────────────────────────────────────────────────

type Pending = { kind: "revoke" | "rotate"; key: ApiKeyRecord } | null

function KeysTable({
  keys,
  testId,
  names,
  onAction,
  now,
}: {
  keys: ApiKeyRecord[]
  testId: string
  names: ReturnType<typeof useKeyEntityNames>
  onAction: (p: Pending) => void
  now: number
}) {
  return (
    <div className="overflow-x-auto rounded border border-border">
      <Table data-testid={testId}>
        <TableHeader>
          <TableRow>
            <TableHead>Key</TableHead>
            <TableHead>Role</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Created</TableHead>
            <TableHead>Last used</TableHead>
            <TableHead>Expires</TableHead>
            <TableHead className="w-10 text-right">
              <span className="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {keys.map((k) => {
            const st = keyStatus(k, now)
            const actionable = !k.revoked_at
            const ident = classifyKey(k)
            const exp = expiryInfo(k.expires_at, now)
            const agent = ident.agentId ? names.agents.get(ident.agentId) : undefined
            const deviceId =
              ident.deviceId ?? (ident.deviceName ? names.devicesByHost.get(ident.deviceName) : undefined)
            const deviceName =
              ident.deviceName ?? (deviceId ? names.devicesById.get(deviceId) : undefined)
            const deviceHref =
              deviceId && agent?.workspaceId && agent?.projectId
                ? `/workspaces/${agent.workspaceId}/projects/${agent.projectId}/devices/${deviceId}`
                : undefined
            const agentName = agent ? agentDisplayName(agent.name) : ident.agentName
            return (
              <TableRow
                key={k.id}
                data-testid={`tenant-api-key-row-${k.id}`}
                data-key-kind={ident.kind}
              >
                <TableCell className="max-w-[22rem]">
                  <Tooltip>
                    <TooltipTrigger
                      render={
                        <span
                          className="block truncate text-body font-medium text-foreground"
                          data-testid="tenant-api-key-title"
                        />
                      }
                    >
                      {ident.title}
                    </TooltipTrigger>
                    <TooltipContent>
                      <span className="font-mono normal-case tracking-normal" data-testid="tenant-api-key-id">
                        {k.id}
                      </span>
                    </TooltipContent>
                  </Tooltip>
                  <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 text-meta text-fg-secondary">
                    {ident.kind === "integration" ? (
                      ident.title !== k.email && <span className="truncate">{k.email}</span>
                    ) : null}
                    {ident.kind === "device" && (deviceId || deviceName) && (
                      <EntityLink
                        kind="device"
                        id={deviceId ?? deviceName ?? ""}
                        name={deviceName}
                        href={deviceHref}
                        testId="tenant-api-key-device"
                      />
                    )}
                    {ident.kind !== "device" && (ident.agentId || agentName) && (
                      <EntityLink
                        kind="agent"
                        id={ident.agentId ?? agentName ?? ""}
                        name={agentName}
                        href={ident.agentId ? `/agents/${encodeURIComponent(ident.agentId)}` : undefined}
                        testId="tenant-api-key-agent"
                      />
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <Chip tone="neutral">{humanizeRole(k.role)}</Chip>
                </TableCell>
                <TableCell>
                  <Chip tone={st.tone} withDot data-testid="tenant-api-key-status" data-status={st.label.toLowerCase()}>
                    {st.label}
                  </Chip>
                </TableCell>
                <TableCell className="whitespace-nowrap text-body text-fg-secondary" title={formatWithTz(k.created_at)}>
                  {relativePast(k.created_at)}
                </TableCell>
                <TableCell
                  className="whitespace-nowrap text-body text-fg-secondary"
                  title={k.last_used_at ? formatWithTz(k.last_used_at) : undefined}
                >
                  {relativePast(k.last_used_at)}
                </TableCell>
                <TableCell
                  className="whitespace-nowrap text-body text-fg-secondary"
                  title={k.expires_at ? formatWithTz(k.expires_at) : undefined}
                  data-testid="tenant-api-key-expires"
                >
                  <span className="inline-flex items-center gap-2">
                    {exp.text}
                    {exp.soon && actionable && (
                      <Chip tone="warn" withDot data-testid="tenant-api-key-expiry-warn">
                        Expires soon
                      </Chip>
                    )}
                  </span>
                </TableCell>
                <TableCell className="text-right">
                  {actionable && (
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        render={
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={`Actions for ${ident.title}`}
                            data-testid={`tenant-api-key-menu-${k.id}`}
                          />
                        }
                      >
                        <MoreHorizontal aria-hidden />
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-auto min-w-40">
                        <DropdownMenuItem
                          onClick={() => onAction({ kind: "rotate", key: k })}
                          data-testid={`tenant-api-key-rotate-${k.id}`}
                        >
                          <RotateCw aria-hidden />
                          Rotate
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          onClick={() => onAction({ kind: "revoke", key: k })}
                          data-testid={`tenant-api-key-revoke-${k.id}`}
                        >
                          <Trash2 aria-hidden />
                          Revoke
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  )}
                </TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

const SYSTEM_REVOKE_WARNING: Record<Exclude<KeyKind, "integration">, string> = {
  device: "This is a system-managed device key. Revoking it disconnects the device from Lupid until it is enrolled again.",
  engine: "This is a system-managed engine key. Revoking it stops that engine from sending its audit log until it restarts and gets a new key.",
  sdk: "This is a system-managed SDK key. Revoking it stops that agent's SDK from reaching Lupid until it registers again.",
}

/**
 * The inventory + mint/revoke/rotate controls. Split from the page so tests
 * can render it without NextAuth; the page gates on Admin first.
 */
export function TenantApiKeysManager({
  callerEmail,
  callerRole,
}: {
  callerEmail: string
  callerRole: string
}) {
  const qc = useQueryClient()
  const [mintOpen, setMintOpen] = useState(false)
  const [reveal, setReveal] = useState<Reveal | null>(null)
  const [pending, setPending] = useState<Pending>(null)
  // O-2: the engine mints `engine-audit:<uuid>`-labelled keys at every
  // restart and revokes the prior one, so this list accumulates dozens of
  // dead rows over time. Hide revoked keys by default; let the operator
  // reveal them with an explicit toggle instead of scrolling past them.
  const [showRevoked, setShowRevoked] = useState(false)
  // One clock per render pass for status + expiry, so a row never reads
  // "Active" next to "Expired 1 minute ago".
  const [now] = useState(() => Date.now())

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["tenant-api-keys"],
    queryFn: () => api.adminKeys.list(),
    retry: false,
  })

  const invalidate = () => qc.invalidateQueries({ queryKey: ["tenant-api-keys"] })

  const revokeMut = useMutation({
    mutationFn: (id: string) => api.adminKeys.revoke(id),
    onSuccess: () => {
      toast.success("Key revoked")
      setPending(null)
      invalidate()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const rotateMut = useMutation({
    mutationFn: (id: string) => api.adminKeys.rotate(id),
    onSuccess: (res) => {
      setPending(null)
      invalidate()
      setReveal({
        plaintext: res.new_key_plaintext,
        title: "Key rotated — copy the new key now",
        detail: `The previous key keeps working until ${formatWithTz(res.old_key_grace_until)} (grace period), then stops.`,
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const keys = useMemo(() => data?.keys ?? [], [data])
  const activeCount = keys.filter((k) => keyStatus(k, now).label === "Active").length
  const revokedCount = keys.filter((k) => !!k.revoked_at).length
  const visibleKeys = showRevoked ? keys : keys.filter((k) => !k.revoked_at)
  const integrationKeys = visibleKeys.filter((k) => !isSystemKey(k))
  const systemKeys = visibleKeys.filter((k) => isSystemKey(k))
  const identities = useMemo(() => visibleKeys.map(classifyKey), [visibleKeys])
  const names = useKeyEntityNames(identities)

  const pendingIdent = pending ? classifyKey(pending.key) : null
  const pendingSystemWarning =
    pending?.kind === "revoke" && pendingIdent && pendingIdent.kind !== "integration"
      ? SYSTEM_REVOKE_WARNING[pendingIdent.kind]
      : null

  const toolbar = (
    <div className="flex flex-wrap items-center gap-2">
      <Chip tone={activeCount > 0 ? "ok" : "neutral"} withDot data-testid="tenant-api-keys-active-count">
        {activeCount} active
      </Chip>
      {keys.length - activeCount > 0 && (
        <Chip tone="muted">{keys.length - activeCount} inactive</Chip>
      )}
      {revokedCount > 0 && (
        <button
          type="button"
          onClick={() => setShowRevoked((s) => !s)}
          data-testid="tenant-api-keys-show-revoked"
          className="text-meta text-fg-secondary underline-offset-2 hover:text-foreground hover:underline"
        >
          {showRevoked ? "Hide revoked" : `Show revoked (${revokedCount})`}
        </button>
      )}
    </div>
  )

  return (
    <section className="space-y-4" data-testid="tenant-api-keys-section">
      <div className="flex items-center justify-between gap-3">
        {toolbar}
        <Button size="sm" onClick={() => setMintOpen(true)} data-testid="tenant-api-key-mint">
          <Plus className="size-4" />
          Mint key
        </Button>
      </div>

      {isLoading ? (
        <div className="space-y-2" data-testid="tenant-api-keys-loading">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : error ? (
        <div data-testid="tenant-api-keys-error">
          <ErrorState
            title="Unable to load API keys"
            description="Nothing has changed. Try again in a moment."
            onRetry={() => void refetch()}
          />
        </div>
      ) : keys.length === 0 ? (
        <div data-testid="tenant-api-keys-empty">
          <EmptyState
            icon={KeyRound}
            variant="panel"
            title="No tenant API keys yet"
            description="Mint a key for a CLI, launcher, CI pipeline or service integration."
          />
        </div>
      ) : visibleKeys.length === 0 ? (
        <div data-testid="tenant-api-keys-all-revoked">
          <EmptyState
            icon={KeyRound}
            variant="panel"
            title="All keys are revoked"
            description={`${revokedCount} revoked key${revokedCount === 1 ? "" : "s"} hidden. Use "Show revoked" above to see them.`}
          />
        </div>
      ) : (
        <div className="space-y-4">
          <SectionCard
            testId="tenant-api-keys-integration"
            icon={KeyRound}
            title="Your integration keys"
            meta={<span>{integrationKeys.length}</span>}
            description="Keys people minted for CLIs, CI pipelines and services."
          >
            {integrationKeys.length === 0 ? (
              <div data-testid="tenant-api-keys-integration-empty">
                <EmptyState
                  variant="inline"
                  icon={KeyRound}
                  title="No integration keys yet"
                  description="Mint a key for a CLI, CI pipeline or service integration."
                />
              </div>
            ) : (
              <KeysTable
                keys={integrationKeys}
                testId="tenant-api-keys-table"
                names={names}
                onAction={setPending}
                now={now}
              />
            )}
          </SectionCard>

          {systemKeys.length > 0 && (
            <SectionCard
              testId="tenant-api-keys-system"
              icon={ShieldCheck}
              title="System-managed keys (devices, engines, SDK)"
              meta={<span>{systemKeys.length}</span>}
              description="Created and rotated by Lupid for enrolled devices, engines and SDK agents. You rarely need to touch these."
              collapsible
              defaultOpen={false}
            >
              <KeysTable
                keys={systemKeys}
                testId="tenant-api-keys-system-table"
                names={names}
                onAction={setPending}
                now={now}
              />
            </SectionCard>
          )}
        </div>
      )}

      <MintDialog
        open={mintOpen}
        onOpenChange={setMintOpen}
        defaultEmail={callerEmail}
        roles={mintableRoles(callerRole)}
        onMinted={(rec) => {
          invalidate()
          setReveal({
            plaintext: rec.plaintext_key,
            title: "Key minted — copy it now",
            detail: `Minted for ${rec.email} (${humanizeRole(rec.role)}).`,
          })
        }}
      />

      <AlertDialog open={pending !== null} onOpenChange={(o) => { if (!o) setPending(null) }}>
        <AlertDialogContent data-testid="tenant-api-key-confirm-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pending?.kind === "revoke" ? "Revoke this API key?" : "Rotate this API key?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {pending?.kind === "revoke"
                ? "Anything using this key loses access immediately. This cannot be undone."
                : "A new key is minted and shown once. The current key keeps working for a short grace period, then stops."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {pendingSystemWarning && (
            <div
              role="alert"
              className={cn("flex items-start gap-2 rounded px-3 py-2.5 text-body", intentClasses("warn"))}
              data-testid="tenant-api-key-system-warning"
            >
              <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
              <p>{pendingSystemWarning}</p>
            </div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeMut.isPending || rotateMut.isPending}>
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              variant={pending?.kind === "revoke" ? "destructive-solid" : "default"}
              disabled={revokeMut.isPending || rotateMut.isPending}
              data-testid="tenant-api-key-confirm"
              onClick={() => {
                if (!pending) return
                if (pending.kind === "revoke") revokeMut.mutate(pending.key.id)
                else rotateMut.mutate(pending.key.id)
              }}
            >
              {pending?.kind === "revoke" ? "Revoke key" : "Rotate key"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <RevealDialog reveal={reveal} onClose={() => setReveal(null)} />
    </section>
  )
}

function KeysHeader() {
  return (
    <PageHeader
      icon={ENTITY_ICONS.api_key}
      eyebrow="Tenant admin"
      title="API keys"
      description="Tenant-wide keys for CLIs, launchers, CI and services. Keys that only drive one project's agent belong on that project's API keys page."
      testId="tenant-api-keys-header"
    />
  )
}

export default function TenantApiKeysPage() {
  // UX-17: wait for the session before deciding Admin — an Admin must never
  // see a flash of the "requires Admin" message.
  const { user, isAdmin, isLoading } = useAuth()

  return (
    <div className="flex flex-col gap-6" data-testid="tenant-api-keys-page">
      <KeysHeader />
      {isLoading ? (
        <PageSkeleton variant="content" testId="tenant-api-keys-auth-loading" />
      ) : isAdmin ? (
        <TenantApiKeysManager callerEmail={user?.email ?? ""} callerRole={user?.role ?? ""} />
      ) : (
        <EmptyState
          tone="locked"
          variant="panel"
          title="Admin access required"
          description="Only a tenant Owner or Admin can manage tenant API keys. Ask a tenant owner to grant you the Admin role."
          testId="tenant-api-keys-admin-only"
        />
      )}
    </div>
  )
}
