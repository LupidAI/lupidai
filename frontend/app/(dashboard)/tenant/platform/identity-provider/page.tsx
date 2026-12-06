"use client"
import { useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Chip } from "@/components/chip"
import { BrandIcon } from "@/components/brand/brand-icon"
import { Skeleton } from "@/components/ui/skeleton"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { api } from "@/lib/api"
import type {
  TenantIdpRecord, TenantIdpAlgorithm,
  UpsertTenantIdpRequest, UpdateTenantIdpRequest,
} from "@/lib/types"
import { useAuth } from "@/hooks/use-auth"
import { fmtDateTime } from "@/lib/format"
import { KeyRound, Lock, Plus, RefreshCw, Trash2, Pencil } from "lucide-react"

const ALGORITHMS: readonly TenantIdpAlgorithm[] = [
  "RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA",
] as const

/** Drawer state — the form doubles as create (no `existing`) and edit. */
type FormState =
  | { kind: "closed" }
  | { kind: "create"; tenantId: string; issuer: string; jwksUri: string; audience: string; algorithm: TenantIdpAlgorithm }
  | { kind: "edit"; existing: TenantIdpRecord; issuer: string; jwksUri: string; audience: string; algorithm: TenantIdpAlgorithm }

function IdpRow({
  record, onDeleted, onEdit,
}: {
  record: TenantIdpRecord
  onDeleted: () => void
  onEdit: (r: TenantIdpRecord) => void
}) {
  const deleteMut = useMutation({
    mutationFn: () => api.tenantIdp.delete(record.tenant_id),
    onSuccess: () => {
      toast.success("IdP configuration deleted")
      onDeleted()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <div className="flex items-start gap-3 py-3 border-b border-border last:border-0">
      <span
        aria-hidden
        className="mt-1 size-1.5 shrink-0 rounded-full bg-emerald-500/85"
        title="verified-mode active"
      />
      <div className="flex-1 min-w-0 space-y-1">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-body font-mono text-primary" title={record.tenant_id}>
            {record.tenant_id}
          </span>
          <Chip tone="neutral">{record.algorithm}</Chip>
        </div>
        <div className="text-body text-muted-foreground space-y-0.5">
          <div className="inline-flex items-center gap-1.5">
            issuer:
            {/* Phase G — provider brand detection from issuer URL.
                Operators reading "is our IdP Okta or Auth0 or Zitadel"
                shouldn't have to parse the URL — the brand mark answers
                in <100ms. */}
            <BrandIcon url={record.issuer} size={13} className="shrink-0 ml-1" />
            <span className="font-mono">{record.issuer}</span>
          </div>
          <div>jwks_uri: <span className="font-mono break-all">{record.jwks_uri}</span></div>
          <div>audience: <span className="font-mono">{record.audience}</span></div>
          <div className="pt-0.5">
            created {fmtDateTime(record.created_at)} · updated {fmtDateTime(record.updated_at)}
          </div>
        </div>
      </div>
      <div className="flex items-center gap-1 shrink-0">
        <Button
          size="icon"
          variant="ghost"
          className="h-7 w-7"
          title="Edit"
          aria-label="Edit configuration"
          onClick={() => onEdit(record)}
        >
          <Pencil className="h-3.5 w-3.5" />
        </Button>
        <AlertDialog>
          <AlertDialogTrigger render={
            <Button
              size="icon"
              variant="ghost"
              className="h-7 w-7 text-rose-700 dark:text-rose-400 hover:text-rose-700 dark:text-rose-300"
              title="Delete"
              aria-label="Delete configuration"
              disabled={deleteMut.isPending}
            />
          }>
            <Trash2 className="h-3.5 w-3.5" />
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete IdP configuration?</AlertDialogTitle>
              <AlertDialogDescription>
                Verified-mode session-user binding will stop working for tenant
                <span className="font-mono"> {record.tenant_id}</span>. Trusted mode is
                unaffected. You can re-create the row at any time.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Keep configuration</AlertDialogCancel>
              <AlertDialogAction onClick={() => deleteMut.mutate()}>Delete</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    </div>
  )
}

function IdpFormDialog({
  state, setState, onSaved,
}: {
  state: FormState
  setState: (s: FormState) => void
  onSaved: () => void
}) {
  const createMut = useMutation({
    mutationFn: (body: UpsertTenantIdpRequest) => api.tenantIdp.upsert(body),
    onSuccess: () => {
      toast.success("IdP configuration saved")
      setState({ kind: "closed" })
      onSaved()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const updateMut = useMutation({
    mutationFn: ({ tenantId, body }: { tenantId: string; body: UpdateTenantIdpRequest }) =>
      api.tenantIdp.update(tenantId, body),
    onSuccess: () => {
      toast.success("IdP configuration updated")
      setState({ kind: "closed" })
      onSaved()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (state.kind === "closed") return

    const issuer = state.issuer.trim()
    const jwksUri = state.jwksUri.trim()
    const audience = state.audience.trim()
    if (!issuer || !jwksUri || !audience) {
      toast.error("issuer, jwks_uri and audience are required")
      return
    }
    if (!jwksUri.startsWith("https://") && !jwksUri.startsWith("http://")) {
      toast.error("jwks_uri must be an http(s) URL")
      return
    }

    if (state.kind === "create") {
      const tenantId = state.tenantId.trim()
      if (!tenantId) { toast.error("tenant_id is required"); return }
      createMut.mutate({
        tenant_id: tenantId,
        issuer, jwks_uri: jwksUri, audience,
        algorithm: state.algorithm,
      })
    } else {
      updateMut.mutate({
        tenantId: state.existing.tenant_id,
        body: { issuer, jwks_uri: jwksUri, audience, algorithm: state.algorithm },
      })
    }
  }

  const open = state.kind !== "closed"
  const pending = createMut.isPending || updateMut.isPending

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) setState({ kind: "closed" }) }}>
      <DialogContent>
        {state.kind !== "closed" && (
          <form onSubmit={onSubmit}>
            <DialogHeader>
              <DialogTitle>
                {state.kind === "create" ? "Add IdP configuration" : "Edit IdP configuration"}
              </DialogTitle>
              <DialogDescription>
                Registers the tenant&apos;s OIDC provider so SDK callers can forward
                end-user JWTs in verified mode. Absence of a row keeps the tenant on
                trusted mode only.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <Label htmlFor="tenant-id">Tenant ID</Label>
                <Input
                  id="tenant-id"
                  placeholder="00000000-0000-0000-0000-000000000001"
                  value={state.kind === "create" ? state.tenantId : state.existing.tenant_id}
                  onChange={(e) => {
                    if (state.kind === "create") setState({ ...state, tenantId: e.target.value })
                  }}
                  disabled={state.kind === "edit"}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="issuer">Issuer URL</Label>
                <Input
                  id="issuer"
                  placeholder="https://idp.example.com/"
                  value={state.issuer}
                  onChange={(e) => setState({ ...state, issuer: e.target.value })}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="jwks-uri">JWKS URI</Label>
                <Input
                  id="jwks-uri"
                  placeholder="https://idp.example.com/.well-known/jwks.json"
                  value={state.jwksUri}
                  onChange={(e) => setState({ ...state, jwksUri: e.target.value })}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="audience">Audience</Label>
                <Input
                  id="audience"
                  placeholder="agentum-api"
                  value={state.audience}
                  onChange={(e) => setState({ ...state, audience: e.target.value })}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="algorithm">Signing algorithm</Label>
                <select
                  id="algorithm"
                  className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                  value={state.algorithm}
                  onChange={(e) => setState({ ...state, algorithm: e.target.value as TenantIdpAlgorithm })}
                >
                  {ALGORITHMS.map((a) => <option key={a} value={a}>{a}</option>)}
                </select>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => setState({ kind: "closed" })}>
                Cancel
              </Button>
              <Button type="submit" disabled={pending}>
                {pending ? "Saving…" : state.kind === "create" ? "Create" : "Save changes"}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

export default function TenantIdpPage() {
  const { isSuperAdmin } = useAuth()
  const qc = useQueryClient()
  const [form, setForm] = useState<FormState>({ kind: "closed" })

  const {
    data, isLoading, error, refetch, isFetching,
  } = useQuery({
    queryKey: ["tenant-idp"],
    queryFn: () => api.tenantIdp.list(),
    refetchInterval: 60_000,
    enabled: isSuperAdmin,
  })

  if (!isSuperAdmin) {
    return (
      <div className="space-y-6">
        <div className="space-y-1">
          <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground flex items-center gap-1.5">
            <KeyRound className="h-3 w-3" aria-hidden />
            Platform settings · identity provider
          </div>
          <h1 className="text-xl font-semibold tracking-tight">Identity Provider</h1>
        </div>
        <Card>
          <CardContent className="py-10">
            <EmptyState
              icon={Lock}
              title="SuperAdmin required"
              description="IdP configuration is restricted to platform super-administrators."
            />
          </CardContent>
        </Card>
      </div>
    )
  }

  const configs = data?.configs ?? []

  const openCreate = () => setForm({
    kind: "create",
    tenantId: "",
    issuer: "",
    jwksUri: "",
    audience: "",
    algorithm: "RS256",
  })

  const openEdit = (r: TenantIdpRecord) => setForm({
    kind: "edit",
    existing: r,
    issuer: r.issuer,
    jwksUri: r.jwks_uri,
    audience: r.audience,
    algorithm: r.algorithm,
  })

  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div className="space-y-1">
          <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground flex items-center gap-1.5">
            <KeyRound className="h-3 w-3" aria-hidden />
            Platform settings · identity provider
          </div>
          <div className="flex items-baseline gap-2.5">
            <h1 className="text-xl font-semibold tracking-tight">Identity Provider</h1>
            {configs.length > 0 && (
              <span className="px-1.5 py-0.5 text-meta font-mono tabular-nums border border-border bg-card text-fg-secondary">
                {configs.length} tenant{configs.length === 1 ? "" : "s"}
              </span>
            )}
          </div>
          <p className="text-body text-muted-foreground">
            Per-tenant OIDC configuration. Backs SDK verified-mode user-token binding.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" onClick={() => refetch()} disabled={isFetching}>
            <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? "animate-spin" : ""}`} />
          </Button>
          <Button size="sm" onClick={openCreate}>
            <Plus className="h-3.5 w-3.5 mr-1.5" />
            Add configuration
          </Button>
        </div>
      </div>

      <section className="border border-border bg-card">
        <header className="px-4 py-2.5 border-b border-border flex items-baseline justify-between gap-3 flex-wrap">
          <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            tenants on verified mode
          </span>
          <span className="text-meta font-mono tabular-nums text-muted-foreground">
            {configs.length === 0 ? "none configured" : `${configs.length} ${configs.length === 1 ? "row" : "rows"}`}
          </span>
        </header>
        <div className="px-4 py-3">
          {isLoading ? (
            <div className="space-y-3" aria-busy>
              {Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-14 w-full" />)}
            </div>
          ) : error ? (
            <ErrorState description={(error as Error).message} onRetry={refetch} />
          ) : configs.length === 0 ? (
            <EmptyState
              icon={KeyRound}
              title="No IdP configurations"
              description="Register a tenant's OIDC provider so SDK callers can forward end-user JWTs in verified mode."
            />
          ) : (
            <div>
              {configs.map((c) => (
                <IdpRow
                  key={c.tenant_id}
                  record={c}
                  onDeleted={() => qc.invalidateQueries({ queryKey: ["tenant-idp"] })}
                  onEdit={openEdit}
                />
              ))}
            </div>
          )}
        </div>
      </section>

      <IdpFormDialog
        state={form}
        setState={setForm}
        onSaved={() => qc.invalidateQueries({ queryKey: ["tenant-idp"] })}
      />
    </div>
  )
}
