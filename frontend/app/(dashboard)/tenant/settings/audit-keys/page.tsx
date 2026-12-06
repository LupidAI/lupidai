"use client"

/**
 * SEC-9 — Audit integrity-signing key inventory + rotate.
 *
 * Surfaces the tenant's Ed25519 *integrity-signing* keys (`audit_integrity_keys`),
 * the keys the flight recorder signs audit segments with so an external auditor
 * can verify a segment offline. This is DELIBERATELY separate from the HMAC/DEK
 * *masking* keys (`tenant_audit_keys`) — a different surface — so the page is
 * labelled unmistakably.
 *
 * Backends:
 *   - GET  /api/v1/audit/integrity/public-key/:tenant_id  (inventory; Viewer)
 *   - POST /api/v1/audit/integrity/rotate-key/:tenant_id   (rotate;   Admin)
 *
 * Rotation stamps `rotated_at` on the current key and eager-mints a replacement.
 * Rotated keys are RETAINED forever (past segments must stay verifiable under
 * their original public key) — the UI says so explicitly.
 *
 * UX-61: a missing approval key blocks every revision approval, so it renders
 * as a danger callout with "Create approval key" as the primary action — not
 * as a grey "nothing here". More than one active signing key is unexpected
 * and gets a warn note. No backend error codes appear in copy.
 */

import { useState } from "react"
import { useSession } from "next-auth/react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { CircleX, KeyRound, RotateCw, ShieldCheck, TriangleAlert } from "lucide-react"

import { api } from "@/lib/api"
import { fetchCurrentApprovalKeyOrNull, hasActiveApprovalKey } from "@/lib/approval-keys"
import { formatWithTz } from "@/lib/time"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { intentClasses } from "@/lib/status"
import { cn } from "@/lib/utils"
import type { ApprovalKey, AuditIntegrityKey, CurrentApprovalKey } from "@/lib/types"
import { useAuth } from "@/hooks/use-auth"
import { APPROVAL_KEYS_QUERY_KEY } from "@/components/revisions/approval-key-missing-notice"
import { Chip } from "@/components/chip"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"

function shortId(id: string): string {
  return id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id
}

function ageDays(createdAt: string): string {
  const created = Date.parse(createdAt)
  if (Number.isNaN(created)) return "—"
  const days = Math.floor((Date.now() - created) / 86_400_000)
  if (days <= 0) return "today"
  if (days === 1) return "1 day"
  return `${days} days`
}

/**
 * The rendered inventory + rotate control. Split from the page so it takes
 * `tenantId` as a prop (testable without stubbing NextAuth). The active key is
 * the one with `rotated_at == null`.
 */
export function AuditKeysInventory({ tenantId }: { tenantId: string }) {
  const qc = useQueryClient()
  const [confirmOpen, setConfirmOpen] = useState(false)

  const { data, isLoading, error, refetch } = useQuery<AuditIntegrityKey[]>({
    queryKey: ["audit-integrity-keys", tenantId],
    queryFn: () => api.auditKeys.listIntegrityKeys(tenantId),
    enabled: tenantId.length > 0,
    retry: false,
  })

  const rotateMut = useMutation({
    mutationFn: () => api.auditKeys.rotateIntegrityKey(tenantId),
    onSuccess: (res) => {
      toast.success(
        res.rotated_count > 0
          ? "Signing key rotated — a new active key is live"
          : "New active signing key created",
      )
      qc.invalidateQueries({ queryKey: ["audit-integrity-keys", tenantId] })
      setConfirmOpen(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const keys = data ?? []
  const activeCount = keys.filter((k) => !k.rotated_at).length

  return (
    <section className="space-y-4" data-testid="audit-keys-section">
      <header className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 size-5 text-fg-secondary shrink-0" />
          <div>
            <h2 className="text-subhead font-semibold text-foreground">
              Audit integrity signing keys
            </h2>
            <p className="text-body text-fg-secondary mt-1 max-w-2xl">
              The keys that sign this tenant&apos;s audit log, so an outside
              auditor can check it hasn&apos;t been changed. They are separate
              from the keys used to mask personal data.
            </p>
          </div>
        </div>
        <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
          <AlertDialogTrigger
            render={
              <Button
                variant="outline"
                size="sm"
                disabled={rotateMut.isPending || tenantId.length === 0}
                data-testid="audit-key-rotate"
              />
            }
          >
            <RotateCw className="size-4" />
            Rotate signing key
          </AlertDialogTrigger>
          <AlertDialogContent data-testid="audit-key-rotate-dialog">
            <AlertDialogHeader>
              <AlertDialogTitle>Rotate audit signing key?</AlertDialogTitle>
              <AlertDialogDescription>
                This creates a new active signing key and retires the current
                one. Audit records signed from now on use the new key; the
                previous key is <span className="font-medium">kept</span> so
                past records stay verifiable. This cannot be undone.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={rotateMut.isPending}>
                Cancel
              </AlertDialogCancel>
              <AlertDialogAction
                onClick={() => rotateMut.mutate()}
                disabled={rotateMut.isPending}
                data-testid="audit-key-rotate-confirm"
              >
                {rotateMut.isPending ? "Rotating…" : "Rotate key"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </header>

      {isLoading ? (
        <div className="space-y-2" data-testid="audit-keys-loading">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
        </div>
      ) : error ? (
        <div data-testid="audit-keys-error">
          <ErrorState
            title="Unable to load signing keys"
            description="Nothing has changed. Try again in a moment."
            onRetry={() => void refetch()}
          />
        </div>
      ) : keys.length === 0 ? (
        <div data-testid="audit-keys-empty">
          <EmptyState
            icon={KeyRound}
            variant="panel"
            title="No signing keys yet"
            description="A key is created automatically the first time the audit log is signed. Rotate to create one now."
          />
        </div>
      ) : (
        <>
          {activeCount > 1 && (
            <div
              role="status"
              className={cn("flex items-start gap-2 rounded px-3 py-2.5 text-body", intentClasses("warn"))}
              data-testid="audit-keys-multiple-active"
            >
              <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
              <div className="space-y-0.5">
                <p className="font-medium">Unexpected: multiple active signing keys</p>
                <p>
                  Only one key should be active at a time. Rotate the signing
                  key to leave a single active key.
                </p>
              </div>
            </div>
          )}
          <div className="flex items-center gap-2">
            <Chip
              tone={activeCount === 1 ? "ok" : activeCount > 1 ? "warn" : "neutral"}
              withDot
              data-testid="audit-keys-active-count"
            >
              {activeCount} active
            </Chip>
            {keys.length - activeCount > 0 && (
              <Chip tone="muted" data-testid="audit-keys-rotated-count">
                {keys.length - activeCount} rotated
              </Chip>
            )}
          </div>
          <div className="rounded border border-border">
            <Table data-testid="audit-keys-table">
              <TableHeader>
                <TableRow>
                  <TableHead>Key ID</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead>Age</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {keys.map((k) => {
                  const active = !k.rotated_at
                  return (
                    <TableRow key={k.key_id} data-testid={`audit-key-row-${k.key_id}`}>
                      <TableCell className="font-mono text-meta" title={k.key_id}>
                        {shortId(k.key_id)}
                      </TableCell>
                      <TableCell className="text-body">
                        {formatWithTz(k.created_at)}
                      </TableCell>
                      <TableCell className="text-body text-fg-secondary">
                        {ageDays(k.created_at)}
                      </TableCell>
                      <TableCell>
                        {active ? (
                          <Chip
                            tone="ok"
                            withDot
                            data-testid="audit-key-status"
                            data-status="active"
                          >
                            Active
                          </Chip>
                        ) : (
                          <Chip
                            tone="muted"
                            data-testid="audit-key-status"
                            data-status="rotated"
                            title={
                              k.rotated_at
                                ? `Rotated ${formatWithTz(k.rotated_at)}`
                                : undefined
                            }
                          >
                            Rotated
                          </Chip>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
          <p className="text-meta text-fg-secondary leading-relaxed max-w-2xl">
            Rotated keys are never deleted, so records signed before a rotation
            can still be verified with their original key.
          </p>
        </>
      )}
    </section>
  )
}

/**
 * N26 — tenant APPROVAL key (revision signing). Distinct from the audit
 * integrity keys: without an active approval key every revision approval
 * fails. Lists the tenant's keys, highlights the current one, and lets
 * Admin+ create one. A missing key is a danger callout (UX-61).
 */
export function ApprovalKeyCard({ tenantId }: { tenantId: string }) {
  const qc = useQueryClient()
  const { isAdmin, isLoading: authLoading } = useAuth()

  const listQ = useQuery<ApprovalKey[]>({
    queryKey: [APPROVAL_KEYS_QUERY_KEY, tenantId],
    queryFn: async () => (await api.approvalKeys.list(tenantId)).keys,
    enabled: tenantId.length > 0,
    retry: false,
  })
  // W2P-T6 — `/current` 404s when there is no key (a console error on every
  // visit). It only adds the fingerprint, and the card below renders nothing
  // from it unless the list loaded and shows an active key, so only ask then.
  // A 404 (key retired in between) still maps to "no key"; any other failure
  // is a real error rather than a silent "missing".
  const listShowsActive = hasActiveApprovalKey(listQ.data)
  const currentQ = useQuery<CurrentApprovalKey | null>({
    queryKey: [APPROVAL_KEYS_QUERY_KEY, tenantId, "current"],
    queryFn: () => fetchCurrentApprovalKeyOrNull(tenantId),
    enabled: tenantId.length > 0 && listShowsActive,
    retry: false,
  })
  const mintMut = useMutation({
    mutationFn: () => api.approvalKeys.mint(tenantId),
    onSuccess: (k) => {
      toast.success(`Approval key created (${k.key_id.slice(0, 8)}…)`)
      qc.invalidateQueries({ queryKey: [APPROVAL_KEYS_QUERY_KEY, tenantId] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const keys = listQ.data ?? []
  const active = keys.find((k) => k.status === "active") ?? null
  const hasActive = !!active || !!currentQ.data
  const loaded = !listQ.isLoading && !listQ.error
  const missing = loaded && !hasActive
  const canMint = !authLoading && isAdmin

  const mintButton = (primary: boolean) => (
    <Button
      size="sm"
      variant={primary ? "default" : "outline"}
      onClick={() => mintMut.mutate()}
      disabled={mintMut.isPending || listQ.isLoading}
      data-testid="approval-key-mint"
    >
      <KeyRound className="size-3.5" aria-hidden />
      {mintMut.isPending ? "Creating…" : primary ? "Create approval key" : "Create replacement key"}
    </Button>
  )

  return (
    <section className="space-y-4" data-testid="approval-key-section">
      <header className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <KeyRound className="mt-0.5 size-5 text-fg-secondary shrink-0" />
          <div>
            <h2 className="text-subhead font-semibold text-foreground">Approval key</h2>
            <p className="text-body text-fg-secondary mt-1 max-w-2xl">
              The tenant-wide key that signs revision approvals. Without an
              active key, nobody can sign and approve a revision.
            </p>
          </div>
        </div>
        {/* With a key in place, minting a replacement is a secondary action.
            When the key is missing the callout below carries the primary. */}
        {canMint && hasActive && mintButton(false)}
      </header>

      {listQ.isLoading && (
        <div data-testid="approval-key-loading">
          <Skeleton className="h-12 w-full" />
        </div>
      )}
      {listQ.error && (
        <div data-testid="approval-key-error">
          <ErrorState
            title="Unable to load the approval key"
            description="Nothing has changed. Try again in a moment."
            onRetry={() => void listQ.refetch()}
          />
        </div>
      )}
      {missing && (
        <div
          role="alert"
          className={cn(
            "flex flex-col gap-3 rounded px-4 py-3 sm:flex-row sm:items-center sm:justify-between",
            intentClasses("danger"),
          )}
          data-testid="approval-key-empty"
        >
          <div className="flex items-start gap-2">
            <CircleX className="mt-0.5 size-4 shrink-0" aria-hidden />
            <div className="space-y-0.5">
              <p className="text-body font-medium">
                Revision approvals are blocked until you create an approval key
              </p>
              <p className="text-body text-fg-secondary">
                {canMint
                  ? "Create one now. It applies to the whole tenant and takes effect immediately."
                  : "Ask a tenant Admin or Owner to create one."}
              </p>
            </div>
          </div>
          {canMint && <div className="shrink-0">{mintButton(true)}</div>}
        </div>
      )}
      {loaded && hasActive && (
        <div className="space-y-2" data-testid="approval-key-current">
          <div className="flex flex-wrap items-center gap-2 text-body">
            <Chip tone="ok" withDot data-testid="approval-key-status">
              Active
            </Chip>
            <code className="font-mono text-meta" data-testid="approval-key-id">
              {(active?.key_id ?? currentQ.data?.key_id ?? "").slice(0, 8)}…
            </code>
            {currentQ.data?.fingerprint_hex && (
              <span className="text-fg-secondary text-meta">
                Fingerprint <code className="font-mono">{currentQ.data.fingerprint_hex}</code>
              </span>
            )}
            {active?.created_at && (
              <span className="text-fg-secondary text-meta">
                Created {formatWithTz(active.created_at)}
              </span>
            )}
          </div>
          {keys.length > 1 && (
            <p className="text-meta text-fg-secondary" data-testid="approval-key-history">
              {keys.length - 1} retired key{keys.length - 1 === 1 ? "" : "s"} kept for verifying past approvals.
            </p>
          )}
        </div>
      )}
    </section>
  )
}

export default function TenantAuditKeysPage() {
  const { data: session, status } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""

  return (
    <div className="flex flex-col gap-6" data-testid="audit-keys-page">
      <PageHeader
        icon={ENTITY_ICONS.audit_key}
        eyebrow="Tenant admin"
        title="Audit signing keys"
        description="The keys that sign revision approvals and this tenant's audit log."
        testId="audit-keys-header"
      />
      {status === "loading" ? (
        <PageSkeleton variant="content" testId="audit-keys-session-loading" />
      ) : tenantId ? (
        <div className="space-y-10">
          {/* The approval key goes first: when it is missing, approvals are
              blocked, and that callout must be the first thing seen. */}
          <ApprovalKeyCard tenantId={tenantId} />
          <AuditKeysInventory tenantId={tenantId} />
        </div>
      ) : (
        <p className="text-body text-fg-secondary" data-testid="audit-keys-no-tenant">
          No tenant context available.
        </p>
      )}
    </div>
  )
}
