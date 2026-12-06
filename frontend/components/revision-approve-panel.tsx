"use client"

/**
 * Revision approve panel (signing ceremony).
 *
 * Mounted by the revision detail page's "Signature" tab
 * (`/revisions/[id]?tab=sign`, W4-T5) with `embedded`; the legacy
 * `/approve` route redirects there. Owns the data load, the signing-method
 * radio cards, the approve mutation (with an optimistic quorum bump), the
 * inline error surface, and a collapsed "Technical details" card holding
 * the signed payload hash + signing-key fingerprint.
 *
 * Backend wire shapes:
 *   - `RevisionWire`             (`crates/agentum-api/src/routes/revisions.rs:253-284`)
 *   - `CanonicalBytesResponse`   (`revisions.rs:634-647`)
 *   - `ApproveRevisionBody`      (`revisions.rs:650-666`)
 *   - `ApprovalDecisionWire`     (`revisions.rs:669-688`)
 *   - `ApprovalQuorumStatus`     (mirrored client-side via the simpler
 *     `QuorumWire` already on `Revision`; the page does not need the
 *     richer `missing_roles[]` enum yet).
 *
 * Error map (mirrors `approval_error_to_response` at
 * `revisions.rs:1403-1434`):
 *   - 409 → "You have already signed this revision under that attestation class."
 *   - 422 → "You proposed this revision; segregation-of-duties requires another approver."
 *   - 422 → "This tenant has no active approval key. Contact your administrator."
 *   - 422 → raw server message (covers canonical_bytes mismatch + unknown class)
 *   - other → raw server message
 */

import { useMemo, useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { toast } from "sonner"
import {
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Fingerprint,
  GitBranch,
  Key as KeyIcon,
  Lock,
  ShieldAlert,
  Users,
} from "lucide-react"

import { api } from "@/lib/api"
import { isApprovalKeyMissingError } from "@/lib/approval-errors"
import { isSodError, learnPseudonymFromSodError } from "@/lib/revision-proposer"
import { approvalPathCopy, effectiveApprovalPath } from "@/components/revisions/approval-path"
import { ApprovalKeyMissingNotice } from "@/components/revisions/approval-key-missing-notice"
import {
  isWebAuthnSupported,
  runAssertionCeremony,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@/lib/webauthn"
import type {
  ApprovalDecisionResponse,
  ApproveRevisionRequest,
  AttestationClass,
  Revision,
  RevisionCanonicalBytes,
  RevisionSigningKey,
} from "@/lib/types"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"
import { humanizeRole } from "@/lib/humanize"
import { SectionCard } from "@/components/section-card"

/** Operator self-settings route hosting the security-key enrollment UI. */
const SECURITY_KEYS_HREF = "/tenant/settings/security-keys"

interface PanelProps {
  wsId: string
  projectId: string
  revisionId: string
  /**
   * W4-T5: rendered inside the revision detail page's "Signature" tab. Drops
   * the standalone page header (title + back/diff buttons — the detail page
   * owns those) and the outer padding.
   */
  embedded?: boolean
  /**
   * W4P-T5: set when the signed-in operator proposed this revision
   * (separation of duties). Disables Sign & approve up front so the proposer
   * isn't walked through the signing ceremony only to be rejected by the
   * server. The server check stays authoritative (`isSodError` below).
   */
  blockedReason?: string | null
  /** W4P-T5: who can sign instead (shown next to the disabled button). */
  blockedHint?: string
}

interface AttestOption {
  key: AttestationClass
  label: string
  badge?: string
  badgeVariant: "secondary" | "destructive"
  description: string
  disabled: boolean
  disabledTip?: string
  warn?: boolean
}

const ATTEST_OPTIONS: ReadonlyArray<AttestOption> = [
  {
    key: "server_attested",
    label: "Server attested",
    badge: "Default",
    badgeVariant: "secondary",
    description:
      "Signature produced by the Lupid signer using the tenant's server-held key.",
    disabled: false,
  },
  {
    key: "client_attested",
    label: "Client attested",
    badge: "Hardware key",
    badgeVariant: "secondary",
    description:
      "Hardware-backed WebAuthn signature from the approver's own authenticator (passkey or security key).",
    disabled: false,
  },
  {
    key: "break_glass",
    label: "Break-glass",
    badge: "Emergency",
    badgeVariant: "destructive",
    description:
      "Bypasses standard attestation for incident response. Heavily audited and alerts the security team.",
    disabled: false,
    warn: true,
  },
]

/** True iff the revision is past the approver-actionable window. */
function isAlreadySigned(state: Revision["state"]): boolean {
  return (
    state === "approved" ||
    state === "applied" ||
    state === "live" ||
    state === "superseded" ||
    state === "rejected" ||
    state === "rolled_back" ||
    state === "expired" ||
    state === "cancelled"
  )
}

/**
 * Bump `quorum.have` by 1 unless it already meets `need`. Mirrors the
 * spec's `bumpDecisionsCounted` helper — vetoed/met never get bumped.
 */
function optimisticallyBumpQuorum(rev: Revision): Revision {
  if (rev.quorum.met) return rev
  const have = Math.min(rev.quorum.have + 1, rev.quorum.need)
  const met = have >= rev.quorum.need && rev.quorum.need > 0
  return { ...rev, quorum: { ...rev.quorum, have, met } }
}

export function RevisionApprovePanel({
  wsId,
  projectId,
  revisionId,
  embedded = false,
  blockedReason = null,
  blockedHint,
}: PanelProps): React.ReactElement {
  const router = useRouter()
  const queryClient = useQueryClient()
  const { data: session } = useSession()

  const revisionKey = ["revision", wsId, projectId, revisionId] as const
  const canonicalKey = [
    "revision-canonical-bytes",
    wsId,
    projectId,
    revisionId,
  ] as const
  const signingKeyKey = [
    "revision-signing-key",
    wsId,
    projectId,
    revisionId,
  ] as const

  const revisionQuery = useQuery<Revision>({
    queryKey: revisionKey,
    queryFn: () => api.revisions.get(wsId, projectId, revisionId),
    staleTime: 30_000,
  })

  const canonicalQuery = useQuery<RevisionCanonicalBytes>({
    queryKey: canonicalKey,
    queryFn: () => api.revisions.canonicalBytes(wsId, projectId, revisionId),
    staleTime: 30_000,
    retry: false,
  })

  const signingKeyQuery = useQuery<RevisionSigningKey>({
    queryKey: signingKeyKey,
    queryFn: () => api.revisions.signingKey(wsId, projectId, revisionId),
    staleTime: 60_000,
    // Soft prereq — surface "—" on 404, do not retry.
    retry: false,
  })

  const [selectedClass, setSelectedClass] =
    useState<AttestationClass>("server_attested")
  const [hashCopied, setHashCopied] = useState(false)
  const [fingerprintCopied, setFingerprintCopied] = useState(false)
  const [mutationError, setMutationError] = useState<string | null>(null)
  // True once a `client_attested` attempt found no usable authenticator.
  const [noAuthenticator, setNoAuthenticator] = useState(false)

  const approveMutation = useMutation<
    ApprovalDecisionResponse,
    Error,
    ApproveRevisionRequest,
    { previous: Revision | undefined }
  >({
    // For `client_attested`, run the WebAuthn assertion ceremony (begin →
    // navigator.credentials.get → attach) before POSTing the approval. The
    // server mints the challenge as SHA-256(canonical_bytes).
    mutationFn: async (body) => {
      let finalBody = body
      if (body.attestation_class === "client_attested") {
        const begin = await api.revisions.approveWebauthnBegin(
          wsId,
          projectId,
          revisionId,
        )
        const assertion = await runAssertionCeremony(
          begin.publicKey as PublicKeyCredentialRequestOptionsJSON,
        )
        finalBody = {
          ...body,
          webauthn_ceremony_id: begin.ceremony_id,
          webauthn_assertion: assertion,
        }
      }
      return api.revisions.approve(wsId, projectId, revisionId, finalBody)
    },
    onMutate: async () => {
      await queryClient.cancelQueries({ queryKey: revisionKey })
      const previous = queryClient.getQueryData<Revision>(revisionKey)
      if (previous) {
        queryClient.setQueryData<Revision>(
          revisionKey,
          optimisticallyBumpQuorum(previous),
        )
      }
      setMutationError(null)
      setNoAuthenticator(false)
      return { previous }
    },
    onError: (err, _body, ctx) => {
      if (ctx?.previous) {
        queryClient.setQueryData(revisionKey, ctx.previous)
      }
      if (isNoAuthenticatorError(err)) {
        setNoAuthenticator(true)
        return
      }
      const friendly = humanizeApproveError(err.message)
      setMutationError(friendly)
      // N25: learn the caller's pseudonym from the SoD rejection + toast.
      if (isSodError(err.message)) {
        learnPseudonymFromSodError(session?.user?.email, err.message)
        toast.error(friendly)
      }
    },
    onSuccess: (decision) => {
      queryClient.invalidateQueries({ queryKey: revisionKey })
      if (decision.state_advance_warning) {
        toast.warning(decision.state_advance_warning)
      } else {
        toast.success("Revision signed")
      }
      router.push(
        `/workspaces/${wsId}/projects/${projectId}/revisions/${revisionId}`,
      )
    },
  })

  const revision = revisionQuery.data
  const canonicalBytes = canonicalQuery.data
  const signingKey = signingKeyQuery.data

  const canonicalUnavailable =
    canonicalQuery.isError || (!canonicalBytes && !canonicalQuery.isLoading)

  const signed = revision ? isAlreadySigned(revision.state) : false
  const blocked = !!blockedReason
  const canSubmit =
    !signed &&
    !blocked &&
    !!canonicalBytes &&
    !canonicalQuery.isLoading &&
    !approveMutation.isPending

  const operatorEmail =
    (session?.user?.email as string | undefined) ?? "operator"
  const operatorRole = humanizeRole(
    (session as unknown as { user?: { role?: string } } | null)?.user?.role ??
      "operator",
  )

  const onCopyHash = async () => {
    if (!canonicalBytes) return
    try {
      await navigator.clipboard.writeText(
        canonicalBytes.canonical_bytes_sha256_hex,
      )
      setHashCopied(true)
      toast.success("Hash copied")
      window.setTimeout(() => setHashCopied(false), 1500)
    } catch {
      toast.error("Could not copy hash")
    }
  }

  const onCopyFingerprint = async () => {
    if (!signingKey) return
    try {
      await navigator.clipboard.writeText(signingKey.fingerprint_hex)
      setFingerprintCopied(true)
      toast.success("Fingerprint copied")
      window.setTimeout(() => setFingerprintCopied(false), 1500)
    } catch {
      toast.error("Could not copy fingerprint")
    }
  }

  const onSubmit = () => {
    if (!canonicalBytes || blocked) return
    if (selectedClass === "client_attested" && !isWebAuthnSupported()) {
      setMutationError(
        "This browser does not support security keys. Use server-attested signing or a supported browser.",
      )
      return
    }
    const body: ApproveRevisionRequest = {
      attestation_class: selectedClass,
      canonical_bytes_hex: canonicalBytes.canonical_bytes_hex,
    }
    approveMutation.mutate(body)
  }

  const sha256Short = useMemo(() => {
    if (!canonicalBytes) return null
    return canonicalBytes.canonical_bytes_sha256_hex
  }, [canonicalBytes])

  return (
    <TooltipProvider>
      <section
        className={cn(
          "flex flex-col gap-6",
          !embedded && "px-6 py-6 lg:px-8",
        )}
        data-testid="revision-approve-panel"
        data-embedded={embedded || undefined}
      >
        {!embedded && (
          <PageHeader
            revision={revision}
            revisionId={revisionId}
            wsId={wsId}
            projectId={projectId}
            loading={revisionQuery.isLoading}
          />
        )}

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[2fr_1fr]">
          {/* ── Left column: ceremony ─────────────────────────────────── */}
          <div className="flex flex-col gap-6">
            {canonicalUnavailable && !canonicalQuery.isLoading && (
              <Card
                className="border-rose-300 bg-rose-50/30 dark:border-rose-900/60 dark:bg-rose-950/20"
                data-testid="approve-payload-unavailable-card"
              >
                <CardHeader>
                  <CardTitle className="text-rose-900 dark:text-rose-200">
                    Can&apos;t sign right now
                  </CardTitle>
                  <CardDescription className="text-rose-800/80 dark:text-rose-300/80">
                    The exact content to sign couldn&apos;t be loaded, so Sign
                    &amp; approve is disabled. Retry, or open Technical details
                    below for the error.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void canonicalQuery.refetch()}
                    data-testid="approve-payload-retry"
                  >
                    Retry
                  </Button>
                </CardContent>
              </Card>
            )}

            <AttestationCard
              selected={selectedClass}
              onSelect={setSelectedClass}
              disabled={signed || approveMutation.isPending}
            />

            {noAuthenticator && (
              <Card
                className="border-amber-300/60 bg-amber-50/30 dark:border-amber-900/60 dark:bg-amber-950/20"
                data-testid="approve-no-authenticator-card"
              >
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-amber-900 dark:text-amber-200">
                    <KeyIcon className="h-4 w-4" />
                    No security key found
                  </CardTitle>
                  <CardDescription className="text-amber-800/80 dark:text-amber-300/80">
                    You have no registered authenticator, or the ceremony was
                    cancelled. Enroll a security key, then re-sign.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <Link
                    href={SECURITY_KEYS_HREF}
                    data-testid="approve-enroll-security-key-link"
                    className="inline-flex h-7 items-center gap-1 rounded-[min(var(--radius-md),12px)] bg-amber-600/90 px-3 text-body font-medium text-white hover:bg-amber-600"
                  >
                    <KeyIcon className="h-3.5 w-3.5" />
                    Add a security key
                  </Link>
                </CardContent>
              </Card>
            )}

            {mutationError && (
              <Card
                className="border-rose-300 bg-rose-50/30 dark:border-rose-900/60 dark:bg-rose-950/20"
                data-testid="approve-error-card"
              >
                <CardHeader>
                  <CardTitle className="text-rose-900 dark:text-rose-200">
                    Sign &amp; approve failed
                  </CardTitle>
                  <CardDescription className="text-rose-800/80 dark:text-rose-300/80">
                    {mutationError}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  {isApprovalKeyMissingError(mutationError) && (
                    <ApprovalKeyMissingNotice onMinted={() => setMutationError(null)} />
                  )}
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setMutationError(null)}
                    data-testid="approve-error-dismiss"
                  >
                    Dismiss
                  </Button>
                </CardContent>
              </Card>
            )}

            {signed ? (
              <PostSignCard state={revision?.state ?? "approved"} />
            ) : (
              <SignFootCard
                operatorEmail={operatorEmail}
                operatorRole={operatorRole}
                canSubmit={canSubmit}
                isPending={approveMutation.isPending}
                onSubmit={onSubmit}
                blockedReason={blockedReason}
                blockedHint={blockedHint}
              />
            )}

            {/* W4-T5: the hash and key fingerprint are for auditors and
                verification tooling, not the approval decision — collapsed by
                default, in plain words, no internal module names. */}
            <SectionCard
              title="Technical details"
              icon={Lock}
              description="What the signature commits to. You don't need this to approve."
              collapsible
              defaultOpen={false}
              testId="approve-technical-details"
              contentClassName="flex flex-col gap-4"
            >
              <CanonicalBytesCard
                loading={canonicalQuery.isLoading}
                unavailable={canonicalUnavailable}
                sha256={sha256Short}
                hashCopied={hashCopied}
                onCopyHash={onCopyHash}
                errorMessage={
                  canonicalQuery.isError ? canonicalQuery.error.message : null
                }
              />
              <SigningKeyCard
                loading={signingKeyQuery.isLoading}
                unavailable={signingKeyQuery.isError}
                key_={signingKey}
                fingerprintCopied={fingerprintCopied}
                onCopyFingerprint={onCopyFingerprint}
              />
            </SectionCard>
          </div>

          {/* ── Right column: status ──────────────────────────────────── */}
          <div className="flex flex-col gap-6">
            <QuorumCard
              loading={revisionQuery.isLoading}
              revision={revision}
            />
          </div>
        </div>
      </section>
    </TooltipProvider>
  )
}

// ─── Sub-components ────────────────────────────────────────────────────────

function PageHeader({
  revision,
  revisionId,
  wsId,
  projectId,
  loading,
}: {
  revision: Revision | undefined
  revisionId: string
  wsId: string
  projectId: string
  loading: boolean
}): React.ReactElement {
  return (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="flex flex-col gap-1">
        <div className="text-meta uppercase tracking-display-mono text-muted-foreground">
          {loading ? (
            <Skeleton className="h-3 w-48" />
          ) : (
            <>
              {revision?.seq != null && (
                <span>Revision #{revision.seq} · </span>
              )}
              <span className="font-mono">{revisionId}</span>
            </>
          )}
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          Sign &amp; approve
        </h1>
        {loading ? (
          <Skeleton className="h-4 w-72" />
        ) : (
          revision?.title && (
            <p className="text-body text-muted-foreground">{revision.title}</p>
          )
        )}
      </div>
      <div className="flex flex-row items-center gap-2">
        <BackButton
          href={`/workspaces/${wsId}/projects/${projectId}/revisions/${revisionId}`}
          testId="approve-back-btn"
        >
          <ArrowLeft className="mr-1 h-4 w-4" />
          Back
        </BackButton>
        <BackButton
          href={`/workspaces/${wsId}/projects/${projectId}/revisions/${revisionId}?tab=diff`}
          testId="approve-review-diff-btn"
        >
          <GitBranch className="mr-1 h-4 w-4" />
          Review diff
        </BackButton>
      </div>
    </header>
  )
}

function CanonicalBytesCard({
  loading,
  unavailable,
  sha256,
  hashCopied,
  onCopyHash,
  errorMessage,
}: {
  loading: boolean
  unavailable: boolean
  sha256: string | null
  hashCopied: boolean
  onCopyHash: () => void
  errorMessage: string | null
}): React.ReactElement {
  return (
    <Card data-testid="canonical-bytes-card">
      <CardHeader>
        <div className="flex items-start gap-2">
          <Lock className="mt-1 h-4 w-4 text-muted-foreground" />
          <div className="flex-1">
            <CardTitle className="flex items-center gap-2">
              Signed content hash
              <Tooltip>
                <TooltipTrigger
                  render={(props) => (
                    <button
                      {...props}
                      type="button"
                      aria-label="Why a hash?"
                      className="inline-flex h-5 w-5 items-center justify-center rounded-full border border-border text-meta text-muted-foreground hover:bg-muted/40"
                      data-testid="canonical-bytes-info"
                    >
                      ?
                    </button>
                  )}
                />
                <TooltipContent>
                  <p className="max-w-xs">
                    The signature commits to the exact stored content of this
                    revision, not to the diff you see on screen. If the
                    on-screen rendering ever changes, this hash still
                    identifies precisely what was signed.
                  </p>
                </TooltipContent>
              </Tooltip>
            </CardTitle>
            <CardDescription>
              SHA-256 of the exact revision content your signature covers.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {loading ? (
          <Skeleton
            className="h-10 w-full"
            data-testid="canonical-bytes-loading"
          />
        ) : unavailable ? (
          <div
            className="rounded-md border border-dashed border-rose-300/60 bg-rose-50/30 px-3 py-3 text-body text-rose-900 dark:border-rose-900/60 dark:bg-rose-950/20 dark:text-rose-200"
            data-testid="canonical-bytes-error"
          >
            <div className="font-medium">Signing content unavailable</div>
            <p className="mt-1 text-meta text-rose-800/80 dark:text-rose-300/80">
              {errorMessage ??
                "The server did not return the content to sign. Sign & approve is disabled."}
            </p>
          </div>
        ) : (
          sha256 && (
            <div className="flex items-start gap-2">
              <code
                className="block flex-1 break-all rounded-md bg-muted/30 px-3 py-2 font-mono text-sm text-foreground"
                data-testid="canonical-sha256-value"
              >
                {sha256}
              </code>
              <Button
                variant="outline"
                size="sm"
                onClick={onCopyHash}
                data-testid="canonical-sha256-copy"
                aria-label="Copy content hash"
              >
                {hashCopied ? (
                  <Check className="mr-1 h-3 w-3" />
                ) : (
                  <Copy className="mr-1 h-3 w-3" />
                )}
                Copy
              </Button>
            </div>
          )
        )}
        <dl className="mt-4 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-meta text-muted-foreground">
          <dt>Algorithm</dt>
          <dd className="font-mono text-foreground">Ed25519</dd>
        </dl>
      </CardContent>
    </Card>
  )
}

function AttestationCard({
  selected,
  onSelect,
  disabled,
}: {
  selected: AttestationClass
  onSelect: (next: AttestationClass) => void
  disabled: boolean
}): React.ReactElement {
  return (
    <Card data-testid="attestation-class-card">
      <CardHeader>
        <div className="flex items-start gap-2">
          <Fingerprint className="mt-1 h-4 w-4 text-muted-foreground" />
          <div>
            <CardTitle>Signing method</CardTitle>
            <CardDescription>
              How your approval signature is produced.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <div
          role="radiogroup"
          aria-label="Signing method"
          className="flex flex-col gap-3"
        >
          {ATTEST_OPTIONS.map((opt) => (
            <AttestationRow
              key={opt.key}
              option={opt}
              selected={selected === opt.key}
              onSelect={() => {
                if (!opt.disabled && !disabled) onSelect(opt.key)
              }}
            />
          ))}
        </div>
        {selected === "break_glass" && (
          <div
            className="mt-4 rounded-md border border-rose-300/60 bg-rose-50/30 px-3 py-3 text-meta text-rose-900 dark:border-rose-900/60 dark:bg-rose-950/20 dark:text-rose-200"
            data-testid="break-glass-warning"
          >
            <div className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4" />
              <div>
                <div className="font-medium">Break-glass selected</div>
                <p className="mt-1 text-rose-800/80 dark:text-rose-300/80">
                  This will alert the security team and create a high-severity
                  audit event.
                </p>
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

function AttestationRow({
  option,
  selected,
  onSelect,
}: {
  option: AttestOption
  selected: boolean
  onSelect: () => void
}): React.ReactElement {
  const row = (
    <label
      className={cn(
        "flex cursor-pointer items-start gap-3 rounded-md border border-border bg-background px-3 py-3 transition-colors",
        selected && !option.disabled && "ring-2 ring-primary ring-offset-2",
        option.disabled && "cursor-not-allowed opacity-50",
        option.warn &&
          !option.disabled &&
          "border-rose-300/70 bg-rose-50/20 dark:border-rose-900/60 dark:bg-rose-950/10",
      )}
      data-testid={`attest-${option.key}`}
      onClick={(e) => {
        if (option.disabled) {
          e.preventDefault()
          return
        }
        onSelect()
      }}
    >
      <input
        type="radio"
        name="attestation_class"
        value={option.key}
        checked={selected}
        disabled={option.disabled}
        onChange={onSelect}
        className="sr-only"
      />
      <span
        aria-hidden="true"
        className={cn(
          "mt-1 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full border",
          selected && !option.disabled
            ? "border-primary"
            : "border-border/80",
        )}
      >
        {selected && !option.disabled && (
          <span className="block h-2 w-2 rounded-full bg-primary" />
        )}
      </span>
      <div className="flex flex-1 flex-col gap-1">
        <div className="flex items-center gap-2">
          <span className="font-medium text-foreground">{option.label}</span>
          {option.badge && (
            <Badge variant={option.badgeVariant}>{option.badge}</Badge>
          )}
          {option.disabled && <Lock className="h-3 w-3 text-muted-foreground" />}
        </div>
        <p className="text-meta text-muted-foreground">{option.description}</p>
      </div>
    </label>
  )

  if (option.disabled && option.disabledTip) {
    return (
      <Tooltip>
        <TooltipTrigger
          render={(props) => (
            <span {...props} className="block">
              {row}
            </span>
          )}
        />
        <TooltipContent>{option.disabledTip}</TooltipContent>
      </Tooltip>
    )
  }
  return row
}

function SignFootCard({
  operatorEmail,
  operatorRole,
  canSubmit,
  isPending,
  onSubmit,
  blockedReason = null,
  blockedHint,
}: {
  operatorEmail: string
  operatorRole: string
  canSubmit: boolean
  isPending: boolean
  onSubmit: () => void
  blockedReason?: string | null
  blockedHint?: string
}): React.ReactElement {
  const blocked = !!blockedReason
  return (
    <Card data-testid="sign-foot-card" data-blocked={blocked || undefined}>
      <CardContent className="flex flex-col gap-3 pt-4 sm:flex-row sm:items-center sm:justify-between">
        {blocked ? (
          <p
            id="sign-approve-blocked"
            role="status"
            data-testid="sign-approve-blocked"
            className="text-meta text-amber-700 dark:text-amber-300"
          >
            {blockedReason}
            {blockedHint ? ` ${blockedHint}` : ""}
          </p>
        ) : (
          <p className="text-meta text-muted-foreground">
            By signing you approve this exact revision as{" "}
            <span className="font-medium text-foreground">{operatorEmail}</span>{" "}
            ({operatorRole}). The approval is recorded in the audit log.
          </p>
        )}
        <Button
          onClick={onSubmit}
          disabled={!canSubmit}
          aria-describedby={blocked ? "sign-approve-blocked" : undefined}
          title={blocked ? blockedReason ?? undefined : undefined}
          data-testid="sign-approve-btn"
        >
          <Fingerprint className="mr-1 h-4 w-4" />
          {isPending ? "Signing…" : "Sign & approve"}
        </Button>
      </CardContent>
    </Card>
  )
}

function PostSignCard({
  state,
}: {
  state: Revision["state"]
}): React.ReactElement {
  const live = state === "live"
  const approved = state === "approved" || state === "applied"
  return (
    <Card
      className="border-emerald-300/60 dark:border-emerald-900/60"
      data-testid="post-sign-card"
    >
      <CardContent className="flex flex-col gap-2 pt-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          <Badge variant="secondary">{live ? "Live" : approved ? "Approved" : state}</Badge>
        </div>
        <p className="text-meta text-muted-foreground">
          {live
            ? "This revision is live and enforcing."
            : approved
              ? "Quorum met. This revision is ready to apply."
              : `Revision is ${state}; signing is closed.`}
        </p>
      </CardContent>
    </Card>
  )
}

function QuorumCard({
  loading,
  revision,
}: {
  loading: boolean
  revision: Revision | undefined
}): React.ReactElement {
  const have = revision?.quorum.have ?? 0
  const need = revision?.quorum.need ?? 0
  const met = revision?.quorum.met ?? false
  const pct = need > 0 ? Math.min(100, Math.round((have / need) * 100)) : 0
  return (
    <Card data-testid="quorum-panel">
      <CardHeader>
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-start gap-2">
            <Users className="mt-1 h-4 w-4 text-muted-foreground" />
            <CardTitle>Quorum</CardTitle>
          </div>
          {met && (
            <Badge
              variant="secondary"
              className="border-emerald-300/60 bg-emerald-50/40 text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300"
            >
              <CheckCircle2 className="mr-1 h-3 w-3" />
              Met
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {loading ? (
          <Skeleton className="h-4 w-32" />
        ) : (
          <div className="text-body">
            <span
              className={cn(
                "font-medium",
                met ? "text-emerald-700 dark:text-emerald-300" : "text-foreground",
              )}
            >
              {have}
            </span>{" "}
            <span className="text-muted-foreground">/ {need} approvers</span>
          </div>
        )}
        <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
          <div
            className={cn(
              "h-full transition-all",
              met ? "bg-emerald-500" : "bg-primary",
            )}
            style={{ width: `${pct}%` }}
            aria-hidden="true"
          />
        </div>
        {revision && !loading && effectiveApprovalPath(revision) !== "pending" && (
          <p className="text-meta text-muted-foreground" data-testid="quorum-panel-path-detail">
            {approvalPathCopy(revision).detail}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

function SigningKeyCard({
  loading,
  unavailable,
  key_,
  fingerprintCopied,
  onCopyFingerprint,
}: {
  loading: boolean
  unavailable: boolean
  key_: RevisionSigningKey | undefined
  fingerprintCopied: boolean
  onCopyFingerprint: () => void
}): React.ReactElement {
  const short = key_?.fingerprint_hex
    ? key_.fingerprint_hex.slice(-16)
    : null
  return (
    <Card data-testid="signing-key-panel">
      <CardHeader>
        <div className="flex items-start gap-2">
          <KeyIcon className="mt-1 h-4 w-4 text-muted-foreground" />
          <CardTitle>Signing key</CardTitle>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="text-meta uppercase tracking-display-mono text-muted-foreground">
          Key fingerprint
        </div>
        {loading ? (
          <Skeleton className="h-6 w-40" />
        ) : unavailable || !short ? (
          <div className="font-mono text-body text-muted-foreground">—</div>
        ) : (
          <div className="flex items-center gap-2">
            <code className="block flex-1 break-all rounded-md bg-muted/30 px-3 py-1.5 font-mono text-sm text-foreground">
              …{short}
            </code>
            <Button
              variant="outline"
              size="sm"
              onClick={onCopyFingerprint}
              data-testid="signing-key-copy"
              aria-label="Copy fingerprint"
            >
              {fingerprintCopied ? (
                <Check className="h-3 w-3" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
            </Button>
          </div>
        )}
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-meta text-muted-foreground">
          <dt>Algorithm</dt>
          <dd className="font-mono text-foreground">
            {key_?.algorithm ?? "Ed25519"}
          </dd>
          <dt>Holder</dt>
          <dd className="text-foreground">tenant signer</dd>
        </dl>
      </CardContent>
    </Card>
  )
}

function BackButton({
  href,
  testId,
  children,
}: {
  href: string
  testId: string
  children: React.ReactNode
}): React.ReactElement {
  // The shadcn `<Button>` primitive on this branch (base-ui) has no
  // `asChild` slot. Render a `next/link` styled as a ghost button via
  // class composition; matches the chrome other pages use for header
  // nav (e.g. project-tab-strip.tsx:208).
  return (
    <Link
      href={href}
      data-testid={testId}
      className="inline-flex h-7 items-center gap-1 rounded-[min(var(--radius-md),12px)] px-2.5 text-body font-medium text-fg-secondary hover:bg-muted hover:text-foreground"
    >
      {children}
    </Link>
  )
}

// ─── Error humanizer ───────────────────────────────────────────────────────

/**
 * Maps backend error messages from `approval_error_to_response`
 * (`revisions.rs:1403-1434`) to operator-facing copy. The transport layer
 * (`fetchWithTimeout`) extracts the server's `error`/`message` field and
 * caps it at 200 chars; we substring-match against the known sentinels
 * and fall back to the raw message.
 */
function humanizeApproveError(raw: string): string {
  const m = raw.toLowerCase()
  if (m.includes("duplicate") || m.includes("already")) {
    return "You have already signed this revision with that signing method."
  }
  if (m.includes("segregation") || m.includes("sod")) {
    return "You proposed this revision, so someone else has to approve it."
  }
  if (isApprovalKeyMissingError(raw)) {
    return "This tenant has no active approval key (approval_key_missing). An administrator can mint one."
  }
  if (m.includes("canonical_bytes")) {
    return "The revision changed since this page loaded. Refresh and sign again."
  }
  if (m.includes("no_credential") || m.includes("no registered authenticator")) {
    return "No security key is enrolled for your account. Add one from your security-key settings, then re-sign."
  }
  if (m.includes("webauthn") || m.includes("attestation")) {
    return "The security-key check failed. Try your security key again, or pick another signing method."
  }
  return raw || "Approve failed."
}

/**
 * DOMException names that mean "the operator has no usable authenticator"
 * (vs. a transient/cancel error) — surfaces the inline enroll prompt.
 */
function isNoAuthenticatorError(err: unknown): boolean {
  if (err instanceof DOMException) {
    return err.name === "NotAllowedError" || err.name === "InvalidStateError"
  }
  return false
}
