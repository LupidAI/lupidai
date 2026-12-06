/**
 * Sign & approve dialog.
 *
 * Confirmation dialog wrapping the approve mutation. Intentionally
 * smaller than the standalone approval page, which handles the full
 * ceremony with canonical-bytes copy + key fingerprint; this in-page
 * dialog runs the same two-step ceremony inline:
 *
 *   1. GET  .../revisions/:id/canonical-bytes  → take `canonical_bytes_hex`
 *      VERBATIM (this is what the backend signs — NOT `manifest_hash_hex`).
 *   2. POST /revisions/:id/approve { canonical_bytes_hex, attestation_class }
 *
 * Three attestation classes (per the migration CHECK constraint):
 *   - server_attested: default (server-held tenant key)
 *   - client_attested: disabled (hardware WebAuthn not yet wired)
 *   - break_glass: rose-tinted, requires a reason
 *
 * On success the dialog closes and the parent refreshes the revision (it
 * moves to `approved` once quorum is met). Backend approval errors are
 * surfaced inline (segregation-of-duties, missing tenant approval key,
 * canonical-bytes mismatch) rather than failing silently.
 *
 * The dialog fits the viewport: header + footer stay pinned while the
 * body scrolls, so Cancel + Sign & approve are always visible.
 */
"use client"

import { useState } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Copy, KeyRound, Loader2 } from "lucide-react"

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import { Chip } from "@/components/chip"
import { toast } from "sonner"
import { cn } from "@/lib/utils"
import { api } from "@/lib/api"
import { isApprovalKeyMissingError } from "@/lib/approval-errors"
import { isApiStatus } from "@/lib/errors"
import { isSodError, learnPseudonymFromSodError } from "@/lib/revision-proposer"
import { useAuth } from "@/hooks/use-auth"
import { ApprovalKeyMissingNotice } from "@/components/revisions/approval-key-missing-notice"
import {
  isWebAuthnSupported,
  runAssertionCeremony,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@/lib/webauthn"
import type {
  AttestationClass,
  ApprovalDecisionResponse,
  ApproveAndApplyResponse,
  ApproveRevisionRequest,
  RevisionCanonicalBytes,
} from "@/lib/types"

/**
 * Task I — outcome of the one-step "Approve & apply" ceremony.
 *   - `applied`: approved AND applied.
 *   - `approved_only`: approval recorded but the revision did not advance /
 *     the apply was refused (e.g. `stale_revision` — re-propose). Never
 *     retried blindly.
 */
export type ApproveAndApplyOutcome =
  | { kind: "applied"; response: ApproveAndApplyResponse }
  | { kind: "approved_only"; revisionId: string; state: string | null; error: string }

function readApprovedOnly(body: unknown, fallbackId: string): ApproveAndApplyOutcome | null {
  if (typeof body !== "object" || body === null) return null
  const b = body as Record<string, unknown>
  if (b.approved !== true && b.error !== "quorum_not_met_after_approval") return null
  return {
    kind: "approved_only",
    revisionId: typeof b.revision_id === "string" ? b.revision_id : fallbackId,
    state: typeof b.state === "string" ? b.state : null,
    error: typeof b.error === "string" ? b.error : "apply_failed",
  }
}

/** Operator self-settings route hosting the security-key enrollment UI. */
const SECURITY_KEYS_HREF = "/tenant/settings/security-keys"

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  wsId: string
  projectId: string
  revisionId: string
  /** Hero seq for the title. Optional — render `Sign & approve` plain when 0. */
  seq?: number
  /**
   * Called after a successful approval (dialog already closed). Parents use
   * this to invalidate the revision + list queries so the row advances to
   * `approved`.
   */
  onApproved?: (decision: ApprovalDecisionResponse) => void
  /**
   * N25: when set, the operator may not sign (they proposed this revision —
   * separation of duties). The submit button is disabled and the reason is
   * shown inline. The server enforces SoD regardless.
   */
  blockedReason?: string | null
  /** N25: "who can approve" hint rendered under `blockedReason`. */
  blockedHint?: string | null
  /**
   * Task I — `approve-and-apply` posts to `/revisions/:id/approve-and-apply`
   * (approve then apply in one request). Default `approve`.
   */
  mode?: "approve" | "approve-and-apply"
  /** Task I — called after an approve-and-apply ceremony (dialog closed). */
  onApproveAndApply?: (outcome: ApproveAndApplyOutcome) => void
}

const ATTEST_OPTIONS: Array<{
  key: AttestationClass
  label: string
  tag?: string
  description: string
  disabled?: boolean
  tooltip?: string
  warn?: boolean
}> = [
  {
    key: "server_attested",
    label: "Server attested",
    tag: "Default",
    description:
      "Signature produced by the Lupid signer using the tenant's server-held key.",
  },
  {
    key: "client_attested",
    label: "Client attested",
    tag: "Hardware key",
    description:
      "Hardware-backed WebAuthn signature from the approver's own authenticator (passkey or security key).",
  },
  {
    key: "break_glass",
    label: "Break-glass",
    tag: "Emergency",
    description:
      "Bypasses standard attestation for incident response. Heavily audited and alerts the security team.",
    warn: true,
  },
]

/**
 * Map a raw backend approval error to operator-facing copy. Mirrors
 * `approval_error_to_response` (`revisions.rs:1403-1434`) — we substring-match
 * the sentinels the transport layer surfaces and fall back to the raw message.
 */
function humanizeApproveError(raw: string): string {
  const m = raw.toLowerCase()
  if (m.includes("segregation_of_duties") || m.includes("segregation")) {
    return "You proposed this revision — a different approver must sign it (separation of duties)."
  }
  if (isApprovalKeyMissingError(raw)) {
    // Keep the sentinel in the copy so the notice component can key on it.
    return "No tenant approval key (approval_key_missing) — an admin must mint one first."
  }
  if (m.includes("duplicate") || m.includes("already")) {
    return "You have already signed this revision under that attestation class."
  }
  if (m.includes("canonical_bytes")) {
    return "Canonical bytes mismatch — the manifest changed since this dialog opened. Close and re-open to re-sign."
  }
  if (m.includes("no_credential") || m.includes("no registered authenticator")) {
    return "No security key is enrolled for your account. Add one from your security-key settings, then re-sign."
  }
  if (m.includes("webauthn") || m.includes("attestation")) {
    return "WebAuthn assertion failed. Try your security key again, or pick another attestation class."
  }
  return raw || "Sign & approve failed."
}

/**
 * DOMException names that mean "the operator has no usable authenticator"
 * (as opposed to a transient/cancel error). Surfaces the inline enroll prompt.
 */
function isNoAuthenticatorError(err: unknown): boolean {
  if (err instanceof DOMException) {
    return err.name === "NotAllowedError" || err.name === "InvalidStateError"
  }
  return false
}

export function SignApproveDialog({
  open,
  onOpenChange,
  wsId,
  projectId,
  revisionId,
  seq,
  onApproved,
  blockedReason = null,
  blockedHint = null,
  mode = "approve",
  onApproveAndApply,
}: Props) {
  const combined = mode === "approve-and-apply"
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const [attestation, setAttestation] = useState<AttestationClass>(
    "server_attested",
  )
  const [reason, setReason] = useState("")
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  // When true the operator's `client_attested` attempt found no usable
  // authenticator — show the inline "enroll a security key" prompt.
  const [noAuthenticator, setNoAuthenticator] = useState(false)

  const canonicalQ = useQuery<RevisionCanonicalBytes>({
    queryKey: ["revision-canonical-bytes", wsId, projectId, revisionId],
    queryFn: () => api.revisions.canonicalBytes(wsId, projectId, revisionId),
    enabled: open,
    staleTime: 60_000,
  })

  const approveM = useMutation<
    ApprovalDecisionResponse | ApproveAndApplyOutcome,
    Error,
    ApproveRevisionRequest
  >({
    // The mutation input is the BASE approve body. For `client_attested` the
    // mutation runs the WebAuthn assertion ceremony (begin → get → attach)
    // before POSTing, so the async ceremony shares the dialog's pending state.
    mutationFn: async (body) => {
      let finalBody = body
      if (body.attestation_class === "client_attested") {
        const begin = await api.revisions.approveWebauthnBegin(
          wsId,
          projectId,
          revisionId,
        )
        // The server mints the challenge as SHA-256(canonical_bytes); the
        // helper rehydrates the base64url fields and runs navigator.credentials.get.
        const assertion = await runAssertionCeremony(
          begin.publicKey as PublicKeyCredentialRequestOptionsJSON,
        )
        finalBody = {
          ...body,
          webauthn_ceremony_id: begin.ceremony_id,
          webauthn_assertion: assertion,
        }
      }
      if (!combined) {
        return api.revisions.approve(wsId, projectId, revisionId, finalBody)
      }
      try {
        const resp = await api.revisions.approveAndApply(
          wsId,
          projectId,
          revisionId,
          finalBody,
        )
        const partial = resp.applied ? null : readApprovedOnly(resp, revisionId)
        return partial ?? { kind: "applied", response: resp }
      } catch (e) {
        // 409 naming an approved revision: approval landed, apply refused.
        if (isApiStatus(e, 409)) {
          const partial = readApprovedOnly(e.body, revisionId)
          if (partial) return partial
          const b = e.body as { error?: unknown } | null
          if (b?.error === "approve_and_apply_unavailable") {
            throw new Error(
              "This approval would not complete the quorum — use Sign & approve instead.",
            )
          }
        }
        throw e
      }
    },
    onMutate: () => {
      setErrorMessage(null)
      setNoAuthenticator(false)
    },
    onError: (err) => {
      // Fix round 1: a refused approve-and-apply means the server's view
      // changed — refresh the detail so the hint (and button) update.
      if (combined) {
        void queryClient.invalidateQueries({
          queryKey: ["revision", wsId, projectId, revisionId],
        })
      }
      if (isNoAuthenticatorError(err)) {
        setNoAuthenticator(true)
        return
      }
      const friendly = humanizeApproveError(err.message)
      setErrorMessage(friendly)
      // N25: a SoD rejection tells us the caller's own pseudonym
      // (`approver=<id>`) — remember it so this operator's future
      // proposals disable the button up front. Toast too: the inline text
      // alone was missed in live testing ("believed it was approved").
      if (isSodError(err.message)) {
        learnPseudonymFromSodError(user?.email, err.message)
        toast.error(friendly)
      }
    },
    onSuccess: (result) => {
      void queryClient.invalidateQueries({
        queryKey: ["revision", wsId, projectId, revisionId],
      })
      void queryClient.invalidateQueries({
        queryKey: ["revisions", wsId, projectId],
      })
      onOpenChange(false)
      if ("kind" in result) {
        onApproveAndApply?.(result)
      } else {
        onApproved?.(result)
      }
    },
  })

  const submitting = approveM.isPending
  const ready =
    !!canonicalQ.data &&
    !submitting &&
    !blockedReason &&
    (attestation !== "break_glass" || reason.trim().length > 0)

  function handleSubmit() {
    if (!canonicalQ.data || submitting || blockedReason) return
    // Guard the client-attested path early so we can show the enroll prompt
    // without bouncing the operator through a failed ceremony.
    if (attestation === "client_attested" && !isWebAuthnSupported()) {
      setErrorMessage(
        "This browser does not support WebAuthn security keys. Use server-attested signing or a supported browser.",
      )
      return
    }
    // `canonical_bytes_hex` is forwarded VERBATIM — it is the exact byte
    // sequence the backend signs, not the manifest hash.
    const body: ApproveRevisionRequest = {
      attestation_class: attestation,
      canonical_bytes_hex: canonicalQ.data.canonical_bytes_hex,
    }
    approveM.mutate(body)
  }

  function handleCopyHash() {
    if (!canonicalQ.data) return
    void navigator.clipboard?.writeText(canonicalQ.data.canonical_bytes_sha256_hex)
  }

  function handleOpenChange(next: boolean) {
    if (submitting) return
    if (!next) {
      setErrorMessage(null)
      setNoAuthenticator(false)
    }
    onOpenChange(next)
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent
        data-testid="revision-sign-approve-dialog"
        className="flex max-h-[85vh] max-w-xl flex-col gap-0 p-0"
      >
        <DialogHeader className="border-b border-border px-6 pb-4 pt-6">
          <DialogTitle>
            {combined
              ? seq
                ? `Sign, approve & apply Revision #${seq}`
                : "Sign, approve & apply revision"
              : seq
                ? `Sign and approve Revision #${seq}`
                : "Sign and approve revision"}
          </DialogTitle>
          <DialogDescription>
            You are signing the SHA-256 of the canonical serialisation —
            not the rendered diff. Your signature is recorded on-chain
            with the chosen attestation class.
            {combined &&
              " Your approval completes the quorum, so the change is applied right after it is recorded."}
          </DialogDescription>
        </DialogHeader>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-4">
          {blockedReason && (
            <div
              role="status"
              data-testid="revision-sign-blocked-proposer"
              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200"
            >
              <p className="font-medium">{blockedReason}</p>
              {blockedHint && (
                <p className="mt-1 text-amber-800/80 dark:text-amber-200/80">{blockedHint}</p>
              )}
            </div>
          )}
          <section>
            <div className="text-xs font-mono text-fg-secondary mb-1.5">
              Canonical bytes SHA-256
            </div>
            <div className="flex items-center gap-2">
              <pre
                data-testid="revision-canonical-hash"
                className="flex-1 font-mono text-meta bg-muted/40 border border-border rounded px-2 py-1.5 overflow-x-auto"
              >
                {canonicalQ.isLoading
                  ? "Loading canonical bytes…"
                  : canonicalQ.isError
                    ? "Failed to load canonical bytes"
                    : canonicalQ.data?.canonical_bytes_sha256_hex}
              </pre>
              <Button
                variant="outline"
                size="sm"
                onClick={handleCopyHash}
                disabled={!canonicalQ.data}
                data-testid="revision-canonical-hash-copy"
              >
                <Copy className="size-3.5" />
                Copy
              </Button>
            </div>
          </section>

          <section className="space-y-2">
            <div className="text-xs font-mono text-fg-secondary">
              Attestation class
            </div>
            <div className="space-y-2">
              {ATTEST_OPTIONS.map((opt) => {
                const selected = attestation === opt.key && !opt.disabled
                return (
                  <button
                    key={opt.key}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    disabled={opt.disabled}
                    title={opt.tooltip}
                    data-testid={`revision-attest-${opt.key}`}
                    onClick={() => !opt.disabled && setAttestation(opt.key)}
                    className={cn(
                      "w-full text-left rounded-md border px-3 py-2 flex items-start gap-3 transition-colors",
                      selected
                        ? "border-primary/60 bg-primary/5"
                        : "border-border bg-card hover:bg-muted/30",
                      opt.disabled && "opacity-50 cursor-not-allowed",
                      opt.warn && !opt.disabled && "border-rose-500/30",
                    )}
                  >
                    <span
                      aria-hidden
                      className={cn(
                        "mt-0.5 inline-block size-3.5 rounded-full border-2 shrink-0",
                        selected
                          ? "border-primary bg-primary"
                          : "border-border bg-card",
                      )}
                    />
                    <span className="flex-1 min-w-0">
                      <span className="flex items-center gap-2">
                        <span className="text-sm font-medium text-foreground">
                          {opt.label}
                        </span>
                        {opt.tag && (
                          <Chip
                            tone={opt.warn ? "danger" : "muted"}
                            className="text-meta"
                          >
                            {opt.tag}
                          </Chip>
                        )}
                      </span>
                      <span className="block text-xs text-muted-foreground mt-1">
                        {opt.description}
                      </span>
                    </span>
                  </button>
                )
              })}
            </div>
            {attestation === "break_glass" && (
              <div className="space-y-1.5">
                <label
                  htmlFor="break-glass-reason"
                  className="text-xs font-medium text-rose-700 dark:text-rose-300"
                >
                  Reason for break-glass approval (required)
                </label>
                <Textarea
                  id="break-glass-reason"
                  data-testid="revision-break-glass-reason"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Incident reference, paging context, etc."
                  className="min-h-20"
                />
              </div>
            )}
            {attestation === "client_attested" && (
              <p className="text-meta text-muted-foreground">
                You will be prompted to use your security key (passkey,
                platform authenticator, or USB key) when you click Sign &amp;
                approve. The signature attests this exact revision.
              </p>
            )}
            {noAuthenticator && (
              <div
                role="alert"
                data-testid="revision-no-authenticator-prompt"
                className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200"
              >
                <div className="flex items-start gap-2">
                  <KeyRound className="size-3.5 mt-0.5 shrink-0" />
                  <div className="space-y-1.5">
                    <p className="font-medium">No security key found</p>
                    <p className="text-amber-800/80 dark:text-amber-200/80">
                      You have no registered authenticator, or the ceremony was
                      cancelled. Enroll a security key, then re-sign.
                    </p>
                    <Link
                      href={SECURITY_KEYS_HREF}
                      data-testid="revision-enroll-security-key-link"
                      className="inline-flex items-center gap-1 font-medium underline underline-offset-2 hover:no-underline"
                    >
                      Add a security key
                    </Link>
                  </div>
                </div>
              </div>
            )}
          </section>

          {errorMessage && !isApprovalKeyMissingError(errorMessage) && (
            <div
              role="alert"
              data-testid="revision-sign-approve-error"
              className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300"
            >
              {errorMessage}
            </div>
          )}
          {errorMessage && isApprovalKeyMissingError(errorMessage) && (
            <ApprovalKeyMissingNotice onMinted={() => setErrorMessage(null)} />
          )}
        </div>

        <DialogFooter className="border-t border-border px-6 py-4">
          <Button
            variant="ghost"
            onClick={() => handleOpenChange(false)}
            disabled={submitting}
          >
            Cancel
          </Button>
          <Button
            onClick={handleSubmit}
            disabled={!ready}
            data-testid="revision-sign-approve-submit"
          >
            {submitting && <Loader2 className="size-3.5 animate-spin" />}
            {combined ? "Approve & apply" : <>Sign &amp; approve</>}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
