"use client"

/**
 * Operator security-keys (WebAuthn / passkeys) management panel.
 *
 * CAPSTONE-WEBAUTHN — the registration ceremony half of client-attested
 * revision signing. Lists the calling operator's enrolled authenticators and
 * runs `navigator.credentials.create()` to enroll a new one, then revokes via
 * the DELETE endpoint.
 *
 * Per-operator (not per-tenant): the credentials are bound to
 * `(tenant_id, operator_subject)` server-side. TanStack Query owns the list
 * state (`["webauthn-credentials"]`); no `useEffect + fetch`.
 *
 * UX-17: browser support is resolved on the client only, after hydration; the
 * server (and the hydration pass) report "unknown", so the page never flashes
 * a false "unsupported" banner. The banner only appears once the check really
 * says the browser lacks WebAuthn. Removing a key asks first (Principle 9).
 */

import { useState, useSyncExternalStore } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { KeyRound, Loader2, Plus, ShieldX, Trash2, TriangleAlert, CircleX } from "lucide-react"

import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { ErrorState } from "@/components/error-state"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { intentClasses } from "@/lib/status"
import { cn } from "@/lib/utils"
import {
  isWebAuthnSupported,
  runRegistrationCeremony,
  type PublicKeyCredentialCreationOptionsJSON,
} from "@/lib/webauthn"
import { fmtDateTime } from "@/lib/format"
import type { WebauthnCredential } from "@/lib/types"

/** Friendly label for a credential row, falling back to a short id. */
function credentialLabel(cred: WebauthnCredential): string {
  if (cred.label && cred.label.trim().length > 0) return cred.label
  return `Security key ${cred.credential_pk.slice(0, 8)}`
}

export type WebAuthnSupport = "unknown" | "supported" | "unsupported"

const noopSubscribe = () => () => {}
const clientSupport = (): WebAuthnSupport =>
  isWebAuthnSupported() ? "supported" : "unsupported"
const serverSupport = (): WebAuthnSupport => "unknown"

/**
 * Browser WebAuthn support. The server snapshot (used for SSR and the
 * hydration pass) is "unknown", so the first paint never claims the browser
 * is unsupported; React re-reads the client snapshot right after hydration
 * (the mount-time check, without a setState-in-effect cascade).
 */
export function useWebAuthnSupport(): WebAuthnSupport {
  return useSyncExternalStore(noopSubscribe, clientSupport, serverSupport)
}

export function WebauthnKeys() {
  const queryClient = useQueryClient()
  const [registerError, setRegisterError] = useState<string | null>(null)
  const [pendingRevoke, setPendingRevoke] = useState<WebauthnCredential | null>(null)

  const credentialsQ = useQuery({
    queryKey: ["webauthn-credentials"],
    queryFn: () => api.webauthn.listCredentials(),
    staleTime: 30_000,
  })

  const registerM = useMutation({
    mutationFn: async () => {
      if (!isWebAuthnSupported()) {
        throw new Error(
          "This browser does not support WebAuthn security keys.",
        )
      }
      const begin = await api.webauthn.registerBegin()
      const attestation = await runRegistrationCeremony(
        begin.publicKey as PublicKeyCredentialCreationOptionsJSON,
      )
      return api.webauthn.registerFinish({
        ceremony_id: begin.ceremony_id,
        credential: attestation,
      })
    },
    onMutate: () => setRegisterError(null),
    onSuccess: () => {
      toast.success("Security key enrolled")
      void queryClient.invalidateQueries({
        queryKey: ["webauthn-credentials"],
      })
    },
    onError: (err: unknown) => {
      // A user-cancel (DOMException NotAllowedError) is not an error worth a
      // toast — surface it inline and quietly.
      const message =
        err instanceof DOMException
          ? "Enrollment was cancelled or no authenticator was available."
          : err instanceof Error
            ? err.message
            : "Failed to enroll security key."
      setRegisterError(message)
    },
  })

  const revokeM = useMutation({
    mutationFn: (credentialPk: string) =>
      api.webauthn.revokeCredential(credentialPk),
    onSuccess: () => {
      toast.success("Security key removed")
      setPendingRevoke(null)
      void queryClient.invalidateQueries({
        queryKey: ["webauthn-credentials"],
      })
    },
    onError: (err: Error) => {
      toast.error(err.message || "Could not remove security key")
    },
  })

  const credentials = credentialsQ.data?.credentials ?? []
  const support = useWebAuthnSupport()

  return (
    <div className="flex flex-col gap-6" data-testid="webauthn-keys-panel">
      <PageHeader
        icon={ENTITY_ICONS.security_key}
        eyebrow="Your account"
        title="Security keys"
        description="Add a passkey or hardware security key to sign change reviews. Keys belong to your account, not the tenant."
        primaryAction={
          <Button
            onClick={() => registerM.mutate()}
            disabled={support === "unsupported" || registerM.isPending}
            data-support={support}
            data-testid="webauthn-add-key-btn"
          >
            {registerM.isPending ? (
              <Loader2 className="size-4 animate-spin" />
            ) : (
              <Plus className="size-4" />
            )}
            Add security key
          </Button>
        }
        testId="webauthn-keys-header"
      />

      {support === "unsupported" && (
        <div
          className={cn("flex items-start gap-2 rounded px-3 py-2.5 text-body", intentClasses("warn"))}
          data-testid="webauthn-unsupported"
        >
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
          <p>
            This browser can&apos;t use security keys. Open the console in a
            browser with passkey support to add one.
          </p>
        </div>
      )}

      {registerError && (
        <div
          role="alert"
          className={cn("flex items-start gap-2 rounded px-3 py-2.5 text-body", intentClasses("danger"))}
          data-testid="webauthn-register-error"
        >
          <CircleX className="mt-0.5 size-4 shrink-0" aria-hidden />
          <p>{registerError}</p>
        </div>
      )}

      {credentialsQ.isError ? (
        <ErrorState
          title="Unable to load security keys"
          description={
            credentialsQ.error instanceof Error
              ? credentialsQ.error.message
              : String(credentialsQ.error)
          }
          onRetry={() => credentialsQ.refetch()}
        />
      ) : credentialsQ.isLoading ? (
        <div className="space-y-3">
          {Array.from({ length: 2 }).map((_, i) => (
            <Skeleton key={i} className="h-20 w-full" />
          ))}
        </div>
      ) : credentials.length === 0 ? (
        <EmptyState
          icon={KeyRound}
          title="No security keys yet"
          description="Add a security key so your change-review sign-offs are signed on your own device. Until then, sign-offs are signed by the server."
        />
      ) : (
        <div className="space-y-3" data-testid="webauthn-credentials-list">
          {credentials.map((cred) => (
            <Card key={cred.credential_pk} data-testid="webauthn-credential-row">
              <CardHeader>
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <KeyRound className="mt-1 size-4 text-fg-tertiary" aria-hidden />
                    <div>
                      <CardTitle className="flex items-center gap-2 text-base">
                        {credentialLabel(cred)}
                        {cred.transports && cred.transports.length > 0 && (
                          <Badge variant="secondary">
                            {cred.transports.join(", ")}
                          </Badge>
                        )}
                      </CardTitle>
                      <CardDescription>
                        Added {fmtDateTime(cred.created_at)}
                        {cred.last_used_at
                          ? ` · last used ${fmtDateTime(cred.last_used_at)}`
                          : " · never used"}
                      </CardDescription>
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setPendingRevoke(cred)}
                    disabled={revokeM.isPending}
                    data-testid="webauthn-revoke-btn"
                    aria-label={`Remove ${credentialLabel(cred)}`}
                    className="text-destructive"
                  >
                    {revokeM.isPending && pendingRevoke?.credential_pk === cred.credential_pk ? (
                      <Loader2 className="size-4 animate-spin" />
                    ) : (
                      <Trash2 className="size-4" />
                    )}
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-meta text-fg-secondary">
                  <dt className="flex items-center gap-1">
                    <ShieldX className="size-3" aria-hidden />
                    Sign count
                  </dt>
                  <dd className="font-mono tabular-nums text-foreground">
                    {cred.sign_count.toLocaleString()}
                  </dd>
                </dl>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <ConfirmActionDialog
        open={pendingRevoke !== null}
        onOpenChange={(o) => {
          if (!o) setPendingRevoke(null)
        }}
        title="Remove this security key?"
        consequence={[
          `"${pendingRevoke ? credentialLabel(pendingRevoke) : ""}" can no longer sign change reviews.`,
          "You can add it again later.",
        ]}
        confirmLabel="Remove key"
        tone="danger"
        applies="now"
        pending={revokeM.isPending}
        onConfirm={() =>
          pendingRevoke ? revokeM.mutateAsync(pendingRevoke.credential_pk) : undefined
        }
        testId="webauthn-revoke-dialog"
      />
    </div>
  )
}
