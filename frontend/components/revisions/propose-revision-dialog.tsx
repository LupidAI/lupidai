/**
 * "Push from CI" dialog (W4-T4: formerly "Propose revision").
 *
 * Changes made in the console (Policies, project settings) create revisions
 * on their own; this dialog is only for pipelines that push a manifest.
 *
 * Two tabs:
 *   1. "CLI snippet" — copyable `lupid revision push` invocation,
 *      annotated with the CI auto-detection comment so the operator
 *      can paste it into a workflow step without editing.
 *   2. "Mint push token" — POSTs to `/auth/revision-push-token` for
 *      the project's agent and surfaces the JWT + curl example. The
 *      token is shown once and never re-fetched.
 *
 * There is NO free-text manifest editor — revisions originate from CI.
 * If the project's agent has zero active push principals the dialog
 * surfaces a one-line warning pointing at the Push principals settings
 * page.
 *
 * Auth: the "Mint push token" CTA is gated by `ProjectRevisionPush` via
 * an explicit pre-check on `useEffectiveActions`. The CLI tab is
 * informational and visible to anyone who can open the dialog.
 */

"use client"

import { useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { toast } from "sonner"
import { AlertCircle, Copy } from "lucide-react"
import Link from "next/link"

import { api } from "@/lib/api"
import type { Action, ActionScope } from "@/lib/actions"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import type { PushTokenResponse } from "@/lib/types"

const PROPOSE_ACTION: Action = "ProjectRevisionPush"

const CLI_SNIPPET = `# Add to your CI step:
lupid revision push --manifest ./lupid.yaml --source-system auto
# (auto-detects GitHub Actions, GitLab CI, Bitbucket and Jenkins)`

interface Props {
  open: boolean
  onOpenChange: (next: boolean) => void
  agentId: string | null
  projectId: string
  basePath: string
}

export function ProposeRevisionDialog({
  open,
  onOpenChange,
  agentId,
  projectId,
  basePath,
}: Props) {
  const scope: ActionScope = { kind: "project", id: projectId }
  const { actions } = useEffectiveActions(scope)
  const canMint = actions?.has(PROPOSE_ACTION) ?? false

  // Push-principals pre-check — when zero active principals, the mint
  // path will succeed but the eventual `POST /revisions` push will be
  // rejected. Surface a warning so the operator wires the principal
  // first.
  const principalsQ = useQuery({
    queryKey: ["push-principals", agentId],
    queryFn: () => api.revisions.pushPrincipals.list(agentId as string),
    enabled: !!agentId && open,
    staleTime: 30_000,
  })
  const hasActivePrincipal =
    (principalsQ.data?.principals.filter((p) => p.revoked_at == null).length ?? 0) >
    0

  const [token, setToken] = useState<PushTokenResponse | null>(null)
  const mintM = useMutation({
    mutationFn: () => api.revisions.issuePushToken(agentId as string),
    onSuccess: (resp) => {
      setToken(resp)
      toast.success("Push token minted")
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : "Mint failed"),
  })

  function copy(value: string, label = "Copied") {
    try {
      void navigator.clipboard.writeText(value)
      toast.success(label)
    } catch {
      toast.error("Copy failed")
    }
  }

  // Reset token when dialog closes so the next open starts fresh.
  function handleOpenChange(next: boolean) {
    if (!next) {
      setToken(null)
      mintM.reset()
    }
    onOpenChange(next)
  }

  const curlSnippet = token
    ? `curl -X POST $LUPID_API_HOST/api/v1/revisions \\
  -H "Authorization: Bearer ${token.token}" \\
  -H "Content-Type: application/json" \\
  -d @revision.json`
    : ""

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent
        data-testid="revisions-propose-dialog"
        className="sm:max-w-xl overflow-hidden [&>*]:min-w-0"
      >
        <DialogHeader>
          <DialogTitle>Push a revision from CI</DialogTitle>
          <DialogDescription>
            Saving a policy or setting in the console creates a revision for
            you. To push from a pipeline instead, copy the CLI snippet or mint
            a short-lived push token for your pipeline secret store.
          </DialogDescription>
        </DialogHeader>

        {agentId && !principalsQ.isLoading && !hasActivePrincipal && (
          <div
            className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-meta text-amber-700 dark:text-amber-300"
            data-testid="revisions-no-principals-warning"
          >
            <AlertCircle className="mt-0.5 size-4 shrink-0" />
            <span>
              No push principals are configured. CI pushes will be rejected.{" "}
              <Link
                href={`${basePath}/settings/push-principals`}
                className="underline underline-offset-2"
              >
                Configure push principals →
              </Link>
            </span>
          </div>
        )}

        <Tabs defaultValue="cli" className="gap-3">
          <TabsList>
            <TabsTrigger value="cli" data-testid="revisions-propose-tab-cli">
              CLI snippet
            </TabsTrigger>
            <TabsTrigger value="mint" data-testid="revisions-propose-tab-mint">
              Mint push token
            </TabsTrigger>
          </TabsList>

          <TabsContent value="cli">
            <div className="flex flex-col gap-2">
              <p className="text-meta text-muted-foreground">
                Paste the snippet into your pipeline. <code>lupid revision push</code>{" "}
                will resolve the agent + workspace from the manifest and use the
                short-lived OIDC token your CI provider already issues.
              </p>
              <div className="relative min-w-0">
                <pre
                  className="max-w-full min-w-0 overflow-x-auto rounded-md border border-border bg-muted/30 p-3 pr-12 text-meta font-mono leading-relaxed whitespace-pre-wrap break-all"
                  data-testid="revisions-cli-snippet"
                >
                  {CLI_SNIPPET}
                </pre>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="absolute top-2 right-2"
                  onClick={() => copy(CLI_SNIPPET, "CLI snippet copied")}
                  data-testid="revisions-cli-copy"
                  aria-label="Copy CLI snippet"
                >
                  <Copy className="size-4" />
                </Button>
              </div>
            </div>
          </TabsContent>

          <TabsContent value="mint">
            <div className="flex flex-col gap-3">
              <p className="text-meta text-muted-foreground">
                Use a push token only when your CI provider can&apos;t mint an
                OIDC token (e.g. legacy Jenkins, on-prem GitLab). Tokens expire
                after a short TTL and are tied to this agent.
              </p>

              {!token && (
                <div>
                  <Button
                    type="button"
                    onClick={() => mintM.mutate()}
                    disabled={!canMint || !agentId || mintM.isPending}
                    data-testid="revisions-mint-token-cta"
                    title={
                      !canMint
                        ? "Your role does not allow minting push tokens"
                        : undefined
                    }
                  >
                    {mintM.isPending ? "Minting…" : "Mint push token"}
                  </Button>
                  {!canMint && actions !== undefined && (
                    <p className="mt-2 text-meta text-muted-foreground">
                      Your role does not allow minting push tokens for this
                      project.
                    </p>
                  )}
                </div>
              )}

              {token && (
                <div className="flex flex-col gap-3">
                  <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-meta text-rose-700 dark:text-rose-300">
                    <strong className="font-medium">
                      This token is shown once.
                    </strong>{" "}
                    Copy it now — we can&apos;t show it again.
                  </div>
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-meta font-medium text-foreground">
                        Token
                      </span>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => copy(token.token, "Token copied")}
                        data-testid="revisions-token-copy"
                      >
                        <Copy className="mr-1 size-3.5" />
                        Copy
                      </Button>
                    </div>
                    <pre
                      className="max-w-full min-w-0 overflow-x-auto rounded-md border border-border bg-muted/30 p-3 text-meta font-mono break-all whitespace-pre-wrap"
                      data-testid="revisions-token-value"
                    >
                      {token.token}
                    </pre>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted-foreground">
                    <span className="break-all">
                      Expires{" "}
                      <span
                        className="font-mono text-foreground"
                        data-testid="revisions-token-expiry"
                      >
                        {token.expires_at}
                      </span>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="break-all">
                      jti{" "}
                      <code className="font-mono text-foreground">
                        {token.jti}
                      </code>
                    </span>
                  </div>
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-meta font-medium text-foreground">
                        Push from CI
                      </span>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => copy(curlSnippet, "curl snippet copied")}
                        data-testid="revisions-curl-copy"
                      >
                        <Copy className="mr-1 size-3.5" />
                        Copy
                      </Button>
                    </div>
                    <pre className="max-w-full min-w-0 overflow-x-auto rounded-md border border-border bg-muted/30 p-3 text-meta font-mono leading-relaxed whitespace-pre-wrap break-all">
                      {curlSnippet}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  )
}
