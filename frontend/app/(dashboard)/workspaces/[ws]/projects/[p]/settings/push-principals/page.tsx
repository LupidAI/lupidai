"use client"

/**
 * CI push access (push principals) settings page.
 *
 * UX-54 (W5-T7): PageHeader titled "CI push access" (the nav label) with a
 * back link to project Settings, which links here from its Approvals
 * section and sub-nav.
 *
 * Lets project admins manage the `agent_revisions_push_principals` rows
 * for this project's agent. Backend lives at
 * `crates/agentum-api/src/routes/push_principals.rs`.
 *
 * Two sections:
 *   1. Active principals — table with a per-row Revoke action.
 *   2. Revoked principals — collapsed behind a "Show revoked" toggle so
 *      the active surface stays uncluttered.
 *
 * Sidebar / IA note: this UI ideally lands under
 * `project/integrations/revisions-cli` once a `revisions.cli`
 * integration entry exists in the catalog. The integrations module
 * isn't wired for that yet, so it ships under
 * `project/settings/push-principals` (settings sub-page; visible to all
 * project admins). TODO: when the `revisions.cli` integration lands,
 * move this route and gate the sidebar entry on its `enabled` flag.
 *
 * RBAC: `ProjectSettingsWrite` (resolved live via
 * `GET /me/effective-actions` — see `useEffectiveActions`) controls
 * whether the Add / Revoke CTAs are interactive. Other roles see the
 * page read-only.
 */

import { useMemo, useState } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { ArrowLeft, Plus } from "lucide-react"

import { api } from "@/lib/api"
import type { PushPrincipal } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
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
import { PrincipalCard } from "@/components/push-principals/principal-card"
import { AddWizard } from "@/components/push-principals/add-wizard"

export default function PushPrincipalsPage() {
  const { project } = useProjectContext()
  const agentId = project.agent_id
  const queryClient = useQueryClient()

  const { actions } = useEffectiveActions({
    kind: "project",
    id: project.project_id,
  })
  const canManage = actions?.has("ProjectSettingsWrite") ?? false

  const listQ = useQuery({
    queryKey: ["push-principals", agentId],
    queryFn: () => api.revisions.pushPrincipals.list(agentId as string),
    enabled: !!agentId,
    staleTime: 30_000,
  })

  const [wizardOpen, setWizardOpen] = useState(false)
  const [revokeTarget, setRevokeTarget] = useState<PushPrincipal | null>(null)
  const [showRevoked, setShowRevoked] = useState(false)

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["push-principals", agentId] })

  const revokeM = useMutation({
    mutationFn: (p: PushPrincipal) =>
      api.revisions.pushPrincipals.revoke(agentId as string, {
        oidc_iss: p.oidc_iss,
        oidc_sub_pattern: p.oidc_sub_pattern,
      }),
    onSuccess: () => {
      invalidate()
      toast.success("Principal revoked")
      setRevokeTarget(null)
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : "Revoke failed"),
  })

  const { active, revoked } = useMemo(() => {
    const principals = listQ.data?.principals ?? []
    const a: PushPrincipal[] = []
    const r: PushPrincipal[] = []
    for (const p of principals) {
      if (p.revoked_at == null) a.push(p)
      else r.push(p)
    }
    // Stable sort: newest-added first within each bucket.
    a.sort((x, y) => y.created_at.localeCompare(x.created_at))
    r.sort((x, y) =>
      (y.revoked_at ?? "").localeCompare(x.revoked_at ?? ""),
    )
    return { active: a, revoked: r }
  }, [listQ.data])

  async function handleAdd(req: {
    oidc_iss: string
    oidc_sub_pattern: string
    description?: string
  }) {
    await api.revisions.pushPrincipals.add(agentId as string, req)
    await invalidate()
    toast.success("Principal added")
  }

  const settingsHref = `/workspaces/${project.workspace_id}/projects/${project.project_id}/settings`
  const backLink = (
    <Link
      href={settingsHref}
      data-testid="push-principals-back"
      className="inline-flex w-fit items-center gap-1.5 text-meta text-fg-secondary hover:text-foreground"
    >
      <ArrowLeft className="size-3.5" aria-hidden />
      Back to Settings
    </Link>
  )
  const description =
    "CI pipelines allowed to submit this agent's changes for review, identified by their OIDC issuer and subject."

  if (!agentId) {
    return (
      <section
        className="flex flex-col gap-4"
        data-testid="push-principals-no-agent"
      >
        {backLink}
        <PageHeader
          icon={ENTITY_ICONS.api_key}
          title="CI push access"
          description={description}
          testId="push-principals-header"
        />
        <EmptyState
          variant="panel"
          title="No agent yet"
          description="This project has no agent onboarded yet. Onboard an agent to let CI pipelines push its changes."
        />
      </section>
    )
  }

  return (
    <section
      className="flex flex-col gap-6"
      data-testid="push-principals-page"
    >
      <div className="flex flex-col gap-3">
        {backLink}
        <PageHeader
          icon={ENTITY_ICONS.api_key}
          title="CI push access"
          description={description}
          testId="push-principals-header"
          primaryAction={
            canManage ? (
              <Button
                onClick={() => setWizardOpen(true)}
                data-testid="push-principal-add-button"
              >
                <Plus aria-hidden />
                Add principal
              </Button>
            ) : (
              <Button
                disabled
                title="Needs permission to change project settings. Ask a project admin or owner."
                data-testid="push-principal-add-button-disabled"
              >
                <Plus aria-hidden />
                Add principal
              </Button>
            )
          }
        />
      </div>

      <div className="flex flex-col gap-3">
        <h3 className="text-body font-medium text-foreground">
          Active ({active.length})
        </h3>
        {listQ.isLoading ? (
          <p
            className="text-meta text-fg-tertiary"
            data-testid="push-principals-loading"
          >
            Loading…
          </p>
        ) : active.length === 0 ? (
          <div
            className="rounded-md border border-dashed border-border p-6 text-center"
            data-testid="push-principals-empty"
          >
            <p className="text-body text-fg-secondary">
              No CI pipelines have push access yet. Add one to let a pipeline
              submit this agent&apos;s changes for review.
            </p>
          </div>
        ) : (
          <div
            className="overflow-x-auto rounded-md border border-border"
            data-testid="push-principals-active-list"
          >
            <table className="w-full text-left">
              <thead className="bg-surface-2 text-meta text-fg-secondary">
                <tr>
                  <th className="px-3 py-2 font-medium">Issuer</th>
                  <th className="px-3 py-2 font-medium">Subject pattern</th>
                  <th className="px-3 py-2 font-medium">Description</th>
                  <th className="px-3 py-2 font-medium">Added by</th>
                  <th className="px-3 py-2 font-medium">Added at</th>
                  <th className="px-3 py-2 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {active.map((p) => (
                  <PrincipalCard
                    key={`${p.oidc_iss}|${p.oidc_sub_pattern}`}
                    principal={p}
                    canRevoke={canManage}
                    onRevoke={setRevokeTarget}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <h3 className="text-body font-medium text-foreground">
            Revoked ({revoked.length})
          </h3>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setShowRevoked((s) => !s)}
            data-testid="push-principals-toggle-revoked"
            aria-expanded={showRevoked}
            disabled={revoked.length === 0}
          >
            {showRevoked ? "Hide revoked" : "Show revoked"}
          </Button>
        </div>
        {showRevoked && revoked.length > 0 && (
          <div
            className="overflow-x-auto rounded-md border border-border"
            data-testid="push-principals-revoked-list"
          >
            <table className="w-full text-left">
              <thead className="bg-surface-2 text-meta text-fg-secondary">
                <tr>
                  <th className="px-3 py-2 font-medium">Issuer</th>
                  <th className="px-3 py-2 font-medium">Subject pattern</th>
                  <th className="px-3 py-2 font-medium">Description</th>
                  <th className="px-3 py-2 font-medium">Added by</th>
                  <th className="px-3 py-2 font-medium">Added at</th>
                  <th className="px-3 py-2 font-medium">Revoked at</th>
                </tr>
              </thead>
              <tbody>
                {revoked.map((p) => (
                  <PrincipalCard
                    key={`${p.oidc_iss}|${p.oidc_sub_pattern}`}
                    principal={p}
                    canRevoke={false}
                    onRevoke={() => {
                      /* unreachable — Revoke button is hidden when revoked */
                    }}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <AddWizard
        open={wizardOpen}
        onOpenChange={setWizardOpen}
        onSubmit={handleAdd}
      />

      <AlertDialog
        open={revokeTarget != null}
        onOpenChange={(next) => {
          if (!next) setRevokeTarget(null)
        }}
      >
        <AlertDialogContent data-testid="push-principal-revoke-confirm">
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke push principal?</AlertDialogTitle>
            <AlertDialogDescription>
              Future CI runs matching this issuer and subject pattern will be
              denied at push time. The row stays on the revoked list for audit.
              {revokeTarget && (
                <>
                  <br />
                  <span className="mt-2 block font-mono text-xs text-fg-secondary break-all">
                    {revokeTarget.oidc_sub_pattern}
                  </span>
                </>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel data-testid="push-principal-revoke-cancel">
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (revokeTarget) revokeM.mutate(revokeTarget)
              }}
              disabled={revokeM.isPending}
              data-testid="push-principal-revoke-confirm-button"
            >
              {revokeM.isPending ? "Revoking…" : "Revoke"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  )
}
