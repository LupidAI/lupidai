"use client"
/**
 * R34 — Spec-3 capability-management surface (operator console).
 *
 * The flagship per-scope capability-management surface. Consumes the Spec-3
 * toggle API (`api.capabilities.*`, backed by
 * `crates/agentum-api/src/routes/capabilities.rs`):
 *   - renders the hierarchical capability tree with per-node effective state,
 *   - lets the operator pick a scope (`(dimension, value)`) and view/toggle
 *     that scope's effective capabilities (default = agent-wide catalog),
 *   - fires PUT/DELETE toggles, surfacing a cascade-confirm dialog from the
 *     `descendants_now_effective_off` / `dependents_now_effective_off`
 *     preview the server returns,
 *   - shows a per-capability toggle-history panel.
 *
 * Write controls gate on operator role (read-only for viewers), mirroring the
 * backend `require_role(Operator)` on the write routes.
 *
 * PASS2-FE-02 Item 1 — extracted out of `app/.../capabilities/page.tsx` so the
 * same surface can be mounted both as the standalone `/capabilities` page AND
 * as the "Capabilities" tab on the Agent page (North-Star: toggle capabilities
 * from the Agent module). Both call sites read identity from
 * `useProjectContext()`; this component owns all the query/mutation wiring.
 *
 * This is the source of truth for Spec-3 capabilities; the legacy boolean
 * "Legacy capability flags" panel on the Agent tab is a separate, distinct
 * model and is NOT wired here.
 */
import { useMemo, useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import yaml from "js-yaml"
import { z } from "zod"
import Link from "next/link"
import { ArrowRight, Boxes, Plus, Pencil, Trash2 } from "lucide-react"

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
import { Button } from "@/components/ui/button"
import { Switch } from "@/components/ui/switch"
import { CapabilityTree } from "@/components/capabilities/capability-tree"
import { ScopeSelector } from "@/components/capabilities/scope-selector"
import { CapabilityHistory } from "@/components/capabilities/capability-history"
import {
  CapabilityDefinitionEditor,
  removeCapability,
} from "@/components/capabilities/capability-definition-editor"
import { useProjectContext } from "@/contexts/project-context"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import {
  isCapabilityToggleQueued,
  type CapabilityNode,
  type CapabilityToggleApplied,
  type ManifestCapabilityDecl,
} from "@/lib/types"

/** A toggle the operator initiated that needs cascade confirmation. */
interface PendingToggle {
  cap: CapabilityNode
  enabled: boolean
  preview: CapabilityToggleApplied
}

/**
 * POLR-2 — a toggle that returned `202 queued_awaiting_approval`. The change
 * is NOT applied; an approver must sign the revision before it takes effect.
 * We surface a per-capability "pending approval (revision <id>)" notice and
 * do NOT flip the toggle (the list re-fetch keeps the unchanged effective
 * state).
 */
interface PendingApproval {
  capId: string
  revisionId: string
}

// OPEN-47 — the per-scope capability routes bind `:dimension` as a path segment,
// so the scoping dimension MUST be a non-empty string. Parse it instead of an
// unchecked `as string` cast: a non-string/absent value fails the safeParse and
// the scope-scoped calls are gated off (`hasScope` → false) rather than firing a
// request with a garbage path segment.
const scopingDimensionSchema = z.string().min(1)

/** One-line explanation of what this page governs (plan §6 W4-T6, §4 glossary). */
export const CAPABILITIES_SUBTITLE =
  "Feature switches you can turn on or off per customer, such as cap.refunds."

/**
 * Props let the tab embedding suppress the page-level chrome (heading + the
 * standalone `data-testid="capabilities-page"` wrapper) so it nests cleanly
 * inside the Agent tab without a duplicate page testid or redundant title.
 */
export interface CapabilityManagerProps {
  /** Hide the in-component page heading (Agent tab already has a header). */
  showHeading?: boolean
}

export function CapabilityManager({
  showHeading = true,
}: CapabilityManagerProps): React.JSX.Element {
  const { project } = useProjectContext()
  const wsId = project.workspace_id
  const pId = project.project_id
  const tenantId = project.tenant_id
  const agentId = project.agent_id ?? ""

  const { isOperator } = useAuth()
  const qc = useQueryClient()

  // The capability routes bind `:agent_name` (NOT the UUID), so resolve the
  // agent's name from the project's attached agent.
  const { data: agent } = useQuery({
    queryKey: ["agents", wsId, pId, agentId],
    queryFn: () => api.agents.get(wsId, pId, agentId),
    enabled: !!agentId,
  })
  const agentName = agent?.name ?? ""

  // The agent's declared scoping dimension. 404 (no schema yet) → undefined,
  // which means the scope selector can't offer per-scope views (only the
  // agent-wide default catalog is reachable).
  const { data: schemaData } = useQuery({
    queryKey: ["schema", "dimensions", "agent", agentId || null],
    queryFn: () => api.agents.schema(agentId),
    enabled: !!agentId,
    retry: false,
    staleTime: 5 * 60_000,
  })
  // Parse the raw schema value through Zod so a non-string/absent dimension
  // collapses to `undefined` (→ `hasScope` false) instead of being cast to a
  // bad path segment downstream.
  const scopingDimensionParse = scopingDimensionSchema.safeParse(
    schemaData?.scoping_dimension ?? schemaData?.definition?.scoping_dimension,
  )
  const scopingDimension: string | undefined = scopingDimensionParse.success
    ? scopingDimensionParse.data
    : undefined

  // "" = agent-wide default (no scope). Otherwise a scope value.
  const [scopeValue, setScopeValue] = useState("")
  const hasScope = scopeValue !== "" && !!scopingDimension
  const [selectedCapId, setSelectedCapId] = useState<string | null>(null)
  const [pendingToggle, setPendingToggle] = useState<PendingToggle | null>(null)
  const [mutatingCapId, setMutatingCapId] = useState<string | null>(null)
  // POLR-2 — caps whose latest toggle is awaiting approval (202), keyed by
  // capability id → the revision the approver must sign.
  const [pendingApprovals, setPendingApprovals] = useState<
    Record<string, PendingApproval>
  >({})

  // R41 — capability-DEFINITION editor (manifest revision flow), distinct
  // from the per-scope toggle above. `editorOpen` + `editingDecl` drive the
  // structured form; `removeTarget` drives the remove-confirm dialog.
  const [editorOpen, setEditorOpen] = useState(false)
  const [editingDecl, setEditingDecl] = useState<ManifestCapabilityDecl | null>(null)
  const [removeTarget, setRemoveTarget] = useState<string | null>(null)

  // The live manifest — source of truth for the raw capability declarations
  // (the toggle list above omits `tools`/`requires`). Used to seed the edit
  // form and to merge on remove. Re-fetched after each push so the editor
  // always merges against the freshest revision.
  const {
    data: manifestData,
    refetch: refetchManifest,
  } = useQuery({
    queryKey: ["project-manifest", wsId, pId],
    queryFn: () => api.revisions.currentManifest(wsId, pId),
    enabled: !!wsId && !!pId && isOperator,
    retry: false,
    staleTime: 30_000,
  })

  const manifestCaps: ManifestCapabilityDecl[] = useMemo(
    () => manifestData?.manifest_json?.spec?.capabilities ?? [],
    [manifestData],
  )
  const existingCapIds = useMemo(
    () => manifestCaps.map((c) => c.id),
    [manifestCaps],
  )

  // List query — per-scope view when a scope is picked, else the no-scope
  // catalog defaults. Both return `CapabilityListResponse`.
  const listKey = hasScope
    ? ["capabilities", tenantId, agentName, scopingDimension, scopeValue]
    : ["capabilities", tenantId, agentName, "defaults"]
  const {
    data: listData,
    isLoading,
    isError,
    error,
  } = useQuery({
    queryKey: listKey,
    queryFn: () =>
      hasScope
        ? api.capabilities.listForScope(
            tenantId,
            agentName,
            scopingDimensionSchema.parse(scopingDimension),
            scopeValue,
          )
        : api.capabilities.listDefaults(tenantId, agentName),
    enabled: !!agentName,
    retry: false,
    staleTime: 30_000,
  })

  const capabilities: CapabilityNode[] = useMemo(
    () => listData?.capabilities ?? [],
    [listData],
  )

  // F-31 — the live registry (`list_for_scope` / `list_defaults`) returns ONLY
  // capabilities that are actually live. The "Capability definitions" panel
  // below is seeded from the current MANIFEST, which can include declarations
  // from a superseded / never-applied revision — surfacing a definition the
  // operator can neither toggle nor find in the registry. Intersect the
  // manifest declarations with the live-registry id set so the panel reflects
  // only live capabilities (the manifest decl is still the edit-form seed,
  // since the registry node omits `tools` / `requires`). When the registry
  // hasn't loaded yet (or is scope-filtered to empty) we don't blank the panel.
  const liveCapIds: Set<string> = useMemo(
    () => new Set(capabilities.map((c) => c.id)),
    [capabilities],
  )
  const liveManifestCaps: ManifestCapabilityDecl[] = useMemo(
    () =>
      liveCapIds.size === 0
        ? manifestCaps
        : manifestCaps.filter((c) => liveCapIds.has(c.id)),
    [manifestCaps, liveCapIds],
  )

  // POLR-2 — flatten the pending-approval map to capId → revisionId for the
  // tree's per-node "pending approval" badge.
  const pendingApprovalRevisionIds: Record<string, string> = useMemo(() => {
    const out: Record<string, string> = {}
    for (const [capId, pa] of Object.entries(pendingApprovals)) {
      out[capId] = pa.revisionId
    }
    return out
  }, [pendingApprovals])

  const invalidateList = () => qc.invalidateQueries({ queryKey: listKey })

  // PUT an explicit override. Two-phase: the first call produces the cascade
  // preview the confirm dialog renders; the actual commit also happens via
  // this same PUT (the backend commits on the first call, so the dialog is a
  // post-hoc cascade *notice* — we re-affirm the operator's intent and, if
  // they cancel a parent-OFF that cascaded, immediately reset it).
  const toggleMut = useMutation({
    mutationFn: ({ cap, enabled }: { cap: CapabilityNode; enabled: boolean }) =>
      api.capabilities.toggle(
        tenantId,
        agentName,
        scopingDimensionSchema.parse(scopingDimension),
        scopeValue,
        cap.id,
        enabled,
      ),
    onMutate: ({ cap }) => setMutatingCapId(cap.id),
    onSuccess: (outcome, { cap, enabled }) => {
      // POLR-2: Operator → 202 `queued_awaiting_approval`. The toggle was NOT
      // applied — there is no cascade preview and no new effective set. Record
      // the pending revision and DO NOT flip the toggle or claim success.
      if (isCapabilityToggleQueued(outcome)) {
        setPendingApprovals((prev) => ({
          ...prev,
          [cap.id]: { capId: cap.id, revisionId: outcome.revision_id },
        }))
        toast.info(
          `${cap.display ?? cap.id} change submitted for approval · Revision #${outcome.revision_id.slice(0, 8)}`,
        )
        // Re-fetch so the toggle snaps back to the (unchanged) effective state.
        invalidateList()
        return
      }
      // Owner+ fast path (200 `applied_live`): applied immediately. Any prior
      // pending-approval notice for this cap is now resolved.
      setPendingApprovals((prev) => {
        if (!prev[cap.id]) return prev
        const next = { ...prev }
        delete next[cap.id]
        return next
      })
      const cascades =
        outcome.side_effects.descendants_now_effective_off.length +
        outcome.side_effects.dependents_now_effective_off.length
      if (cascades > 0) {
        // Surface the cascade to the operator.
        setPendingToggle({ cap, enabled, preview: outcome })
      } else {
        toast.success(`${cap.display ?? cap.id} ${enabled ? "enabled" : "disabled"}`)
      }
      invalidateList()
    },
    onError: (e: Error) => toast.error(e.message),
    onSettled: () => setMutatingCapId(null),
  })

  const resetMut = useMutation({
    mutationFn: (cap: CapabilityNode) =>
      api.capabilities.resetOverride(
        tenantId,
        agentName,
        scopingDimensionSchema.parse(scopingDimension),
        scopeValue,
        cap.id,
      ),
    onMutate: (cap) => setMutatingCapId(cap.id),
    onSuccess: (_data, cap) => {
      toast.success(`${cap.display ?? cap.id} reset to default`)
      invalidateList()
    },
    onError: (e: Error) => toast.error(e.message),
    onSettled: () => setMutatingCapId(null),
  })

  const handleToggle = (cap: CapabilityNode, enabled: boolean) => {
    if (!hasScope) {
      toast.error("Pick a scope to toggle capabilities. The agent-wide view is read-only.")
      return
    }
    setSelectedCapId(cap.id)
    toggleMut.mutate({ cap, enabled })
  }

  const handleReset = (cap: CapabilityNode) => {
    if (!hasScope) return
    setSelectedCapId(cap.id)
    resetMut.mutate(cap)
  }

  // "Undo" a cascading toggle the operator decided against: reset the cap we
  // just changed back to its prior override (which, for a fresh override, is
  // a DELETE of the override).
  const undoCascade = () => {
    if (!pendingToggle) return
    resetMut.mutate(pendingToggle.cap)
    setPendingToggle(null)
  }

  // After a definition push (add/edit/remove), refresh the manifest seed and
  // the capability list so the tree reflects the new revision once applied.
  const afterPush = (outcome: { state: string; revisionId: string }) => {
    refetchManifest()
    invalidateList()
    qc.invalidateQueries({ queryKey: ["project-manifest", wsId, pId] })
    const human = outcome.state.replace(/_/g, " ")
    toast.success(
      outcome.state === "applied"
        ? "Capability applied — it's now in the tree."
        : `Revision ${human}. Approve it under Change reviews to apply.`,
    )
  }

  // Remove = push the manifest WITHOUT the target capability via the same
  // pushToken → push flow the editor uses. We merge here (not in the editor)
  // because a remove has no form.
  const removeMut = useMutation({
    mutationFn: async (capId: string) => {
      const current = await api.revisions.currentManifest(wsId, pId)
      const merged = removeCapability(current.manifest_json, capId)
      const mergedYaml = yaml.dump(merged, { noRefs: true, lineWidth: -1 })
      const tokenResp = await api.revisions.pushToken(agentId)
      return api.revisions.push(
        {
          manifest_yaml: mergedYaml,
          parent_revision_id: current.revision_id,
          proposed_via: "console",
          source_system: "manual",
        },
        tokenResp.token,
      )
    },
    onSuccess: (resp) => {
      afterPush({ state: resp.state, revisionId: resp.revision_id })
      setRemoveTarget(null)
    },
    onError: (e: Error) => {
      toast.error(e.message)
      setRemoveTarget(null)
    },
  })

  const openAddEditor = () => {
    setEditingDecl(null)
    setEditorOpen(true)
  }

  const errMsg = (error as Error | undefined)?.message ?? ""
  const isNoScopingDim = errMsg.includes("no_scoping_dimension_declared")

  return (
    <div className="flex flex-col gap-4 min-h-full" data-testid="capability-manager">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-border/30">
        {showHeading ? (
          <div className="flex flex-col gap-0.5">
            <div className="flex items-center gap-2">
              <Boxes className="size-4 text-muted-foreground" aria-hidden />
              <h1 className="text-base font-semibold text-foreground">Capabilities</h1>
            </div>
            <p className="text-body text-fg-secondary" data-testid="capabilities-subtitle">
              {CAPABILITIES_SUBTITLE}
            </p>
          </div>
        ) : (
          <p className="text-body text-fg-secondary" data-testid="capabilities-subtitle">
            {CAPABILITIES_SUBTITLE}
          </p>
        )}
        <div className="flex items-center gap-2">
          {scopingDimension && agentName && (
            <ScopeSelector
              agentId={agentId}
              dimension={scopingDimension}
              value={scopeValue}
              onChange={(v) => {
                setScopeValue(v)
                setSelectedCapId(null)
                // Pending-approval notices are scope-specific; clear them when
                // the operator switches scope.
                setPendingApprovals({})
              }}
            />
          )}
          {isOperator && agentId && (
            <Button
              size="sm"
              data-testid="add-capability-btn"
              onClick={openAddEditor}
            >
              <Plus className="size-4" aria-hidden /> Add capability
            </Button>
          )}
        </div>
      </div>

      {!hasScope && (
        <p
          data-testid="capabilities-default-notice"
          className="text-xs text-fg-secondary"
        >
          Showing the agent-wide defaults (read-only). Pick a customer to see
          and switch their capabilities.
        </p>
      )}

      {isLoading ? (
        <div className="space-y-2" aria-busy="true" data-testid="capabilities-loading">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-11 bg-muted/20 animate-pulse rounded-none" />
          ))}
        </div>
      ) : isError && !isNoScopingDim ? (
        <div
          data-testid="capabilities-error"
          role="alert"
          className="rounded-md border border-rose-500/30 bg-rose-500/10 p-4 text-body text-rose-700 dark:text-rose-300"
        >
          Failed to load capabilities. {errMsg}
        </div>
      ) : capabilities.length === 0 ? (
        <div
          data-testid="capabilities-empty"
          className="rounded-lg border border-dashed border-border bg-card px-6 py-8"
        >
          <div className="mx-auto flex max-w-lg flex-col items-center gap-4 text-center">
            <div className="flex size-12 items-center justify-center rounded-full bg-surface-2 text-fg-tertiary">
              <Boxes className="size-6" aria-hidden strokeWidth={1.75} />
            </div>
            <div className="flex flex-col gap-1">
              <p className="text-subhead font-semibold text-foreground">No capabilities yet</p>
              <p className="text-body text-fg-secondary">
                Declare a capability, then switch it on or off per customer and
                reference it in policy rules. The agent stays governed by its
                policies and MCP grants either way.
              </p>
            </div>

            {/* Example row — what a declared capability looks like once it exists. */}
            <div
              data-testid="capabilities-empty-example"
              aria-label="Example capability"
              className="flex w-full items-center gap-3 rounded-md border border-border bg-surface-2 px-3 py-2 text-left"
            >
              <Switch checked disabled aria-label="Example: Refunds enabled" />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-body font-medium text-foreground">Refunds</span>
                  <code className="font-mono text-meta text-fg-tertiary">cap.refunds</code>
                </div>
                <p className="truncate text-meta text-fg-secondary">
                  Lets the agent issue refunds for this customer.
                </p>
              </div>
              <span className="shrink-0 text-meta text-fg-tertiary">Example</span>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-2">
              {isOperator && agentId && (
                <Button
                  size="sm"
                  data-testid="add-capability-empty-btn"
                  onClick={openAddEditor}
                >
                  <Plus className="size-4" aria-hidden /> Add the first capability
                </Button>
              )}
              <Button
                size="sm"
                variant="outline"
                nativeButton={false}
                data-testid="capabilities-empty-policy-link"
                render={<Link href={`/workspaces/${wsId}/projects/${pId}/policies/builder`} />}
              >
                Use in a policy rule <ArrowRight className="size-3.5" aria-hidden />
              </Button>
            </div>
            <p className="text-meta text-fg-tertiary">
              Looking for the on/off flags on the agent record (web search, code
              execution, …)? Those are{" "}
              <Link
                href={`/workspaces/${wsId}/projects/${pId}/agent`}
                className="underline underline-offset-[3px] decoration-border hover:text-foreground"
              >
                Basic flags (legacy)
              </Link>{" "}
              on the Agent page.
            </p>
          </div>
        </div>
      ) : (
        <CapabilityTree
          capabilities={capabilities}
          canWrite={isOperator && hasScope}
          pendingCapId={mutatingCapId}
          pendingApprovalCapIds={pendingApprovalRevisionIds}
          onToggle={handleToggle}
          onReset={handleReset}
        />
      )}

      {/* R41 — definition management (edit / remove the manifest declarations,
          distinct from the per-scope toggles above). Operator-only.
          F-31: render the manifest declarations intersected with the live
          registry so a superseded / never-applied revision's capabilities
          don't appear as definitions the operator can't toggle. */}
      {isOperator && liveManifestCaps.length > 0 && (
        <div className="pt-2" data-testid="capability-definitions">
          <h2 className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary mb-2">
            Capability definitions
          </h2>
          <ul className="divide-y divide-border/30 rounded-md border border-border">
            {liveManifestCaps.map((cap) => (
              <li
                key={cap.id}
                data-testid={`capability-def-${cap.id}`}
                className="flex items-center justify-between gap-3 px-3 py-2"
              >
                <div className="min-w-0">
                  <span className="font-mono text-sm text-foreground">
                    {cap.id}
                  </span>
                  {cap.display && (
                    <span className="ml-2 text-xs text-muted-foreground">
                      {cap.display}
                    </span>
                  )}
                  <span className="ml-2 text-meta uppercase tracking-mono text-fg-tertiary">
                    {cap.risk}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Button
                    size="icon"
                    variant="ghost"
                    aria-label={`Edit ${cap.id}`}
                    data-testid={`edit-capability-${cap.id}`}
                    onClick={() => {
                      // Look up the manifest decl (fresh map) by node, then open.
                      setEditingDecl(cap)
                      setEditorOpen(true)
                    }}
                  >
                    <Pencil className="size-4" aria-hidden />
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    aria-label={`Remove ${cap.id}`}
                    data-testid={`remove-capability-${cap.id}`}
                    onClick={() => setRemoveTarget(cap.id)}
                  >
                    <Trash2 className="size-4" aria-hidden />
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {capabilities.length > 0 && hasScope && scopingDimension && (
        <div className="pt-2">
          <CapabilityHistory
            tenantId={tenantId}
            agentName={agentName}
            dimension={scopingDimension}
            scopeValue={scopeValue}
            capabilityId={selectedCapId}
          />
        </div>
      )}

      {/* Cascade-confirm dialog — surfaced when a toggle cascaded other caps OFF. */}
      <AlertDialog
        open={!!pendingToggle}
        onOpenChange={(open) => {
          if (!open) setPendingToggle(null)
        }}
      >
        <AlertDialogContent data-testid="capability-cascade-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingToggle?.cap.display ?? pendingToggle?.cap.id} toggled — cascade applied
            </AlertDialogTitle>
            <AlertDialogDescription>
              Toggling this capability {pendingToggle?.enabled ? "on" : "off"} changed
              the effective state of dependent capabilities. Keep the change, or
              undo it (resets this capability to its catalog default).
            </AlertDialogDescription>
          </AlertDialogHeader>
          {pendingToggle && (
            <div className="space-y-3 text-sm" data-testid="capability-cascade-list">
              {pendingToggle.preview.side_effects.descendants_now_effective_off.length > 0 && (
                <div>
                  <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary block mb-1">
                    Descendants now effective-off
                  </span>
                  <ul className="flex flex-wrap gap-1.5">
                    {pendingToggle.preview.side_effects.descendants_now_effective_off.map((id) => (
                      <li
                        key={id}
                        data-testid={`cascade-descendant-${id}`}
                        className="font-mono text-meta rounded-full border border-border bg-muted/30 px-2 py-0.5 text-muted-foreground"
                      >
                        {id}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {pendingToggle.preview.side_effects.dependents_now_effective_off.length > 0 && (
                <div>
                  <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary block mb-1">
                    Dependents now effective-off
                  </span>
                  <ul className="flex flex-wrap gap-1.5">
                    {pendingToggle.preview.side_effects.dependents_now_effective_off.map((id) => (
                      <li
                        key={id}
                        data-testid={`cascade-dependent-${id}`}
                        className="font-mono text-meta rounded-full border border-border bg-muted/30 px-2 py-0.5 text-muted-foreground"
                      >
                        {id}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel onClick={undoCascade}>Undo change</AlertDialogCancel>
            <AlertDialogAction onClick={() => setPendingToggle(null)}>
              Keep change
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* R41 — add/edit capability-definition form → manifest revision. */}
      {isOperator && agentId && (
        <CapabilityDefinitionEditor
          open={editorOpen}
          onOpenChange={setEditorOpen}
          wsId={wsId}
          projectId={pId}
          agentId={agentId}
          editing={editingDecl}
          existingCapIds={existingCapIds.filter((id) => id !== editingDecl?.id)}
          onPushed={afterPush}
        />
      )}

      {/* R41 — remove-confirm: re-pushes the manifest without the capability. */}
      <AlertDialog
        open={!!removeTarget}
        onOpenChange={(open) => {
          if (!open && !removeMut.isPending) setRemoveTarget(null)
        }}
      >
        <AlertDialogContent data-testid="capability-remove-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {removeTarget}?</AlertDialogTitle>
            <AlertDialogDescription>
              Removes <span className="font-mono">{removeTarget}</span> from the
              agent&apos;s declared capabilities. Capabilities that list it as a
              parent or in <span className="font-mono">requires</span> may be
              affected. Changes here are reviewed like policy changes before they
              take effect.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removeMut.isPending}>
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              data-testid="capability-remove-confirm"
              disabled={removeMut.isPending}
              onClick={() => {
                if (removeTarget) removeMut.mutate(removeTarget)
              }}
            >
              {removeMut.isPending ? "Removing…" : "Remove capability"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
