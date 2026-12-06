"use client"

/**
 * Slide-in panel for overriding an inherited addon's config at project
 * scope.
 *
 * Built on shadcn `Sheet`. Three sections:
 *   1. Read-only inherited config (from `effective.inherited_config`).
 *   2. RJSF override editor, pre-populated with inherited_config.
 *   3. ConfigDiff comparing inherited → in-progress override.
 *
 * Submit PATCHes the project's addon override; "Revert to inherited"
 * (visible only when `effective.override_config !== null`) clears it
 * by PATCHing `{ enabled: null, config: {} }`.
 *
 * `data-testid`:
 *   - SheetContent:   `integration-override-drawer-${addon.id}`
 *   - save button:    `integration-override-save-${addon.id}`
 *   - revert button:  `integration-override-revert-${addon.id}`
 */

import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type { AddonCatalogEntry } from "@/lib/types"
import type { EffectiveAddonValue } from "@/components/integrations/integration-card-state"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { Button } from "@/components/ui/button"
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { ConfigForm } from "@/components/integrations/config-form"
import { ConfigDiff } from "@/components/integrations/config-diff"

export interface IntegrationOverrideDrawerProps {
  addon: AddonCatalogEntry
  workspaceId: string
  projectId: string
  effective: EffectiveAddonValue | undefined
  onClose: () => void
  onSaved: () => void
  onReverted: () => void
}

export function IntegrationOverrideDrawer({
  addon,
  workspaceId,
  projectId,
  effective,
  onClose,
  onSaved,
  onReverted,
}: IntegrationOverrideDrawerProps) {
  const queryClient = useQueryClient()
  const inherited = effective?.inherited_config ?? {}
  const initial =
    (effective?.override_config as Record<string, unknown> | null) ??
    inherited
  const [draft, setDraft] = useState<Record<string, unknown>>(
    initial as Record<string, unknown>,
  )

  // Z28-FE — both mutations route through Revisions; surface a toast
  // with a View-revision link in both outcomes.
  const saveMutation = useMutation({
    mutationFn: (cfg: Record<string, unknown>) =>
      api.addons.patchProject(workspaceId, projectId, addon.id, {
        enabled: true,
        config: cfg,
      }),
    onSuccess: (raw) => {
      handleProposalOutcome(raw, {
        wsId: workspaceId,
        pId: projectId,
        verbApplied: `${addon.name} override saved`,
        verbQueued: `${addon.name} override submitted for approval`,
        onApplied: () => {
          void queryClient.invalidateQueries({ queryKey: ["addons"] })
          onSaved()
        },
        onQueued: () => {
          void queryClient.invalidateQueries({ queryKey: ["addons"] })
          onSaved()
        },
      })
    },
  })

  const revertMutation = useMutation({
    mutationFn: () =>
      api.addons.patchProject(workspaceId, projectId, addon.id, {
        enabled: null,
        config: {},
      }),
    onSuccess: (raw) => {
      handleProposalOutcome(raw, {
        wsId: workspaceId,
        pId: projectId,
        verbApplied: `${addon.name} override reverted`,
        verbQueued: `${addon.name} revert submitted for approval`,
        onApplied: () => {
          void queryClient.invalidateQueries({ queryKey: ["addons"] })
          onReverted()
        },
        onQueued: () => {
          void queryClient.invalidateQueries({ queryKey: ["addons"] })
          onReverted()
        },
      })
    },
  })

  const hasOverride =
    effective?.override_config !== null &&
    effective?.override_config !== undefined

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        side="right"
        className="w-[600px] sm:max-w-[600px] overflow-y-auto"
        data-testid={`integration-override-drawer-${addon.id}`}
      >
        <SheetHeader>
          <SheetTitle>Override {addon.name} at project</SheetTitle>
          <SheetDescription>
            Project-level overrides take precedence over workspace +
            tenant configurations.
          </SheetDescription>
        </SheetHeader>

        <div className="flex flex-col gap-6 py-4">
          <section data-testid={`integration-override-inherited-${addon.id}`}>
            <h3 className="mb-2 text-sm font-medium">
              Inherited from {effective?.source ?? "catalog"}
            </h3>
            <pre className="overflow-auto rounded-md border bg-muted/30 p-3 text-xs">
              {JSON.stringify(inherited, null, 2)}
            </pre>
          </section>

          <section>
            <h3 className="mb-2 text-sm font-medium">
              Your project override
            </h3>
            <ConfigForm
              addon={addon}
              initialConfig={draft}
              submitLabel="Save override"
              onSave={(cfg) => {
                setDraft(cfg)
                saveMutation.mutate(cfg)
              }}
              onCancel={onClose}
            />
          </section>

          <section data-testid={`integration-override-diff-${addon.id}`}>
            <h3 className="mb-2 text-sm font-medium">What changes</h3>
            <ConfigDiff
              before={inherited as Record<string, unknown>}
              after={draft}
            />
          </section>
        </div>

        <SheetFooter>
          {hasOverride && (
            <Button
              variant="ghost"
              onClick={() => revertMutation.mutate()}
              disabled={revertMutation.isPending}
              data-testid={`integration-override-revert-${addon.id}`}
            >
              {revertMutation.isPending
                ? "Reverting…"
                : "Revert to inherited"}
            </Button>
          )}
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            onClick={() => saveMutation.mutate(draft)}
            disabled={saveMutation.isPending}
            data-testid={`integration-override-save-${addon.id}`}
          >
            {saveMutation.isPending ? "Saving…" : "Save override"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
