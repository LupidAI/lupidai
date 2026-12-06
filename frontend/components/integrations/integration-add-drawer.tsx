"use client"

/**
 * Slide-in panel for enabling an addon at a chosen scope.
 *
 * Built on the shadcn `Sheet` primitive (NOT `Drawer` — that primitive
 * doesn't exist in this codebase). The file/component name keeps the
 * "Drawer" noun as a UX concept; the wire-level primitive is `Sheet`.
 *
 * Panel layout:
 *   - Header: icon + name + tagline.
 *   - ScopePicker filtered by `addon.allowed_scopes`.
 *   - ConfigForm (RJSF) reading `addon.config_schema`.
 *   - Dependency list — disables the "Enable" CTA when any required
 *     addon is not enabled at the target scope.
 *
 * `data-testid`:
 *   - SheetContent: `integration-add-drawer-${addon.id}`
 *   - Enable CTA:   `integration-add-enable-${addon.id}`
 */

import { useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertTriangle, Check, Send } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import type {
  AddonCatalogEntry,
  EffectiveAddonsResponse,
} from "@/lib/types"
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
import { IntegrationIcon } from "@/components/integrations/integration-icon"
import {
  ScopePicker,
  type ScopeValue,
} from "@/components/integrations/scope-picker"
import { ConfigForm } from "@/components/integrations/config-form"
import { AddonPlaneConfig } from "@/components/integrations/addon-plane-config"

export interface IntegrationAddDrawerProps {
  addon: AddonCatalogEntry
  defaultScope: ScopeValue
  initialConfig?: Record<string, unknown>
  /**
   * `"add"` — addon is not yet enabled at this scope; CTA says "Enable".
   * `"configure"` — addon is already enabled here; CTA says "Save changes"
   * and the drawer title/header is edit-shaped instead of add-shaped.
   * Defaults to `"add"` for backward-compatibility with existing callers.
   */
  mode?: "add" | "configure"
  /**
   * When set, the picker is locked to this scope and renders only the
   * matching row (read-only). Threaded through to `<ScopePicker>`. Use
   * from any page that already binds the operator to one scope (project
   * integrations page, workspace integrations page) so the picker
   * doesn't surface every project/workspace tenant-wide.
   */
  lockedScope?: ScopeValue
  onClose: () => void
  onEnabled: () => void
}

export function IntegrationAddDrawer({
  addon,
  defaultScope,
  initialConfig,
  mode = "add",
  lockedScope,
  onClose,
  onEnabled,
}: IntegrationAddDrawerProps) {
  const isConfigure = mode === "configure"
  const title = isConfigure ? `Configure ${addon.name}` : `Add ${addon.name}`
  const ctaLabel = isConfigure ? "Save changes" : "Enable"
  const ctaPendingLabel = isConfigure ? "Saving…" : "Enabling…"
  const queryClient = useQueryClient()
  const [selectedScope, setSelectedScope] = useState<ScopeValue>(
    addon.allowed_scopes.includes(defaultScope.kind)
      ? defaultScope
      : { kind: addon.allowed_scopes[0] as ScopeValue["kind"], id: "" },
  )

  // Fetch effective state at the selected scope so we can compute
  // dependency satisfaction without leaving the drawer.
  const effectiveQuery = useQuery<EffectiveAddonsResponse>({
    queryKey: [
      "addons",
      "effective",
      selectedScope.kind,
      selectedScope.id,
    ],
    queryFn: () => {
      if (selectedScope.kind === "project") {
        return api.addons.getEffective(selectedScope.id)
      }
      if (selectedScope.kind === "workspace") {
        return api.addons.getWorkspace(selectedScope.id)
      }
      return api.addons.getTenant()
    },
    enabled:
      selectedScope.kind === "tenant" || !!selectedScope.id,
  })

  const missingDeps = useMemo(() => {
    const map = effectiveQuery.data?.addons ?? {}
    return addon.requires.filter((dep) => !map[dep]?.enabled)
  }, [effectiveQuery.data, addon.requires])

  const enableMutation = useMutation({
    mutationFn: async (
      cfg: Record<string, unknown>,
    ): Promise<{ raw: unknown; wsId: string | null; pId: string | null }> => {
      if (selectedScope.kind === "project") {
        // Need the project's workspace_id; resolve via a list scan.
        // (Picker stores project_id only; cheap O(N) lookup at v1.)
        const wsList = await api.workspaces.list()
        let wsId: string | null = null
        for (const ws of wsList.workspaces) {
          const ps = await api.projects.list(ws.workspace_id)
          if (
            ps.projects.some(
              (p: { project_id: string }) =>
                p.project_id === selectedScope.id,
            )
          ) {
            wsId = ws.workspace_id
            break
          }
        }
        if (!wsId) throw new Error("workspace for project not found")
        const raw = await api.addons.patchProject(wsId, selectedScope.id, addon.id, {
          enabled: true,
          config: cfg,
        })
        return { raw, wsId, pId: selectedScope.id }
      }
      if (selectedScope.kind === "workspace") {
        const raw = await api.addons.patchWorkspace(selectedScope.id, addon.id, {
          enabled: true,
          config: cfg,
        })
        return { raw, wsId: null, pId: null }
      }
      const raw = await api.addons.patchTenant(addon.id, {
        enabled: true,
        config: cfg,
      })
      return { raw, wsId: null, pId: null }
    },
    onSuccess: ({ raw, wsId, pId }) => {
      // Z28-FE — addon patch routes through Revisions; surface a
      // toast with View link when project scope, plain toast otherwise.
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: `${addon.name} ${isConfigure ? "updated" : "enabled"}`,
        verbQueued: `${addon.name} ${isConfigure ? "update" : "enable"} submitted for approval`,
        onApplied: () => {
          void queryClient.invalidateQueries({ queryKey: ["addons"] })
          onEnabled()
        },
        // Close the drawer on the queued path too — the operator's
        // intent has been recorded and they can return via the
        // revisions list.
        onQueued: () => {
          void queryClient.invalidateQueries({ queryKey: ["addons"] })
          onEnabled()
        },
      })
    },
  })

  // R42 Part 3 — "Test delivery" for sink add-ons. The SIEM dispatcher
  // backbone exposes a tenant-scoped test route (`POST /tenant/siem/test`);
  // surface it for sink-kind add-ons when they're already enabled
  // (configure mode) so an operator can confirm delivery wiring.
  const isSink = addon.kind === "sink"
  const testMutation = useMutation({
    mutationFn: () => api.tenant.siem.test(),
    onSuccess: (res) => {
      if (res.ok) {
        toast.success(
          res.latency_ms != null
            ? `Test delivery succeeded (${res.latency_ms} ms)`
            : "Test delivery succeeded",
        )
      } else {
        toast.error(res.message ?? "Test delivery failed")
      }
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        side="right"
        className="w-[600px] sm:max-w-[600px] overflow-y-auto"
        data-testid={`integration-add-drawer-${addon.id}`}
      >
        <SheetHeader>
          <div className="flex items-center gap-3">
            <div className="rounded-md border bg-muted/50 p-2">
              <IntegrationIcon name={addon.icon_name} />
            </div>
            <div className="min-w-0">
              <SheetTitle>{title}</SheetTitle>
              <SheetDescription>{addon.tagline}</SheetDescription>
            </div>
          </div>
        </SheetHeader>

        <div className="flex flex-col gap-6 py-4">
          <ScopePicker
            addon={addon}
            value={selectedScope}
            onChange={setSelectedScope}
            restrictTo={lockedScope}
          />

          {addon.requires.length > 0 && (
            <section>
              <h3 className="mb-2 text-sm font-medium">Dependencies</h3>
              <ul className="space-y-1 text-sm">
                {addon.requires.map((dep) => {
                  const ok =
                    effectiveQuery.data?.addons?.[dep]?.enabled === true
                  return (
                    <li
                      key={dep}
                      className="flex items-center gap-2 text-xs"
                      data-testid={`integration-add-dep-${dep}`}
                    >
                      {ok ? (
                        <Check
                          className="h-3 w-3 text-emerald-600"
                          aria-hidden
                        />
                      ) : (
                        <AlertTriangle
                          className="h-3 w-3 text-amber-600"
                          aria-hidden
                        />
                      )}
                      <code className="font-mono">{dep}</code>
                      <span className="text-muted-foreground">
                        {ok ? "enabled" : "not enabled at this scope"}
                      </span>
                    </li>
                  )
                })}
              </ul>
              {missingDeps.length > 0 && (
                <p className="mt-2 text-xs text-amber-700 dark:text-amber-300">
                  Enable the missing dependencies first before adding
                  this integration.
                </p>
              )}
            </section>
          )}

          {/* Real enforcement-plane config (R42): forward-proxy / mcp-gateway
              / pii-advanced surface the live R22/R40 config; framework-hooks
              and provider-webhooks show the honest Preview notice. */}
          <AddonPlaneConfig addonId={addon.id} />

          <section>
            <h3 className="mb-2 text-sm font-medium">Configuration</h3>
            <ConfigForm
              addon={addon}
              initialConfig={initialConfig ?? {}}
              submitLabel={ctaLabel}
              onSave={(cfg) => enableMutation.mutate(cfg)}
              onCancel={onClose}
            />
          </section>
        </div>

        <SheetFooter>
          {isSink && isConfigure && (
            <Button
              variant="outline"
              onClick={() => testMutation.mutate()}
              disabled={testMutation.isPending}
              data-testid={`integration-test-delivery-${addon.id}`}
            >
              <Send className="h-4 w-4" />
              {testMutation.isPending ? "Testing…" : "Test delivery"}
            </Button>
          )}
          <Button
            variant="outline"
            onClick={onClose}
            data-testid={`integration-add-cancel-${addon.id}`}
          >
            Cancel
          </Button>
          <Button
            disabled={
              missingDeps.length > 0 ||
              enableMutation.isPending ||
              (selectedScope.kind !== "tenant" && !selectedScope.id)
            }
            onClick={() => enableMutation.mutate({})}
            data-testid={`integration-add-enable-${addon.id}`}
          >
            {enableMutation.isPending ? ctaPendingLabel : ctaLabel}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
