"use client"

/**
 * AgentNoPolicyBanner — F-9 surface.
 *
 * A freshly-onboarded agent has NO Cedar policy. Under `gateway_mode=enforce`
 * (or a per-agent enforce posture) that means the engine is silently
 * **deny-all**: every governed decision falls through the fence to a
 * no-policy deny (`deny_no_policy`), which masks the entire fence / grant /
 * capability stack. The operator is never told that a Cedar *permit* policy is
 * also required for governed traffic to flow.
 *
 * This banner detects the zero-policy state (the same
 * `api.policies.getForAgent` query the Policies page uses to spot an absent
 * policy) and, when there is no policy, renders a prominent warning with a
 * one-click "Install starter permit" action. The action writes a permit-all
 * Cedar policy (`permit(principal, action, resource);`) through the EXISTING
 * project policy-write path (`api.policies.updateForProject`, the same call
 * the Policies editor uses), then invalidates the shared policy query so the
 * banner clears (applied-live) — or pins a "queued for approval" notice via
 * the shared `handleProposalOutcome` helper when two-person control queues it.
 *
 * The write action is gated behind the existing admin `PermissionGate`, mirroring
 * `governance-posture-card.tsx`. We deliberately reuse the Policies page's
 * query key (`["project", pId, "policy", agentId]`) so both surfaces share the
 * same cache entry and a save on either clears the banner everywhere.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertTriangle, Loader2, ShieldPlus } from "lucide-react"

import { api } from "@/lib/api"
import { PermissionGate } from "@/components/permission-gate"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { useProjectBasePath } from "@/lib/project-path"

// The minimal permit-all Cedar policy. Allows governed traffic to flow so the
// fence / grant / capability layers become observable; the operator tightens
// from here. Mirrors the test-only permit-all referenced in the F-9 finding.
const STARTER_PERMIT = "permit(principal, action, resource);\n"

export interface AgentNoPolicyBannerProps {
  wsId: string
  pId: string
  agentId: string
}

export function AgentNoPolicyBanner({ wsId, pId, agentId }: AgentNoPolicyBannerProps) {
  const qc = useQueryClient()
  const base = useProjectBasePath()

  // Same query the Policies page uses to detect an absent policy. Shared key
  // ⇒ shared cache: invalidating here clears the Policies editor's view too.
  const { data: policyData, isLoading, isError } = useQuery({
    queryKey: ["project", pId, "policy", agentId],
    queryFn: () => api.policies.getForAgent(agentId),
    enabled: !!agentId,
  })

  const install = useMutation({
    mutationFn: () => api.policies.updateForProject(wsId, pId, agentId, STARTER_PERMIT),
    onSuccess: (raw) => {
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: "Starter permit installed",
        verbQueued: "Starter permit queued for two-person approval",
        // Only re-pull (clearing the banner) when the policy actually shipped.
        // On the queued path the agent is still deny-all until a second
        // approver acts, so leave the warning in place.
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["project", pId, "policy", agentId] })
          qc.invalidateQueries({ queryKey: ["project", pId, "policies-list"] })
        },
      })
    },
    // Errors surface inline below via `install.isError` / `install.error`.
  })

  // While the policy query is in flight, or if it errored, don't flash a
  // (possibly wrong) deny-all warning — wait for a definitive empty result.
  if (isLoading || isError) return null

  // A non-empty `policy` string means a Cedar policy IS installed → no banner.
  const hasPolicy = !!policyData?.policy && policyData.policy.trim().length > 0
  if (hasPolicy) return null

  return (
    <div
      data-testid="agent-no-policy-banner"
      className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3.5 space-y-3 animate-fade-in-up stagger-1"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="size-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
        <div className="space-y-1">
          <p className="text-body font-semibold text-amber-700 dark:text-amber-300">
            No policy installed — this agent denies everything by default.
          </p>
          <p className="text-meta text-amber-700/80 dark:text-amber-300/80 leading-relaxed">
            With no Cedar policy, every governed decision falls through to a{" "}
            <span className="font-mono">deny_no_policy</span> deny, masking the
            fence, grant, and capability layers. Install a starter permit to
            allow governed traffic, then tighten it on the{" "}
            <a
              href={`${base}/policies`}
              className="font-medium underline underline-offset-2 hover:text-amber-800 dark:hover:text-amber-200"
            >
              Policies
            </a>{" "}
            page.
          </p>
        </div>
      </div>

      <PermissionGate minRole="admin">
        <div className="flex flex-col gap-1.5">
          <button
            type="button"
            data-testid="install-starter-permit-btn"
            disabled={install.isPending}
            onClick={() => install.mutate()}
            className="inline-flex w-fit items-center gap-1.5 border border-amber-500/50 bg-amber-500/15 px-2.5 py-1.5 text-body font-medium text-amber-700 transition-colors hover:bg-amber-500/25 disabled:opacity-50 dark:text-amber-300"
          >
            {install.isPending ? (
              <Loader2 className="size-3.5 shrink-0 animate-spin" />
            ) : (
              <ShieldPlus className="size-3.5 shrink-0" />
            )}
            Install starter permit
          </button>

          {install.isError && (
            <p
              data-testid="install-starter-permit-error"
              className="text-meta text-rose-600 dark:text-rose-400"
            >
              {install.error instanceof Error
                ? install.error.message
                : "Failed to install starter permit."}
            </p>
          )}
        </div>
      </PermissionGate>
    </div>
  )
}
