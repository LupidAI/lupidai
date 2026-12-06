"use client"

/**
 * Derive the operator's current onboarding step from server
 * state (workspaces + first-project + agent_id) rather than local
 * storage. The banner combines this with `useOnboardingState()` so a
 * "dismissed" flag wins, but otherwise the inferred step drives both
 * the copy and the CTA target.
 *
 * Onboarding is COMPLETE once the agent is registered (the project has an
 * `agent_id`). Configuring recommended integrations is optional, not an
 * onboarding gate — treating "no project-scope add-on configured yet" as an
 * incomplete onboarding step wrongly pinned a "Step 3 of 3 — Configure
 * recommended integrations" bar above fully-registered, active agents
 * (ENGINE-LIVE-ASSESSMENT 2026-06-21 / OVERVIEW-P0). So once an agent is
 * onboarded we return "done"; the operator can still reach Integrations from
 * the project nav at any time.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

import type { OnboardingStep } from "./use-onboarding-state"

export interface InferredOnboardingStep {
  /** `null` while we're still loading server state. */
  step: OnboardingStep | null
  loading: boolean
  targetWsId: string | null
  targetProjectId: string | null
}

export function useInferredOnboardingStep(): InferredOnboardingStep {
  const ws = useQuery({
    queryKey: ["workspaces", "list"],
    queryFn: () => api.workspaces.list({ include: "member" }),
    staleTime: 30_000,
  })

  // Pick the FIRST workspace that already has at least one project — this
  // is the operator's primary workspace for onboarding-state purposes.
  // Falling back to `workspaces[0]` wrongly anchored the banner on
  // whichever workspace happened to sort first when a user had multiple
  // workspaces: e.g. a newly-created empty workspace would mask the
  // existence of a fully-onboarded Default Workspace, keeping the banner
  // stuck at "Step 1: Create your first project" forever (an empty
  // workspace sorting first with project_count=0 ahead of a workspace
  // with project_count=7 left the banner showing Step 1 of 3 indefinitely).
  const primaryWs =
    ws.data?.workspaces?.find((w) => (w.project_count ?? 0) > 0) ??
    ws.data?.workspaces?.[0] ??
    null
  const firstWsId = primaryWs?.workspace_id ?? null

  const projects = useQuery({
    queryKey: ["projects", firstWsId, "list"],
    queryFn: () => api.projects.list(firstWsId as string),
    enabled: firstWsId !== null,
    staleTime: 30_000,
  })

  const firstProject = projects.data?.projects?.[0] ?? null
  const firstAgentId = firstProject?.agent_id ?? null

  // Still resolving workspaces, or resolving projects for the first
  // workspace — keep the banner hidden by returning loading:true.
  if (ws.isLoading || (firstWsId !== null && projects.isLoading)) {
    return {
      step: null,
      loading: true,
      targetWsId: firstWsId,
      targetProjectId: null,
    }
  }

  if (firstProject && firstAgentId !== null) {
    // Agent is registered → onboarding is complete. Recommended-integration
    // configuration is optional and reachable from the project nav; it is not
    // an onboarding gate, so we no longer pin a "Step 3 of 3" bar above an
    // already-active agent.
    return {
      step: "done",
      loading: false,
      targetWsId: firstWsId,
      targetProjectId: firstProject.project_id,
    }
  }

  if (firstProject) {
    return {
      step: "agent",
      loading: false,
      targetWsId: firstWsId,
      targetProjectId: firstProject.project_id,
    }
  }

  return {
    step: "project",
    loading: false,
    targetWsId: firstWsId,
    targetProjectId: null,
  }
}
