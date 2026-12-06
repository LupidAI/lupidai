/**
 * R95-8 — which agent actually enforces a project's policy.
 *
 * Mirrors the Policies editor (Task J / J-5, `policies/page.tsx`): on an
 * ENDPOINT project the engine enforces the per-device agent's policy (the
 * shield-proxy Gate-2 principal), discovered as a `<uuid>.cedar` file in the
 * project's policy list that isn't the declared project agent. Any other
 * project — or an endpoint project with no device-agent policy yet — is
 * enforced via the project agent.
 */

const UUID_CEDAR_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.cedar$/

/** Agent ids that own a policy file in the project, sorted. */
export function policyAgentIdsFrom(policies: ReadonlyArray<{ name: string }> | undefined): string[] {
  return (policies ?? [])
    .map((p) => UUID_CEDAR_RE.exec(p.name)?.[1])
    .filter((id): id is string => !!id)
    .sort()
}

export interface EnforcedAgentResolution {
  /** The device agent on an endpoint project, else null. */
  deviceAgentId: string | null
  /** The agent whose policy is enforced (default target). */
  enforcedAgentId: string
  /** Selector options — device agents first, then the project agent. */
  options: string[]
}

export function resolveEnforcedAgent(args: {
  isEndpointProject: boolean
  projectAgentId: string
  policyAgentIds: string[]
}): EnforcedAgentResolution {
  const { isEndpointProject, projectAgentId, policyAgentIds } = args
  const deviceAgentIds = isEndpointProject ? policyAgentIds.filter((id) => id !== projectAgentId) : []
  const deviceAgentId = deviceAgentIds[0] ?? null
  return {
    deviceAgentId,
    enforcedAgentId: deviceAgentId ?? projectAgentId,
    options: [...deviceAgentIds, ...(projectAgentId ? [projectAgentId] : [])],
  }
}
