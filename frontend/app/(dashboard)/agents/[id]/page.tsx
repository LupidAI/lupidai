"use client";

import { useEffect } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";

import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { agentPageHref } from "@/components/agent/endpoint-agent-identity";

/**
 * NAV-5 — first-class agent deep-link resolver.
 *
 * There is no canonical `/agents/:id` route (the real agent surface is the
 * project-scoped tab `/workspaces/{ws}/projects/{p}/agent`). Incident hand-off
 * (an alert/audit row references an agent_id) needs a stable URL. This thin
 * resolver looks the agent up by id (the flat GET /agents/:id, which returns
 * its owning workspace_id + project_id) and redirects to the real tab for
 * THAT agent (`?agent=`, D-2 — on an endpoint project the device agent is not
 * the project's declared agent, so the bare tab would show the wrong one); on
 * failure (unknown id / unbound agent / no access) it renders a non-crashing
 * not-found state.
 */
export default function AgentDeepLinkPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id ?? "";
  const router = useRouter();

  const { data: match, isLoading, isError } = useQuery({
    queryKey: ["agent-locate", id],
    // Flat GET /agents/:id — returns the agent's owning workspace_id +
    // project_id (search doesn't index ids, so it can't resolve this).
    queryFn: () => api.agents.getById(id),
    enabled: id.length > 0,
    retry: false,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (match?.workspace_id && match?.project_id) {
      router.replace(
        agentPageHref(
          `/workspaces/${match.workspace_id}/projects/${match.project_id}/agent`,
          match.agent_id ?? id,
        ),
      );
    }
  }, [match, router]);

  if (isLoading) {
    return (
      <div className="container mx-auto max-w-lg py-10">
        <Skeleton className="h-6 w-48 mb-3" />
        <Skeleton className="h-4 w-full" />
      </div>
    );
  }

  // Resolvable — the effect is redirecting; show a brief interstitial.
  if (match?.workspace_id && match?.project_id) {
    return (
      <div className="container mx-auto max-w-lg py-10">
        <p className="text-sm text-muted-foreground">Opening agent…</p>
      </div>
    );
  }

  // Not resolvable — never crash; offer a way back.
  return (
    <div className="container mx-auto max-w-lg py-10" data-testid="agent-deeplink-resolver">
      <h1 className="text-xl font-semibold">Agent not found</h1>
      <p className="text-sm text-muted-foreground mt-2">
        {isError
          ? "Couldn't look up that agent."
          : `No agent matching ${id.slice(0, 8)}… is visible to you.`}{" "}
        It may belong to another tenant, be decommissioned, or you may lack
        access.
      </p>
      <Link
        href="/workspaces"
        className="mt-4 inline-block text-sm font-medium text-primary hover:underline"
      >
        ← Back to workspaces
      </Link>
    </div>
  );
}
