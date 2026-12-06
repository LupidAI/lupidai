"use client";

/**
 * R95-3 — workspace alert deep-link resolver.
 *
 * Route: `/workspaces/[ws]/alerts/[firing_id]`. The workspace alerts list
 * (`GET /workspaces/:ws/alerts`) does not carry `project_id` on its rows, so
 * "Recent firings" rows link here. The canonical firing surface is the
 * project-scoped page `/workspaces/[ws]/projects/[p]/alerts/[firing_id]`;
 * this page reads the firing header (`GET /workspaces/:ws/firings/:id`,
 * which does return `project_id`) and redirects there. A firing with no
 * project binding (workspace-scope / legacy rows) gets a non-crashing
 * fallback with a link back to the triage queue.
 */

import { useEffect } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";

import { ArrowLeft } from "lucide-react";

import { EmptyState } from "@/components/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { ENTITY_ICONS } from "@/lib/entity-icons";

import { firingProjectId } from "../_components/labels";

export default function WorkspaceFiringResolverPage() {
  const params = useParams<{ ws: string; firing_id: string }>();
  const ws = params?.ws ?? "";
  const firingId = params?.firing_id ?? "";
  const router = useRouter();

  const { data, isLoading, isError } = useQuery({
    queryKey: ["alerts", "firing-locate", ws, firingId],
    queryFn: () => api.workspaceAlerts.firingDetail(ws, firingId),
    enabled: ws.length > 0 && firingId.length > 0,
    retry: false,
    staleTime: 60_000,
  });
  const projectId = firingProjectId(data);

  useEffect(() => {
    if (projectId) {
      router.replace(
        `/workspaces/${encodeURIComponent(ws)}/projects/${encodeURIComponent(projectId)}/alerts/${encodeURIComponent(firingId)}`,
      );
    }
  }, [projectId, router, ws, firingId]);

  if (isLoading) {
    return (
      <div>
        <Skeleton className="h-6 w-48 mb-3" />
        <Skeleton className="h-4 w-full" />
      </div>
    );
  }

  if (projectId) {
    return (
      <div>
        <p className="font-sans text-body text-fg-secondary">Opening alert…</p>
      </div>
    );
  }

  const triageHref = `/workspaces/${encodeURIComponent(ws)}/alerts?view=triage`;
  return (
    <div data-testid="firing-resolver-fallback">
      <EmptyState
        variant="page"
        icon={ENTITY_ICONS.alert}
        title={isError ? "Alert not found" : "Workspace-scope alert"}
        description={
          isError
            ? "Couldn't look up this alert. It may have been pruned, or you may not have access."
            : "This alert isn't tied to a project, so it has no project detail page. Review it in the triage queue."
        }
        primaryAction={
          <Link
            href={triageHref}
            className="inline-flex items-center gap-1.5 font-sans text-body font-medium text-primary underline-offset-4 hover:underline"
          >
            <ArrowLeft className="size-4" aria-hidden />
            Back to the triage queue
          </Link>
        }
      />
    </div>
  );
}
