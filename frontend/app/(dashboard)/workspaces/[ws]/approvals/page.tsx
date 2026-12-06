"use client";

/**
 * Workspace Approvals inbox — UX overhaul W3-T6 (UX-31 / UX-39).
 *
 * Fans in, across the workspace's projects, the two things that need a human
 * decision, as two segmented tabs:
 *   * **Tool calls** — pending approval requests, as name-led
 *     `ApprovalRequestCard`s decided inline (project-scoped decide).
 *   * **Change reviews** — revisions awaiting approval; they deep-link to the
 *     signing ceremony, which enforces separation of duties.
 *
 * The gutter comes from the workspace layout's `PageContainer`.
 */

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { PageSkeleton } from "@/components/page-skeleton";
import { ErrorState } from "@/components/error-state";
import { EmptyState } from "@/components/empty-state";
import { EntityLink } from "@/components/entity-link";
import { StatusBadge } from "@/components/ui/status-badge";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ApprovalRequestCard } from "@/components/approvals/approval-request-card";
import { ApprovalsEmptyState } from "@/components/approvals/approvals-empty-state";
import { useActiveScope } from "@/hooks/use-active-scope";
import { api } from "@/lib/api";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import type { HitlRequest, Project, Revision } from "@/lib/types";
import { formatWithTz } from "@/lib/time";
import { operatorLabel } from "@/components/revisions/approval-path";

type InboxTab = "tool-calls" | "change-reviews";

export default function WorkspaceApprovalsPage() {
  const { workspaceId } = useActiveScope();
  const qc = useQueryClient();
  const wsId = workspaceId ?? "";
  const [tab, setTab] = React.useState<InboxTab>("tool-calls");

  const hitlQuery = useQuery({
    queryKey: ["approvals-hitl", wsId],
    queryFn: () => api.workspaces.hitl.list(wsId),
    enabled: Boolean(wsId),
    refetchInterval: 30_000,
  });

  const revisionsQuery = useQuery({
    queryKey: ["approvals-revisions", wsId],
    queryFn: () => api.revisions.listPending({ limit: 200 }),
    enabled: Boolean(wsId),
    refetchInterval: 30_000,
  });

  // Names for the cards. Shares the workspace agents page's project cache.
  const projectsQuery = useQuery({
    queryKey: ["projects", wsId],
    queryFn: () => api.projects.list(wsId),
    enabled: Boolean(wsId),
    staleTime: 60_000,
    retry: false,
  });
  const agentsQuery = useQuery({
    queryKey: ["agents-names", "workspace", wsId],
    queryFn: () => api.workspaces.agents.list(wsId, { limit: 200 }),
    enabled: Boolean(wsId),
    staleTime: 5 * 60_000,
    retry: false,
  });
  const projectNames = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const p of (projectsQuery.data?.projects ?? []) as Project[]) map[p.project_id] = p.name;
    return map;
  }, [projectsQuery.data]);
  const agentNames = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const a of agentsQuery.data?.agents ?? []) if (a.name) map[a.agent_id] = a.name;
    return map;
  }, [agentsQuery.data]);

  const decide = useMutation({
    mutationFn: ({ req, approved }: { req: HitlRequest; approved: boolean }) => {
      if (!req.project_id) {
        return Promise.reject(
          new Error("This request is tenant-wide — decide it from its project's Approvals page."),
        );
      }
      return api.hitl.decide(wsId, req.project_id, req.request_id, approved);
    },
    onSuccess: (_d, { approved }) => {
      toast.success(approved ? "Request approved" : "Request denied");
      void qc.invalidateQueries({ queryKey: ["approvals-hitl", wsId] });
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const hitlRequests = React.useMemo(
    () => (hitlQuery.data?.requests ?? []).filter((r) => r.status === "pending" || r.status == null),
    [hitlQuery.data],
  );
  // Filter revisions to this workspace once the backend populates workspace_id;
  // rows without it (legacy / pre-enabler) are shown rather than dropped.
  const revisions = (revisionsQuery.data ?? []).filter(
    (r: Revision) => !r.workspace_id || r.workspace_id === wsId,
  );

  const loading = hitlQuery.isLoading || revisionsQuery.isLoading;
  const anyError = hitlQuery.isError || revisionsQuery.isError;
  const total = hitlRequests.length + revisions.length;

  // No badge while loading or when either list failed: a count built on a
  // `[]` fallback would sit next to the ErrorState claiming the queue is
  // clear. When nothing is waiting the badge is neutral, not green — this
  // inbox spans projects and cannot vouch that approvals are set up in any
  // of them (UX-23; the project page owns the setup verdict).
  const status = loading || anyError ? null : total > 0 ? (
    <StatusBadge intent="warn" label={`${total} waiting`} />
  ) : (
    <StatusBadge intent="neutral" variant="dot" label="Nothing waiting" />
  );
  const tabCount = (n: number, failed: boolean) => (failed ? "" : ` (${n})`);

  return (
    <div className="flex flex-col gap-6" data-testid="approvals-inbox">
      <PageHeader
        icon={ENTITY_ICONS.approval}
        title="Approvals"
        status={status}
        description="Tool calls and change reviews waiting for a human decision across this workspace's projects."
        testId="workspace-approvals-header"
        tabs={
          <Tabs value={tab} onValueChange={(v) => setTab(v as InboxTab)}>
            <TabsList aria-label="Approval kind">
              <TabsTrigger value="tool-calls" data-testid="approvals-tab-tool-calls">
                Tool calls{tabCount(hitlRequests.length, hitlQuery.isError)}
              </TabsTrigger>
              <TabsTrigger value="change-reviews" data-testid="approvals-tab-change-reviews">
                Change reviews{tabCount(revisions.length, revisionsQuery.isError)}
              </TabsTrigger>
            </TabsList>
          </Tabs>
        }
      />

      {loading ? (
        <PageSkeleton variant="content" testId="approvals-loading" />
      ) : tab === "tool-calls" ? (
        <section data-testid="approvals-hitl-section" aria-label="Tool calls">
          {hitlQuery.isError ? (
            <ErrorState
              title="Couldn't load tool-call approvals"
              description="The approval queue didn't load. Try again in a moment."
              onRetry={() => void hitlQuery.refetch()}
            />
          ) : hitlRequests.length === 0 ? (
            <ApprovalsEmptyState testId="approvals-empty" />
          ) : (
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {hitlRequests.map((req) => {
                const projectHref = req.project_id
                  ? `/workspaces/${wsId}/projects/${req.project_id}`
                  : undefined;
                return (
                  <ApprovalRequestCard
                    key={req.request_id}
                    request={req}
                    agentName={agentNames[req.agent_id]}
                    projectName={req.project_id ? projectNames[req.project_id] ?? "Project" : null}
                    projectHref={projectHref}
                    policiesHref={projectHref ? `${projectHref}/policies` : undefined}
                    canDecide={Boolean(req.project_id)}
                    decideHint="This request is tenant-wide. Decide it from its project's Approvals page."
                    onDecide={(approved) => decide.mutateAsync({ req, approved })}
                  />
                );
              })}
            </div>
          )}
        </section>
      ) : (
        <section data-testid="approvals-revisions-section" aria-label="Change reviews">
          {revisionsQuery.isError ? (
            <ErrorState
              title="Couldn't load change reviews"
              description="The list of revisions awaiting approval didn't load. Try again in a moment."
              onRetry={() => void revisionsQuery.refetch()}
            />
          ) : revisions.length === 0 ? (
            <EmptyState
              tone="success"
              variant="page"
              title="No change reviews waiting"
              description="Policy changes that need a second person appear here until they are signed off."
              className="w-full"
              testId="approvals-revisions-empty"
            />
          ) : (
            <ul className="space-y-2">
              {revisions.map((rev) => {
                const approveHref = rev.project_id
                  ? `/workspaces/${wsId}/projects/${rev.project_id}/revisions/${rev.revision_id}/approve`
                  : null;
                const projectName = rev.project_id ? projectNames[rev.project_id] : undefined;
                return (
                  <li
                    key={rev.revision_id}
                    className="rounded-lg border border-border bg-card p-4 shadow-card"
                    data-testid={`approvals-revision-${rev.revision_id}`}
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="min-w-0 space-y-1">
                        <div className="flex min-w-0 flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-foreground">{rev.title}</span>
                          <StatusBadge
                            intent="pending"
                            label={`${rev.quorum.have}/${rev.quorum.need} approvals`}
                          />
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-fg-secondary">
                          <EntityLink kind="agent" id={rev.agent_id} name={agentNames[rev.agent_id]} />
                          {projectName && <span>in {projectName}</span>}
                          <span>{formatWithTz(rev.submitted_at)}</span>
                          <span>
                            proposed by {operatorLabel(rev.submitted_by, rev.submitted_by_display)}
                          </span>
                        </div>
                      </div>
                      {approveHref ? (
                        <Link
                          href={approveHref}
                          className="inline-flex shrink-0 items-center gap-1 text-sm font-medium text-primary underline-offset-4 hover:underline"
                          data-testid={`approvals-revision-review-${rev.revision_id}`}
                        >
                          Review &amp; approve <ArrowRight className="size-3.5" />
                        </Link>
                      ) : (
                        <span className="shrink-0 text-meta text-fg-secondary">Open from its project</span>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
