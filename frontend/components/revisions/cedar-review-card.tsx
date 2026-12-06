/**
 * Task I — review card for a CedarPolicy revision on the detail page:
 * the plain-language semantic summary first, then the unified Cedar diff.
 * Data: `GET /revisions/:id/diff` (`semantic` + the `CEDAR` block).
 */
"use client"

import { useQuery } from "@tanstack/react-query"
import { AlertTriangle } from "lucide-react"

import { api } from "@/lib/api"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import {
  AgentNamesProvider,
  CedarSemanticSummary,
  UnifiedCedarDiff,
} from "@/components/revisions/cedar-semantic-summary"
import { useProjectAgentNames } from "@/hooks/use-project-agent-names"
import type { RevisionDiffResponse } from "@/lib/types"

export function CedarReviewCard({
  wsId,
  projectId,
  revisionId,
}: {
  wsId: string
  projectId: string
  revisionId: string
}) {
  const diffQ = useQuery<RevisionDiffResponse>({
    queryKey: ["revision-diff", wsId, projectId, revisionId],
    queryFn: () => api.revisions.diff(wsId, projectId, revisionId),
    staleTime: 30_000,
  })

  const agentNames = useProjectAgentNames(wsId, projectId)
  const semantic = diffQ.data?.semantic
  const cedarBlock = diffQ.data?.blocks.find((b) => b.kind === "CEDAR")

  return (
    <Card data-testid="cedar-review-card" className="bg-card">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-medium">What this change does</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {diffQ.isLoading ? (
          <Skeleton className="h-16 w-full" />
        ) : diffQ.isError || !semantic ? (
          <p className="flex items-center gap-2 text-sm text-muted-foreground" data-testid="cedar-review-error">
            <AlertTriangle className="size-4 text-amber-600" />
            {diffQ.error instanceof Error
              ? `Could not load the change summary: ${diffQ.error.message}`
              : "Could not load the change summary — open the full diff."}
          </p>
        ) : (
          <>
            <AgentNamesProvider names={agentNames}>
              <CedarSemanticSummary
                semantic={semantic}
                baseline={diffQ.data?.baseline}
                liveChangedSinceSubmit={diffQ.data?.live_changed_since_submit}
              />
            </AgentNamesProvider>
            <div className="rounded-md border border-border overflow-hidden">
              <div className="px-3 py-2 border-b border-border bg-muted/30 text-meta font-mono font-semibold text-muted-foreground">
                Cedar diff
              </div>
              <UnifiedCedarDiff
                text={cedarBlock?.unified}
                before={cedarBlock?.before}
                after={cedarBlock?.after}
              />
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
