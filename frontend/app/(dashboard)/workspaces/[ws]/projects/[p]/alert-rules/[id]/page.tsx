"use client"

/**
 * Alert-rule create / edit screen.
 *
 * `id === "new"` → create (optionally prefilled from a `?draft=` deep
 * link built on the alerts page "Create rule from this alert"). Any
 * other id → edit; the rule is fetched via React Query and handed to
 * the shared builder. Server state is React Query only.
 */

import { use } from "react"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useQuery } from "@tanstack/react-query"
import { ArrowLeft } from "lucide-react"

import { Skeleton } from "@/components/ui/skeleton"
import { ErrorState } from "@/components/error-state"
import { RuleBuilder } from "@/components/alert-rules/rule-builder"
import { api } from "@/lib/api"
import { decodeRuleDraft } from "@/lib/alert-rule-dsl"
import type { UpsertAlertRuleRequest } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"

interface PageProps {
  params: Promise<{ id: string; ws: string; p: string }>
}

export default function AlertRuleEditPage({ params }: PageProps) {
  const { id } = use(params)
  const isNew = id === "new"
  const searchParams = useSearchParams()
  const { project } = useProjectContext()

  const draft = decodeRuleDraft(searchParams.get("draft"))

  const {
    data: rule,
    isLoading,
    isError,
    error,
    refetch,
  } = useQuery({
    queryKey: ["project", project.project_id, "alert-rules", id],
    queryFn: () => api.alertRules.get(id),
    enabled: !isNew,
  })

  const initial: Partial<UpsertAlertRuleRequest> | undefined = isNew
    ? (draft ?? undefined)
    : rule
      ? {
          name: rule.name,
          enabled: rule.enabled,
          match_predicate: rule.match_predicate,
          metric: rule.metric,
          metric_arg: rule.metric_arg,
          group_by: rule.group_by,
          window_secs: rule.window_secs,
          threshold: rule.threshold,
          plane: rule.plane,
          schedule_secs: rule.schedule_secs,
          action: rule.action,
          // Carried so the builder can echo it as the
          // optimistic-concurrency token on save.
          expected_updated_at: rule.updated_at,
        }
      : undefined

  return (
    <div className="flex flex-1 flex-col gap-4 min-h-0">
      <div>
        <Link
          href={`/workspaces/${project.workspace_id}/projects/${project.project_id}/alert-rules`}
          className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
          data-testid="back-to-rules"
        >
          <ArrowLeft className="size-3.5" />
          Alert Rules
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight mt-2">
          {isNew ? "New alert rule" : "Edit alert rule"}
        </h1>
      </div>

      {!isNew && isLoading ? (
        <div className="space-y-3">
          <Skeleton className="h-10 w-72" />
          <Skeleton className="h-40 w-full" />
          <Skeleton className="h-40 w-full" />
        </div>
      ) : !isNew && isError ? (
        <ErrorState
          title="Failed to load rule"
          description={(error as Error)?.message ?? "Try refreshing."}
          onRetry={() => refetch()}
        />
      ) : (
        <>
          {/*
            Info banner shown only when editing a Lupid-managed system rule.
            The enable/disable switch + Save stay live so the operator can
            still toggle the rule; the rule-builder receives `readOnlyFields`
            to lock the name + predicate inputs (the backend would 422 on a
            name or predicate change to a system rule anyway).
          */}
          {!isNew && rule?.is_system === true && (
            <div
              role="note"
              data-testid="alert-rules-edit-system-banner"
              className="flex flex-col gap-1 rounded-md border border-[var(--ac-info-border,var(--border))] bg-[var(--ac-info-bg,var(--muted))] px-4 py-3 text-sm"
            >
              <span className="font-semibold text-foreground">
                This is a system rule managed by Lupid.
              </span>
              <span className="text-muted-foreground">
                You can toggle enabled/disabled, but cannot change its
                name or predicate. Duplicate it to make a custom variant.
              </span>
            </div>
          )}
          <RuleBuilder
            ruleId={id}
            wsId={project.workspace_id}
            pId={project.project_id}
            initial={initial}
            isEdit={!isNew}
            readOnlyFields={
              !isNew && rule?.is_system === true
                ? ["name", "predicate"]
                : undefined
            }
          />
        </>
      )}
    </div>
  )
}
