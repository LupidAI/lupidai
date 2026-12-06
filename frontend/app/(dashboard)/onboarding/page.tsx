"use client"

/**
 * `/onboarding` — the get-started checklist (UX overhaul W3-T1, item 5).
 *
 * A skipped flow can be resumed from `/onboarding`. This route:
 *   1. Clears the local banner `dismissed` flag and the per-workspace
 *      checklist dismissal so both show again.
 *   2. Resolves the workspace the checklist follows (the first one with a
 *      project, else the first) via `useInferredOnboardingStep`.
 *   3. Renders the checklist inside a PageContainer — no redirect — unless
 *      every step is already done, in which case it redirects to that
 *      workspace's Home. With no workspace at all it goes to the picker.
 *
 * Lives inside the `(dashboard)/` route group, so it inherits the
 * NextAuth + `proxy.ts` HMAC gate — no additional auth guard needed.
 */

import { useEffect } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useQuery } from "@tanstack/react-query"
import { ArrowRight, ListChecks } from "lucide-react"

import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { ErrorState } from "@/components/error-state"
import { PageContainer } from "@/components/page-container"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { Button } from "@/components/ui/button"
import {
  GetStartedChecklist,
  setChecklistDismissed,
  useGetStartedProgress,
} from "@/components/onboarding/get-started-checklist"
import { useOnboardingState } from "@/hooks/use-onboarding-state"
import { useInferredOnboardingStep } from "@/hooks/use-inferred-onboarding-step"

export default function OnboardingResumePage() {
  const router = useRouter()
  const { clear, hydrated } = useOnboardingState()
  const { targetWsId, loading: inferring } = useInferredOnboardingStep()

  const workspaceQ = useQuery({
    queryKey: ["workspace", targetWsId],
    queryFn: () => api.workspaces.get(targetWsId as string),
    enabled: targetWsId !== null,
    staleTime: 30_000,
  })
  const workspace = workspaceQ.data ?? null

  const progress = useGetStartedProgress(targetWsId ?? "", {
    memberCount: workspace?.member_count ?? 0,
    enabled: targetWsId !== null,
  })

  // Resuming un-dismisses the banner and the checklist.
  useEffect(() => {
    if (!hydrated) return
    clear()
  }, [hydrated, clear])
  useEffect(() => {
    if (targetWsId) setChecklistDismissed(targetWsId, false)
  }, [targetWsId])

  const resolving = !hydrated || inferring || (targetWsId !== null && (workspaceQ.isLoading || progress.loading))

  // Nothing to set up → the workspace picker. Everything done → Home.
  useEffect(() => {
    if (resolving) return
    if (targetWsId === null) {
      router.replace("/workspaces")
    } else if (progress.complete) {
      router.replace(`/workspaces/${targetWsId}`)
    }
  }, [resolving, targetWsId, progress.complete, router])

  // The workspace lookup failed: a designed error state with a retry and a
  // way out, instead of a skeleton that never resolves (plan §2 principle 10).
  if (!resolving && targetWsId !== null && workspaceQ.isError) {
    return (
      <PageContainer width="narrow" data-testid="onboarding-resume-error">
        <ErrorState
          title="Couldn't load the workspace"
          description={
            <>
              The checklist follows this workspace, so it can&apos;t be shown
              until the workspace loads.{" "}
              <Link
                href={`/workspaces/${targetWsId}`}
                className="font-medium text-primary hover:underline"
                data-testid="onboarding-error-go-home"
              >
                Go to the workspace
              </Link>
              .
            </>
          }
          details={workspaceQ.error}
          onRetry={() => void workspaceQ.refetch()}
          testId="onboarding-error"
        />
      </PageContainer>
    )
  }

  if (resolving || targetWsId === null || progress.complete || !workspace) {
    return (
      <PageContainer width="narrow" data-testid="onboarding-resume">
        <PageSkeleton variant="page" />
      </PageContainer>
    )
  }

  return (
    <PageContainer width="narrow" data-testid="onboarding-page">
      <PageHeader
        icon={ListChecks}
        title="Get started"
        description={`Finish setting up ${workspace.name}. Each step links to where it happens.`}
        testId="onboarding-header"
        secondaryActions={
          <Button
            variant="outline"
            render={<Link href={`/workspaces/${targetWsId}`} />}
            nativeButton={false}
            data-testid="onboarding-go-home"
          >
            Go to workspace
            <ArrowRight aria-hidden />
          </Button>
        }
      />
      <GetStartedChecklist
        workspace={workspace}
        dismissible={false}
        hideWhenComplete={false}
        testId="onboarding-checklist"
      />
      <p className="flex items-center gap-1.5 text-meta text-fg-tertiary">
        <ENTITY_ICONS.workspace className="size-3.5" aria-hidden />
        Progress is inferred from what already exists in the workspace; nothing here needs saving.
      </p>
    </PageContainer>
  )
}
