"use client"

/**
 * Dismissible onboarding banner.
 *
 * The third step ("Configure recommended integrations") is backed by
 * `useInferredOnboardingStep` returning `"recommendations"` when the
 * agent is onboarded but no project-scope add-on has been configured.
 *
 *   Step 1 of 3: Create your first project.
 *   Step 2 of 3: Onboard your agent.
 *   Step 3 of 3: Configure recommended integrations.
 *
 * Workspace creation is NOT a banner step — a Default Workspace is
 * auto-provisioned, so the operator lands directly on it.
 */

import Link from "next/link"
import { usePathname } from "next/navigation"

import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"
import { useOnboardingState } from "@/hooks/use-onboarding-state"
import { useInferredOnboardingStep } from "@/hooks/use-inferred-onboarding-step"
import { cn } from "@/lib/utils"

interface StepCopy {
  stepNumber: 1 | 2 | 3
  title: string
  body: string
  ctaLabel: string
  href: string
}

/**
 * W3-T1 — the get-started checklist renders on `/onboarding` and at the
 * top of the workspace Home (`/workspaces/<id>`); the banner would only
 * duplicate it there, so it hides on those routes and links to the
 * checklist everywhere else.
 */
export function checklistShownOn(pathname: string | null | undefined): boolean {
  if (!pathname) return false
  if (pathname === "/onboarding" || pathname.startsWith("/onboarding/")) return true
  return /^\/workspaces\/[^/]+\/?$/.test(pathname) && !pathname.startsWith("/workspaces/new")
}

export function OnboardingBanner() {
  const pathname = usePathname()
  const { stored, dismiss, hydrated } = useOnboardingState()
  const { step: inferred, loading, targetWsId, targetProjectId } =
    useInferredOnboardingStep()

  // SSR safety — return null until the `useEffect` in
  // `useOnboardingState` has read `localStorage`, otherwise the
  // server-rendered markup ("hidden") would diverge from the first
  // client render and cause an SSR hydration mismatch.
  if (!hydrated || loading) return null
  if (checklistShownOn(pathname)) return null
  if (stored === "dismissed" || inferred === "done" || inferred === null) {
    return null
  }

  const copy: StepCopy | null = (() => {
    if (inferred === "project") {
      return {
        stepNumber: 1,
        title: "Welcome to Lupid",
        body: "Step 1 of 3: Create your first project.",
        ctaLabel: "Create project",
        href: targetWsId
          ? `/workspaces/${targetWsId}/projects/new`
          : "/workspaces",
      }
    }
    if (inferred === "agent") {
      // With atomic create, a project always has an agent, so this
      // state is effectively unreachable. Kept defensively; the CTA points at
      // the project home (the `/onboard` wizard was removed).
      return {
        stepNumber: 2,
        title: "Onboard your agent",
        body: "Step 2 of 3: Onboard your agent.",
        ctaLabel: "View project",
        href:
          targetWsId && targetProjectId
            ? `/workspaces/${targetWsId}/projects/${targetProjectId}`
            : "/workspaces",
      }
    }
    if (inferred === "recommendations") {
      // The standalone `/onboard?step=4` recommendations page was removed
      // (recommendations are now offered inside the atomic create
      // wizard). Post-create, addons are configured from the project
      // Integrations surface, which lives under the project-nested route
      // (the global `/integrations` page was deleted). `targetWsId`
      // resolves alongside `targetProjectId` in
      // `useInferredOnboardingStep`.
      return {
        stepNumber: 3,
        title: "Configure recommended integrations",
        body: "Step 3 of 3: Configure recommended integrations.",
        ctaLabel: "Configure",
        href:
          targetWsId && targetProjectId
            ? `/workspaces/${targetWsId}/projects/${targetProjectId}/integrations`
            : "/workspaces",
      }
    }
    return null
  })()

  if (!copy) return null

  return (
    <div
      data-testid={`onboarding-banner-${inferred}`}
      className={cn(
        "flex items-center justify-between gap-4 border-b border-border",
        "bg-[var(--status-info-bg)] px-4 py-3",
      )}
    >
      <div className="flex flex-col gap-0.5 min-w-0">
        <span className="text-meta font-medium text-fg-secondary">
          Step {copy.stepNumber} of 3
        </span>
        <span className="text-body font-medium text-foreground truncate">
          {copy.title}
        </span>
        <span className="text-body text-muted-foreground truncate">
          {copy.body}
        </span>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        {(() => {
          const link = (
            <Link
              href={copy.href}
              data-testid={`onboarding-banner-cta-${inferred}`}
              className={cn(
                "inline-flex h-8 items-center rounded-md bg-primary px-2.5 text-sm font-medium text-primary-foreground",
                "hover:bg-primary/90 hover:-translate-y-px hover:shadow-sm",
                "transition-all duration-150",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
              )}
            >
              {copy.ctaLabel}
            </Link>
          )

          // Gate CTAs by the action they invoke. The `"project"` step
          // links to project-create (workspace-scoped); the `"agent"` and
          // `"recommendations"` steps link to the onboard wizard
          // (project-scoped). When the relevant scope id is null
          // (fallback to `/workspaces`), skip the gate — there is no
          // scope to evaluate against.
          if (inferred === "project") {
            if (targetWsId === null) return link
            return (
              <ActionGate
                action="WorkspaceProjectCreate"
                scope={{ kind: "workspace", id: targetWsId }}
                fallback="hide"
              >
                {link}
              </ActionGate>
            )
          }
          if (targetProjectId === null) return link
          return (
            <ActionGate
              action="ProjectAgentOnboard"
              scope={{ kind: "project", id: targetProjectId }}
              fallback="hide"
            >
              {link}
            </ActionGate>
          )
        })()}
        <Button
          variant="ghost"
          size="sm"
          render={<Link href="/onboarding" />}
          nativeButton={false}
          data-testid="onboarding-banner-checklist"
        >
          Open checklist
        </Button>
        <Button
          variant="ghost"
          size="sm"
          onClick={dismiss}
          data-testid="onboarding-banner-dismiss"
        >
          Skip
        </Button>
      </div>
    </div>
  )
}
