"use client"

/**
 * Infra project landing page (W3-S5 stub).
 *
 * Cloned from `EndpointProjectHome` but stubbed: the endpoint coverage panel
 * + conversations timeline are replaced with a placeholder card and an
 * enrol/install CTA. Infra ≈ Agent for this slice — the W3-S1 backend landed
 * `ProjectKind::Infra` behaving like Agent, and the real fleet install flow
 * arrives with W3-S3 enrol.
 *
 * Rendered as the project home (`/workspaces/[ws]/projects/[p]`) when
 * `project.kind === "infra"` (see the kind-fork in `page.tsx`).
 *
 * Data-testids that remain stable for downstream e2e:
 *   - `project-home-<slug>`   (matches AgentProjectHome / EndpointProjectHome
 *                              convention so all three share the same locator)
 *   - `infra-project-home`
 *   - `infra-project-kind-badge`
 *   - `infra-project-install-cta`
 */

import { Boxes, Settings, ShieldOff } from "lucide-react"
import Link from "next/link"

import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"
import type { Project } from "@/lib/types"

interface Props {
  project: Project
  workspaceId: string
}

export function InfraProjectHome({ project, workspaceId }: Props) {
  const wsBase = `/workspaces/${workspaceId}/projects/${project.project_id}`
  const scope = { kind: "project" as const, id: project.project_id }

  return (
    <section
      className="flex flex-col gap-6"
      data-testid={`project-home-${project.slug}`}
      data-project-home="infra"
      data-project-id={project.project_id}
    >
      <div
        data-testid="infra-project-home"
        data-project-id={project.project_id}
        className="flex flex-col gap-6"
      >
        <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-meta font-mono text-fg-secondary">
              <span>Project · {project.slug}</span>
              <span aria-hidden>·</span>
              <span
                className="inline-flex items-center gap-1 rounded-sm bg-accent/40 px-1.5 py-0.5 text-xs"
                data-testid="infra-project-kind-badge"
              >
                <Boxes className="size-3" aria-hidden />
                infra
              </span>
              <span aria-hidden>·</span>
              <span
                className="rounded-sm bg-accent/40 px-1.5 py-0.5 text-xs"
                data-testid="project-archetype"
              >
                {project.archetype}
              </span>
            </div>
            <h1
              className="mt-1.5 flex items-center gap-2 text-xl font-semibold"
              data-testid="project-name"
            >
              {project.name}
            </h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Infra fleet — cluster & internal agents governed by the Agentum
              engine.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <ActionGate
              action="ProjectSettingsWrite"
              scope={scope}
              fallback="hide"
            >
              <Button
                variant="default"
                size="sm"
                data-testid="infra-project-install-cta"
                render={<Link href={`${wsBase}/agent`} />}
              >
                <Boxes className="size-3.5" aria-hidden />
                Install engine
              </Button>
            </ActionGate>
            <ActionGate
              action="ProjectSettingsWrite"
              scope={scope}
              fallback="hide"
            >
              <Button
                variant="outline"
                size="sm"
                data-testid="project-header-configure"
                render={<Link href={`${wsBase}/settings`} />}
              >
                <Settings className="size-3.5" aria-hidden />
                Configure
              </Button>
            </ActionGate>
            <ActionGate
              action="ProjectSettingsWrite"
              scope={scope}
              fallback="hide"
            >
              <Button
                variant="outline"
                size="sm"
                data-testid="project-header-suspend"
              >
                <ShieldOff className="size-3.5" aria-hidden />
                Suspend
              </Button>
            </ActionGate>
          </div>
        </header>

        {/* Placeholder coverage panel — the real cluster coverage view lands
            with the W3-S3 enrol work. Until then, this stub explains the
            infra plane and points the operator at the install/enrol flow. */}
        <div
          className="rounded-md border border-border bg-card p-6 flex flex-col gap-3"
          data-testid="infra-coverage-placeholder"
        >
          <div className="flex items-center gap-2 text-sm font-medium text-foreground">
            <Boxes className="size-4 text-muted-foreground" aria-hidden />
            No infra coverage yet
          </div>
          <p className="text-sm text-muted-foreground max-w-prose">
            Install the Agentum engine on your cluster or internal hosts to
            start governing this project. Coverage and activity will surface
            here once the first host reports in.
          </p>
          <div>
            <ActionGate
              action="ProjectSettingsWrite"
              scope={scope}
              fallback="hide"
            >
              <Button
                variant="outline"
                size="sm"
                data-testid="infra-coverage-install-link"
                render={<Link href={`${wsBase}/agent`} />}
              >
                Install engine
              </Button>
            </ActionGate>
          </div>
        </div>
      </div>
    </section>
  )
}
