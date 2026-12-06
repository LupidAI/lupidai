"use client"

/**
 * Lightweight 3-step header strip for the project-creation
 * wizard. Built from scratch — `components/audit/evidence-pack-wizard.tsx`
 * is a Dialog stub, not a reusable Stepper.
 *
 * Renders numbered chips with their labels; the active chip is filled,
 * completed chips are subtle, and future chips are muted. Disabled chips
 * are non-interactive but still rendered for context.
 */

import { Check } from "lucide-react"

import { cn } from "@/lib/utils"

export interface WizardStep {
  /**
   * 1-based step index — used to derive testid and visual state.
   *
   * The union spans `1 | 2 | 3 | 4 | 5` to support the agent-onboarding
   * wizard's "Recommendations" step and the governance-mode (Agent vs
   * Endpoint) pick that sits between Basics and Identity. Additive —
   * existing 3- and 4-step consumers still typecheck.
   */
  index: 1 | 2 | 3 | 4 | 5
  label: string
  /**
   * Whether the operator may currently click this chip to jump back/
   * forward. The wizard owner gates this — usually only completed
   * steps and the current step are enabled.
   */
  enabled: boolean
}

interface WizardStepperProps {
  steps: WizardStep[]
  /**
   * 1-based index of the currently visible step. Includes 5
   * for the mode-fork step (see `WizardStep.index`).
   */
  current: 1 | 2 | 3 | 4 | 5
  onSelect?: (step: WizardStep) => void
  className?: string
}

export function WizardStepper({
  steps,
  current,
  onSelect,
  className,
}: WizardStepperProps) {
  return (
    <ol
      className={cn(
        "flex items-center gap-2 text-body font-medium select-none",
        className,
      )}
      aria-label="Wizard steps"
    >
      {steps.map((step, i) => {
        const isActive = step.index === current
        const isComplete = step.index < current
        const isFuture = step.index > current
        const interactive = step.enabled && !isActive
        return (
          <li key={step.index} className="flex items-center gap-2">
            <button
              type="button"
              disabled={!interactive}
              onClick={interactive ? () => onSelect?.(step) : undefined}
              data-testid={`wizard-step-${step.index}`}
              aria-current={isActive ? "step" : undefined}
              className={cn(
                "inline-flex h-8 items-center gap-2 rounded-md border px-2.5 text-meta",
                "transition-colors duration-150",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                isActive &&
                  "border-primary/50 bg-primary/10 text-foreground",
                isComplete &&
                  "border-border bg-muted/40 text-muted-foreground",
                isFuture &&
                  "border-border bg-transparent text-fg-tertiary",
                !interactive && "cursor-default",
                interactive && "hover:bg-accent/40 hover:text-foreground",
              )}
            >
              <span
                className={cn(
                  "inline-flex size-5 items-center justify-center rounded-full text-meta font-mono",
                  isActive &&
                    "bg-primary text-primary-foreground",
                  isComplete && "bg-foreground/85 text-background",
                  isFuture &&
                    "bg-muted text-fg-secondary",
                )}
                aria-hidden
              >
                {isComplete ? (
                  <Check className="size-3" strokeWidth={2.5} />
                ) : (
                  step.index
                )}
              </span>
              <span>{step.label}</span>
            </button>
            {i < steps.length - 1 && (
              <span
                aria-hidden
                className="h-px w-6 bg-border/60"
              />
            )}
          </li>
        )
      })}
    </ol>
  )
}
