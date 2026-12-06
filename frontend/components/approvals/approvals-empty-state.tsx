"use client"

/**
 * ApprovalsEmptyState (UX overhaul W3-T6, UX-23 / UX-31) — the honest empty
 * state for the tool-call Approvals queue.
 *
 * Two branches:
 *   * **Not set up** — the Approvals add-on is off, or no policy in the
 *     project holds an action for approval (`require_hitl`). Says so and
 *     offers the next step instead of a calm "all resolved". Title,
 *     description and buttons agree per sub-case (see `approvalsSetupCase`):
 *       - `addon-off`: add-on off and a rule exists, or the rule scan was
 *         incomplete. Title "Approvals add-on is off"; the only action is
 *         "Turn on the Approvals add-on" (never "add a rule": one may exist).
 *       - `addon-off-no-rule`: add-on off and the scan positively found no
 *         rule. Both actions; turning the add-on on is primary.
 *       - `no-rule`: add-on on, no rule. "Add an approval rule" only.
 *   * **Clear** — approvals are wired and nothing is waiting: a success
 *     state, with the last decision time when the caller knows it.
 *
 * Pass `setup` when the caller knows the project's configuration (project
 * page). Without it (workspace inbox, which spans projects) the component
 * renders a **neutral** clear branch with a hint that rules live per project:
 * it cannot vouch for every project's setup, so it never shows green (UX-23).
 *
 * `setup.ruleCheckUncertain` says the policy scan was incomplete (list or a
 * policy fetch failed, or the list was truncated). Then "no rule" is not a
 * fact, so the component falls back to the neutral clear branch (add-on on)
 * or the add-on-only `addon-off` case (add-on off) instead of claiming
 * nothing requires approval.
 */

import * as React from "react"

import {
  EmptyState,
  type EmptyStateActionSpec,
  type EmptyStateVariant,
} from "@/components/empty-state"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { formatLastSeen } from "@/lib/humanize"

export interface ApprovalsSetupState {
  /** `addon.policy.hitl` is enabled for the project. */
  addonEnabled: boolean
  /** At least one policy in the project carries `require_hitl`. */
  hasApprovalRule: boolean
  /** The `require_hitl` scan was incomplete; a `false` hasApprovalRule is
   *  not trustworthy. Ignored when `hasApprovalRule` is true. */
  ruleCheckUncertain?: boolean
  /** Policy builder with the approval toggle preset. */
  builderHref: string
  /** Where the add-on is switched on. */
  addonsHref: string
}

export interface ApprovalsEmptyStateProps {
  setup?: ApprovalsSetupState
  /** ISO time of the most recent decision, when the caller knows it. */
  lastDecisionAt?: string | null
  variant?: EmptyStateVariant
  testId?: string
  className?: string
}

/** True when a policy text holds at least one action for approval. */
export function policyRequiresApproval(policyText: string | null | undefined): boolean {
  return typeof policyText === "string" && /require_hitl/.test(policyText)
}

/** Which branch the empty state renders for a given setup. */
export function approvalsEmptyBranch(setup?: ApprovalsSetupState): "setup" | "clear" {
  if (!setup) return "clear"
  if (!setup.addonEnabled) return "setup"
  // Add-on on: "clear" when a rule exists, or when we can't tell (never
  // claim "no rule" off an incomplete scan).
  return setup.hasApprovalRule || setup.ruleCheckUncertain ? "clear" : "setup"
}

/** True only when both halves of the setup are positively known good. */
export function approvalsConfigured(setup?: ApprovalsSetupState): boolean {
  return Boolean(setup && setup.addonEnabled && setup.hasApprovalRule)
}

/** Which "not set up" sub-case a setup is in. Only meaningful when
 *  `approvalsEmptyBranch(setup) === "setup"`. */
export type ApprovalsSetupCase = "addon-off" | "addon-off-no-rule" | "no-rule"

export function approvalsSetupCase(setup: ApprovalsSetupState): ApprovalsSetupCase {
  if (setup.addonEnabled) return "no-rule"
  // A known rule, or a scan that can't rule one out: talk only about the
  // add-on, never ask the user to add a rule that may already exist.
  if (setup.hasApprovalRule || setup.ruleCheckUncertain) return "addon-off"
  return "addon-off-no-rule"
}

interface SetupCopy {
  title: string
  description: string
  primary: EmptyStateActionSpec
  secondary?: EmptyStateActionSpec
}

function setupCopy(setup: ApprovalsSetupState): SetupCopy {
  const enableAddon: EmptyStateActionSpec = {
    label: "Turn on the Approvals add-on",
    href: setup.addonsHref,
    testId: "approvals-empty-enable-addon",
  }
  const addRule: EmptyStateActionSpec = {
    label: "Add an approval rule",
    href: setup.builderHref,
    testId: "approvals-empty-add-rule",
  }
  switch (approvalsSetupCase(setup)) {
    case "addon-off":
      return {
        title: "Approvals add-on is off",
        description: setup.hasApprovalRule
          ? "A policy asks for approval, but the Approvals add-on is off, so calls are not held. Turn it on to start reviewing them here."
          : "The Approvals add-on is off, so calls are not held. Turn it on to start reviewing them here.",
        primary: enableAddon,
      }
    case "addon-off-no-rule":
      return {
        title: "No actions require approval yet",
        description:
          "Nothing is held for a human decision. Turn on the Approvals add-on and add a rule that requires approval so held calls land here.",
        primary: enableAddon,
        secondary: addRule,
      }
    case "no-rule":
      return {
        title: "No actions require approval yet",
        description:
          "The Approvals add-on is on, but no policy in this project holds an action for approval yet. Add a rule to start reviewing calls here.",
        primary: addRule,
      }
  }
}

export function ApprovalsEmptyState({
  setup,
  lastDecisionAt,
  variant = "page",
  testId = "approvals-empty",
  className,
}: ApprovalsEmptyStateProps) {
  const branch = approvalsEmptyBranch(setup)

  if (branch === "setup" && setup) {
    const copy = setupCopy(setup)
    return (
      <div
        data-testid={testId}
        data-branch="setup"
        data-setup-case={approvalsSetupCase(setup)}
        data-primary-action={copy.primary.testId}
        className={className}
      >
        <EmptyState
          icon={ENTITY_ICONS.approval}
          tone="neutral"
          variant={variant}
          title={copy.title}
          description={copy.description}
          primaryAction={copy.primary}
          secondaryAction={copy.secondary}
        />
      </div>
    )
  }

  const last = lastDecisionAt ? formatLastSeen(lastDecisionAt) : null
  const configured = approvalsConfigured(setup)
  const description = !setup
    ? "Held calls from every project in this workspace appear here live. Approval rules are set per project, in its Policies."
    : !configured
      ? "Held calls appear here live. We couldn't check every policy in this project for an approval rule; see Policies to confirm one exists."
      : last && last !== "Never"
        ? `Held calls appear here live. Last decision ${last}.`
        : "Held calls appear here live. Approving releases the call; denying returns a refusal to the agent."

  // Green only when the project is positively known to be wired up; the
  // workspace inbox and an uncertain scan stay neutral (UX-23).
  return (
    <div
      data-testid={testId}
      data-branch="clear"
      data-configured={configured ? "true" : "false"}
      className={className}
    >
      <EmptyState
        icon={ENTITY_ICONS.approval}
        tone={configured ? "success" : "neutral"}
        variant={variant}
        title="No calls waiting"
        description={description}
      />
    </div>
  )
}
