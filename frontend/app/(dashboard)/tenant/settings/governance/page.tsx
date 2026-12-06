"use client";

import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { ConfirmActionDialog } from "@/components/confirm-action-dialog";
import { EmptyState } from "@/components/empty-state";
import { QueuedForApprovalBanner } from "@/components/governance/queued-for-approval-banner";
import { PageHeader } from "@/components/page-header";
import { PageSkeleton } from "@/components/page-skeleton";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { CatalogOverridesPanel } from "@/components/endpoint/shell/catalog-overrides-panel";
import { useAuth } from "@/hooks/use-auth";
import { useGovernanceMutation } from "@/hooks/use-governance-mutation";
import { api } from "@/lib/api";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import type { TenantSettingsRecord, UpsertTenantSettingsRequest } from "@/lib/types";
import { selfApprovalSourceNote } from "@/lib/governance";

/**
 * Governance controls (tenant guardrails).
 *
 * Surfaces the master enforcement switches:
 *   1. Require two-person approval (segregation of duties)
 *   2. MCP tool fence
 *   3. Single-operator self-approval for low-risk shell commands
 *
 * All three are enforcement-critical. Flipping one (UX-46 / UX-13, plan
 * W4-T7) never happens on a single click: the switch opens a
 * `ConfirmActionDialog` that states the before → after state, the plain
 * consequence, whether the change applies now or waits for a second
 * approver, and asks for a reason. Whether it queues is the SERVER's answer
 * (`allow_self_approve_low_risk_shell_change_requires_approval`), not the
 * `require_two_person` flag: every one of these switches is an
 * EnforcementCriticalSetting, which never takes the self-approve fast path,
 * so any tenant with an agent queues them even with two-person approval off.
 * When queued the backend returns 202 and the change is NOT live until a
 * different operator approves it. We render
 * `<QueuedForApprovalBanner>` (never a "Saved" toast) and do NOT
 * optimistically flip the switch — it stays bound to server state until the
 * query is re-fetched on an applied-live outcome.
 *
 * The page waits for `useAuth().isLoading` before deciding `isAdmin`
 * (UX-17), so an admin never sees the "requires an Admin" state first.
 */

type GovernanceField =
  | "require_two_person"
  | "mcp_fence_enabled"
  | "allow_self_approve_low_risk_shell";

interface SwitchCopy {
  label: string;
  /** How the dialog title refers to the switch: "Turn on <shortName>?". */
  shortName: string;
  description: string;
  /** Plain-words consequence for turning the switch on / off. */
  consequenceOn: string;
  consequenceOff: string;
}

const SWITCH_COPY: Record<GovernanceField, SwitchCopy> = {
  require_two_person: {
    label: "Require two-person approval",
    shortName: "two-person approval",
    description:
      "Every critical change (posture, DLP, capabilities, policies, MCP grants, these settings) must be approved by a second operator before it goes live.",
    consequenceOn:
      "Every critical change in this tenant will wait for a second operator before it applies.",
    consequenceOff:
      "Owners and admins will be able to apply lower-risk changes (capability toggles, add-ons) on their own. Policy changes, weakened protections and these settings still need a second approver.",
  },
  mcp_fence_enabled: {
    label: "MCP tool fence",
    shortName: "the MCP tool fence",
    description:
      "Deny MCP tool calls that are not explicitly granted to the agent — a default-deny fence across every enforcement plane.",
    consequenceOn:
      "MCP calls that aren't explicitly granted will be denied for every agent in the tenant.",
    consequenceOff:
      "Agents will be able to call any MCP tool that a policy doesn't explicitly deny.",
  },
  allow_self_approve_low_risk_shell: {
    label: "Self-approval for low-risk shell commands",
    shortName: "self-approval for low-risk shell commands",
    description:
      "Lets a tenant Owner approve their own change when it only adds low-risk shell commands for one agent (for example journalctl or systemctl status). Everything else still needs a second approver. Self-approved changes are badged and audited.",
    consequenceOn:
      "A tenant Owner will be able to approve their own change when it only adds low-risk shell commands for one agent.",
    consequenceOff:
      "Every shell-command change will need a second approver, including low-risk additions.",
  },
};

function stateWord(on: boolean): "On" | "Off" {
  return on ? "On" : "Off";
}

function GovernanceSwitchRow({
  tenantId,
  field,
  checked,
  note,
  queued,
}: {
  tenantId: string;
  field: GovernanceField;
  checked: boolean;
  note?: string;
  /**
   * Whether a change to this switch waits for a second approver. Comes from
   * the server's `allow_self_approve_low_risk_shell_change_requires_approval`
   * (all three switches are EnforcementCriticalSetting, so the same answer
   * holds for each) — NOT from `require_two_person`, which the backend does
   * not consult for these settings.
   */
  queued: boolean;
}) {
  const qc = useQueryClient();
  const copy = SWITCH_COPY[field];
  // The value the operator asked for; `null` while no dialog is open.
  const [proposed, setProposed] = useState<boolean | null>(null);

  const mutation = useGovernanceMutation({
    mutationFn: (next: boolean) =>
      api.tenantSettings.upsertGoverned(
        tenantId,
        // Send ONLY this one critical field — mixing critical + non-critical
        // fields in a single PUT is rejected 400 by the backend.
        { [field]: next } as UpsertTenantSettingsRequest,
      ),
    onSuccess: (data) => {
      // Applied live (agentless tenant / non-queued path): reflect the new
      // value. Queued: leave the query untouched so the switch does not flip.
      if (data.outcome === "applied_live") {
        void qc.invalidateQueries({ queryKey: ["tenant-settings", tenantId] });
      }
    },
  });

  // G-3: axe `aria-toggle-field-name` — the switch has no text node of its
  // own, so it needs an explicit accessible name wired to the card's title.
  const titleId = `governance-switch-${field}-title`;
  const next = proposed ?? !checked;

  return (
    <div
      className="rounded-lg border border-border bg-card p-4"
      data-testid={`governance-switch-${field}`}
    >
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div id={titleId} className="text-body font-medium text-foreground">
            {copy.label}
          </div>
          <div className="text-meta text-fg-secondary">{copy.description}</div>
          {note ? (
            <div
              className="mt-1 text-meta text-fg-tertiary"
              data-testid={`governance-switch-${field}-note`}
            >
              {note}
            </div>
          ) : null}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <span
            className="w-7 text-right text-meta font-medium tabular-nums text-fg-secondary"
            data-testid={`governance-switch-${field}-state`}
            aria-hidden
          >
            {stateWord(checked)}
          </span>
          <Switch
            checked={checked}
            disabled={mutation.isPending}
            // Never flips on its own: the dialog below owns the write.
            onCheckedChange={(value: boolean) => setProposed(value)}
            aria-labelledby={titleId}
            data-testid={`governance-switch-${field}-control`}
          />
        </div>
      </div>
      {mutation.queuedRevisionId ? (
        <QueuedForApprovalBanner
          className="mt-3"
          revisionId={mutation.queuedRevisionId}
        />
      ) : null}
      {mutation.isError ? (
        <p
          className="mt-3 text-meta text-[var(--status-danger-fg)]"
          data-testid={`governance-switch-${field}-error`}
        >
          {mutation.error.message}
        </p>
      ) : null}

      <ConfirmActionDialog
        open={proposed !== null}
        onOpenChange={(open) => {
          if (!open) setProposed(null);
        }}
        title={`Turn ${next ? "on" : "off"} ${copy.shortName}?`}
        consequence={[
          <span key="state">
            <span className="font-medium text-foreground">{copy.label}</span>:{" "}
            {stateWord(checked)} →{" "}
            <span className="font-medium text-foreground">{stateWord(next)}</span>
          </span>,
          next ? copy.consequenceOn : copy.consequenceOff,
        ]}
        confirmLabel={`Turn ${next ? "on" : "off"}`}
        tone="warning"
        applies={queued ? "queued" : "now"}
        requireReason={{
          // The reason is not yet sent with the write (upsertGoverned has no
          // reason field), so make no promise about who will see it.
          placeholder: "Why are you changing this?",
        }}
        pending={mutation.isPending}
        onConfirm={() => mutation.mutateAsync(next)}
        testId={`governance-switch-${field}-confirm`}
      />
    </div>
  );
}

function AdminOnly() {
  return (
    <EmptyState
      tone="locked"
      variant="panel"
      title="Admin access required"
      description="Only a tenant Owner or Admin can view and change these enforcement switches. Ask a tenant owner to grant the Admin role."
      testId="governance-admin-only"
    />
  );
}

export default function GovernanceControlsPage() {
  const { user, isAdmin, isLoading: authLoading } = useAuth();
  const tenantId = user?.tenant_id;
  const enabled = !authLoading && isAdmin && Boolean(tenantId);

  const { data, isLoading } = useQuery<TenantSettingsRecord>({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId!),
    enabled,
    staleTime: 60_000,
  });

  const twoPersonOn = data?.require_two_person ?? false;
  // Whether a change to any of these switches queues for a second approver.
  // The backend decides this per tenant (any tenant with an agent queues
  // every EnforcementCriticalSetting change, regardless of
  // `require_two_person`) and reports it on the settings record. Missing
  // counts as queued so the page fails closed.
  const queued = data?.allow_self_approve_low_risk_shell_change_requires_approval !== false;
  const description = authLoading || !isAdmin || isLoading
    ? "Master enforcement switches for every workspace in this tenant."
    : queued
      ? "Master enforcement switches. Changes wait for a second operator to approve them before they apply."
      : "Master enforcement switches. Changes apply as soon as you confirm them.";

  return (
    <div className="flex flex-col gap-6" data-testid="governance-controls">
      <PageHeader
        icon={ENTITY_ICONS.governance}
        eyebrow="Tenant admin"
        title="Governance controls"
        description={description}
        testId="governance-header"
      />

      {authLoading ? (
        <PageSkeleton variant="content" testId="governance-loading" />
      ) : !isAdmin ? (
        <AdminOnly />
      ) : (
        <>
          {isLoading || !tenantId ? (
            <div className="space-y-3" data-testid="governance-switches-loading">
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-20 w-full" />
            </div>
          ) : (
            <div className="space-y-3">
              <GovernanceSwitchRow
                tenantId={tenantId}
                field="require_two_person"
                checked={twoPersonOn}
                queued={queued}
              />
              <GovernanceSwitchRow
                tenantId={tenantId}
                field="mcp_fence_enabled"
                checked={data?.effective_mcp_fence_enabled ?? false}
                queued={queued}
              />
              <GovernanceSwitchRow
                tenantId={tenantId}
                field="allow_self_approve_low_risk_shell"
                note={selfApprovalSourceNote(data)}
                checked={data?.allow_self_approve_low_risk_shell ?? false}
                queued={queued}
              />
            </div>
          )}
          <CatalogOverridesPanel />
        </>
      )}
    </div>
  );
}
