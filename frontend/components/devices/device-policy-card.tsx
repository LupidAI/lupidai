"use client"

/**
 * D-1 — "Policy on this device".
 *
 * The device enforces its device agent's Cedar policy (shell sub-actions)
 * and governance posture, pulled by the shield-proxy as an enforcement
 * bundle. This read-only card shows that policy as it is now — live
 * revision, posture — and whether the device has fetched it (central
 * records the bundle it served on each pull; the device does not report
 * back what it applied). Editing happens on the Policies page.
 *
 * UX overhaul (W3-T8):
 *   - Rendered through `SectionCard` with a `KeyValueList`.
 *   - The policy hash (and the served bundle's hash, and the agent id) move
 *     into a collapsed "Technical details" disclosure — they are literal
 *     machine values, not something an operator reads at a glance.
 *   - The fetch line is never green: the device health banner above is the
 *     page's one status voice (UX-23), so a green "fetched" can no longer
 *     sit next to an amber "no heartbeat". A current fetch is neutral
 *     (informational); a fetch that is behind the live policy, or no fetch
 *     at all, keeps warn tone + icon (§2.3 colour means status) — the
 *     banner renders nothing when the device is healthy, so this line is
 *     the only place that state would be visible. A missing policy is
 *     also warn, because it means every command is blocked.
 *
 * Source: `Device.enforcement` from `GET /devices/:id`.
 */
import Link from "next/link"
import { ChevronRight, Clock, ShieldQuestion, TriangleAlert } from "lucide-react"

import { KeyValueList } from "@/components/ui/key-value-list"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { DeviceEnforcement } from "@/lib/types"
import { fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

interface DevicePolicyCardProps {
  /** `undefined` = older server; `null` = no device agent / lookup failed. */
  enforcement: DeviceEnforcement | null | undefined
  workspaceId: string
  projectId: string
}

function postureLabel(posture: string | null): string {
  if (posture === "observe") return "Observe"
  if (posture === "enforce") return "Enforce"
  // No per-agent override: the endpoint plane enforces.
  return "Enforce (default)"
}

type FetchState = "current" | "behind" | "never"

function fetchState(e: DeviceEnforcement): FetchState {
  if (e.fetched_current) return "current"
  return e.bundle_fetched_at ? "behind" : "never"
}

export function DevicePolicyCard({
  enforcement,
  workspaceId,
  projectId,
}: DevicePolicyCardProps) {
  const base = `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(projectId)}`
  const policiesHref = enforcement
    ? `${base}/policies?${new URLSearchParams({ agent: enforcement.agent_id }).toString()}`
    : `${base}/policies`

  return (
    <SectionCard
      title="Policy on this device"
      icon={ENTITY_ICONS.policy}
      titleAs="h2"
      description={
        enforcement
          ? `Enforced for the device agent ${enforcement.agent_name}. Commands are allowed or blocked by the shell rules on the Policies page.`
          : undefined
      }
      actions={
        <Button
          variant="outline"
          size="sm"
          render={<Link href={policiesHref} data-testid="device-policy-open-policies" />}
        >
          Open Policies
        </Button>
      }
      testId="device-policy-card"
    >
      {!enforcement ? (
        <p
          data-testid="device-policy-unavailable"
          className="flex items-start gap-2 text-body text-fg-secondary"
        >
          <ShieldQuestion className="mt-0.5 size-4 shrink-0" aria-hidden />
          Policy status is unavailable for this device right now. The Policies
          page shows the policy itself.
        </p>
      ) : (
        <PolicyFacts enforcement={enforcement} base={base} />
      )}
    </SectionCard>
  )
}

function PolicyFacts({
  enforcement: e,
  base,
}: {
  enforcement: DeviceEnforcement
  base: string
}) {
  const state = fetchState(e)
  const hasPolicy = e.has_policy && !!e.policy_hash
  return (
    <div className="space-y-3">
      <KeyValueList
        layout="stacked"
        columns={3}
        items={[
          {
            label: "Live revision",
            testId: "device-policy-live-revision",
            value: e.live_revision ? (
              <Link
                href={`${base}/revisions/${encodeURIComponent(e.live_revision.revision_id)}`}
                className="font-medium text-primary underline-offset-2 hover:underline"
              >
                #{e.live_revision.seq}
              </Link>
            ) : null,
            empty: "None yet",
          },
          {
            label: "Posture",
            testId: "device-policy-posture",
            value: postureLabel(e.governance_posture),
          },
          {
            label: "Policy",
            testId: hasPolicy ? undefined : "device-policy-hash",
            value: hasPolicy ? (
              "Live policy in place"
            ) : (
              <span className="inline-flex items-center gap-1.5 text-status-warn-fg">
                <TriangleAlert className="size-3.5 shrink-0" aria-hidden />
                No policy — every command is blocked
              </span>
            ),
          },
        ]}
      />

      <p
        data-testid="device-policy-fetch"
        data-fetch-state={state}
        className={cn(
          "flex items-start gap-2 text-body",
          state === "current" ? "text-fg-secondary" : "text-status-warn-fg",
        )}
      >
        {state === "current" ? (
          <Clock className="mt-0.5 size-4 shrink-0 text-fg-tertiary" aria-hidden />
        ) : (
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
        )}
        <span>
          {state === "current" && e.bundle_fetched_at
            ? `The device fetched the live policy ${fmtRelative(e.bundle_fetched_at)}.`
            : state === "behind" && e.bundle_fetched_at
              ? `Last fetch ${fmtRelative(e.bundle_fetched_at)} — not the live policy yet. The device picks it up on its next fetch (about 30 seconds) if it is online.`
              : "No policy fetch recorded for this device yet."}
        </span>
      </p>

      <details className="group rounded-md border border-border" data-testid="device-policy-technical">
        <summary className="flex cursor-pointer list-none items-center gap-1.5 px-3 py-2 text-meta font-medium text-fg-secondary hover:text-foreground [&::-webkit-details-marker]:hidden">
          <ChevronRight
            className="size-3.5 shrink-0 transition-transform group-open:rotate-90"
            aria-hidden
          />
          Technical details
        </summary>
        <div className="border-t border-border px-3 py-2">
          <KeyValueList
            layout="horizontal"
            items={[
              {
                label: "Policy hash",
                value: hasPolicy ? (
                  <code data-testid="device-policy-hash" className="font-mono text-meta break-all">
                    {e.policy_hash}
                  </code>
                ) : null,
                copy: hasPolicy && e.policy_hash ? e.policy_hash : undefined,
                empty: "No policy",
              },
              {
                label: "Served bundle hash",
                value: e.bundle_policy_hash,
                mono: true,
                copy: !!e.bundle_policy_hash,
                empty: "No fetch yet",
              },
              {
                label: "Device agent ID",
                value: e.agent_id,
                mono: true,
                copy: true,
              },
            ]}
          />
        </div>
      </details>
    </div>
  )
}
