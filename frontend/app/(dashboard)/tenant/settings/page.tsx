"use client"

/**
 * Tenant settings index (UX-35, UX-16).
 *
 * One grouped card per `SETTINGS_NAV` entry — Guardrails, Security, Plan
 * and (super-admin only) Platform — so the index, the sub-nav, the sidebar
 * and the command palette all agree on what exists. Cards carry one
 * distinct entity icon each (§3f), an outcome-language description, and,
 * where an existing query makes it cheap, a live status chip:
 *
 *   Governance       "Two-person approval: Off"  (warn)  / "…: On" (ok)
 *   Audit keys       "Approval key missing"      (danger)/ "Approval key active"
 *   API keys         "N active keys"
 *   Prompt blocklist "N entries"
 *
 * Status queries opt out of the global 403 boundary (`accessDenied:
 * "local"`) and only run for admins: a chip that cannot load simply does
 * not render; it never replaces the page.
 *
 * Role filtering is the nav resolver's: the Platform group is hidden for
 * everyone but a platform super-admin, so an admin is never advertised a
 * page that would deny them.
 */

import * as React from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"

import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { SectionCard } from "@/components/section-card"
import { APPROVAL_KEYS_QUERY_KEY } from "@/components/revisions/approval-key-missing-notice"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { resolveNav } from "@/lib/nav/resolve"
import type { ResolvedNavItem } from "@/lib/nav/types"
import type { Intent } from "@/lib/status"
import { hasActiveApprovalKey } from "@/lib/approval-keys"
import type { ApprovalKey, TenantSettingsRecord } from "@/lib/types"

import { keyStatus } from "./api-keys/page"
import { CurrentPlan } from "./current-plan"
import { visibleSettingsSections } from "./layout"

/** Outcome-language descriptions, keyed by `SETTINGS_NAV` item id. */
export const SETTINGS_DESCRIPTIONS: Readonly<Record<string, string>> = {
  governance: "Require a second admin to approve risky changes and fence MCP tools to what agents were granted.",
  "prompt-blocklist": "Stop known prompt-injection payloads before they reach a model.",
  classifications: "Label sensitive data so masking and policies know what to protect.",
  "compliance-profile": "Pick the regime your evidence and controls are measured against.",
  "user-tiers": "Define the tiers your agents' end users are sorted into.",
  "api-keys": "Mint, rotate and revoke the keys CLIs, CI and launchers sign in with.",
  "audit-keys": "Keep audit records tamper-evident and revision approvals signable.",
  "security-keys": "Register the passkeys and security keys you approve changes with.",
  retention: "Decide how long activity is kept before it is purged.",
  plan: "See your plan, its limits and how much of them you are using.",
  "identity-provider": "Connect the identity provider operators sign in with and map their roles.",
  siem: "Forward audit events to your SIEM and watch delivery health.",
  tenants: "Create, suspend and inspect tenants across the platform.",
}

/** Group descriptions (one line, under the section title). */
const SECTION_DESCRIPTIONS: Readonly<Record<string, string>> = {
  guardrails: "What agents may do, and what gets stopped.",
  security: "Keys and retention that keep the record trustworthy.",
  plan: "Your subscription and its limits.",
  platform: "Cross-tenant configuration for platform operators.",
}

export interface SettingsChip {
  intent: Intent
  label: string
}

interface SettingsStatus {
  loading: boolean
  chip: SettingsChip | null
}

function countLabel(n: number, singular: string, plural: string): string {
  return `${n.toLocaleString()} ${n === 1 ? singular : plural}`
}

/** Live status chips from existing, cheap queries. Admin-only; 403s stay local. */
function useSettingsStatus(enabled: boolean, tenantId: string | undefined): Record<string, SettingsStatus> {
  const on = enabled && !!tenantId
  const governance = useQuery<TenantSettingsRecord>({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId as string),
    enabled: on,
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  // W2P-T6 — read the (Admin-floor, always-200) key LIST rather than
  // `/approval-keys/current`: "no key" is a 404 there, and the browser logs
  // every 404 as a console error on each visit. This hook only runs for
  // admins, and only needs "is there an active key?". Same query key and data
  // shape as the Audit keys page's list query, so the two share the cache and
  // the mint mutation's `[APPROVAL_KEYS_QUERY_KEY, tenantId]` invalidation.
  const approvalKey = useQuery<ApprovalKey[]>({
    queryKey: [APPROVAL_KEYS_QUERY_KEY, tenantId],
    queryFn: async () => (await api.approvalKeys.list(tenantId as string)).keys,
    enabled: on,
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const apiKeys = useQuery({
    queryKey: ["tenant-api-keys"],
    queryFn: () => api.adminKeys.list(),
    enabled,
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const blocklist = useQuery({
    queryKey: ["prompt-blocklist"],
    queryFn: () => api.promptBlocklist.list(),
    enabled,
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })

  if (!enabled) return {}

  // Same definition of "active" as the API keys page (excludes revoked,
  // expired and grace-period keys) so the chip and the page never disagree.
  const activeKeys = apiKeys.data?.keys.filter((k) => keyStatus(k).label === "Active").length
  const entries = blocklist.data?.entries.length

  return {
    governance: {
      loading: governance.isPending,
      chip: governance.data
        ? governance.data.require_two_person
          ? { intent: "ok", label: "Two-person approval: On" }
          : { intent: "warn", label: "Two-person approval: Off" }
        : null,
    },
    "audit-keys": {
      loading: approvalKey.isPending,
      chip: approvalKey.isSuccess
        ? hasActiveApprovalKey(approvalKey.data)
          ? { intent: "ok", label: "Approval key active" }
          : { intent: "danger", label: "Approval key missing" }
        : null,
    },
    "api-keys": {
      loading: apiKeys.isPending,
      chip:
        activeKeys === undefined
          ? null
          : { intent: "neutral", label: countLabel(activeKeys, "active key", "active keys") },
    },
    "prompt-blocklist": {
      loading: blocklist.isPending,
      chip:
        entries === undefined
          ? null
          : { intent: "neutral", label: countLabel(entries, "entry", "entries") },
    },
  }
}

function SettingsCard({ item, status }: { item: ResolvedNavItem; status?: SettingsStatus }) {
  const Icon = item.item.icon
  const slug = item.href.split("/").pop() ?? item.id
  return (
    <Link
      href={item.href}
      className="group flex items-start gap-3 rounded-lg border border-border bg-card p-4 transition-colors hover:border-foreground/20 focus-visible:border-ring focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
      data-testid={`tenant-settings-link-${slug}`}
    >
      <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-surface-2">
        <Icon className="size-5 text-fg-secondary" strokeWidth={1.75} aria-hidden />
      </span>
      <span className="flex min-w-0 flex-1 flex-col gap-1">
        <span className="flex flex-wrap items-center gap-2">
          <span className="text-body font-medium text-foreground">{item.item.label}</span>
          {status?.chip ? (
            <StatusBadge
              intent={status.chip.intent}
              label={status.chip.label}
              variant="soft"
              size="sm"
              testId={`tenant-settings-status-${item.id}`}
            />
          ) : status?.loading ? (
            <Skeleton className="h-5 w-24" data-testid={`tenant-settings-status-${item.id}-loading`} />
          ) : null}
        </span>
        <span className="text-meta text-fg-secondary">
          {SETTINGS_DESCRIPTIONS[item.id] ?? ""}
        </span>
      </span>
    </Link>
  )
}

export default function TenantSettingsIndexPage() {
  const { role, user, isAdmin, isLoading } = useAuth()
  const sections = React.useMemo(
    () => visibleSettingsSections(resolveNav("settings", { actions: undefined, role })),
    [role],
  )
  const status = useSettingsStatus(!isLoading && isAdmin, user?.tenant_id)

  return (
    <div className="flex flex-col gap-6" data-testid="tenant-settings-index">
      <PageHeader
        icon={ENTITY_ICONS.settings}
        eyebrow="Tenant admin"
        title="Settings"
        description="Guardrails, security and plan for every workspace in this tenant."
        meta={<CurrentPlan />}
        testId="tenant-settings-header"
      />

      {isLoading ? (
        <PageSkeleton variant="content" testId="tenant-settings-index-loading" />
      ) : (
        sections.map((section) => (
          <SectionCard
            key={section.id}
            title={section.label ?? section.id}
            description={SECTION_DESCRIPTIONS[section.id]}
            testId={`tenant-settings-group-${section.id}`}
          >
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {section.items.map((item) => (
                <SettingsCard key={item.id} item={item} status={status[item.id]} />
              ))}
            </div>
          </SectionCard>
        ))
      )}
    </div>
  )
}
