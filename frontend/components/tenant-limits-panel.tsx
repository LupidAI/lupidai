"use client"

/**
 * Per-tenant feature/limit override panel for the SuperAdmin dashboard.
 *
 * Renders the resolved tier capability matrix from
 * `GET /api/v1/superadmin/tenants/:id/limits` and lets a SuperAdmin override
 * any field individually. The tier (free/starter/pro/enterprise) sets the
 * defaults; overrides written here flow into `tenant_settings.feature_overrides`
 * and apply on top of the tier matrix.
 *
 * Pre-release stance: limits are advisory by default — the backend allows
 * the operation through and emits an audit event when an early-tier tenant
 * breaches a cap. The "current vs limit" usage display surfaces breaches
 * before they become a billing conversation.
 *
 * The save button PATCHes the new override JSON, audit-emits
 * `TenantOverrideChanged`, and refetches so the UI reflects authoritative
 * state.
 */

import { useEffect, useMemo, useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Settings2, Save, RotateCcw, AlertCircle } from "lucide-react"
import { cn } from "@/lib/utils"

interface TierLimits {
  max_agents: number | null
  max_operators: number | null
  max_api_keys: number | null
  max_mcp_servers: number | null
  audit_retention_days: number
  allow_scoped_admin_keys: boolean
  allow_siem_export: boolean
  allow_idp_integration: boolean
  allow_policy_proposals: boolean
  allow_policy_bundles: boolean
  allow_compliance_profiles: boolean
}

interface LimitsResponse {
  tenant_id: string
  tier: string
  effective_limits: TierLimits
  raw_overrides: Record<string, unknown> | null
  usage: {
    agents: number
    operators: number
    api_keys: number
    mcp_servers: number
  }
}

const NUMERIC_FIELDS: ReadonlyArray<{
  key: keyof TierLimits
  label: string
  usageKey?: keyof LimitsResponse["usage"]
  unit?: string
  note?: string
}> = [
  { key: "max_agents",           label: "Max agents",           usageKey: "agents" },
  { key: "max_operators",        label: "Max operators",        usageKey: "operators" },
  { key: "max_api_keys",         label: "Max API keys",         usageKey: "api_keys" },
  { key: "max_mcp_servers",      label: "Max MCP servers",      usageKey: "mcp_servers" },
  // audit_retention_days is currently informational — actual retention is
  // resolved via the tenant's compliance_profile (see agentum-compliance::
  // effective_retention_days). Editing here has no operational effect today;
  // the field is shown so SuperAdmin can see the tier allocation. When
  // monetization ships, the retention engine will take max(compliance_floor,
  // this_value, override_value) to honor tier-purchased retention.
  { key: "audit_retention_days", label: "Audit retention",      unit: "days", note: "Currently controlled by compliance profile — see compliance settings" },
]

const BOOLEAN_FIELDS: ReadonlyArray<{ key: keyof TierLimits; label: string; description: string }> = [
  { key: "allow_scoped_admin_keys", label: "Scoped admin keys",     description: "Allow agent-scoped API keys" },
  { key: "allow_siem_export",       label: "SIEM export",           description: "Outbound webhook export to SIEM" },
  { key: "allow_idp_integration",   label: "IDP integration",       description: "External OIDC / SAML providers" },
  { key: "allow_policy_proposals",  label: "Policy proposals",      description: "Approval workflow for policy writes" },
  { key: "allow_policy_bundles",    label: "GitOps policy bundles", description: "Pull policies from git URL" },
  { key: "allow_compliance_profiles", label: "Compliance profiles", description: "HIPAA / GDPR / etc. profile selection" },
]

export function TenantLimitsPanel({ tenantId }: { tenantId: string }) {
  const qc = useQueryClient()

  const { data, isLoading, error } = useQuery<LimitsResponse>({
    queryKey: ["tenant-limits", tenantId],
    queryFn: async () => {
      const res = await fetch(`/api/v1/superadmin/tenants/${tenantId}/limits`, {
        credentials: "same-origin",
      })
      if (!res.ok) throw new Error(`limits fetch failed: ${res.status}`)
      return res.json()
    },
  })

  // Local edit state — separate from server state so the user can revert.
  // Map<field key, value | "default" sentinel | "unlimited" sentinel>
  const [draft, setDraft] = useState<Record<string, unknown>>({})
  const [dirty, setDirty] = useState(false)

  // Hydrate draft from server response on first load.
  useEffect(() => {
    if (data?.raw_overrides) {
      setDraft(data.raw_overrides as Record<string, unknown>)
    } else {
      setDraft({})
    }
    setDirty(false)
  }, [data])

  const saveMut = useMutation({
    mutationFn: async (overrides: Record<string, unknown>) => {
      const res = await fetch(`/api/v1/superadmin/tenants/${tenantId}/limits`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(overrides),
      })
      if (!res.ok) {
        const body = await res.text()
        throw new Error(body || `PATCH failed: ${res.status}`)
      }
      return res.json()
    },
    onSuccess: () => {
      toast.success("Tenant limits updated")
      qc.invalidateQueries({ queryKey: ["tenant-limits", tenantId] })
      setDirty(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const setDraftValue = (key: string, value: unknown) => {
    setDraft(prev => {
      const next = { ...prev, [key]: value }
      return next
    })
    setDirty(true)
  }

  const clearOverride = (key: string) => {
    setDraft(prev => {
      const next = { ...prev }
      delete next[key]
      return next
    })
    setDirty(true)
  }

  const resetAll = () => {
    setDraft({})
    setDirty(true)
  }

  if (isLoading) {
    return (
      <div className="rounded-md border border-border p-4">
        <div className="text-body text-fg-secondary">Loading plan & limits…</div>
      </div>
    )
  }
  if (error || !data) {
    return (
      <div className="rounded-md border border-destructive/40 bg-destructive/5 p-4 text-body text-destructive flex items-start gap-2">
        <AlertCircle className="h-4 w-4 mt-0.5" />
        <span>Failed to load limits: {error instanceof Error ? error.message : "unknown"}</span>
      </div>
    )
  }

  const tier = data.tier
  const effective = data.effective_limits
  const usage = data.usage

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Settings2 className="h-4 w-4 text-fg-tertiary" />
          <h2 className="text-body font-semibold tracking-tight">Plan &amp; Limits</h2>
          <span className="text-meta text-fg-tertiary">
            ({tier} tier — overrides apply per tenant)
          </span>
        </div>
        <div className="flex items-center gap-2">
          {dirty && (
            <button
              onClick={resetAll}
              className="text-meta text-muted-foreground hover:text-foreground transition-colors inline-flex items-center gap-1.5"
            >
              <RotateCcw className="h-3 w-3" /> Reset all
            </button>
          )}
          <button
            onClick={() => saveMut.mutate(draft)}
            disabled={!dirty || saveMut.isPending}
            className="text-meta px-3 py-1.5 rounded-md bg-foreground text-background hover:bg-foreground/88 transition-all disabled:opacity-40 inline-flex items-center gap-1.5"
          >
            <Save className="h-3 w-3" />
            {saveMut.isPending ? "Saving…" : "Save overrides"}
          </button>
        </div>
      </div>

      {/* ── Numeric quotas ──────────────────────────────────────────────── */}
      <div className="rounded-md border border-border divide-y divide-border/30">
        {NUMERIC_FIELDS.map(({ key, label, usageKey, unit, note }) => {
          const effectiveVal = effective[key] as number | null
          const overrideVal = draft[key]
          const hasOverride = key in draft
          const used = usageKey ? usage[usageKey] : undefined
          // Display logic: prefer explicit override, else effective.
          const displayVal = hasOverride ? overrideVal : effectiveVal
          const isUnlimited = displayVal === null
          const overLimit =
            used !== undefined && effectiveVal !== null && used >= effectiveVal
          return (
            <div key={String(key)} className="flex items-center justify-between gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-body font-medium text-fg-secondary">{label}</span>
                  {hasOverride && (
                    <span className="text-meta uppercase tracking-mono text-violet-500/80 font-semibold">
                      override
                    </span>
                  )}
                </div>
                {used !== undefined && (
                  <p className={cn(
                    "text-meta mt-0.5 font-mono",
                    overLimit ? "text-amber-500" : "text-fg-tertiary",
                  )}>
                    {used} used{effectiveVal !== null ? ` / ${effectiveVal}` : " / unlimited"}
                    {overLimit && (
                      <span className="ml-1.5 inline-flex items-center gap-1">
                        <span aria-hidden className="size-1 rounded-full bg-amber-500" />
                        <span className="uppercase tracking-[0.04em] text-eyebrow">over cap · advisory</span>
                      </span>
                    )}
                  </p>
                )}
                {note && (
                  <p className="text-meta mt-0.5 text-fg-tertiary italic">{note}</p>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  type="number"
                  min={0}
                  placeholder={isUnlimited ? "unlimited" : String(effectiveVal ?? "")}
                  value={
                    typeof overrideVal === "number"
                      ? overrideVal
                      : overrideVal === null
                        ? ""
                        : ""
                  }
                  onChange={e => {
                    const raw = e.target.value.trim()
                    if (raw === "") {
                      setDraftValue(String(key), null) // null = unlimited
                    } else {
                      setDraftValue(String(key), parseInt(raw, 10))
                    }
                  }}
                  className="w-24 h-8 px-2 rounded-md border border-border bg-background text-body font-mono text-right focus:outline-none focus:ring-1 focus:ring-primary/40"
                />
                <span className="text-meta text-fg-tertiary w-10">
                  {unit ?? ""}
                </span>
                {hasOverride ? (
                  <button
                    onClick={() => clearOverride(String(key))}
                    className="text-meta text-fg-secondary hover:text-foreground px-2 py-1 transition-colors"
                  >
                    Clear
                  </button>
                ) : (
                  <span className="text-meta text-fg-tertiary px-2 py-1 w-[3.25rem] text-center">
                    default
                  </span>
                )}
              </div>
            </div>
          )
        })}
      </div>

      {/* ── Boolean features ────────────────────────────────────────────── */}
      <div className="rounded-md border border-border divide-y divide-border/30">
        {BOOLEAN_FIELDS.map(({ key, label, description }) => {
          const effectiveVal = effective[key] as boolean
          const overrideVal = draft[key]
          const hasOverride = key in draft
          const displayVal = hasOverride ? Boolean(overrideVal) : effectiveVal
          return (
            <div key={String(key)} className="flex items-center justify-between gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-body font-medium text-fg-secondary">{label}</span>
                  {hasOverride && (
                    <span className="text-meta uppercase tracking-mono text-violet-500/80 font-semibold">
                      override
                    </span>
                  )}
                </div>
                <p className="text-meta mt-0.5 text-fg-tertiary">{description}</p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  role="switch"
                  aria-checked={displayVal}
                  onClick={() => setDraftValue(String(key), !displayVal)}
                  className={cn(
                    "relative inline-flex h-5 w-9 items-center rounded-full transition-colors",
                    displayVal ? "bg-emerald-500" : "bg-muted-foreground/30",
                  )}
                >
                  <span
                    className={cn(
                      "inline-block h-4 w-4 transform rounded-full bg-white transition-transform",
                      displayVal ? "translate-x-4" : "translate-x-0.5",
                    )}
                  />
                </button>
                {hasOverride ? (
                  <button
                    onClick={() => clearOverride(String(key))}
                    className="text-meta text-fg-secondary hover:text-foreground px-2 py-1 transition-colors"
                  >
                    Clear
                  </button>
                ) : (
                  <span className="text-meta text-fg-tertiary px-2 py-1 w-[3.25rem] text-center">
                    default
                  </span>
                )}
              </div>
            </div>
          )
        })}
      </div>

      <p className="text-meta text-fg-tertiary leading-relaxed">
        Quotas are <span className="font-semibold text-fg-tertiary">advisory</span> in
        pre-release — early adopters can exceed caps; warnings are emitted to the audit log.
        Switch to strict enforcement via <code className="font-mono">quota_enforcement_mode</code>{" "}
        in deployment config when monetization ships.
      </p>
    </div>
  )
}
