"use client"
/**
 * VG-09b-P2-S5 — per-customer + agent-level DLP config control.
 *
 * A compact popover form (visual sibling of `CustomerPostureControl`) that lets
 * an operator author a DLP config from the console instead of curling the
 * central API. Two modes, keyed on `scopeValue`:
 *
 *   - `scopeValue` ABSENT → the AGENT-LEVEL default (`scope '*'`, applies to
 *     every customer). Reads `api.agents.dlp(agentId)` / writes
 *     `api.agents.setDlp(agentId, body)`.
 *   - `scopeValue` PRESENT → the PER-CUSTOMER override. Reads
 *     `api.agents.dlpScope(agentId, scopeValue)` (the scoped GET directly — NOT
 *     a flat-list filter) / writes `api.agents.setDlpScope(...)`. Per-customer
 *     DLP can only TIGHTEN the agent default server-side; it never relaxes it.
 *
 * The form exposes only the 5 operator-tunable NON-credential PII kinds. A KIND
 * left at "inherit" is OMITTED from `per_kind` on save (absence = inherit the
 * agent default / server floor). A "Clear" button PUTs `null`, which DELETEs
 * the row (the scope falls back to inherit). Credential kinds are always
 * floor-blocked server-side and are not authorable here.
 *
 * Write gate: Admin only (`isAdmin` prop) — mirrors the backend's Admin +
 * ProjectAgentConfigure requirement on the PUT. The gate is UX-only; the server
 * is the real gate. Non-admins render nothing so we don't show a control that
 * would 403.
 */
import { useId, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ShieldAlert, Plus, Trash2 } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Popover,
  PopoverContent,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover"
import { api } from "@/lib/api"
import type { DlpConfig, DlpCustomRegex } from "@/lib/types"
import { cn } from "@/lib/utils"

/** The 5 operator-tunable NON-credential PII kinds (redact-tag form). */
const EXPOSED_KINDS = [
  "EMAIL",
  "PHONE",
  "SSN",
  "CREDIT_CARD",
  "IP_ADDRESS",
] as const
type ExposedKind = (typeof EXPOSED_KINDS)[number]

const KIND_LABEL: Record<ExposedKind, string> = {
  EMAIL: "Email",
  PHONE: "Phone",
  SSN: "SSN",
  CREDIT_CARD: "Credit card",
  IP_ADDRESS: "IP address",
}

/** Per-kind action choices. "inherit" is UI-only → omitted from `per_kind`. */
type ActionChoice = "inherit" | "observe" | "warn" | "block"
const ACTION_OPTIONS: ReadonlyArray<{ value: ActionChoice; label: string }> = [
  { value: "inherit", label: "Inherit" },
  { value: "observe", label: "Observe" },
  { value: "warn", label: "Warn" },
  { value: "block", label: "Block" },
] as const

/** `min_severity` choices. "none" is UI-only → serialised as `null`. */
type SeverityChoice = "none" | "low" | "medium" | "high" | "critical"
const SEVERITY_OPTIONS: ReadonlyArray<{
  value: SeverityChoice
  label: string
}> = [
  { value: "none", label: "None (no floor)" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "critical", label: "Critical" },
] as const

/** A custom-regex draft row (mirrors `DlpCustomRegex`, kept local for edits). */
type RegexDraft = DlpCustomRegex

interface FormState {
  perKind: Record<ExposedKind, ActionChoice>
  minSeverity: SeverityChoice
  customRegex: RegexDraft[]
}

const EMPTY_PER_KIND: Record<ExposedKind, ActionChoice> = {
  EMAIL: "inherit",
  PHONE: "inherit",
  SSN: "inherit",
  CREDIT_CARD: "inherit",
  IP_ADDRESS: "inherit",
}

/** Seed the controlled form from the config the backend returned (or null). */
function seedForm(config: DlpConfig | null | undefined): FormState {
  const perKind: Record<ExposedKind, ActionChoice> = { ...EMPTY_PER_KIND }
  if (config) {
    for (const k of EXPOSED_KINDS) {
      const a = config.per_kind?.[k]
      if (a === "observe" || a === "warn" || a === "block") {
        perKind[k] = a
      }
    }
  }
  const sev = config?.min_severity
  const minSeverity: SeverityChoice =
    sev === "low" || sev === "medium" || sev === "high" || sev === "critical"
      ? sev
      : "none"
  return {
    perKind,
    minSeverity,
    customRegex: (config?.custom_regex ?? []).map((r) => ({ ...r })),
  }
}

/** Build the PUT body from the form. Omits KINDs left at "inherit". */
function toConfig(form: FormState): DlpConfig {
  const per_kind: Record<string, "block" | "warn" | "observe"> = {}
  for (const k of EXPOSED_KINDS) {
    const a = form.perKind[k]
    if (a === "observe" || a === "warn" || a === "block") {
      per_kind[k] = a
    }
  }
  return {
    per_kind,
    min_severity: form.minSeverity === "none" ? null : form.minSeverity,
    custom_regex: form.customRegex
      // Drop half-filled rows so we never PUT an empty matcher.
      .filter((r) => r.name.trim() !== "" && r.pattern.trim() !== "")
      .map((r) => ({
        name: r.name.trim(),
        pattern: r.pattern,
        kind: r.kind.trim() || "PII",
      })),
  }
}

export interface DlpConfigControlProps {
  /** The agent whose DLP config we read/write. */
  agentId: string
  /**
   * When present → per-customer override for this raw scope value. When absent
   * → the agent-level default (`scope '*'`).
   */
  scopeValue?: string
  /**
   * Admin gate. UX-only — the server is the real gate (Admin +
   * ProjectAgentConfigure). Non-admins render nothing.
   */
  isAdmin: boolean
  /** `sm` (drill-in header) | `xs` (list-row inline). */
  size?: "sm" | "xs"
}

export function DlpConfigControl({
  agentId,
  scopeValue,
  isAdmin,
  size = "sm",
}: DlpConfigControlProps): React.JSX.Element | null {
  const queryClient = useQueryClient()
  const formId = useId()
  const isScoped = scopeValue !== undefined

  const queryKey = useMemo(
    () =>
      isScoped
        ? (["agents", agentId, "dlp", "scope", scopeValue] as const)
        : (["agents", agentId, "dlp"] as const),
    [agentId, isScoped, scopeValue],
  )

  const dlpQ = useQuery({
    queryKey,
    queryFn: () =>
      isScoped
        ? api.agents.dlpScope(agentId, scopeValue as string)
        : api.agents.dlp(agentId),
    enabled: !!agentId && isAdmin,
    staleTime: 60_000,
  })

  const [open, setOpen] = useState(false)
  const [form, setForm] = useState<FormState>(() => seedForm(null))

  // Re-seed the form from the freshest server value whenever the popover opens,
  // so a background refetch doesn't leave a stale edit behind.
  const handleOpenChange = (next: boolean) => {
    if (next) setForm(seedForm(dlpQ.data?.config))
    setOpen(next)
  }

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey })
  }

  const saveMutation = useMutation({
    mutationFn: (body: DlpConfig) =>
      isScoped
        ? api.agents.setDlpScope(agentId, scopeValue as string, body)
        : api.agents.setDlp(agentId, body),
    onSuccess: () => {
      invalidate()
      setOpen(false)
    },
  })

  const clearMutation = useMutation({
    mutationFn: () =>
      isScoped
        ? api.agents.setDlpScope(agentId, scopeValue as string, null)
        : api.agents.setDlp(agentId, null),
    onSuccess: () => {
      invalidate()
      setOpen(false)
    },
  })

  // Non-admins see nothing — the backend would 403 the PUT.
  if (!isAdmin) return null

  const busy = saveMutation.isPending || clearMutation.isPending
  const hasConfig = !!dlpQ.data?.config
  const label = isScoped ? "Customer DLP" : "Agent DLP"
  const selectClass = cn(
    "h-8 w-full rounded-md border border-border bg-card px-2 text-xs",
    "focus:border-primary/40 focus:outline-none",
  )

  const setKind = (kind: ExposedKind, value: ActionChoice) =>
    setForm((f) => ({ ...f, perKind: { ...f.perKind, [kind]: value } }))

  const addRegex = () =>
    setForm((f) => ({
      ...f,
      customRegex: [...f.customRegex, { name: "", pattern: "", kind: "PII" }],
    }))

  const removeRegex = (idx: number) =>
    setForm((f) => ({
      ...f,
      customRegex: f.customRegex.filter((_, i) => i !== idx),
    }))

  const setRegex = (idx: number, patch: Partial<RegexDraft>) =>
    setForm((f) => ({
      ...f,
      customRegex: f.customRegex.map((r, i) =>
        i === idx ? { ...r, ...patch } : r,
      ),
    }))

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger
        type="button"
        data-testid={`dlp-config-trigger-${scopeValue ?? "agent"}`}
        aria-label={
          isScoped
            ? `Set DLP config for ${scopeValue}`
            : "Set agent-level DLP config"
        }
        render={<Button variant="outline" size={size} />}
      >
        <ShieldAlert aria-hidden />
        {label}: <span>{hasConfig ? "Configured" : "Default"}</span>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        className="w-80 space-y-3"
        data-testid="dlp-config-popover"
      >
        <PopoverHeader>
          <PopoverTitle>{isScoped ? "Customer DLP" : "Agent DLP"}</PopoverTitle>
        </PopoverHeader>

        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            saveMutation.mutate(toConfig(form))
          }}
        >
          {/* Per-kind actions */}
          <div className="space-y-2">
            <span className="block text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground">
              PII actions
            </span>
            {EXPOSED_KINDS.map((kind) => (
              <div key={kind} className="flex items-center gap-2">
                <label
                  htmlFor={`${formId}-kind-${kind}`}
                  className="w-24 shrink-0 text-xs text-fg-secondary"
                >
                  {KIND_LABEL[kind]}
                </label>
                <select
                  id={`${formId}-kind-${kind}`}
                  data-testid={`dlp-kind-select-${kind}`}
                  value={form.perKind[kind]}
                  onChange={(e) =>
                    setKind(kind, e.target.value as ActionChoice)
                  }
                  className={selectClass}
                >
                  {ACTION_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>

          {/* Minimum severity floor */}
          <div className="space-y-1">
            <label
              htmlFor={`${formId}-min-severity`}
              className="block text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground"
            >
              Minimum severity
            </label>
            <select
              id={`${formId}-min-severity`}
              data-testid="dlp-min-severity-select"
              value={form.minSeverity}
              onChange={(e) =>
                setForm((f) => ({
                  ...f,
                  minSeverity: e.target.value as SeverityChoice,
                }))
              }
              className={selectClass}
            >
              {SEVERITY_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </div>

          {/* Custom regex matchers */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground">
                Custom regex
              </span>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                data-testid="dlp-custom-regex-add"
                onClick={addRegex}
              >
                <Plus aria-hidden />
                Add
              </Button>
            </div>
            {form.customRegex.map((row, idx) => (
              <div
                key={idx}
                data-testid={`dlp-custom-regex-row-${idx}`}
                className="space-y-1 rounded-md border border-border bg-card p-2"
              >
                <div className="flex items-center gap-2">
                  <Input
                    aria-label="Custom regex name"
                    data-testid={`dlp-custom-regex-name-${idx}`}
                    placeholder="Name"
                    value={row.name}
                    onChange={(e) => setRegex(idx, { name: e.target.value })}
                    className="h-8 text-xs"
                  />
                  <Input
                    aria-label="Custom regex kind"
                    data-testid={`dlp-custom-regex-kind-${idx}`}
                    placeholder="KIND"
                    value={row.kind}
                    onChange={(e) => setRegex(idx, { kind: e.target.value })}
                    className="h-8 w-24 text-xs"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label="Remove custom regex"
                    data-testid={`dlp-custom-regex-remove-${idx}`}
                    onClick={() => removeRegex(idx)}
                  >
                    <Trash2 aria-hidden />
                  </Button>
                </div>
                <Input
                  aria-label="Custom regex pattern"
                  data-testid={`dlp-custom-regex-pattern-${idx}`}
                  placeholder="Pattern (regex)"
                  value={row.pattern}
                  onChange={(e) => setRegex(idx, { pattern: e.target.value })}
                  className="h-8 font-mono text-xs"
                />
              </div>
            ))}
          </div>

          <p className="text-meta text-fg-secondary leading-relaxed">
            Per-customer DLP can only TIGHTEN the agent default — it never
            relaxes it. Credential kinds are always blocked.
          </p>

          {(saveMutation.isError || clearMutation.isError) && (
            <p
              role="alert"
              data-testid="dlp-config-error"
              className="text-meta text-rose-700 dark:text-rose-300"
            >
              {(() => {
                const err = saveMutation.error ?? clearMutation.error
                return err instanceof Error
                  ? err.message
                  : "Failed to save DLP config."
              })()}
            </p>
          )}

          <div className="flex items-center justify-between gap-2 pt-1">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              data-testid="dlp-config-clear"
              onClick={() => clearMutation.mutate()}
              disabled={busy || !hasConfig}
            >
              {clearMutation.isPending ? "Clearing…" : "Clear"}
            </Button>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setOpen(false)}
                disabled={busy}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                size="sm"
                data-testid="dlp-config-save"
                disabled={busy}
              >
                {saveMutation.isPending ? "Saving…" : "Save"}
              </Button>
            </div>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  )
}
