"use client"

/**
 * Two-step workspace creation flow with template picker.
 *
 * Step 1: choose one of the shipped templates (or "Blank workspace").
 * Step 2: confirm name / slug / description / cascade-admin flag.
 *
 * Two deliberate behaviors:
 *   - `cascade_tenant_admins` defaults to FALSE for manually-created
 *     workspaces (tenant sovereignty). An earlier stub defaulted to TRUE,
 *     which was a pre-existing bug.
 *   - On create success, both `["workspaces", "list"]` and
 *     `["workspaces", "list", "switcher"]` are invalidated so the sidebar
 *     switcher and selector list both refresh. Post-create redirect stays at
 *     `/workspaces/${workspace_id}` (NOT `/projects/new`).
 *
 * Backend partial-create risk: `apply_to_workspace` runs OUTSIDE the create
 * transaction (`crates/agentum-api/src/routes/workspaces.rs:849-955`). If the
 * INSERT commits but the addon-apply fails, the workspace exists with
 * `template_id` set but no addons seeded. We surface a recovery hint in the
 * inline error so the operator can re-enable them under Workspace →
 * Integrations.
 */

import { useMemo, useState } from "react"
import { useRouter } from "next/navigation"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import Link from "next/link"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { ActionGate } from "@/components/action-gate"
import type { WorkspaceTemplate } from "@/lib/types"

const SLUG_REGEX = /^[a-z0-9-]*$/
const ONE_HOUR_MS = 60 * 60 * 1000

const TEMPLATE_ICONS: Record<string, string> = {
  "customer-support": "💬",
  "internal-tools": "🛠️",
  "compliance-sensitive": "🛡️",
}

/**
 * Display name lookup for the addon IDs surfaced by the three templates.
 * Falls through to the raw addon_id if unmapped. A future cleanup is to fetch
 * `/addons/catalog` and use the catalog's display names instead of this map.
 */
function labelFor(addonId: string): string {
  switch (addonId) {
    case "addon.sink.slack":
      return "Slack notifications"
    case "addon.detection.alerts":
      return "Alert rules"
    case "addon.observability.behavioral":
      return "Behavioral metrics"
    case "addon.policy.pii-advanced":
      return "PII masking"
    case "addon.policy.hitl":
      return "Human-in-the-loop gates"
    case "addon.compliance.signed-revisions":
      return "Signed revisions"
    case "addon.sink.syslog":
      return "Syslog / SIEM"
    default:
      return addonId
  }
}

/**
 * `addon.compliance.signed-revisions` is tenant-scope-only — the
 * `compliance-sensitive` template lists it for visibility, but
 * `apply_to_workspace` silently skips it
 * (`crates/agentum-core/src/templates.rs:116-125`). Surface this in the
 * picker card so the operator isn't surprised post-create.
 */
const TENANT_ONLY_ADDONS = new Set<string>([
  "addon.compliance.signed-revisions",
])

export default function NewWorkspacePage() {
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""

  return (
    <ActionGate
      action="TenantWorkspaceCreate"
      scope={{ kind: "tenant", id: tenantId }}
      fallback="hide"
    >
      <NewWorkspacePageInner tenantId={tenantId} />
    </ActionGate>
  )
}

function NewWorkspacePageInner({ tenantId }: { tenantId: string }) {
  const router = useRouter()
  const queryClient = useQueryClient()

  const [step, setStep] = useState<1 | 2>(1)
  const [templateId, setTemplateId] = useState<string | null>(null)
  const [name, setName] = useState("")
  const [slug, setSlug] = useState("")
  const [description, setDescription] = useState("")
  const [cascade, setCascade] = useState(false)
  const [nameError, setNameError] = useState<string | null>(null)
  const [slugError, setSlugError] = useState<string | null>(null)
  const [descriptionError, setDescriptionError] = useState<string | null>(null)

  const templatesQuery = useQuery({
    queryKey: ["workspaces", "templates"],
    queryFn: () => api.workspaces.listTemplates(),
    staleTime: ONE_HOUR_MS,
  })

  // The JWT session does not carry `tenant_name`, but the
  // operator-self-readable `GET /api/v1/tenants/:id` does. We use it to
  // substitute `{Tenant}` in `suggested_name_pattern`. Disabled when
  // `tenantId` is blank (unauthenticated; ActionGate above hides UI anyway).
  const tenantQuery = useQuery({
    queryKey: ["tenant", tenantId],
    queryFn: () => api.tenant.get(tenantId),
    enabled: tenantId.length > 0,
    staleTime: ONE_HOUR_MS,
  })

  const templates = useMemo<WorkspaceTemplate[]>(
    () => templatesQuery.data?.templates ?? [],
    [templatesQuery.data],
  )
  const selectedTemplate = useMemo<WorkspaceTemplate | null>(
    () => (templateId == null ? null : templates.find((t) => t.id === templateId) ?? null),
    [templateId, templates],
  )

  const create = useMutation({
    mutationFn: () =>
      api.workspaces.create({
        name,
        slug: slug.trim() || undefined,
        description: description.trim() || undefined,
        cascade_tenant_admins: cascade,
        template_id: templateId ?? undefined,
      }),
    onSuccess: (ws) => {
      // Preserve both invalidation keys so the workspace selector + sidebar
      // switcher both refresh.
      queryClient.invalidateQueries({ queryKey: ["workspaces", "list"] })
      queryClient.invalidateQueries({ queryKey: ["workspaces", "list", "switcher"] })
      router.push(`/workspaces/${ws.workspace_id}`)
    },
  })

  function applyTemplateToForm(t: WorkspaceTemplate | null) {
    if (t == null) {
      setName("")
      setDescription("")
      return
    }
    const tenantName = tenantQuery.data?.name ?? ""
    // Fall back to trimming the leading " — " separator when tenant name is
    // not yet resolved (the field is editable; operators can fix it).
    const seeded = t.suggested_name_pattern
      .replace("{Tenant}", tenantName)
      .replace(/^\s+—\s+/, "")
    setName(seeded)
    setDescription(t.description)
  }

  function onContinue() {
    applyTemplateToForm(selectedTemplate)
    setStep(2)
  }

  function validateName(value: string): string | null {
    const v = value.trim()
    if (v.length === 0) return "Workspace name is required"
    if (v.length > 80) return "Keep it under 80 characters"
    return null
  }

  function validateSlug(value: string): string | null {
    if (value.length === 0) return null
    if (value.length > 64) return "Keep it under 64 characters"
    if (!SLUG_REGEX.test(value)) return "Lowercase letters, numbers and hyphens only"
    return null
  }

  function validateDescription(value: string): string | null {
    if (value.length > 280) return "Keep it under 280 characters"
    return null
  }

  function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const ne = validateName(name)
    const se = validateSlug(slug)
    const de = validateDescription(description)
    setNameError(ne)
    setSlugError(se)
    setDescriptionError(de)
    if (ne || se || de) return
    create.mutate()
  }

  return (
    <div className="max-w-3xl flex flex-col gap-6 px-6 py-6 lg:px-8" data-testid="workspaces-new">
      <header className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          New workspace
        </h1>
        <p className="text-body text-muted-foreground">
          {step === 1
            ? "Pick a template to seed sensible add-on defaults, or start from a blank workspace."
            : "Confirm the details. You can rename or reconfigure the workspace later."}
        </p>
        <StepIndicator step={step} />
      </header>

      {step === 1 ? (
        <Step1
          templates={templates}
          isLoading={templatesQuery.isPending}
          isError={templatesQuery.isError}
          errorMessage={(templatesQuery.error as Error | null)?.message}
          onRetry={() => templatesQuery.refetch()}
          templateId={templateId}
          onSelect={setTemplateId}
          onCancel={() => router.back()}
          onNext={onContinue}
        />
      ) : (
        <Step2
          name={name}
          slug={slug}
          description={description}
          cascade={cascade}
          selectedTemplate={selectedTemplate}
          nameError={nameError}
          slugError={slugError}
          descriptionError={descriptionError}
          onName={(v) => {
            setName(v)
            setNameError(null)
          }}
          onSlug={(v) => {
            setSlug(v)
            setSlugError(null)
          }}
          onDescription={(v) => {
            setDescription(v)
            setDescriptionError(null)
          }}
          onCascade={setCascade}
          onBack={() => setStep(1)}
          onSubmit={onSubmit}
          isSubmitting={create.isPending}
          submitError={
            create.isError ? (create.error as Error)?.message ?? null : null
          }
        />
      )}
    </div>
  )
}

function StepIndicator({ step }: { step: 1 | 2 }) {
  return (
    <div className="flex items-center gap-2 pt-1 text-meta text-muted-foreground">
      <span
        className={cn(
          "inline-flex items-center justify-center size-5 rounded-full border text-meta font-medium",
          step === 1
            ? "border-primary bg-primary text-primary-foreground"
            : "border-border bg-muted text-muted-foreground",
        )}
      >
        1
      </span>
      <span className={step === 1 ? "text-foreground" : ""}>Template</span>
      <span className="text-border">/</span>
      <span
        className={cn(
          "inline-flex items-center justify-center size-5 rounded-full border text-meta font-medium",
          step === 2
            ? "border-primary bg-primary text-primary-foreground"
            : "border-border bg-background text-muted-foreground",
        )}
      >
        2
      </span>
      <span className={step === 2 ? "text-foreground" : ""}>Details</span>
    </div>
  )
}

// ─── Step 1 ──────────────────────────────────────────────────────────────────

function Step1({
  templates,
  isLoading,
  isError,
  errorMessage,
  onRetry,
  templateId,
  onSelect,
  onCancel,
  onNext,
}: {
  templates: WorkspaceTemplate[]
  isLoading: boolean
  isError: boolean
  errorMessage?: string
  onRetry: () => void
  templateId: string | null
  onSelect: (id: string | null) => void
  onCancel: () => void
  onNext: () => void
}) {
  return (
    <div className="flex flex-col gap-4">
      {isLoading && <TemplatesSkeleton />}

      {isError && (
        <div
          className="flex flex-col gap-2 rounded-md border border-destructive/60 bg-destructive/5 p-3"
          role="alert"
        >
          <p className="text-body text-destructive">
            Failed to load workspace templates.
            {errorMessage ? ` ${errorMessage}` : ""}
          </p>
          <div>
            <button
              type="button"
              onClick={onRetry}
              className="inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {!isLoading && !isError && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {templates.map((t) => (
            <TemplateCard
              key={t.id}
              template={t}
              selected={templateId === t.id}
              onSelect={() => onSelect(t.id)}
            />
          ))}
          <BlankCard
            selected={templateId === null}
            onSelect={() => onSelect(null)}
          />
        </div>
      )}

      <div className="flex items-center justify-between pt-2">
        <button
          type="button"
          onClick={onCancel}
          className="inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={onNext}
          disabled={isLoading || isError}
          data-testid="template-step-next"
          className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-body font-medium text-primary-foreground hover:bg-primary/90 transition-colors disabled:opacity-60 disabled:cursor-not-allowed"
        >
          Continue
        </button>
      </div>
    </div>
  )
}

function TemplatesSkeleton() {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
      {[0, 1, 2, 3].map((i) => (
        <div
          key={i}
          className="h-40 rounded-md border border-border bg-muted/30 animate-pulse"
        />
      ))}
    </div>
  )
}

function TemplateCard({
  template,
  selected,
  onSelect,
}: {
  template: WorkspaceTemplate
  selected: boolean
  onSelect: () => void
}) {
  const icon = TEMPLATE_ICONS[template.id] ?? "📦"
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault()
          onSelect()
        }
      }}
      aria-pressed={selected}
      data-testid={`template-card-${template.id}`}
      className={cn(
        "flex flex-col gap-2 rounded-md border bg-card p-3 text-left cursor-pointer transition-colors",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
        selected
          ? "border-primary ring-1 ring-primary"
          : "border-transparent ring-1 ring-border/60 hover:border-muted-foreground/30",
      )}
    >
      <div className="flex items-center gap-2">
        <span aria-hidden className="text-base leading-none">
          {icon}
        </span>
        <h3 className="text-body font-medium text-foreground">{template.name}</h3>
      </div>
      <p className="text-meta text-muted-foreground leading-snug">
        {template.description}
      </p>
      <ul className="flex flex-col gap-1 pt-1">
        {template.default_addons
          .filter((a) => a.enabled)
          .map((a) => {
            const label = labelFor(a.addon_id)
            const tenantOnly = TENANT_ONLY_ADDONS.has(a.addon_id)
            return (
              <li
                key={a.addon_id}
                className="flex items-baseline gap-1.5 text-meta text-muted-foreground"
              >
                <span aria-hidden className="text-foreground">
                  ✓
                </span>
                <span className="text-foreground">{label}</span>
                {tenantOnly && (
                  <span className="text-meta text-fg-secondary">
                    (tenant-scope — enable at tenant level)
                  </span>
                )}
              </li>
            )
          })}
      </ul>
    </div>
  )
}

function BlankCard({
  selected,
  onSelect,
}: {
  selected: boolean
  onSelect: () => void
}) {
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault()
          onSelect()
        }
      }}
      aria-pressed={selected}
      data-testid="template-card-blank"
      className={cn(
        "flex flex-col gap-2 rounded-md border bg-card p-3 text-left cursor-pointer transition-colors",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
        selected
          ? "border-primary ring-1 ring-primary"
          : "border-transparent ring-1 ring-border/60 hover:border-muted-foreground/30",
      )}
    >
      <div className="flex items-center gap-2">
        <span aria-hidden className="text-base leading-none">
          ⬜
        </span>
        <h3 className="text-body font-medium text-foreground">Blank workspace</h3>
      </div>
      <p className="text-meta text-muted-foreground leading-snug">
        Start empty. No add-ons enabled by default. You can configure
        integrations later under Workspace → Integrations.
      </p>
    </div>
  )
}

// ─── Step 2 ──────────────────────────────────────────────────────────────────

function Step2({
  name,
  slug,
  description,
  cascade,
  selectedTemplate,
  nameError,
  slugError,
  descriptionError,
  onName,
  onSlug,
  onDescription,
  onCascade,
  onBack,
  onSubmit,
  isSubmitting,
  submitError,
}: {
  name: string
  slug: string
  description: string
  cascade: boolean
  selectedTemplate: WorkspaceTemplate | null
  nameError: string | null
  slugError: string | null
  descriptionError: string | null
  onName: (v: string) => void
  onSlug: (v: string) => void
  onDescription: (v: string) => void
  onCascade: (v: boolean) => void
  onBack: () => void
  onSubmit: (event: React.FormEvent<HTMLFormElement>) => void
  isSubmitting: boolean
  submitError: string | null
}) {
  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
      {selectedTemplate && (
        <div className="flex items-center gap-2 rounded-md border border-border bg-muted/30 px-3 py-2">
          <span aria-hidden className="text-base leading-none">
            {TEMPLATE_ICONS[selectedTemplate.id] ?? "📦"}
          </span>
          <span className="text-meta text-muted-foreground">Template:</span>
          <span className="text-body text-foreground">
            {selectedTemplate.name}
          </span>
        </div>
      )}

      <Field
        label="Name"
        htmlFor="name"
        required
        error={nameError ?? undefined}
        input={
          <input
            id="name"
            type="text"
            autoFocus
            maxLength={80}
            value={name}
            onChange={(e) => onName(e.target.value)}
            data-testid="workspace-name-input"
            className={baseInputClass(!!nameError)}
            placeholder="Acme Production"
          />
        }
      />

      <Field
        label="Slug (optional)"
        htmlFor="slug"
        hint="Lowercase letters, numbers and hyphens. Auto-generated from the name if blank."
        error={slugError ?? undefined}
        input={
          <input
            id="slug"
            type="text"
            maxLength={64}
            value={slug}
            onChange={(e) => onSlug(e.target.value)}
            data-testid="workspace-slug-input"
            className={baseInputClass(!!slugError)}
            placeholder="acme-prod"
          />
        }
      />

      <Field
        label="Description"
        htmlFor="description"
        error={descriptionError ?? undefined}
        input={
          <textarea
            id="description"
            rows={3}
            maxLength={280}
            value={description}
            onChange={(e) => onDescription(e.target.value)}
            data-testid="workspace-description-input"
            className={cn(baseInputClass(!!descriptionError), "h-auto py-2 resize-none")}
            placeholder="What this workspace is for…"
          />
        }
      />

      <label className="flex items-start gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={cascade}
          onChange={(e) => onCascade(e.target.checked)}
          data-testid="workspace-cascade-checkbox"
          className="mt-1 size-3.5 accent-primary cursor-pointer"
        />
        <span className="text-body text-muted-foreground">
          <span className="text-foreground">
            Cascade tenant admins into this workspace.
          </span>
          <br />
          Tenant admins automatically inherit Workspace Admin. Off by default —
          enable only when you want a shared-admin workspace.
        </span>
      </label>

      {submitError && (
        <div
          className="flex flex-col gap-1 rounded-md border border-destructive/60 bg-destructive/5 p-3"
          role="alert"
        >
          <p className="text-body text-destructive">{submitError}</p>
          <p className="text-meta text-muted-foreground">
            Workspace created but template apply may have failed. Check
            Workspace → Integrations.
          </p>
        </div>
      )}

      <div className="flex items-center justify-between pt-1">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
        >
          Back
        </button>
        <div className="flex items-center gap-2">
          <Link
            href="/workspaces"
            className="inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
          >
            Cancel
          </Link>
          <button
            type="submit"
            disabled={!name.trim() || isSubmitting}
            data-testid="workspace-create-confirm"
            className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-body font-medium text-primary-foreground hover:bg-primary/90 transition-colors disabled:opacity-60 disabled:cursor-not-allowed"
          >
            {isSubmitting ? "Creating…" : "Create workspace"}
          </button>
        </div>
      </div>
    </form>
  )
}

// ─── Shared primitives ──────────────────────────────────────────────────────

function Field({
  label,
  htmlFor,
  required,
  hint,
  error,
  input,
}: {
  label: string
  htmlFor: string
  required?: boolean
  hint?: string
  error?: string
  input: React.ReactNode
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={htmlFor} className="text-body font-medium text-foreground">
        {label}
        {required && <span className="ml-1 text-destructive">*</span>}
      </label>
      {input}
      {hint && !error && <p className="text-meta text-muted-foreground">{hint}</p>}
      {error && (
        <p className="text-meta text-destructive" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}

function baseInputClass(hasError: boolean): string {
  return cn(
    "h-8 w-full rounded-md border bg-background px-2.5 text-body text-foreground outline-none",
    "placeholder:text-fg-tertiary",
    "focus-visible:ring-2 focus-visible:ring-ring/40",
    hasError ? "border-destructive/60" : "border-border focus-visible:border-primary/40",
  )
}
