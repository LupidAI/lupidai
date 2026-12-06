"use client"
import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Badge } from "@/components/ui/badge"
import { Textarea } from "@/components/ui/textarea"
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { ErrorState } from "@/components/error-state"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { PermissionGate } from "@/components/permission-gate"
import { SectionCard } from "@/components/section-card"
import { api } from "@/lib/api"
import { useAuth } from "@/hooks/use-auth"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtDateTime } from "@/lib/format"
import { Play, Pencil, Plus, Sparkles, Trash2 } from "lucide-react"
import type {
  ClassificationRecord,
  ClassificationSensitivity,
  TestClassificationResponse,
} from "@/lib/types"

/**
 * Per-tenant custom field classification rules.
 *
 * Tenants declare domain-specific PII/PHI/PCI patterns (e.g. healthcare
 * MRN, legal privileged memo, finance routing number). Rules flow into the
 * Stage-1 audit masking annotator alongside the built-in PII scanner; the
 * masking mode per label is configured via the tenant's compliance
 * overrides (`by_label: { "PHI:MRN": "encrypt" }`). Admin-only.
 *
 * UX-46 (plan W4-T7): the built-in detectors are shown as always-on chips so
 * operators know what already runs; "Start from example" chips pre-fill the
 * editor; the empty state has a CTA; the test panel sits beside the rules
 * list from `xl` up.
 */

const SENSITIVITY_OPTIONS: { value: ClassificationSensitivity; label: string; description: string }[] = [
  { value: "public", label: "Public", description: "No restriction" },
  { value: "internal", label: "Internal", description: "Tenant-internal" },
  { value: "pii", label: "PII", description: "Personally identifiable information" },
  { value: "phi", label: "PHI", description: "Protected health information (HIPAA)" },
  { value: "pci", label: "PCI", description: "Payment card data (PCI-DSS)" },
  { value: "secret", label: "Secret", description: "Secrets / credentials" },
]

/** Detectors that always run, before any custom rule. */
const BUILT_IN_DETECTORS: { id: string; label: string; sensitivity: ClassificationSensitivity }[] = [
  { id: "email", label: "Email", sensitivity: "pii" },
  { id: "ssn", label: "SSN", sensitivity: "pii" },
  { id: "credit_card", label: "Credit card", sensitivity: "pci" },
  { id: "phone", label: "Phone", sensitivity: "pii" },
]

/** A pre-filled draft the editor opens with. */
interface RuleDraft {
  label: string
  pattern: string
  fieldPaths: string[]
  sensitivity: ClassificationSensitivity
}

const EXAMPLE_RULES: { id: string; title: string; draft: RuleDraft }[] = [
  {
    id: "mrn",
    title: "Medical record number",
    draft: { label: "PHI:MRN", pattern: "\\bMRN-\\d{8}\\b", fieldPaths: [], sensitivity: "phi" },
  },
  {
    id: "employee_id",
    title: "Employee ID",
    draft: { label: "INTERNAL:EMPLOYEE_ID", pattern: "\\bEMP-\\d{6}\\b", fieldPaths: [], sensitivity: "internal" },
  },
  {
    id: "account_number",
    title: "Account number",
    draft: {
      label: "PII:ACCOUNT_NUMBER",
      pattern: "\\b\\d{10,12}\\b",
      fieldPaths: ["detail.account_number"],
      sensitivity: "pii",
    },
  },
]

function sensitivityBadgeClass(s: ClassificationSensitivity): string {
  switch (s) {
    case "public":
      return "bg-muted/30 text-fg-secondary dark:bg-muted/30 dark:text-fg-secondary"
    case "internal":
      return "bg-sky-500/10 text-sky-700 dark:bg-sky-500/15 dark:text-sky-400"
    case "pii":
      return "bg-amber-500/10 text-amber-700 dark:bg-amber-500/15 dark:text-amber-400"
    case "phi":
      return "bg-rose-500/10 text-rose-700 dark:bg-rose-500/15 dark:text-rose-400"
    case "pci":
      return "bg-orange-500/10 text-orange-700 dark:bg-orange-500/15 dark:text-orange-400"
    case "secret":
      return "bg-rose-500/10 text-rose-700 dark:bg-rose-500/15 dark:text-rose-400"
  }
}

type EditorState =
  | { open: false }
  | { open: true; mode: "create"; draft?: RuleDraft; draftId?: string }
  | { open: true; mode: "edit"; rule: ClassificationRecord }

export default function DataClassificationsPage() {
  const { user, isAdmin, isLoading: authLoading } = useAuth()
  const tenantId = user?.tenant_id
  const qc = useQueryClient()

  const {
    data,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ["tenant-classifications", tenantId],
    queryFn: () => api.tenantClassifications.list(tenantId!),
    enabled: !authLoading && Boolean(tenantId),
  })

  const [editor, setEditor] = useState<EditorState>({ open: false })
  const [deleteTarget, setDeleteTarget] = useState<ClassificationRecord | null>(null)
  const [testDetailJson, setTestDetailJson] = useState<string>(
    '{\n  "patient": "MRN-12345678",\n  "email": "alice@example.com"\n}',
  )
  const [testResult, setTestResult] = useState<TestClassificationResponse | null>(null)
  const [testError, setTestError] = useState<string | null>(null)

  const rules = data?.classifications ?? []

  const deleteMut = useMutation({
    mutationFn: (rule: ClassificationRecord) =>
      api.tenantClassifications.delete(tenantId!, rule.id),
    onSuccess: () => {
      toast.success("Classification rule deleted")
      qc.invalidateQueries({ queryKey: ["tenant-classifications", tenantId] })
      setDeleteTarget(null)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const testMut = useMutation({
    mutationFn: async () => {
      let parsed: unknown
      try {
        parsed = JSON.parse(testDetailJson)
      } catch (err) {
        throw new Error(
          `invalid JSON: ${(err as Error).message.replace(/^SyntaxError: /, "")}`,
        )
      }
      return api.tenantClassifications.test(tenantId!, parsed)
    },
    onSuccess: (res) => {
      setTestError(null)
      setTestResult(res)
    },
    onError: (e: Error) => {
      setTestResult(null)
      setTestError(e.message)
    },
  })

  const openCreate = (example?: (typeof EXAMPLE_RULES)[number]) =>
    setEditor({ open: true, mode: "create", draft: example?.draft, draftId: example?.id })

  const header = (
    <PageHeader
      icon={ENTITY_ICONS.classification}
      eyebrow="Tenant admin"
      title="Data classifications"
      status={
        rules.length > 0 ? (
          <span
            className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-meta tabular-nums text-fg-secondary"
            data-testid="classifications-rule-count"
          >
            {rules.length} rule{rules.length === 1 ? "" : "s"}
          </span>
        ) : undefined
      }
      description="Domain-specific PII, PHI and PCI patterns the activity pipeline flags. Custom rules run after the built-in detectors; the strongest sensitivity wins."
      primaryAction={
        !authLoading && !isLoading && !error && tenantId ? (
          <PermissionGate minRole="admin">
            <Button onClick={() => openCreate()} data-testid="classifications-add-btn">
              <Plus className="size-4" aria-hidden />
              Add rule
            </Button>
          </PermissionGate>
        ) : undefined
      }
      testId="classifications-header"
    />
  )

  if (authLoading || isLoading) {
    return (
      <div className="flex flex-col gap-6" data-testid="classifications-page">
        {header}
        <PageSkeleton variant="content" testId="classifications-loading" />
      </div>
    )
  }
  if (error) {
    return (
      <div className="flex flex-col gap-6" data-testid="classifications-page">
        {header}
        <ErrorState
          title="Unable to load classification rules"
          description={(error as Error).message}
          onRetry={() => refetch()}
        />
      </div>
    )
  }
  if (!tenantId) {
    return (
      <div className="flex flex-col gap-6" data-testid="classifications-page">
        {header}
        <ErrorState description="No tenant context in current session." />
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-6" data-testid="classifications-page">
      {header}

      <SectionCard
        title="Built-in detectors"
        description="These always run on every event, before any custom rule."
        testId="classifications-builtin-detectors"
      >
        <ul className="flex flex-wrap gap-2" aria-label="Built-in detectors">
          {BUILT_IN_DETECTORS.map((d) => (
            <li
              key={d.id}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-full border border-border bg-surface-2 py-1 pr-1 pl-3 text-meta"
              data-testid={`classifications-builtin-${d.id}`}
            >
              <span className="font-medium text-foreground">{d.label}</span>
              <Badge className={sensitivityBadgeClass(d.sensitivity)}>{d.sensitivity}</Badge>
              <span className="rounded-full bg-[var(--status-ok-bg)] px-2 py-0.5 text-eyebrow font-medium text-[var(--status-ok-fg)]">
                Always on
              </span>
            </li>
          ))}
        </ul>
      </SectionCard>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] xl:items-start">
        <SectionCard
          title="Custom classification rules"
          description="Regex or field-path rules for your own identifiers."
          info={
            <p>
              Rules attach labels to matched fields in activity events. When more
              than one label fires on the same field, the strongest sensitivity
              wins. Masking per label is configured under Compliance
              (<code className="font-mono">by_label</code>).
            </p>
          }
          testId="classifications-rules"
        >
          <PermissionGate minRole="admin">
            <div
              className="mb-4 flex flex-wrap items-center gap-1.5"
              data-testid="classifications-examples"
            >
              <span className="text-meta text-fg-tertiary">Start from example:</span>
              {EXAMPLE_RULES.map((ex) => (
                <Button
                  key={ex.id}
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 rounded-full px-2.5"
                  onClick={() => openCreate(ex)}
                  data-testid={`classifications-example-${ex.id}`}
                >
                  <Sparkles className="size-3" aria-hidden />
                  {ex.title}
                </Button>
              ))}
            </div>
          </PermissionGate>
          {rules.length === 0 ? (
            <EmptyState
              icon={ENTITY_ICONS.classification}
              title="No custom rules yet"
              description="Only the built-in detectors run. Add a rule for your own identifiers, or start from an example."
              primaryAction={
                isAdmin
                  ? { label: "Add rule", icon: Plus, onClick: () => openCreate(), testId: "classifications-empty-add" }
                  : undefined
              }
              secondaryAction={
                isAdmin
                  ? {
                      label: "Start from example",
                      icon: Sparkles,
                      onClick: () => openCreate(EXAMPLE_RULES[0]),
                      testId: "classifications-empty-example",
                    }
                  : undefined
              }
              testId="classifications-empty"
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b text-muted-foreground">
                  <tr>
                    <th className="py-2 pr-4 text-left font-medium">Label</th>
                    <th className="py-2 pr-4 text-left font-medium">Sensitivity</th>
                    <th className="py-2 pr-4 text-left font-medium">Pattern</th>
                    <th className="py-2 pr-4 text-left font-medium">Field paths</th>
                    <th className="py-2 pr-4 text-left font-medium">Updated</th>
                    <th className="py-2 pr-2 text-right font-medium">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id} className="border-b last:border-0">
                      <td className="py-2 pr-4 font-mono text-xs">{r.label}</td>
                      <td className="py-2 pr-4">
                        <Badge className={sensitivityBadgeClass(r.sensitivity)}>
                          {r.sensitivity}
                        </Badge>
                      </td>
                      <td className="py-2 pr-4 font-mono text-xs break-all">
                        {r.pattern ? r.pattern : <span className="text-muted-foreground">—</span>}
                      </td>
                      <td className="py-2 pr-4 font-mono text-xs">
                        {r.field_paths.length === 0 ? (
                          <span className="text-muted-foreground">any</span>
                        ) : (
                          r.field_paths.join(", ")
                        )}
                      </td>
                      <td className="py-2 pr-4 text-muted-foreground">
                        {fmtDateTime(r.updated_at)}
                      </td>
                      <td className="py-2 pr-2 text-right">
                        <PermissionGate minRole="admin">
                          <div className="flex items-center justify-end gap-1">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setEditor({ open: true, mode: "edit", rule: r })}
                              data-testid={`classifications-edit-${r.id}`}
                              aria-label={`Edit ${r.label}`}
                            >
                              <Pencil className="h-4 w-4" aria-hidden />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setDeleteTarget(r)}
                              data-testid={`classifications-delete-${r.id}`}
                              aria-label={`Delete ${r.label}`}
                              className="text-fg-secondary hover:text-destructive"
                            >
                              <Trash2 className="h-4 w-4" aria-hidden />
                            </Button>
                          </div>
                        </PermissionGate>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>

        <SectionCard
          title="Test classification"
          description="Dry-run the current rules against a sample event. Nothing is recorded."
          testId="classifications-test"
        >
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="classifications-test-input">
                Sample <code className="font-mono">detail</code> JSON
              </Label>
              <Textarea
                id="classifications-test-input"
                rows={8}
                value={testDetailJson}
                onChange={(e) => setTestDetailJson(e.target.value)}
                className="font-mono text-xs"
                data-testid="classifications-test-input"
              />
            </div>
            <div className="flex items-center gap-2">
              <Button
                onClick={() => {
                  setTestResult(null)
                  setTestError(null)
                  testMut.mutate()
                }}
                disabled={testMut.isPending}
                data-testid="classifications-test-btn"
              >
                <Play className="size-4" aria-hidden />
                {testMut.isPending ? "Running…" : "Run test"}
              </Button>
              <Button
                variant="ghost"
                onClick={() => {
                  setTestResult(null)
                  setTestError(null)
                }}
                disabled={!testResult && !testError}
              >
                Clear
              </Button>
            </div>
            {testError && (
              <div className="rounded bg-destructive/10 p-3 text-sm text-destructive" role="alert">
                {testError}
              </div>
            )}
            {testResult && (
              <div className="rounded border p-3 text-sm" data-testid="classifications-test-result">
                <div className="mb-2 text-xs text-muted-foreground">
                  {testResult.matches.length} match
                  {testResult.matches.length === 1 ? "" : "es"}
                </div>
                {testResult.matches.length === 0 ? (
                  <div className="text-muted-foreground italic">
                    No fields matched any rule or built-in detector.
                  </div>
                ) : (
                  <ul className="space-y-1">
                    {testResult.matches.map((m) => (
                      <li
                        key={m.field_path}
                        className="flex flex-wrap items-center gap-2 font-mono text-xs"
                      >
                        <span className="truncate">{m.field_path}</span>
                        <Badge className={sensitivityBadgeClass(m.sensitivity)}>
                          {m.sensitivity}
                        </Badge>
                        {m.labels.map((l) => (
                          <Badge key={l} variant="outline" className="text-xs">
                            {l}
                          </Badge>
                        ))}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </SectionCard>
      </div>

      {editor.open ? (
        <RuleEditorDialog
          // Remount the editor whenever the target changes (edit ↔ edit-another,
          // edit → create, example → another example) so its local draft state
          // re-seeds from the new rule / example.
          key={
            editor.mode === "edit"
              ? `edit:${editor.rule.id}`
              : `new:${editor.draftId ?? ""}`
          }
          open
          mode={editor.mode}
          rule={editor.mode === "edit" ? editor.rule : undefined}
          draft={editor.mode === "create" ? editor.draft : undefined}
          onClose={() => setEditor({ open: false })}
          onSaved={() => {
            refetch()
            setEditor({ open: false })
          }}
          tenantId={tenantId}
        />
      ) : null}

      <ConfirmActionDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="Delete classification rule?"
        consequence={[
          <span key="rule">
            <span className="font-mono text-foreground">{deleteTarget?.label}</span> will
            stop flagging new activity events.
          </span>,
          "Historical events keep the label.",
        ]}
        confirmLabel="Delete rule"
        cancelLabel="Keep rule"
        tone="danger"
        applies="now"
        pending={deleteMut.isPending}
        onConfirm={() => (deleteTarget ? deleteMut.mutateAsync(deleteTarget) : undefined)}
        testId="classifications-delete-dialog"
      />
    </div>
  )
}

// ─── Editor dialog ────────────────────────────────────────────────────────

interface RuleEditorProps {
  open: boolean
  mode: "create" | "edit"
  rule?: ClassificationRecord
  /** Pre-filled values for a new rule (from a "Start from example" chip). */
  draft?: RuleDraft
  tenantId: string
  onClose: () => void
  onSaved: () => void
}

function RuleEditorDialog({ open, mode, rule, draft, tenantId, onClose, onSaved }: RuleEditorProps) {
  // Local draft state, seeded once from the target rule or example. The
  // parent remounts this component (via a `key` derived from mode + rule id
  // / example id) whenever the target changes, which re-runs these
  // initializers with fresh values — so no setState-driven re-hydration is
  // needed.
  const [label, setLabel] = useState<string>(rule?.label ?? draft?.label ?? "")
  const [pattern, setPattern] = useState<string>(rule?.pattern ?? draft?.pattern ?? "")
  const [fieldPathsText, setFieldPathsText] = useState<string>(
    (rule?.field_paths ?? draft?.fieldPaths ?? []).join("\n"),
  )
  const [sensitivity, setSensitivity] = useState<ClassificationSensitivity>(
    (rule?.sensitivity ?? draft?.sensitivity ?? "pii") as ClassificationSensitivity,
  )

  const qc = useQueryClient()
  const saveMut = useMutation({
    mutationFn: () => {
      const paths = fieldPathsText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
      const trimmedPattern = pattern.trim()
      const trimmedLabel = label.trim()
      if (!trimmedLabel) {
        return Promise.reject(new Error("label is required"))
      }
      if (trimmedPattern === "" && paths.length === 0) {
        return Promise.reject(
          new Error(
            "rule needs either a regex pattern or at least one field path",
          ),
        )
      }
      if (mode === "create") {
        return api.tenantClassifications.create(tenantId, {
          label: trimmedLabel,
          // undefined → path-only rule (server tolerates omitted key).
          pattern: trimmedPattern === "" ? undefined : trimmedPattern,
          field_paths: paths,
          sensitivity,
        })
      }
      if (!rule) return Promise.reject(new Error("no rule selected"))
      return api.tenantClassifications.update(tenantId, rule.id, {
        label: trimmedLabel,
        // null clears the regex explicitly; a non-empty string updates it.
        pattern: trimmedPattern === "" ? null : trimmedPattern,
        field_paths: paths,
        sensitivity,
      })
    },
    onSuccess: () => {
      toast.success(mode === "create" ? "Rule created" : "Rule updated")
      qc.invalidateQueries({ queryKey: ["tenant-classifications", tenantId] })
      onSaved()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <Dialog open={open} onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="max-w-lg" data-testid="classifications-editor">
        <DialogHeader>
          <DialogTitle>
            {mode === "create" ? "Add classification rule" : "Edit rule"}
          </DialogTitle>
          <DialogDescription>
            {mode === "create"
              ? draft
                ? "Started from an example. Adjust the label and pattern to match your data before saving."
                : "Define a tenant-specific label. Rules attach one or more labels to matched fields; masking per label is configured under Compliance."
              : `Editing "${rule?.label ?? ""}". Fields not changed keep their current value.`}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="rule-label">Label</Label>
            <Input
              id="rule-label"
              placeholder="e.g. PHI:MRN"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              maxLength={64}
              data-testid="classifications-editor-label"
            />
            <p className="text-muted-foreground text-xs">
              Convention: <code>CLASS:SPECIFIC</code>. Used as the
              <code className="ml-1">by_label</code> key in compliance
              overrides.
            </p>
          </div>

          <div className="space-y-2">
            <Label htmlFor="rule-pattern">Regex pattern (optional)</Label>
            <Input
              id="rule-pattern"
              placeholder="\\bMRN-\\d{8}\\b"
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              className="font-mono text-xs"
              data-testid="classifications-editor-pattern"
            />
            <p className="text-muted-foreground text-xs">
              Leave empty for a path-only rule. Invalid regex is rejected at
              save time.
            </p>
          </div>

          <div className="space-y-2">
            <Label htmlFor="rule-paths">Field paths (one per line, optional)</Label>
            <Textarea
              id="rule-paths"
              rows={3}
              placeholder={"detail.legal_memo\ndetail.routing_number"}
              value={fieldPathsText}
              onChange={(e) => setFieldPathsText(e.target.value)}
              className="font-mono text-xs"
              data-testid="classifications-editor-paths"
            />
            <p className="text-muted-foreground text-xs">
              Empty → rule applies to any path. Listed paths constrain the
              rule to those fields only.
            </p>
          </div>

          <div className="space-y-2">
            <Label htmlFor="rule-sensitivity">Sensitivity</Label>
            <Select
              value={sensitivity}
              onValueChange={(v) => setSensitivity(v as ClassificationSensitivity)}
            >
              <SelectTrigger id="rule-sensitivity" data-testid="classifications-editor-sensitivity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SENSITIVITY_OPTIONS.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    <span className="font-medium">{o.label}</span>
                    <span className="text-muted-foreground ml-2 text-xs">
                      — {o.description}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            onClick={() => saveMut.mutate()}
            disabled={saveMut.isPending}
            data-testid="classifications-editor-save"
          >
            {saveMut.isPending ? "Saving…" : mode === "create" ? "Create" : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
