"use client"

/**
 * Suppression Rules CRUD surface (R42 Part 1).
 *
 * Operator surface over `routes/suppression_rules.rs` (mounted by R37 at
 * the flat `/api/v1/suppression-rules` path, tenant-scoped via the
 * operator HMAC — never a body field). Lists every rule (incl. inactive /
 * expired so the full set is visible), supports create, active-toggle, and
 * delete-with-confirm.
 *
 * Server state lives only in React Query. A `?create=1` query param (with
 * optional `alert_type` / `tool` / `rule_id` / `severity`) opens the
 * create form pre-filled — that is the deep-link the firing-detail
 * "Create suppression rule" action targets (R35 → R42).
 *
 * Codes defensively for a 404 from the route in case R37 hasn't fully
 * landed in a given environment (ErrorState with retry, not a crash).
 *
 * `data-testid`:
 *   - page root:            `suppression-rules-page`
 *   - new-rule button:      `suppression-new-btn`
 *   - table:                `suppression-rules-table`
 *   - row:                  `suppression-row-${id}`
 *   - toggle:               `suppression-toggle-${id}`
 *   - delete:               `suppression-delete-${id}`
 *   - create form:          `suppression-create-form`
 *   - create submit:        `suppression-create-submit`
 */

import { Suspense, useEffect, useMemo, useState } from "react"
import { useSearchParams } from "next/navigation"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { z } from "zod"
import { toast } from "sonner"
import { BellOff, Plus, Trash2, Power, PowerOff, Loader2 } from "lucide-react"

import { api } from "@/lib/api"
import { useProjectContext } from "@/contexts/project-context"
import { cn } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"
import type { SuppressionCriteria, SuppressionRule } from "@/lib/types"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { ErrorState } from "@/components/error-state"
import { PermissionGate } from "@/components/permission-gate"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

// At least one criteria key must be set, otherwise the backend refuses
// the rule (would suppress every alert in the tenant). The UI mirrors that
// refusal rather than silently sending `allow_unrestricted`.
const createSchema = z
  .object({
    alert_type: z.string().trim().optional(),
    severity: z.string().trim().optional(),
    agent_id: z.string().trim().optional(),
    tool: z.string().trim().optional(),
    rule_id: z.string().trim().optional(),
  })
  .refine(
    (v) =>
      !!(v.alert_type || v.severity || v.agent_id || v.tool || v.rule_id),
    {
      message:
        "Set at least one match key — a rule with no keys would suppress every alert.",
      path: ["alert_type"],
    },
  )

type CreateFormData = z.infer<typeof createSchema>

/** Drop empty strings so the wire criteria carries only the set keys. */
function toCriteria(data: CreateFormData): SuppressionCriteria {
  const out: SuppressionCriteria = {}
  if (data.alert_type) out.alert_type = data.alert_type
  if (data.severity) out.severity = data.severity
  if (data.agent_id) out.agent_id = data.agent_id
  if (data.tool) out.tool = data.tool
  if (data.rule_id) out.rule_id = data.rule_id
  return out
}

function CriteriaChips({ criteria }: { criteria: SuppressionCriteria }) {
  const pairs = Object.entries(criteria).filter(
    ([, v]) => v != null && v !== "",
  )
  if (pairs.length === 0) {
    return (
      <span className="text-xs text-amber-600 dark:text-amber-400">
        matches everything
      </span>
    )
  }
  return (
    <div className="flex flex-wrap gap-1">
      {pairs.map(([k, v]) => (
        <span
          key={k}
          className="inline-flex items-center rounded-sm bg-muted px-1.5 py-0.5 font-mono text-meta"
        >
          {k}={String(v)}
        </span>
      ))}
    </div>
  )
}

function SuppressionRulesInner() {
  const qc = useQueryClient()
  const searchParams = useSearchParams()
  const { project } = useProjectContext()
  const [pendingDelete, setPendingDelete] = useState<SuppressionRule | null>(
    null,
  )
  const [showCreate, setShowCreate] = useState(false)

  const form = useForm<CreateFormData>({
    resolver: zodResolver(createSchema),
    defaultValues: {
      alert_type: "",
      severity: "",
      agent_id: "",
      tool: "",
      rule_id: "",
    },
  })

  // Open + prefill the create form from a deep-link (firing-detail
  // "Create suppression rule"). Runs once when the param is present.
  const createParam = searchParams.get("create")
  useEffect(() => {
    if (createParam !== "1") return
    setShowCreate(true)
    form.reset({
      alert_type: searchParams.get("alert_type") ?? "",
      severity: searchParams.get("severity") ?? "",
      agent_id: searchParams.get("agent_id") ?? "",
      tool: searchParams.get("tool") ?? "",
      rule_id: searchParams.get("rule_id") ?? "",
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [createParam])

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["suppression-rules"],
    queryFn: () => api.suppressionRules.list(),
    staleTime: 20_000,
    refetchInterval: 30_000,
  })

  const rules = useMemo(() => data ?? [], [data])

  const createMut = useMutation({
    mutationFn: (criteria: SuppressionCriteria) =>
      api.suppressionRules.create({ criteria }),
    onSuccess: () => {
      toast.success("Suppression rule created")
      setShowCreate(false)
      form.reset()
      void qc.invalidateQueries({ queryKey: ["suppression-rules"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const toggleMut = useMutation({
    mutationFn: (r: SuppressionRule) =>
      api.suppressionRules.update(r.id, { is_active: !r.is_active }),
    onSuccess: (_res, r) => {
      toast.success(r.is_active ? "Rule deactivated" : "Rule activated")
      void qc.invalidateQueries({ queryKey: ["suppression-rules"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const delMut = useMutation({
    mutationFn: (id: string) => api.suppressionRules.remove(id),
    onSuccess: () => {
      toast.success("Suppression rule deleted")
      void qc.invalidateQueries({ queryKey: ["suppression-rules"] })
    },
    onError: (e: Error) => toast.error(e.message),
    onSettled: () => setPendingDelete(null),
  })

  const onSubmit = (data: CreateFormData) => {
    createMut.mutate(toCriteria(data))
  }

  return (
    <div
      data-testid="suppression-rules-page"
      className="flex flex-1 flex-col gap-4 min-h-0"
    >
      <div className="flex items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            Suppression Rules
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            Divert matching alerts to the{" "}
            <span className="font-mono">suppressed</span> status instead of
            opening them. Match on alert type, severity, agent, tool, or
            source rule. Inactive and expired rules are listed but never
            evaluated.
          </p>
        </div>
        <PermissionGate minRole="operator">
          <Button
            data-testid="suppression-new-btn"
            onClick={() => {
              form.reset()
              setShowCreate(true)
            }}
          >
            <Plus className="size-4" />
            New rule
          </Button>
        </PermissionGate>
      </div>

      {isLoading ? (
        <div className="flex-1 rounded-md border border-border bg-card p-4 space-y-2 min-h-0">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : isError ? (
        <div className="flex-1 rounded-md border border-border bg-card overflow-hidden flex flex-col min-h-0">
          <ErrorState
            title="Failed to load suppression rules"
            description={(error as Error)?.message ?? "Try refreshing."}
            onRetry={() => refetch()}
          />
        </div>
      ) : rules.length === 0 ? (
        <div className="flex-1 rounded-md border border-border bg-card flex flex-col items-center justify-center gap-3 p-10 text-center min-h-0">
          <BellOff className="size-8 text-fg-tertiary" />
          <p className="text-sm text-muted-foreground">
            No suppression rules yet.
          </p>
          <PermissionGate minRole="operator">
            <Button
              size="sm"
              data-testid="suppression-empty-new-btn"
              onClick={() => {
                form.reset()
                setShowCreate(true)
              }}
            >
              <Plus className="size-3.5" />
              Create your first rule
            </Button>
          </PermissionGate>
        </div>
      ) : (
        <div className="flex min-h-0 flex-col overflow-hidden rounded-md border border-border bg-card">
          <div className="flex-1 overflow-auto min-h-0">
            <table
              className="w-full text-sm"
              data-testid="suppression-rules-table"
            >
              <thead className="sticky top-0 bg-card/95 backdrop-blur border-b border-border">
                <tr className="text-left text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
                  <th className="pl-3 pr-2 py-2 font-medium">Match criteria</th>
                  <th className="px-3 py-2 font-medium">Scope</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Created</th>
                  <th className="px-3 py-2 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <tr
                    key={rule.id}
                    data-testid={`suppression-row-${rule.id}`}
                    className="border-b border-border/30 hover:bg-muted/15"
                  >
                    <td className="pl-3 pr-2 py-2.5">
                      <CriteriaChips criteria={rule.criteria} />
                    </td>
                    <td className="px-3 py-2.5 font-mono text-meta text-muted-foreground">
                      {rule.scope_kind}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={cn(
                          "inline-flex items-center px-1.5 py-0.5 rounded-sm text-eyebrow uppercase tracking-[0.04em]",
                          rule.is_active
                            ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                            : "bg-muted text-muted-foreground",
                        )}
                        data-testid={`suppression-status-${rule.id}`}
                      >
                        {rule.is_active ? "active" : "inactive"}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-meta text-muted-foreground">
                      {fmtRelative(rule.created_at)}
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      <PermissionGate minRole="operator">
                        <div className="flex items-center justify-end gap-0.5">
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            aria-label={`${
                              rule.is_active ? "deactivate" : "activate"
                            } suppression rule`}
                            title={
                              rule.is_active
                                ? "Deactivate rule"
                                : "Activate rule"
                            }
                            data-testid={`suppression-toggle-${rule.id}`}
                            disabled={
                              toggleMut.isPending &&
                              toggleMut.variables?.id === rule.id
                            }
                            onClick={() => toggleMut.mutate(rule)}
                          >
                            {toggleMut.isPending &&
                            toggleMut.variables?.id === rule.id ? (
                              <Loader2 className="size-4 animate-spin" />
                            ) : rule.is_active ? (
                              <Power className="size-4 text-emerald-600 dark:text-emerald-400" />
                            ) : (
                              <PowerOff className="size-4 text-muted-foreground" />
                            )}
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            aria-label="delete suppression rule"
                            title="Delete rule"
                            data-testid={`suppression-delete-${rule.id}`}
                            onClick={() => setPendingDelete(rule)}
                          >
                            <Trash2 className="size-4" />
                          </Button>
                        </div>
                      </PermissionGate>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create form dialog */}
      <Dialog open={showCreate} onOpenChange={setShowCreate}>
        <DialogContent data-testid="suppression-create-form">
          <DialogHeader>
            <DialogTitle>New suppression rule</DialogTitle>
            <DialogDescription>
              Alerts matching every set key below are diverted to{" "}
              <span className="font-mono">suppressed</span>. Leave a field
              blank to ignore it. At least one key is required.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={form.handleSubmit(onSubmit)}
            className="flex flex-col gap-3"
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1">
                <Label htmlFor="sup-alert-type">Alert type</Label>
                <Input
                  id="sup-alert-type"
                  data-testid="suppression-field-alert_type"
                  placeholder="e.g. tool_denied"
                  {...form.register("alert_type")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="sup-severity">Severity</Label>
                <Input
                  id="sup-severity"
                  data-testid="suppression-field-severity"
                  placeholder="critical / warning / info"
                  {...form.register("severity")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="sup-agent">Agent ID</Label>
                <Input
                  id="sup-agent"
                  data-testid="suppression-field-agent_id"
                  placeholder="agent id"
                  {...form.register("agent_id")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="sup-tool">Tool</Label>
                <Input
                  id="sup-tool"
                  data-testid="suppression-field-tool"
                  placeholder="tool name"
                  {...form.register("tool")}
                />
              </div>
              <div className="flex flex-col gap-1 sm:col-span-2">
                <Label htmlFor="sup-rule">Source rule ID</Label>
                <Input
                  id="sup-rule"
                  data-testid="suppression-field-rule_id"
                  placeholder="alert rule id"
                  {...form.register("rule_id")}
                />
              </div>
            </div>
            {form.formState.errors.alert_type && (
              <p
                className="text-xs text-destructive"
                data-testid="suppression-create-error"
              >
                {form.formState.errors.alert_type.message}
              </p>
            )}
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                onClick={() => setShowCreate(false)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                data-testid="suppression-create-submit"
                disabled={createMut.isPending}
              >
                {createMut.isPending ? "Creating…" : "Create rule"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
      >
        <AlertDialogContent data-testid="suppression-delete-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this suppression rule?</AlertDialogTitle>
            <AlertDialogDescription>
              Matching alerts will stop being suppressed immediately. This
              cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              data-testid="suppression-confirm-delete"
              onClick={() => pendingDelete && delMut.mutate(pendingDelete.id)}
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Project is part of the rendered scope context but the suppression
          backend is tenant-scoped; surfaced for clarity. */}
      <span className="sr-only">{project.project_id}</span>
    </div>
  )
}

export default function SuppressionRulesPage() {
  return (
    <Suspense
      fallback={
        <div className="flex flex-1 flex-col gap-4 min-h-0">
          <Skeleton className="h-16 w-72" />
          <Skeleton className="flex-1 w-full" />
        </div>
      }
    >
      <SuppressionRulesInner />
    </Suspense>
  )
}
