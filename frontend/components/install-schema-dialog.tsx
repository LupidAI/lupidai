"use client"

import { useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import yaml from "js-yaml"
import { Plus, FileCode2, X, CheckCircle2, AlertTriangle } from "lucide-react"

import { Dialog, DialogContent } from "@/components/ui/dialog"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import type { SchemaValidateResponse } from "@/lib/types"

// InstallSchemaDialog — console "Add schema" surface (SCHEMA-CONSOLE-AUTHORING).
//
// Lets an Admin+ operator author an identity schema for an agent that has no
// repo/manifest/CLI (e.g. an SDK-onboarded agent) by pasting YAML (or JSON —
// `yaml.load` parses both). Posts the parsed definition to
// `POST /agents/:id/schema`, which an Admin+ console install applies live (the
// orchestrator's `console_fast_path`); otherwise it queues for approval.

const PLACEHOLDER = `version: 1
dimensions:
  - name: account_id
    source: { kind: request_header, header: X-Account-Id }
    scoping: true
    cedar: { attribute: account }
    clickhouse: { column: account_id, materialized: true }
  - name: environment
    source: { kind: request_header, header: X-Env }
    cedar: { attribute: environment }
    clickhouse: { column: environment, materialized: true }
`

const textareaCls = cn(
  "w-full rounded-md border border-border bg-muted/25 px-3 py-2.5 font-mono text-meta",
  "text-foreground placeholder:text-fg-tertiary",
  "outline-none focus:border-primary/60 focus:ring-2 focus:ring-primary/15 transition-all",
)

interface InstallSchemaDialogProps {
  agentId: string
  wsId: string
  pId: string
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function InstallSchemaDialog({
  agentId,
  wsId,
  pId,
  open,
  onOpenChange,
}: InstallSchemaDialogProps) {
  const qc = useQueryClient()
  const [text, setText] = useState("")
  const [validation, setValidation] = useState<SchemaValidateResponse | null>(null)
  // Set when the backend rejects an install that would drop a dimension with
  // retained audit data (409 `data_loss_not_allowed`). Surfacing an explicit
  // opt-in beats stranding the operator on an opaque error.
  const [dataLossBlocked, setDataLossBlocked] = useState(false)

  // Parse YAML/JSON locally. `null` def with a non-empty box = a parse error.
  const { def, parseError } = useMemo(() => {
    if (!text.trim()) return { def: undefined as unknown, parseError: null as string | null }
    try {
      return { def: yaml.load(text) as unknown, parseError: null }
    } catch (e) {
      return { def: undefined as unknown, parseError: e instanceof Error ? e.message : "invalid YAML/JSON" }
    }
  }, [text])

  const reset = () => {
    setText("")
    setValidation(null)
    setDataLossBlocked(false)
  }

  const close = () => {
    reset()
    onOpenChange(false)
  }

  const validate = useMutation({
    mutationFn: () => api.agents.validateSchema(agentId, def),
    onSuccess: (res) => setValidation(res),
    onError: (e: Error) => toast.error(e.message),
  })

  const install = useMutation({
    mutationFn: (allowDataLoss: boolean) =>
      api.agents.installSchema(agentId, def, { allow_data_loss: allowDataLoss }),
    onSuccess: (raw) => {
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: "Schema installed",
        verbQueued: "Schema install submitted for approval",
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["agent-schema", wsId, pId, agentId, undefined] })
          qc.invalidateQueries({ queryKey: ["schema", "dimensions", "agent", agentId] })
        },
        onAny: close,
      })
    },
    onError: (e: Error) => {
      // Backend 409 `DataLossNotAllowed` → offer an explicit opt-in re-submit
      // rather than failing opaquely.
      if (/data.?loss/i.test(e.message)) {
        setDataLossBlocked(true)
        toast.warning("This schema drops a dimension that still has audit data. Confirm to proceed.")
      } else {
        toast.error(e.message)
      }
    },
  })

  const canSubmit = !!def && !parseError && !validate.isPending && !install.isPending

  return (
    <Dialog open={open} onOpenChange={(o) => (o ? onOpenChange(true) : close())}>
      <DialogContent
        className="sm:max-w-[640px] p-0 gap-0 overflow-hidden"
        showCloseButton={false}
        data-testid="install-schema-dialog"
      >
        {/* Header */}
        <div className="flex items-start gap-3 px-5 pt-5 pb-4 border-b border-border/[0.10]">
          <span className="size-10 flex items-center justify-center shrink-0 bg-sky-500/[0.14] text-sky-500">
            <FileCode2 className="size-5" />
          </span>
          <div className="flex-1 min-w-0">
            <h2 className="text-subhead font-semibold tracking-tight leading-snug">Add identity schema</h2>
            <p className="text-body text-fg-tertiary mt-0.5">
              Declare the dimensions this agent tags events with. Paste YAML or JSON.
            </p>
          </div>
          <button
            onClick={close}
            className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.10] transition-all shrink-0"
            aria-label="Close"
          >
            <X className="size-3.5" />
          </button>
        </div>

        <div className="px-5 py-4 space-y-3 max-h-[calc(85vh-9rem)] overflow-y-auto">
          <textarea
            data-testid="install-schema-textarea"
            className={textareaCls}
            rows={14}
            spellCheck={false}
            placeholder={PLACEHOLDER}
            value={text}
            onChange={(e) => {
              setText(e.target.value)
              setValidation(null)
              setDataLossBlocked(false)
            }}
          />

          {parseError && (
            <p className="flex items-start gap-1.5 text-body text-rose-500/85" data-testid="install-schema-parse-error">
              <AlertTriangle className="size-3.5 mt-0.5 shrink-0" />
              <span className="font-mono break-all">{parseError}</span>
            </p>
          )}

          {validation && (
            <div
              className={cn(
                "rounded-md border px-3 py-2.5 text-body",
                validation.valid
                  ? "border-emerald-500/30 bg-emerald-500/[0.06] text-emerald-600 dark:text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/[0.06] text-rose-600 dark:text-rose-300",
              )}
              data-testid="install-schema-validation"
            >
              <div className="flex items-center gap-1.5 font-medium">
                {validation.valid ? <CheckCircle2 className="size-3.5" /> : <AlertTriangle className="size-3.5" />}
                {validation.valid ? "Valid — safe to install." : "Validation failed."}
              </div>
              {validation.schema_errors.map((err, i) => (
                <p key={`se-${i}`} className="mt-1 font-mono text-meta break-all">{err}</p>
              ))}
              {validation.policy_diagnostics
                .filter((d) => d.severity === "error" || d.message)
                .map((d, i) => (
                  <p key={`pd-${i}`} className="mt-1 font-mono text-meta break-all">
                    {d.severity ? `[${d.severity}] ` : ""}{d.message ?? ""}
                  </p>
                ))}
            </div>
          )}

          {dataLossBlocked && (
            <label
              className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-3 py-2.5 text-body text-amber-700 dark:text-amber-300 cursor-pointer"
              data-testid="install-schema-dataloss"
            >
              <AlertTriangle className="size-3.5 mt-0.5 shrink-0" />
              <span>
                This schema removes a dimension that still has audit data within the retention
                window. Re-submit to drop it anyway (the column data is lost).
              </span>
            </label>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-border/[0.10] flex items-center justify-end gap-2 bg-muted/[0.02]">
          <button
            onClick={close}
            className="inline-flex items-center h-8 px-3 rounded-sm text-body font-medium text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.08] transition-colors"
          >
            Cancel
          </button>
          <button
            onClick={() => validate.mutate()}
            disabled={!canSubmit}
            data-testid="install-schema-validate"
            className="inline-flex items-center h-8 px-3 rounded-sm border border-border/70 bg-foreground/[0.03] text-body font-medium text-fg-secondary hover:bg-foreground/[0.07] transition-colors disabled:opacity-40"
          >
            {validate.isPending ? "Validating…" : "Validate"}
          </button>
          <button
            onClick={() => install.mutate(dataLossBlocked)}
            disabled={!canSubmit}
            data-testid="install-schema-submit"
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-sm border border-sky-500/40 bg-sky-500/[0.08] text-body font-medium text-sky-600 dark:text-sky-400 hover:bg-sky-500/[0.14] transition-colors disabled:opacity-40"
          >
            <Plus className="size-3.5" />
            {install.isPending ? "Installing…" : dataLossBlocked ? "Install (drop data)" : "Install schema"}
          </button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
