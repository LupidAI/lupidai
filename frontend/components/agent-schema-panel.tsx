"use client"

import { Fragment, useMemo, useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { ChevronRight, Copy, Check, Plus, FileCode2, Wrench } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import { formatWithTz } from "@/lib/time"
import { cn } from "@/lib/utils"
import { useAuth } from "@/hooks/use-auth"
import { useObserveMode } from "@/hooks/use-observe-mode"
import { IdentityModelPanel } from "@/components/agent/identity-model-panel"
import { InstallSchemaDialog } from "@/components/install-schema-dialog"
import type {
  AgentSchemaDefinition,
  SchemaDimension,
  SchemaEnrichmentDef,
  SchemaPiiMode,
  SchemaSource,
} from "@/lib/types"

// AgentSchemaPanel — read-only viewer for the live identity-schema row.
//
// Owns its own `useQuery` so the parent page does not need a fourth
// `enabled: activeTab === "schema"` guard (the panel is conditionally
// mounted by the `activeTab === "schema"` content block).
//
// Sub-tab state lives in local `useState`: instant client-side switch,
// no URL state. Cap pill renders the per-agent materialized cap (= 24).

const MATERIALIZED_CAP = 24
const STALE_MS = 30_000

type SubTab = "dimensions" | "bindings" | "enrichments" | "identity" | "history"

interface AgentSchemaPanelProps {
  agentId: string
  workspaceId: string
  projectId: string
}

// ─── PII chip mapping ────────────────────────────────────────────────────────
//
// Enum value as the chip label (CLI / YAML / `lupid schema push` consistency);
// the vocabulary ("masked"/"redacted"/"forbidden") survives in the tooltip.
// Enum values win for the label.

const PII_TONE: Record<
  SchemaPiiMode,
  { chip: string; tooltip: string }
> = {
  none: {
    chip: "bg-muted text-muted-foreground border-border",
    tooltip: "Raw value stored verbatim — no PII protection applied.",
  },
  hash: {
    chip:
      "bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/25",
    tooltip:
      "Masked: irreversible one-way HMAC. The raw value is never stored.",
  },
  tokenize: {
    chip:
      "bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25",
    tooltip:
      "Redacted: reversible tokenized handle (the tenant key can resolve it).",
  },
  drop: {
    chip:
      "bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25",
    tooltip:
      "Forbidden: value is dropped at ingest and never stored.",
  },
}

const SOURCE_LABEL: Record<SchemaSource["kind"], string> = {
  request_header: "header",
  context: "context",
  derived: "derived",
  enrichment: "enrichment",
}

const SOURCE_TONE: Record<SchemaSource["kind"], string> = {
  request_header:
    "bg-violet-500/10 text-violet-700 dark:text-violet-300 border-violet-500/25",
  context:
    "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25",
  derived:
    "bg-teal-500/10 text-teal-700 dark:text-teal-300 border-teal-500/25",
  enrichment:
    "bg-fuchsia-500/10 text-fuchsia-700 dark:text-fuchsia-300 border-fuchsia-500/25",
}

// ─── Top-level component ─────────────────────────────────────────────────────

export function AgentSchemaPanel({
  agentId,
  workspaceId,
  projectId,
}: AgentSchemaPanelProps) {
  // Skip the schema fetch when the project is in observe mode — there
  // is no live revision yet, so the backend's GET /agents/:id/schema
  // would 404 with "no installed schema". The query landing the 404 is
  // harmless to the user (NoSchemaState renders the same empty copy),
  // but the browser logs a network error on every Schema tab mount,
  // which is noise an operator shouldn't see during normal pre-revision
  // onboarding.
  const { observeMode, loading: observeLoading } = useObserveMode(
    workspaceId,
    projectId,
  )
  const schemaQueryEnabled = !observeLoading && !observeMode
  const { data, isLoading, isError, error } = useQuery({
    // Scoped key: ws + project + agent + revision (`undefined` → live).
    // Live-only for v1; history-peek is deferred.
    queryKey: [
      "agent-schema",
      workspaceId,
      projectId,
      agentId,
      undefined as string | undefined,
    ],
    queryFn: () => api.agents.schema(agentId),
    staleTime: STALE_MS,
    enabled: schemaQueryEnabled,
  })

  const [sub, setSub] = useState<SubTab>("dimensions")
  const [addOpen, setAddOpen] = useState(false)
  // Console schema authoring (SCHEMA-CONSOLE-AUTHORING) is an Admin+ action,
  // matching the backend `require_role(Admin)` on POST /agents/:id/schema.
  // Non-Admins see the empty state but no install affordance.
  const { isAdmin } = useAuth()

  // The install dialog must stay mounted across the empty/populated states so
  // its open/close is stable; the non-CTA states (skeleton/observe/hard-error)
  // never set `addOpen`, so mounting it there would be inert anyway.
  const dialog = (
    <InstallSchemaDialog
      agentId={agentId}
      wsId={workspaceId}
      pId={projectId}
      open={addOpen}
      onOpenChange={setAddOpen}
    />
  )

  // Observe mode short-circuit — we know there's no live schema, render
  // the same empty state the 404 path would have, without firing a
  // request that will fail. Observe mode is read-only: no install CTA.
  if (observeLoading) return <SchemaSkeleton />
  if (observeMode) return <NoSchemaState />

  if (isLoading) return <SchemaSkeleton />

  // Empty / 404 / parse failure all surface as a single empty state: the
  // backend's `NotFound` for "no installed schema" is the dominant case.
  // This is a VALID posture (the agent is governed at the agent level; a
  // schema only adds per-scope dimensions) — so the empty state is a
  // call-to-action, not an error.
  if (isError) {
    const msg = error instanceof Error ? error.message : "unknown error"
    const isNotFound = /404|not\s*found|no\s+schema/i.test(msg)
    if (isNotFound) {
      return (
        <>
          <NoSchemaState canEdit={isAdmin} onAddSchema={() => setAddOpen(true)} />
          {dialog}
        </>
      )
    }
    return <SchemaErrorState message={msg} />
  }

  if (!data) {
    return (
      <>
        <NoSchemaState canEdit={isAdmin} onAddSchema={() => setAddOpen(true)} />
        {dialog}
      </>
    )
  }

  const definition = data.definition
  const dims = definition?.dimensions ?? []
  if (dims.length === 0) {
    return (
      <>
        <NoSchemaState canEdit={isAdmin} onAddSchema={() => setAddOpen(true)} />
        {dialog}
      </>
    )
  }

  const materializedCount = dims.filter(
    (d) => d.clickhouse?.materialized !== false,
  ).length

  return (
    <div className="space-y-4" data-testid="agent-schema-panel">
      {/* Header row — sub-tabs (left) + cap pill (right) + version badge. */}
      <div className="flex items-center justify-between gap-4 border-b border-border pb-2">
        <SubTabStrip value={sub} onChange={setSub} />
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button
              onClick={() => setAddOpen(true)}
              data-testid="update-schema-btn"
              className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-border/70 bg-foreground/[0.03] text-meta font-medium text-fg-secondary hover:bg-foreground/[0.07] transition-colors"
            >
              <FileCode2 className="size-3.5" />
              Update schema
            </button>
          )}
          <VersionPill version={data.version} />
          <CapPill used={materializedCount} cap={MATERIALIZED_CAP} />
        </div>
      </div>

      {sub === "dimensions" && <DimensionsGrid dims={dims} enrichments={definition.enrichments} />}
      {sub === "bindings" && <CedarBindingsPanel agentId={agentId} schema={definition} />}
      {sub === "enrichments" && <EnrichmentsList schema={definition} />}
      {sub === "identity" && <IdentityModelPanel agentId={agentId} schema={definition} />}
      {sub === "history" && <SchemaHistoryPanel agentId={agentId} />}
      {dialog}
    </div>
  )
}

// ─── Sub-tab strip ───────────────────────────────────────────────────────────

function SubTabStrip({
  value,
  onChange,
}: {
  value: SubTab
  onChange: (v: SubTab) => void
}) {
  const tabs: { key: SubTab; label: string }[] = [
    { key: "dimensions", label: "Dimensions" },
    { key: "bindings", label: "Cedar bindings" },
    { key: "enrichments", label: "Enrichments" },
    { key: "identity", label: "Identity model" },
    { key: "history", label: "History" },
  ]
  return (
    <div role="tablist" className="flex gap-5" data-testid="schema-tab-strip">
      {tabs.map((tab) => (
        <button
          key={tab.key}
          role="tab"
          aria-selected={value === tab.key}
          data-testid={`schema-subtab-${tab.key}`}
          onClick={() => onChange(tab.key)}
          className={cn(
            "py-1.5 -mb-px text-meta font-medium border-b-2 transition-colors",
            value === tab.key
              ? "border-foreground text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground hover:border-border",
          )}
        >
          {tab.label}
        </button>
      ))}
    </div>
  )
}

// ─── Cap pill + version pill ─────────────────────────────────────────────────

function CapPill({ used, cap }: { used: number; cap: number }) {
  const ratio = Math.min(1, used / cap)
  const atCap = used >= cap
  return (
    <div
      data-testid="schema-cap-pill"
      title={
        "Materialized-column cap (per-agent). Mark some " +
        "`clickhouse.materialized: false` to add more."
      }
      className={cn(
        "inline-flex items-center gap-2 px-2.5 py-1 rounded-none border text-meta font-mono tabular-nums",
        atCap
          ? "bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25"
          : "bg-muted/40 text-muted-foreground border-border",
      )}
    >
      <span>
        {used} / {cap} dimensions
      </span>
      <span
        className={cn(
          "relative h-1 w-12 overflow-hidden rounded-none",
          atCap ? "bg-rose-500/15" : "bg-border/60",
        )}
      >
        <span
          className={cn(
            "absolute inset-y-0 left-0",
            atCap ? "bg-rose-500/70" : "bg-foreground/40",
          )}
          style={{ width: `${ratio * 100}%` }}
        />
      </span>
    </div>
  )
}

function VersionPill({ version }: { version: number }) {
  return (
    <span
      data-testid="schema-version-pill"
      title="Live schema row for this agent."
      className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-none border border-border bg-muted/40 text-meta font-mono text-muted-foreground"
    >
      <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
      live (v{version})
    </span>
  )
}

// ─── Dimensions sub-tab ──────────────────────────────────────────────────────

function DimensionsGrid({
  dims,
  enrichments,
}: {
  dims: SchemaDimension[]
  enrichments: Record<string, SchemaEnrichmentDef> | undefined
}) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
      {dims.map((d) => (
        <DimCard
          key={d.name}
          d={d}
          enrichment={
            d.source.kind === "enrichment"
              ? enrichments?.[d.source.enrichment_ref] ?? null
              : null
          }
        />
      ))}
    </div>
  )
}

function DimCard({
  d,
  enrichment,
}: {
  d: SchemaDimension
  enrichment: SchemaEnrichmentDef | null
}) {
  const [open, setOpen] = useState(false)
  const hasEnrichment = enrichment != null
  // CANONICAL BINDING FORM: `context.<dim>`. The R22 zero-code proxy plane (and
  // the PDP sidecar) merge schema dimensions into the Cedar *context*
  // (`merge_dimensions_into_context` → top-level `context.<attr>`), NOT onto the
  // principal entity. Advertising `principal.<dim>` here is a silent-gate-failure
  // trap: on the proxy plane `principal.<dim>` never matches, so the policy
  // silently no-ops. (`principal.<dim>` only resolves on the central/SDK plane,
  // where dimensions are projected onto the Agent entity by `build_entities`.)
  const cedarPreview = d.cedar
    ? `context.${d.cedar.attribute}`
    : null

  return (
    <div
      data-testid={`schema-dim-card-${d.name}`}
      className="rounded-none border border-border bg-card px-4 py-3.5 space-y-3"
    >
      {/* Top row — name + source badge + PII badge + (optional) scoping flag */}
      <div className="flex items-center gap-2 min-w-0">
        <span
          className="font-mono text-body text-foreground truncate"
          title={d.name}
        >
          {d.name}
        </span>
        <SourceBadge source={d.source} cedarType={d.cedar?.cedar_type} />
        <PiiBadge mode={d.pii} />
        {d.scoping ? (
          <span className="px-1.5 py-0.5 rounded-none border border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300 text-meta font-medium uppercase tracking-mono">
            scoping
          </span>
        ) : null}
      </div>

      {/* Cedar binding */}
      <div className="space-y-1">
        <span className="text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground block">
          Cedar binding
        </span>
        {cedarPreview ? (
          <code className="block font-mono text-meta text-fg-secondary break-all">
            {cedarPreview}
          </code>
        ) : (
          <code className="block font-mono text-meta text-fg-tertiary">
            {"// not bindable"}
          </code>
        )}
      </div>

      {/* Enrichment collapsible */}
      <div className="pt-1 border-t border-border/30">
        <button
          type="button"
          data-testid={`schema-enrich-toggle-${d.name}`}
          onClick={() => hasEnrichment && setOpen((v) => !v)}
          disabled={!hasEnrichment}
          className={cn(
            "inline-flex items-center gap-1.5 text-meta font-medium",
            hasEnrichment
              ? "text-fg-secondary hover:text-foreground"
              : "text-fg-tertiary cursor-not-allowed",
          )}
        >
          <ChevronRight
            className={cn(
              "h-3.5 w-3.5 transition-transform",
              hasEnrichment && open ? "rotate-90" : "",
            )}
          />
          {hasEnrichment ? "Enrichment definition" : "No enrichment"}
        </button>
        {hasEnrichment && open && enrichment ? (
          <pre className="mt-2 bg-muted/30 border border-border p-3 font-mono text-meta whitespace-pre overflow-x-auto rounded-none">
{JSON.stringify(enrichment, null, 2)}
          </pre>
        ) : null}
      </div>
    </div>
  )
}

function SourceBadge({
  source,
  cedarType,
}: {
  source: SchemaSource
  cedarType?: string
}) {
  return (
    <span
      className={cn(
        "px-1.5 py-0.5 rounded-none border text-meta font-medium uppercase tracking-mono",
        SOURCE_TONE[source.kind],
      )}
    >
      {SOURCE_LABEL[source.kind]}
      {cedarType ? (
        <span className="ml-1 text-fg-secondary normal-case tracking-normal">
          {cedarType}
        </span>
      ) : null}
    </span>
  )
}

function PiiBadge({ mode }: { mode: SchemaPiiMode }) {
  const tone = PII_TONE[mode]
  return (
    <span
      title={tone.tooltip}
      className={cn(
        "px-1.5 py-0.5 rounded-none border text-meta font-medium",
        tone.chip,
      )}
    >
      pii: {mode}
    </span>
  )
}

// ─── Cedar bindings sub-tab ──────────────────────────────────────────────────

function CedarBindingsPanel({ agentId, schema }: { agentId: string; schema: AgentSchemaDefinition }) {
  const { isAdmin } = useAuth()
  // SURF-4: prefer the AUTHORITATIVE server printer-v1 preview (byte-identical
  // to what the engine enforces) over the lossy client stringifier. The client
  // compile stays as a fallback while the server fetch is loading or if it
  // errors (e.g. no live revision yet), so the panel never goes blank.
  const { data: preview, isError: previewError } = useQuery({
    queryKey: ["schema-cedar-preview", agentId],
    queryFn: () => api.agents.cedarPreview(agentId),
    staleTime: STALE_MS,
    retry: false,
  })
  const clientText = useMemo(() => compileCedarPreview(schema), [schema])
  const authoritative = Boolean(preview?.cedar) && !previewError
  const text = authoritative ? preview!.cedar : clientText
  const [copied, setCopied] = useState(false)

  const qc = useQueryClient()
  const repair = useMutation({
    mutationFn: () => api.agents.repairSchema(agentId),
    onSuccess: (r) => {
      const added = r.added_columns.length
      const reconciled = r.reconciled_columns.length
      toast.success(
        added || reconciled
          ? `Schema repaired — ${added} column(s) added, ${reconciled} reconciled`
          : "Schema already consistent — nothing to repair",
      )
      void qc.invalidateQueries({ queryKey: ["schema-cedar-preview", agentId] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const onCopy = () => {
    if (typeof navigator === "undefined" || !navigator.clipboard) return
    navigator.clipboard.writeText(text).then(
      () => {
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      },
      () => {
        // Clipboard rejected (e.g., non-secure context). Silent fail; the
        // text is still selectable in the <pre>.
      },
    )
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-3">
        <p className="text-meta text-muted-foreground" data-testid="schema-bindings-source">
          {authoritative ? (
            <>
              Authoritative engine output (printer-v{preview?.version ?? 1}) — this is exactly
              what the engine enforces.
            </>
          ) : (
            <>
              Client preview — the agent has no live revision yet, so this is an
              approximation. Install to see the authoritative form.
            </>
          )}
        </p>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button
              type="button"
              data-testid="schema-repair"
              onClick={() => repair.mutate()}
              disabled={repair.isPending}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-none border border-border bg-muted/40 text-meta font-medium text-fg-secondary hover:text-foreground hover:border-fg-tertiary/40 hover:bg-muted/70 transition-colors disabled:opacity-50"
            >
              <Wrench className="h-3.5 w-3.5" />
              {repair.isPending ? "Repairing…" : "Repair columns"}
            </button>
          )}
        <button
          type="button"
          data-testid="schema-bindings-copy"
          onClick={onCopy}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-none border border-border bg-muted/40 text-meta font-medium text-fg-secondary hover:text-foreground hover:border-fg-tertiary/40 hover:bg-muted/70 transition-colors"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              Copied
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" />
              Copy
            </>
          )}
        </button>
        </div>
      </div>
      <pre className="bg-muted/30 border border-border p-4 font-mono text-meta whitespace-pre overflow-x-auto rounded-none" data-testid="schema-bindings-pre">
        {text}
      </pre>
    </div>
  )
}

// ─── SURF-4: schema install history ──────────────────────────────────────────
function SchemaHistoryPanel({ agentId }: { agentId: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["schema-history", agentId],
    queryFn: () => api.agents.schemaHistory(agentId),
    staleTime: STALE_MS,
    retry: false,
  })

  if (isLoading) {
    return <p className="text-meta text-muted-foreground">Loading history…</p>
  }
  const entries = data?.entries ?? []
  if (isError || entries.length === 0) {
    return (
      <p className="text-meta text-muted-foreground" data-testid="schema-history-empty">
        No schema-install history yet.
      </p>
    )
  }
  return (
    <div className="space-y-1" data-testid="schema-history">
      <div className="grid grid-cols-[auto_1fr_1fr_1fr] gap-x-4 gap-y-1 text-meta">
        <span className="font-semibold text-fg-tertiary">Version</span>
        <span className="font-semibold text-fg-tertiary">Scoping</span>
        <span className="font-semibold text-fg-tertiary">Applied</span>
        <span className="font-semibold text-fg-tertiary">Retired</span>
        {entries.map((e) => (
          <Fragment key={e.version}>
            <span className="font-mono">v{e.version}</span>
            <span className="text-muted-foreground">{e.scoping_dimension ?? "—"}</span>
            <span className="text-muted-foreground">{e.applied_at ? formatWithTz(e.applied_at) : "—"}</span>
            <span className="text-muted-foreground">{e.retired_at ? formatWithTz(e.retired_at) : "current"}</span>
          </Fragment>
        ))}
      </div>
    </div>
  )
}

function compileCedarPreview(schema: AgentSchemaDefinition): string {
  const dims = schema.dimensions ?? []
  const bindable = dims.filter((d) => d.cedar != null)
  if (bindable.length === 0) {
    return "// No Cedar bindings declared on this schema."
  }
  const fields = bindable
    .map((d) => `  ${d.cedar!.attribute}: ${d.cedar!.cedar_type}`)
    .join(",\n")
  const scoping = schema.scoping_dimension
    ? `\n// scoping dimension: ${schema.scoping_dimension}\n`
    : "\n"
  // CANONICAL BINDING FORM: `context.<dim>`. Schema dimensions are injected into
  // the Cedar *context* on the R22 zero-code proxy plane and the PDP sidecar
  // (`merge_dimensions_into_context`), so policies MUST match `context.<dim>`.
  // Binding on `principal.<dim>` silently never matches on the proxy plane (a
  // gate that looks configured but no-ops). `principal.<dim>` is valid only on
  // the central / in-process SDK plane, where dimensions are projected onto the
  // Agent entity — call that out explicitly rather than presenting it as the
  // default.
  return (
    `// Cedar binding preview compiled from the agent's identity schema (v${schema.version}).\n` +
    scoping +
    `// R22 proxy / PDP plane: dimensions arrive in the Cedar CONTEXT.\n` +
    `// Bind policies on context.<dim> (this is the canonical form).\n` +
    `context Context = {\n${fields}\n};\n\n` +
    `// Example permit for the proxy / PDP plane — replace with your tenant's policy text:\n` +
    `permit(principal, action, resource)\n` +
    `when {\n` +
    bindable
      .map((d) => `  context.${d.cedar!.attribute} != ""`)
      .join(" &&\n") +
    `\n};\n\n` +
    `// NOTE: principal.<dim> resolves ONLY on the central / in-process SDK plane\n` +
    `// (dimensions projected onto the Agent entity). On the R22 proxy plane a\n` +
    `// principal.<dim> clause silently never matches — use context.<dim> above.\n`
  )
}

// ─── Enrichments sub-tab ─────────────────────────────────────────────────────

function EnrichmentsList({ schema }: { schema: AgentSchemaDefinition }) {
  const enrichments = schema.enrichments ?? {}
  const rows = (schema.dimensions ?? [])
    .filter((d) => d.source.kind === "enrichment")
    .map((d) => {
      const ref =
        d.source.kind === "enrichment" ? d.source.enrichment_ref : ""
      const def = enrichments[ref] ?? null
      return { dim: d, ref, def }
    })
    .filter((row) => row.def != null)

  if (rows.length === 0) {
    return (
      <div className="rounded-none border border-border bg-card px-4 py-6 text-center">
        <p className="text-body text-muted-foreground">
          This schema declares no enrichments.
        </p>
      </div>
    )
  }

  return (
    <div className="space-y-2">
      {rows.map(({ dim, ref, def }) => (
        <div
          key={dim.name}
          className="grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)] gap-3 rounded-none border border-border bg-card px-4 py-3"
        >
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 min-w-0">
              <span
                className="font-mono text-body text-foreground truncate"
                title={dim.name}
              >
                {dim.name}
              </span>
              <SourceBadge source={dim.source} cedarType={dim.cedar?.cedar_type} />
            </div>
            <div className="text-meta text-muted-foreground font-mono">
              ref:{" "}
              <code className="text-fg-secondary">{ref}</code>
            </div>
          </div>
          <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-1 text-meta font-mono">
            {def ? (
              <>
                <dt className="text-muted-foreground">kind</dt>
                <dd className="text-fg-secondary truncate" title={def.kind}>{def.kind}</dd>
                <dt className="text-muted-foreground">url</dt>
                <dd className="text-fg-secondary truncate" title={def.url}>{def.url}</dd>
                <dt className="text-muted-foreground">timeout_ms</dt>
                <dd className="text-fg-secondary tabular-nums">{def.timeout_ms}</dd>
                <dt className="text-muted-foreground">on_failure</dt>
                <dd className="text-fg-secondary">{def.on_failure}</dd>
                {def.include_dimensions && def.include_dimensions.length > 0 ? (
                  <>
                    <dt className="text-muted-foreground">include_dimensions</dt>
                    <dd className="text-fg-secondary">
                      [{def.include_dimensions.join(", ")}]
                    </dd>
                  </>
                ) : null}
              </>
            ) : null}
          </dl>
        </div>
      ))}
    </div>
  )
}

// ─── Skeleton / error / empty states ─────────────────────────────────────────

function SchemaSkeleton() {
  return (
    <div className="space-y-4">
      <div className="h-7 w-64 bg-muted/40 animate-pulse rounded-none" />
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {[0, 1, 2, 3].map((i) => (
          <div
            key={i}
            className="h-32 rounded-none border border-border bg-muted/20 animate-pulse"
          />
        ))}
      </div>
    </div>
  )
}

function SchemaErrorState({ message }: { message: string }) {
  return (
    <div className="rounded-none border border-rose-500/25 bg-rose-500/5 px-4 py-3">
      <p className="text-body text-rose-700 dark:text-rose-300 font-medium">
        Failed to load schema
      </p>
      <p className="mt-1 text-meta text-fg-secondary font-mono break-all">
        {message}
      </p>
    </div>
  )
}

// Model B (SCHEMA-CONSOLE-AUTHORING): no schema is a VALID posture, not an
// error — the agent is governed at the agent level; a schema only adds
// per-scope (per-customer / per-environment) dimensions. Frame it as a
// call-to-action. Admins get an in-console "Add schema" button (no CLI/repo
// needed); the `lupid schema push` path remains available for repo-managed
// agents.
function NoSchemaState({
  canEdit,
  onAddSchema,
}: {
  canEdit?: boolean
  onAddSchema?: () => void
} = {}) {
  return (
    <div
      className="rounded-none border border-border bg-card px-4 py-8 text-center"
      data-testid="agent-schema-empty"
    >
      <p className="text-body text-fg-secondary">
        Governed at the agent level — no per-scope schema configured.
      </p>
      <p className="mt-1 text-meta text-muted-foreground max-w-md mx-auto">
        Add dimensions (e.g. <code className="font-mono text-fg-tertiary">account_id</code>,{" "}
        <code className="font-mono text-fg-tertiary">environment</code>) to enable per-customer
        policy, capability toggles, and scoped audit.
      </p>
      {canEdit && onAddSchema && (
        <button
          onClick={onAddSchema}
          data-testid="no-schema-add-cta"
          className="mt-4 inline-flex items-center gap-1.5 h-8 px-3 rounded-sm border border-sky-500/40 bg-sky-500/[0.08] text-body font-medium text-sky-600 dark:text-sky-400 hover:bg-sky-500/[0.14] transition-colors"
        >
          <Plus className="size-3.5" />
          Add schema
        </button>
      )}
      <p className="mt-3 text-meta text-fg-secondary">
        Repo-managed agents can also run{" "}
        <code className="font-mono text-fg-tertiary">lupid schema push</code>.
      </p>
    </div>
  )
}
