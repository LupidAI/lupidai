"use client"
/**
 * Identity model editor — labelling, resolution, slicing and threading
 * config on top of the agent's live schema dimensions.
 *
 * Backed by `GET/PUT /api/v1/agents/:agent_id/identity-model`. The
 * panel mounts as a sub-tab inside `AgentSchemaPanel` because the
 * identity model REFERENCES schema dimensions — the primary-key and
 * slicing pickers need the dim catalog to populate options.
 *
 * Shape mirrors the design at `design/lib/page-identity-model.jsx`:
 * 5 numbered sections (identity / resolution / slicing / noise rules /
 * threading) + a sticky save bar.
 */
import { useEffect, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowRight, Check, Save } from "lucide-react"

import { api } from "@/lib/api"
import type { IdentityModel, AgentSchemaDefinition } from "@/lib/types"
import { cn } from "@/lib/utils"

/**
 * Threading destinations + their human-readable copy. The keys MUST
 * match what the server validates (`audit`, `cedar`, `alerts`,
 * `dashboards`); the descriptions are FE-only and don't round-trip.
 * Listed in design order.
 */
const THREAD_META: Array<{
  key: "audit" | "cedar" | "alerts" | "dashboards"
  name: string
  desc: string
}> = [
  {
    key: "audit",
    name: "Audit storage",
    desc: "Every audit event is tagged with the primary key and is queryable by customer.",
  },
  {
    key: "cedar",
    name: "Cedar context",
    desc: "context.<primary_key> is injected into every authorization decision.",
  },
  {
    key: "alerts",
    name: "Alert rules",
    desc: "Alert thresholds can scope to a single customer (e.g. deny-rate > 20%).",
  },
  {
    key: "dashboards",
    name: "Dashboards",
    desc: "Each customer appears as a first-class slice across posture and observability.",
  },
]

interface IdentityModelPanelProps {
  agentId: string
  schema: AgentSchemaDefinition
}

export function IdentityModelPanel({
  agentId,
  schema,
}: IdentityModelPanelProps): React.JSX.Element {
  const qc = useQueryClient()
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["agents", agentId, "identity-model"],
    queryFn: () => api.agents.identityModel(agentId),
    staleTime: 30_000,
    retry: false,
  })

  if (isLoading) {
    return (
      <div data-testid="identity-model-loading" aria-busy="true">
        <div className="h-32 w-full bg-muted/20 animate-pulse rounded-md" />
      </div>
    )
  }
  if (isError) {
    return (
      <div
        data-testid="identity-model-error"
        role="alert"
        className="rounded-md border border-rose-500/30 bg-rose-500/10 p-4 text-body"
      >
        <p className="text-rose-700 dark:text-rose-300">
          Failed to load identity model: {error instanceof Error ? error.message : "unknown error"}
        </p>
        <button
          type="button"
          onClick={() => refetch()}
          className="mt-2 text-meta text-rose-700 dark:text-rose-300 underline underline-offset-2 hover:text-rose-800"
        >
          Try again
        </button>
      </div>
    )
  }
  if (!data) return <></>

  return (
    <Editor
      agentId={agentId}
      schema={schema}
      initial={data}
      onSaved={(updated) => {
        qc.setQueryData(["agents", agentId, "identity-model"], updated)
      }}
    />
  )
}

function Editor({
  agentId,
  schema,
  initial,
  onSaved,
}: {
  agentId: string
  schema: AgentSchemaDefinition
  initial: IdentityModel
  onSaved: (m: IdentityModel) => void
}): React.JSX.Element {
  const [primaryKey, setPrimaryKey] = useState<string | "">(
    initial.primary_key ?? "",
  )
  const [label, setLabel] = useState(initial.label)
  const [labelPlural, setLabelPlural] = useState(initial.label_plural)
  // Pull a few known resolution keys out into typed scalars; everything
  // else round-trips as-is via `resolutionRest`.
  const [source, setSource] = useState<string>(
    typeof initial.resolution.source === "string" ? initial.resolution.source : "",
  )
  const [display, setDisplay] = useState<string>(
    typeof initial.resolution.display === "string" ? initial.resolution.display : "",
  )
  const [cacheTtl, setCacheTtl] = useState<number>(
    typeof initial.resolution.cache_ttl_seconds === "number"
      ? initial.resolution.cache_ttl_seconds
      : 300,
  )
  const [slices, setSlices] = useState<string[]>(initial.slice_dims)
  const [threads, setThreads] = useState<IdentityModel["threads"]>(initial.threads)

  // Dirty tracker — used by the save bar to disable buttons when there's
  // nothing to save. JSON-stringify is fine here: the form state is
  // small (sub-1KB) and the tree is shallow.
  const initialKey = useMemo(
    () =>
      JSON.stringify({
        primary_key: initial.primary_key ?? "",
        label: initial.label,
        label_plural: initial.label_plural,
        slice_dims: initial.slice_dims,
        threads: initial.threads,
        resolution: initial.resolution,
      }),
    [initial],
  )
  const currentKey = useMemo(
    () =>
      JSON.stringify({
        primary_key: primaryKey,
        label,
        label_plural: labelPlural,
        slice_dims: slices,
        threads,
        resolution: {
          source,
          display,
          cache_ttl_seconds: cacheTtl,
        },
      }),
    [primaryKey, label, labelPlural, slices, threads, source, display, cacheTtl],
  )
  const dirty = initialKey !== currentKey

  // Candidate primary keys = dimensions whose name matches `id$|email`,
  // excluding PII modes that would make the value unusable as a slicing
  // key. Mirrors the design's heuristic at
  // `page-identity-model.jsx:36`. We're permissive about type because
  // the wire schema doesn't carry a separate "type" field — Cedar type
  // is only present when there's a binding. Operator picks anyway; we
  // just narrow the picker to identifier-shaped names.
  const keyDimCandidates = useMemo(() => {
    return (schema.dimensions ?? []).filter(
      (d) => /id$|email/i.test(d.name) && d.pii !== "drop",
    )
  }, [schema])

  // Slicing dims = every dimension except the primary key. The 8-cap
  // matches the server validator. We keep PII-dropped dims OUT (you
  // can't pivot by a dim that's been masked at audit-emit time).
  const sliceCandidates = useMemo(() => {
    return (schema.dimensions ?? []).filter(
      (d) => d.name !== primaryKey && d.pii !== "drop",
    )
  }, [schema, primaryKey])

  const mutation = useMutation({
    mutationFn: () =>
      api.agents.setIdentityModel(agentId, {
        primary_key: primaryKey === "" ? null : primaryKey,
        label,
        label_plural: labelPlural,
        resolution: {
          ...initial.resolution,
          source,
          display,
          cache_ttl_seconds: cacheTtl,
        },
        slice_dims: slices,
        rules: initial.rules,
        threads,
      }),
    onSuccess: (updated) => {
      onSaved(updated)
    },
  })

  function toggleSlice(name: string) {
    setSlices((prev) =>
      prev.includes(name)
        ? prev.filter((x) => x !== name)
        : [...prev, name].slice(0, 8),
    )
  }

  function toggleThread(key: typeof THREAD_META[number]["key"]) {
    setThreads((prev) => ({
      ...prev,
      [key]: { ...(prev[key] ?? { on: false }), on: !(prev[key]?.on ?? false) },
    }))
  }

  function discard() {
    setPrimaryKey(initial.primary_key ?? "")
    setLabel(initial.label)
    setLabelPlural(initial.label_plural)
    setSource(typeof initial.resolution.source === "string" ? initial.resolution.source : "")
    setDisplay(typeof initial.resolution.display === "string" ? initial.resolution.display : "")
    setCacheTtl(
      typeof initial.resolution.cache_ttl_seconds === "number"
        ? initial.resolution.cache_ttl_seconds
        : 300,
    )
    setSlices(initial.slice_dims)
    setThreads(initial.threads)
  }

  return (
    <div className="space-y-6" data-testid="identity-model-panel">
      <p className="text-body text-muted-foreground">
        Declare how you already identify your customers. Lupid threads that
        identifier through audit storage, Cedar context, alert rules and
        dashboards — so you see agent activity sliced by your customers, not by
        Lupid&apos;s flat <code className="font-mono">tenant_id</code>.
      </p>

      <Section
        num="01"
        title="Customer identity"
        desc="Pick the schema dimension that uniquely identifies one of your customers, and what you call them."
      >
        <Field label="Primary key dimension">
          <select
            data-testid="identity-model-primary-key"
            value={primaryKey}
            onChange={(e) => setPrimaryKey(e.target.value)}
            className={fieldCls}
          >
            <option value="">— not configured —</option>
            {keyDimCandidates.map((d) => (
              <option key={d.name} value={d.name}>
                {d.name}
                {d.cedar?.cedar_type ? ` · ${d.cedar.cedar_type}` : ""}
              </option>
            ))}
            {/* If the saved primary key isn't in the candidate list
                anymore (operator renamed a dimension upstream), still
                show it so we don't silently drop the configured value. */}
            {primaryKey &&
              !keyDimCandidates.some((d) => d.name === primaryKey) && (
                <option value={primaryKey}>
                  {primaryKey} · (missing from live schema)
                </option>
              )}
          </select>
          <Hint>
            Must be present on every authenticated request. Pulled from your
            schema&apos;s dimensions whose name matches <code>id$|email</code>.
          </Hint>
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Label (singular)">
            <input
              data-testid="identity-model-label"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className={fieldCls}
            />
          </Field>
          <Field label="Label (plural)">
            <input
              data-testid="identity-model-label-plural"
              value={labelPlural}
              onChange={(e) => setLabelPlural(e.target.value)}
              className={fieldCls}
            />
          </Field>
        </div>
        <Hint>
          e.g. Workspace · Account · Store · Subscription · Merchant. Used
          everywhere this customer is shown.
        </Hint>
      </Section>

      <Section
        num="02"
        title="Resolution"
        desc="How Lupid turns the raw identifier into a human-readable name."
      >
        <div className="grid grid-cols-2 gap-3">
          <Field label="Lookup source">
            <input
              data-testid="identity-model-source"
              value={source}
              onChange={(e) => setSource(e.target.value)}
              placeholder="billing.customers"
              className={cn(fieldCls, "font-mono")}
            />
          </Field>
          <Field label="Display column">
            <input
              data-testid="identity-model-display"
              value={display}
              onChange={(e) => setDisplay(e.target.value)}
              placeholder="company_name"
              className={cn(fieldCls, "font-mono")}
            />
          </Field>
        </div>
        <Field label="Cache TTL">
          <div className="flex items-center gap-2.5">
            <input
              data-testid="identity-model-cache-ttl"
              type="number"
              min={0}
              value={cacheTtl}
              onChange={(e) => setCacheTtl(Number(e.target.value) || 0)}
              className={cn(fieldCls, "font-mono w-28")}
            />
            <span className="text-meta text-muted-foreground">
              seconds · falls back to raw id on miss
            </span>
          </div>
        </Field>
        <Field label="Preview">
          <div className="flex items-center gap-2 rounded-md border border-border bg-muted/15 px-3 py-2 text-meta">
            <span className="font-mono">
              {primaryKey || "<primary_key>"}=mrc_8f2a14c0
            </span>
            <ArrowRight className="size-3.5 text-muted-foreground" aria-hidden />
            <span className="text-emerald-700 dark:text-emerald-300 font-medium">
              {display ? "Northwind Trading" : "<resolved>"}
            </span>
            {(source || display) && (
              <span className="ml-auto text-fg-secondary">
                via{" "}
                <code className="font-mono">
                  {source || "<source>"}.{display || "<column>"}
                </code>
              </span>
            )}
          </div>
        </Field>
      </Section>

      <Section
        num="03"
        title="Slicing dimensions"
        desc={`Extra dimensions you can pivot ${labelPlural.toLowerCase() || "customers"} by, beyond the primary key.`}
      >
        <div className="flex flex-wrap gap-2" data-testid="identity-model-slices">
          {sliceCandidates.length === 0 && (
            <span className="text-meta text-muted-foreground">
              No additional dimensions on this schema. Add string/enum/bool dims to enable slicing.
            </span>
          )}
          {sliceCandidates.map((d) => {
            const on = slices.includes(d.name)
            const atCap = !on && slices.length >= 8
            return (
              <button
                key={d.name}
                type="button"
                disabled={atCap}
                data-testid={`identity-model-slice-${d.name}`}
                onClick={() => toggleSlice(d.name)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-meta font-mono transition-colors",
                  on
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                    : "border-border bg-card hover:bg-muted/40",
                  atCap && "opacity-40 cursor-not-allowed",
                )}
              >
                {on && <Check className="size-3" aria-hidden />}
                {d.name}
              </button>
            )
          })}
        </div>
        <Hint>
          {slices.length}/8 selected. Order is operator-meaningful: the first
          slot is the default pivot in dashboards.
        </Hint>
      </Section>

      <Section
        num="04"
        title="Noise classification"
        desc="How Lupid separates real customers from free-tier and anonymous traffic."
      >
        <RuleBlock
          tone="amber"
          name="Free tier"
          cond={
            typeof initial.rules.free === "string"
              ? initial.rules.free
              : 'customer_tier == "free"'
          }
        />
        <RuleBlock
          tone="muted"
          name="Unattributed"
          cond={
            typeof initial.rules.unattributed === "string"
              ? initial.rules.unattributed
              : "customer_id == null || not resolved"
          }
        />
        <p className="text-meta text-muted-foreground">
          Everything else is a{" "}
          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-meta font-medium uppercase tracking-mono text-emerald-700 dark:text-emerald-300">
            Customer
          </span>{" "}
          — resolved identifier on a paid plan. (Predicates are editable in a
          follow-up; v1 ships the design defaults.)
        </p>
      </Section>

      <Section
        num="05"
        title="Where it threads"
        desc="Turn the customer identifier on across each surface. Off means activity stays under the flat tenant_id there."
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {THREAD_META.map((t) => {
            const on = threads[t.key]?.on ?? false
            return (
              <div
                key={t.key}
                data-testid={`identity-model-thread-${t.key}`}
                className="flex items-start justify-between gap-3 rounded-md border border-border bg-card p-3"
              >
                <div>
                  <div className="text-body font-medium text-foreground">
                    {t.name}
                  </div>
                  <p className="text-meta text-muted-foreground mt-0.5">
                    {t.desc}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={on}
                  data-testid={`identity-model-thread-toggle-${t.key}`}
                  onClick={() => toggleThread(t.key)}
                  className={cn(
                    "shrink-0 inline-flex items-center h-5 w-9 rounded-full transition-colors",
                    on ? "bg-emerald-500/80" : "bg-muted",
                  )}
                >
                  <span
                    className={cn(
                      "size-4 rounded-full bg-background shadow transition-transform",
                      on ? "translate-x-4" : "translate-x-0.5",
                    )}
                  />
                </button>
              </div>
            )
          })}
        </div>
      </Section>

      {/* Sticky-feel save bar — sits at the bottom of the panel; tests
          can target it via `identity-model-savebar`. */}
      <div
        data-testid="identity-model-savebar"
        className="flex items-center justify-between gap-3 border-t border-border pt-4"
      >
        <SaveStatus dirty={dirty} mutation={mutation} initial={initial} />
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!dirty || mutation.isPending}
            data-testid="identity-model-discard"
            onClick={discard}
            className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-meta hover:bg-muted/40 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            Discard
          </button>
          <button
            type="button"
            disabled={!dirty || mutation.isPending}
            data-testid="identity-model-save"
            onClick={() => mutation.mutate()}
            className="inline-flex items-center gap-1.5 rounded-md bg-foreground text-background px-3 py-1.5 text-meta font-medium hover:bg-foreground/90 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <Save className="size-3.5" aria-hidden />
            {mutation.isPending ? "Saving…" : "Save identity model"}
          </button>
        </div>
      </div>
    </div>
  )
}

function SaveStatus({
  dirty,
  mutation,
  initial,
}: {
  dirty: boolean
  mutation: ReturnType<typeof useMutation<IdentityModel, Error>>
  initial: IdentityModel
}): React.JSX.Element {
  // 3-second "saved" pulse so the operator gets visual confirmation
  // before the row drops back to neutral copy.
  const [justSaved, setJustSaved] = useState(false)
  useEffect(() => {
    if (mutation.isSuccess) {
      setJustSaved(true)
      const t = setTimeout(() => setJustSaved(false), 3000)
      return () => clearTimeout(t)
    }
  }, [mutation.isSuccess])

  if (mutation.isError) {
    return (
      <span className="text-meta text-rose-700 dark:text-rose-300">
        Save failed: {mutation.error.message}
      </span>
    )
  }
  if (justSaved) {
    return (
      <span className="text-meta text-emerald-700 dark:text-emerald-300">
        Saved — re-indexes existing audit slices on next event flush.
      </span>
    )
  }
  if (dirty) {
    return (
      <span className="text-meta text-amber-700 dark:text-amber-300">
        Unsaved changes · re-indexes existing audit slices on save.
      </span>
    )
  }
  if (initial.updated_at) {
    return (
      <span className="text-meta text-muted-foreground">
        Last saved by {initial.updated_by_email || "unknown"} ·{" "}
        {new Date(initial.updated_at).toLocaleString()}
      </span>
    )
  }
  return (
    <span className="text-meta text-muted-foreground">
      Not configured yet — defaults to flat <code>tenant_id</code> on every surface.
    </span>
  )
}

function Section({
  num,
  title,
  desc,
  children,
}: {
  num: string
  title: string
  desc?: string
  children: React.ReactNode
}) {
  return (
    <div className="rounded-lg border border-border bg-card p-4">
      <div className="flex items-baseline gap-2 mb-3">
        <span className="text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground">
          {num}
        </span>
        <h3 className="text-body font-semibold text-foreground">{title}</h3>
      </div>
      {desc && <p className="text-meta text-muted-foreground mb-3">{desc}</p>}
      <div className="space-y-3">{children}</div>
    </div>
  )
}

function Field({
  label,
  children,
}: {
  label: string
  children: React.ReactNode
}) {
  return (
    <label className="block">
      <span className="block text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground mb-1.5">
        {label}
      </span>
      {children}
    </label>
  )
}

function Hint({ children }: { children: React.ReactNode }) {
  return <p className="text-meta text-fg-secondary mt-1">{children}</p>
}

function RuleBlock({
  tone,
  name,
  cond,
}: {
  tone: "amber" | "muted"
  name: string
  cond: string
}) {
  const toneCls =
    tone === "amber"
      ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
      : "border-border bg-muted/30 text-muted-foreground"
  return (
    <div className="flex items-center gap-2.5">
      <span
        className={cn(
          "shrink-0 rounded-full border px-2 py-0.5 text-meta font-medium uppercase tracking-mono",
          toneCls,
        )}
      >
        {name}
      </span>
      <span className="text-meta text-muted-foreground">when</span>
      <code className="font-mono text-meta px-2 py-0.5 rounded bg-muted/30 border border-border">
        {cond}
      </code>
    </div>
  )
}

const fieldCls = cn(
  "block w-full rounded-md border border-border bg-card",
  "px-2.5 py-1.5 text-sm",
  "focus:border-primary/40 focus:outline-none",
)
