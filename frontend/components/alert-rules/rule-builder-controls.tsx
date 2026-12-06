"use client"

/**
 * Shared, dependency-free controls for the alert-rule builder. No new npm
 * package (no react-querybuilder etc.): the combobox, multi-select chips,
 * help popover and collapsible are built from existing shadcn/Tailwind
 * primitives.
 *
 * Every interactive element carries a `data-testid` (Playwright relies
 * on testids, not text — a prior audit found stale text selectors).
 */

import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react"
import { ChevronDown, HelpCircle, Search, X } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { cn } from "@/lib/utils"
import type {
  AlertRuleSchemaDetailKey,
  AlertRuleSchemaField,
} from "@/lib/types"

/** Close a floating panel on outside-click / Escape. */
function useDismiss(
  open: boolean,
  close: () => void,
  ref: React.RefObject<HTMLElement | null>,
) {
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) close()
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close()
    }
    document.addEventListener("mousedown", onDown)
    document.addEventListener("keydown", onKey)
    return () => {
      document.removeEventListener("mousedown", onDown)
      document.removeEventListener("keydown", onKey)
    }
  }, [open, close, ref])
}

// ── "?" inline help popover ───────────────────────────────────────────────

export function HelpPopover({
  title,
  children,
  testid,
}: {
  title: string
  children: ReactNode
  testid: string
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLSpanElement>(null)
  useDismiss(open, () => setOpen(false), ref)
  return (
    <span ref={ref} className="relative inline-flex">
      <button
        type="button"
        aria-label={`Help: ${title}`}
        data-testid={testid}
        onClick={() => setOpen((v) => !v)}
        className="text-muted-foreground hover:text-foreground transition-colors"
      >
        <HelpCircle className="size-3.5" />
      </button>
      {open && (
        <div
          role="tooltip"
          data-testid={`${testid}-content`}
          className="absolute left-0 top-5 z-50 w-72 rounded-md border border-border bg-popover p-3 text-xs leading-relaxed text-popover-foreground shadow-md"
        >
          <p className="mb-1 font-semibold">{title}</p>
          <div className="text-muted-foreground">{children}</div>
        </div>
      )}
    </span>
  )
}

/** A label + helper line + "?" popover, the standard control header. */
export function FieldLabel({
  htmlFor,
  label,
  helper,
  help,
  helpTitle,
  testid,
  required,
}: {
  htmlFor?: string
  label: string
  helper?: string
  help?: ReactNode
  helpTitle?: string
  testid: string
  required?: boolean
}) {
  return (
    <div className="flex flex-col gap-0.5">
      <div className="flex items-center gap-1.5">
        <Label htmlFor={htmlFor} className="text-xs font-medium">
          {label}
          {required && <span className="ml-0.5 text-rose-500">*</span>}
        </Label>
        {help && (
          <HelpPopover title={helpTitle ?? label} testid={`${testid}-help`}>
            {help}
          </HelpPopover>
        )}
      </div>
      {helper && (
        <p className="text-meta text-muted-foreground">{helper}</p>
      )}
    </div>
  )
}

// ── Collapsible disclosure (Advanced settings) ────────────────────────────

export function Disclosure({
  summary,
  defaultOpen = false,
  testid,
  children,
}: {
  summary: string
  defaultOpen?: boolean
  testid: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <section className="rounded-md border border-border">
      <button
        type="button"
        data-testid={testid}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-4 py-3 text-sm font-semibold"
      >
        <span>{summary}</span>
        <ChevronDown
          className={cn(
            "size-4 text-muted-foreground transition-transform",
            open && "rotate-180",
          )}
        />
      </button>
      {open && (
        <div
          data-testid={`${testid}-body`}
          className="flex flex-col gap-4 border-t border-border px-4 py-4"
        >
          {children}
        </div>
      )}
    </section>
  )
}

// ── Field combobox ────────────────────────────────────────────────────────

const FIELD_GROUP: Record<string, string> = {
  agent_id: "Identity",
  tenant_id: "Identity",
  user_id: "Identity",
  event_type: "Event",
  outcome: "Event",
  tool: "Event",
  resource: "Event",
  severity: "Risk",
  risk_score: "Risk",
}
const GROUP_ORDER = ["Identity", "Event", "Risk", "Other"]

function groupOf(name: string): string {
  return FIELD_GROUP[name] ?? "Other"
}

/**
 * Searchable field picker. `value` is also editable as free text so a
 * `detail.<path>` can be entered (the text input keeps the
 * `predicate-field-N` testid Playwright `.fill()`s directly).
 */
export function FieldCombobox({
  value,
  onChange,
  fields,
  detailKeys,
  index,
  disabled = false,
}: {
  value: string
  onChange: (v: string) => void
  fields: AlertRuleSchemaField[]
  /**
   * Event-aware `detail.<path>` catalog for the event type(s) in scope
   * (resolved by the builder from a same-group `event_type` leaf).
   * Surfaced as a first-class "Event detail fields" group with each
   * key's description; generic `detail.<path>` free entry stays.
   */
  detailKeys?: AlertRuleSchemaDetailKey[]
  index: string
  /**
   * Locks the field name + the picker trigger when the builder receives
   * `readOnlyFields={["predicate"]}`.
   */
  disabled?: boolean
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  const ref = useRef<HTMLDivElement>(null)
  useDismiss(open, () => setOpen(false), ref)

  const grouped = useMemo(() => {
    const q = query.trim().toLowerCase()
    const match = fields.filter(
      (f) =>
        q === "" ||
        f.name.toLowerCase().includes(q) ||
        f.label.toLowerCase().includes(q),
    )
    const buckets = new Map<string, AlertRuleSchemaField[]>()
    for (const f of match) {
      const g = groupOf(f.name)
      const arr = buckets.get(g) ?? []
      arr.push(f)
      buckets.set(g, arr)
    }
    return GROUP_ORDER.filter((g) => buckets.has(g)).map((g) => ({
      group: g,
      items: buckets.get(g) ?? [],
    }))
  }, [fields, query])

  const detailMatches = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (detailKeys ?? []).filter(
      (k) =>
        q === "" ||
        k.path.toLowerCase().includes(q) ||
        k.label.toLowerCase().includes(q),
    )
  }, [detailKeys, query])

  const detailHint = query.startsWith("detail.") && query.length > 7

  return (
    <div ref={ref} className="relative w-[240px]">
      <Input
        aria-label="field"
        data-testid={`predicate-field-${index}`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="field or detail.path"
        className="w-full pr-8"
        disabled={disabled}
      />
      <button
        type="button"
        aria-label="browse fields"
        data-testid={`predicate-field-picker-${index}`}
        onClick={() => setOpen((v) => !v)}
        disabled={disabled}
        className="absolute right-1.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
      >
        <ChevronDown className="size-4" />
      </button>
      {open && (
        <div
          data-testid={`predicate-field-list-${index}`}
          className="absolute z-50 mt-1 max-h-80 w-80 overflow-auto rounded-md border border-border bg-popover p-1 shadow-md"
        >
          <div className="sticky top-0 flex items-center gap-2 border-b border-border bg-popover px-2 py-1.5">
            <Search className="size-3.5 text-muted-foreground" />
            <input
              autoFocus
              data-testid={`predicate-field-search-${index}`}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search fields…"
              className="w-full bg-transparent text-sm outline-none"
            />
          </div>
          {grouped.map(({ group, items }) => (
            <div key={group} className="py-1">
              <p className="px-2 py-1 text-meta font-semibold uppercase tracking-wide text-muted-foreground">
                {group}
              </p>
              {items.map((f) => (
                <button
                  key={f.name}
                  type="button"
                  data-testid={`predicate-field-option-${index}-${f.name}`}
                  onClick={() => {
                    onChange(f.name)
                    setOpen(false)
                    setQuery("")
                  }}
                  className="flex w-full flex-col items-start gap-0.5 rounded px-2 py-1.5 text-left hover:bg-muted"
                >
                  <span className="flex w-full items-center justify-between gap-2">
                    <span className="text-sm font-medium">{f.label}</span>
                    <Badge variant="outline" className="font-mono text-meta">
                      {f.type}
                    </Badge>
                  </span>
                  <span className="text-meta text-muted-foreground">
                    {f.description}
                  </span>
                  <span className="font-mono text-meta text-fg-secondary">
                    {f.name}
                  </span>
                </button>
              ))}
            </div>
          ))}
          {detailMatches.length > 0 && (
            <div
              className="py-1"
              data-testid={`predicate-field-detail-group-${index}`}
            >
              <p className="px-2 py-1 text-meta font-semibold uppercase tracking-wide text-muted-foreground">
                Event detail fields
              </p>
              {detailMatches.map((k) => (
                <button
                  key={k.path}
                  type="button"
                  data-testid={`predicate-field-detail-option-${index}-${k.path}`}
                  onClick={() => {
                    onChange(k.path)
                    setOpen(false)
                    setQuery("")
                  }}
                  className="flex w-full flex-col items-start gap-0.5 rounded px-2 py-1.5 text-left hover:bg-muted"
                >
                  <span className="flex w-full items-center justify-between gap-2">
                    <span className="text-sm font-medium">{k.label}</span>
                    <Badge variant="outline" className="font-mono text-meta">
                      {k.type}
                    </Badge>
                  </span>
                  <span className="text-meta text-muted-foreground">
                    {k.desc}
                  </span>
                  <span className="font-mono text-meta text-fg-secondary">
                    {k.path}
                  </span>
                </button>
              ))}
            </div>
          )}
          <div className="border-t border-border px-2 py-2">
            <p className="text-meta text-muted-foreground">
              Or enter a custom JSON path, e.g.{" "}
              <code className="rounded bg-muted px-1">detail.http.host</code>
            </p>
            {detailHint && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="mt-1.5 h-7"
                data-testid={`predicate-field-detail-use-${index}`}
                onClick={() => {
                  onChange(query.trim())
                  setOpen(false)
                  setQuery("")
                }}
              >
                Use “{query.trim()}”
              </Button>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

// ── Multi-select chip input (in / not_in) ─────────────────────────────────

export function ChipMultiSelect({
  values,
  onChange,
  options,
  numeric,
  index,
  disabled = false,
}: {
  values: string[]
  onChange: (v: string[]) => void
  /** Closed option set (enum fields); omit for free numeric/text chips. */
  options?: string[]
  numeric?: boolean
  index: string
  /**
   * Locks chip add/remove + the text input when the builder receives
   * `readOnlyFields={["predicate"]}`.
   */
  disabled?: boolean
}) {
  const [draft, setDraft] = useState("")
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const listId = useId()
  useDismiss(open, () => setOpen(false), ref)

  const add = (raw: string) => {
    const v = raw.trim()
    if (v === "" || values.includes(v)) return
    onChange([...values, v])
    setDraft("")
  }
  const remove = (v: string) => onChange(values.filter((x) => x !== v))

  const available = useMemo(
    () =>
      (options ?? []).filter(
        (o) =>
          !values.includes(o) &&
          o.toLowerCase().includes(draft.trim().toLowerCase()),
      ),
    [options, values, draft],
  )

  return (
    <div ref={ref} className="relative min-w-[200px] flex-1">
      <div
        data-testid={`predicate-chips-${index}`}
        className="flex min-h-9 flex-wrap items-center gap-1 rounded-md border border-input bg-transparent px-2 py-1"
      >
        {values.map((v) => (
          <Badge
            key={v}
            variant="secondary"
            className="gap-1"
            data-testid={`predicate-chip-${index}-${v}`}
          >
            {v}
            <button
              type="button"
              aria-label={`remove ${v}`}
              data-testid={`predicate-chip-remove-${index}-${v}`}
              onClick={() => remove(v)}
              disabled={disabled}
              className="disabled:cursor-not-allowed disabled:opacity-50"
            >
              <X className="size-3" />
            </button>
          </Badge>
        ))}
        <input
          data-testid={`predicate-chip-input-${index}`}
          aria-label="value"
          list={options ? undefined : listId}
          value={draft}
          inputMode={numeric ? "decimal" : "text"}
          disabled={disabled}
          onChange={(e) => setDraft(e.target.value)}
          onFocus={() => !disabled && options && setOpen(true)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault()
              add(draft)
            } else if (
              e.key === "Backspace" &&
              draft === "" &&
              values.length > 0
            ) {
              remove(values[values.length - 1])
            }
          }}
          placeholder={values.length === 0 ? "add a value…" : ""}
          className="min-w-[80px] flex-1 bg-transparent text-sm outline-none"
        />
      </div>
      {options && open && available.length > 0 && (
        <div
          data-testid={`predicate-chip-options-${index}`}
          className="absolute z-50 mt-1 max-h-60 w-full overflow-auto rounded-md border border-border bg-popover p-1 shadow-md"
        >
          {available.slice(0, 60).map((o) => (
            <button
              key={o}
              type="button"
              data-testid={`predicate-chip-option-${index}-${o}`}
              onClick={() => add(o)}
              className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-muted"
            >
              {o}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

// ── Searchable single-select (enum scalar value) ──────────────────────────

export function SearchableSelect({
  value,
  onChange,
  options,
  index,
  placeholder,
  disabled = false,
}: {
  value: string
  onChange: (v: string) => void
  options: string[]
  index: string
  placeholder?: string
  /**
   * Locks the value input + open-picker trigger when the builder
   * receives `readOnlyFields={["predicate"]}`.
   */
  disabled?: boolean
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  const ref = useRef<HTMLDivElement>(null)
  useDismiss(open, () => setOpen(false), ref)

  const filtered = useMemo(
    () =>
      options.filter((o) =>
        o.toLowerCase().includes(query.trim().toLowerCase()),
      ),
    [options, query],
  )

  return (
    <div ref={ref} className="relative min-w-[200px] flex-1">
      <input
        aria-label="value"
        data-testid={`predicate-value-${index}`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onFocus={() => !disabled && setOpen(true)}
        placeholder={placeholder ?? "select a value…"}
        disabled={disabled}
        className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 pr-8 text-sm outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50"
      />
      <button
        type="button"
        aria-label="open options"
        data-testid={`predicate-value-picker-${index}`}
        onClick={() => setOpen((v) => !v)}
        disabled={disabled}
        className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
      >
        <ChevronDown className="size-4" />
      </button>
      {open && filtered.length > 0 && (
        <div
          data-testid={`predicate-value-options-${index}`}
          className="absolute z-50 mt-1 max-h-72 w-full overflow-auto rounded-md border border-border bg-popover p-1 shadow-md"
        >
          {query !== "" && (
            <p className="px-2 py-1 text-meta text-muted-foreground">
              {filtered.length} match{filtered.length === 1 ? "" : "es"}
            </p>
          )}
          {filtered.slice(0, 80).map((o) => (
            <button
              key={o}
              type="button"
              data-testid={`predicate-value-option-${index}-${o}`}
              onClick={() => {
                onChange(o)
                setOpen(false)
                setQuery("")
              }}
              className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-muted"
            >
              {o}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** Render the `**bold**`-marked summary with emphasised editable spans. */
export function SummaryText({ text }: { text: string }) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g)
  return (
    <>
      {parts.map((p, i) =>
        p.startsWith("**") && p.endsWith("**") ? (
          <strong key={i} className="font-semibold text-foreground">
            {p.slice(2, -2)}
          </strong>
        ) : (
          <span key={i}>{p}</span>
        ),
      )}
    </>
  )
}
