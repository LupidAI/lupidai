"use client"

/**
 * Shared dimension-chips filter row.
 *
 * Mounted above the event table on all three audit surfaces (tenant,
 * workspace, project). Owns ALL chip state internally — pages thread
 * the parsed `Chip[]` back out via the `onChipsChange` callback so the
 * data layer can narrow its server query (when the backend supports
 * the dimension param) or client-filter the page (today).
 *
 * Behavioural notes:
 *
 *   - Multi-value WITHIN a chip is OR. Across chips is AND. No UI toggle.
 *   - Re-adding the same dimension key MERGES into the existing chip
 *     (de-duped values; see `mergeChip`).
 *   - "Clear all" only appears once at least one chip is active.
 *   - "Save view" persists the current chip set as a named view via
 *     the saved-views hook (localStorage today; backend follow-up).
 *   - Saved-view click overwrites the current chip set verbatim.
 *   - The popover footer always carries a free-text input for unbound
 *     `detail.*` keys (`{ kind: "free", query }` chips).
 */

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react"
import { ArrowLeft, Bookmark, ChevronRight, Plus, Save, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { t } from "@/lib/i18n/audit.en"
import { cn } from "@/lib/utils"

// ── Public types ────────────────────────────────────────────────────────────

export type DimensionPiiMode = "none" | "masked" | "redacted" | "forbidden"

export interface Dimension {
  /** Wire name, e.g. `"customer_tier"`. */
  key: string
  /** Display label, e.g. `"Customer tier"`. */
  label: string
  /**
   * Bounded value list from the schema's Cedar binding. Empty array =
   * free-text only (the popover renders an inline input when the
   * operator drills into a value-less dimension).
   */
  values: string[]
  /**
   * Best-effort PII mode hint from the schema. Surfaced as a non-blocking
   * informational label in the value-picker; not enforced here.
   */
  pii_mode?: DimensionPiiMode
}

export type Chip =
  | { kind: "bound"; key: string; values: string[] }
  | { kind: "free"; query: string }

export interface SavedView {
  id: string
  name: string
  chips: Chip[]
}

export interface AuditDimensionFilterProps {
  /** Schema-declared dimensions; `undefined` = loading. Empty = free-text-only. */
  dimensions: Dimension[] | undefined
  chips: Chip[]
  onChipsChange: (chips: Chip[]) => void
  /** Optional override; defaults to "Filter by dimension". */
  title?: ReactNode
  savedViews: SavedView[]
  onSaveView: (name: string) => void
  onApplyView: (view: SavedView) => void
  onDeleteView?: (id: string) => void
  /**
   * Stable tooltip text on the Save-view button. Storage-mode hint
   * (per-browser vs cross-device) flows in from the saved-views hook.
   */
  saveViewTooltip?: string
  /**
   * Page-level locked chips that the operator cannot remove. Rendered as
   * visually distinct (locked) badges with no `x` button, ahead of the
   * operator's own chips. The drilldown page uses this to enforce the
   * per-customer dim_<scoping_dimension>=<value> predicate so the operator
   * can't escape the customer slice via the dimension popover.
   *
   * Forced chips are AND'd with operator chips by `buildChipPredicate`;
   * pass them through both this prop AND any predicate consumer that
   * runs separately (the `AuditShell` does this for you).
   */
  forcedChips?: Chip[]
}

// ── State helpers ───────────────────────────────────────────────────────────

export interface UseAuditDimensionFilterReturn {
  chips: Chip[]
  setChips: (next: Chip[]) => void
  addChip: (chip: Chip) => void
  removeChip: (index: number) => void
  clearAll: () => void
  applyPreset: (view: SavedView) => void
}

export function useAuditDimensionFilter(
  initial: Chip[] = [],
): UseAuditDimensionFilterReturn {
  const [chips, setChips] = useState<Chip[]>(initial)

  const addChip = useCallback((chip: Chip) => {
    setChips((prev) => mergeChip(prev, chip))
  }, [])

  const removeChip = useCallback((index: number) => {
    setChips((prev) => prev.filter((_, i) => i !== index))
  }, [])

  const clearAll = useCallback(() => {
    setChips([])
  }, [])

  const applyPreset = useCallback((view: SavedView) => {
    setChips(
      view.chips.map((c) =>
        c.kind === "bound"
          ? { kind: "bound", key: c.key, values: [...c.values] }
          : { kind: "free", query: c.query },
      ),
    )
  }, [])

  return { chips, setChips, addChip, removeChip, clearAll, applyPreset }
}

/**
 * Merge a new chip into an existing chip set. Bound chips on the same
 * key are folded together (OR-within, de-duped, order-preserving).
 * Free-text chips are always appended.
 */
export function mergeChip(prev: Chip[], incoming: Chip): Chip[] {
  if (incoming.kind === "free") {
    return [...prev, incoming]
  }
  const idx = prev.findIndex((c) => c.kind === "bound" && c.key === incoming.key)
  if (idx < 0) {
    return [...prev, incoming]
  }
  const existing = prev[idx] as {
    kind: "bound"
    key: string
    values: string[]
  }
  const merged: Chip = {
    kind: "bound",
    key: existing.key,
    values: Array.from(new Set([...existing.values, ...incoming.values])),
  }
  const next = [...prev]
  next[idx] = merged
  return next
}

// ── Main component ──────────────────────────────────────────────────────────

export function AuditDimensionFilter(
  props: AuditDimensionFilterProps,
): React.JSX.Element {
  const {
    dimensions,
    chips,
    onChipsChange,
    title,
    savedViews,
    onSaveView,
    onApplyView,
    onDeleteView,
    saveViewTooltip,
    forcedChips,
  } = props
  const lockedChips = forcedChips ?? []

  const [popoverOpen, setPopoverOpen] = useState(false)
  const [saveDialogOpen, setSaveDialogOpen] = useState(false)
  const popoverRef = useRef<HTMLDivElement | null>(null)

  // Close the popover when the operator clicks outside.
  useEffect(() => {
    if (!popoverOpen) return
    function handler(e: MouseEvent) {
      const node = popoverRef.current
      if (node && e.target instanceof Node && !node.contains(e.target)) {
        setPopoverOpen(false)
      }
    }
    document.addEventListener("mousedown", handler)
    return () => document.removeEventListener("mousedown", handler)
  }, [popoverOpen])

  const addChip = useCallback(
    (chip: Chip) => {
      onChipsChange(mergeChip(chips, chip))
      setPopoverOpen(false)
    },
    [chips, onChipsChange],
  )

  const removeChip = useCallback(
    (index: number) => {
      onChipsChange(chips.filter((_, i) => i !== index))
    },
    [chips, onChipsChange],
  )

  const clearAll = useCallback(() => {
    onChipsChange([])
  }, [onChipsChange])

  return (
    <div
      className="flex flex-col gap-2"
      data-testid="audit-dimension-filter"
    >
      {savedViews.length > 0 && (
        <div
          className="flex flex-wrap items-center gap-1.5"
          data-testid="audit-saved-views"
        >
          <span className="text-meta font-semibold uppercase tracking-wider text-muted-foreground">
            {t("audit.dimension_filter.saved_views_label")}
          </span>
          {savedViews.map((v) => (
            <span
              key={v.id}
              className="inline-flex items-center gap-1 rounded-md border border-border bg-card pr-1"
            >
              <button
                type="button"
                data-testid={`audit-saved-view-${v.id}`}
                onClick={() => onApplyView(v)}
                className="rounded-l-md px-2 py-1 text-xs text-foreground hover:bg-muted"
              >
                <span className="inline-flex items-center gap-1">
                  <Bookmark
                    className="size-3 text-muted-foreground"
                    aria-hidden
                  />
                  {v.name}
                </span>
              </button>
              {onDeleteView && (
                <button
                  type="button"
                  data-testid={`audit-saved-view-${v.id}-delete`}
                  onClick={() => onDeleteView(v.id)}
                  className="rounded-r-md px-1 text-muted-foreground hover:bg-muted hover:text-foreground"
                  aria-label={`Delete saved view ${v.name}`}
                  title={`Delete "${v.name}"`}
                >
                  <X className="size-3" aria-hidden />
                </button>
              )}
            </span>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {title !== undefined && (
          <span className="text-meta font-semibold uppercase tracking-wider text-muted-foreground mr-1">
            {title}
          </span>
        )}

        {lockedChips.map((c, i) => (
          <DimensionChipView
            key={`locked-${i}-${c.kind === "bound" ? c.key : c.query}`}
            chip={c}
            index={i}
            onRemove={null}
            locked
          />
        ))}

        {chips.map((c, i) => (
          <DimensionChipView
            key={`${c.kind}-${i}-${c.kind === "bound" ? c.key : c.query}`}
            chip={c}
            index={i}
            onRemove={() => removeChip(i)}
          />
        ))}

        <div className="relative" ref={popoverRef}>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setPopoverOpen((o) => !o)}
            data-testid="audit-add-filter"
            aria-expanded={popoverOpen}
            className="h-7 gap-1 px-2 text-xs"
          >
            <Plus className="size-3.5" aria-hidden />
            {t("audit.dimension_filter.add_filter")}
          </Button>
          {popoverOpen && (
            <AddFilterPopover
              dimensions={dimensions}
              onAdd={addChip}
              onClose={() => setPopoverOpen(false)}
            />
          )}
        </div>

        <span className="ml-auto flex items-center gap-2">
          {chips.length > 0 && (
            <button
              type="button"
              onClick={clearAll}
              data-testid="audit-clear-all"
              className="text-xs text-muted-foreground hover:text-foreground"
            >
              {t("audit.dimension_filter.clear_all")}
            </button>
          )}
          <Button
            type="button"
            size="sm"
            variant="default"
            disabled={chips.length === 0}
            onClick={() => setSaveDialogOpen(true)}
            data-testid="audit-save-view"
            title={saveViewTooltip}
            className="h-7 gap-1 px-2 text-xs"
          >
            <Save className="size-3.5" aria-hidden />
            {t("audit.dimension_filter.save_view")}
          </Button>
        </span>
      </div>

      {saveDialogOpen && (
        <SaveViewDialog
          onCancel={() => setSaveDialogOpen(false)}
          onSave={(name) => {
            onSaveView(name)
            setSaveDialogOpen(false)
          }}
          tooltip={saveViewTooltip}
        />
      )}
    </div>
  )
}

// ── Sub-components ──────────────────────────────────────────────────────────

function DimensionChipView({
  chip,
  index,
  onRemove,
  locked = false,
}: {
  chip: Chip
  index: number
  /** `null` when the chip is locked (page-level forced predicate). */
  onRemove: (() => void) | null
  locked?: boolean
}): React.JSX.Element {
  // Locked chips are visually distinct (primary tint, no remove button) so the
  // operator sees the page-enforced predicate but can't strip it via the
  // chip-strip.
  const chipClass = locked
    ? "inline-flex items-center gap-1.5 rounded-md border border-primary/40 bg-primary/10 px-2 py-1 text-xs"
    : "inline-flex items-center gap-1.5 rounded-md border border-border bg-muted px-2 py-1 text-xs"
  const testId = locked
    ? `audit-chip-locked-${index}`
    : `audit-chip-${index}`

  if (chip.kind === "free") {
    return (
      <span className={chipClass} data-testid={testId} title={locked ? "Locked by this page" : undefined}>
        <span className="font-mono text-muted-foreground">{t("audit.dimension_filter.detail_prefix")}</span>
        <span className="text-muted-foreground">{t("audit.dimension_filter.detail_op")}</span>
        <span className="font-mono text-foreground">{`"${chip.query}"`}</span>
        {!locked && onRemove && (
          <button
            type="button"
            onClick={onRemove}
            className="ml-0.5 text-muted-foreground hover:text-foreground"
            aria-label="Remove filter"
            data-testid={`audit-chip-${index}-remove`}
          >
            <X className="size-3" aria-hidden />
          </button>
        )}
      </span>
    )
  }

  const operator = chip.values.length > 1 ? "in" : "="
  return (
    <span className={chipClass} data-testid={testId} title={locked ? "Locked by this page" : undefined}>
      <span className="font-mono text-foreground">{chip.key}</span>
      <span className="text-muted-foreground">{operator}</span>
      <span className="font-mono text-foreground">
        {chip.values.map((v, i) => (
          <span key={v}>
            {i > 0 && <span className="mx-1 text-muted-foreground">{t("audit.dimension_filter.or_sep")}</span>}
            {v}
          </span>
        ))}
      </span>
      {!locked && onRemove && (
        <button
          type="button"
          onClick={onRemove}
          className="ml-0.5 text-muted-foreground hover:text-foreground"
          aria-label={`Remove ${chip.key} filter`}
          data-testid={`audit-chip-${index}-remove`}
        >
          <X className="size-3" aria-hidden />
        </button>
      )}
    </span>
  )
}

function AddFilterPopover({
  dimensions,
  onAdd,
  onClose,
}: {
  dimensions: Dimension[] | undefined
  onAdd: (chip: Chip) => void
  onClose: () => void
}): React.JSX.Element {
  const [search, setSearch] = useState("")
  const [activeKey, setActiveKey] = useState<string | null>(null)
  const [selectedValues, setSelectedValues] = useState<string[]>([])
  const [freeText, setFreeText] = useState("")
  const [inlineValue, setInlineValue] = useState("")

  const activeDimension = useMemo<Dimension | null>(() => {
    if (!activeKey || !dimensions) return null
    return dimensions.find((d) => d.key === activeKey) ?? null
  }, [activeKey, dimensions])

  const filteredDimensions = useMemo<Dimension[]>(() => {
    if (!dimensions) return []
    const needle = search.trim().toLowerCase()
    if (!needle) return dimensions
    return dimensions.filter(
      (d) =>
        d.key.toLowerCase().includes(needle) ||
        d.label.toLowerCase().includes(needle),
    )
  }, [dimensions, search])

  const toggleValue = useCallback((value: string) => {
    setSelectedValues((prev) =>
      prev.includes(value) ? prev.filter((v) => v !== value) : [...prev, value],
    )
  }, [])

  const commitBound = useCallback(() => {
    if (!activeDimension || selectedValues.length === 0) return
    onAdd({ kind: "bound", key: activeDimension.key, values: selectedValues })
  }, [activeDimension, selectedValues, onAdd])

  const commitInlineValue = useCallback(() => {
    if (!activeDimension) return
    const trimmed = inlineValue.trim()
    if (!trimmed) return
    onAdd({ kind: "bound", key: activeDimension.key, values: [trimmed] })
  }, [activeDimension, inlineValue, onAdd])

  const commitFreeText = useCallback(() => {
    const trimmed = freeText.trim()
    if (!trimmed) return
    onAdd({ kind: "free", query: trimmed })
  }, [freeText, onAdd])

  // Escape closes the popover.
  useEffect(() => {
    function handler(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.stopPropagation()
        onClose()
      }
    }
    document.addEventListener("keydown", handler)
    return () => document.removeEventListener("keydown", handler)
  }, [onClose])

  return (
    <div
      className="absolute left-0 top-full z-50 mt-2 w-72 rounded-md border border-border bg-popover p-2 shadow-md ring-1 ring-foreground/10"
      data-testid="audit-add-filter-popover"
      // ENT-9 — non-modal popover: `role="group"`, NOT `role="dialog"`. It does
      // not trap focus, so it must not announce itself as a modal dialog.
      role="group"
      aria-label="Add filter"
    >
      {!activeDimension ? (
        <>
          <div className="mb-1.5">
            <Input
              autoFocus
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("audit.dimension_filter.popover_search")}
              className="h-7 text-xs"
              data-testid="audit-add-filter-search"
            />
          </div>
          <div className="mb-1.5 px-1 text-meta font-semibold uppercase tracking-wider text-muted-foreground">
            {t("audit.dimension_filter.popover_section_dim")}
          </div>
          <div className="flex max-h-48 flex-col gap-0.5 overflow-y-auto">
            {dimensions === undefined ? (
              <span className="px-2 py-1.5 text-xs text-muted-foreground">
                {t("audit.dimension_filter.popover_loading")}
              </span>
            ) : filteredDimensions.length === 0 ? (
              <span
                className="px-2 py-1.5 text-xs text-muted-foreground"
                data-testid="audit-add-filter-empty"
              >
                {dimensions.length === 0
                  ? t("audit.dimension_filter.popover_empty_no_dims")
                  : t("audit.dimension_filter.popover_empty_search")}
              </span>
            ) : (
              filteredDimensions.map((d) => (
                <button
                  type="button"
                  key={d.key}
                  onClick={() => {
                    setActiveKey(d.key)
                    setSelectedValues([])
                    setInlineValue("")
                  }}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs hover:bg-muted"
                  data-testid={`audit-add-filter-dimension-${d.key}`}
                >
                  <span className="font-mono">{d.label}</span>
                  {d.pii_mode && d.pii_mode !== "none" && (
                    <span className="rounded bg-amber-500/10 px-1 text-meta uppercase tracking-wider text-amber-600">
                      {d.pii_mode}
                    </span>
                  )}
                  <ChevronRight
                    className="ml-auto size-3 text-muted-foreground"
                    aria-hidden
                  />
                </button>
              ))
            )}
          </div>
          <div className="mt-2 border-t border-border pt-2">
            <div className="mb-1 px-1 text-meta font-semibold uppercase tracking-wider text-muted-foreground">
              {t("audit.dimension_filter.popover_section_free")}
            </div>
            <Input
              value={freeText}
              onChange={(e) => setFreeText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault()
                  commitFreeText()
                }
              }}
              placeholder={t("audit.dimension_filter.free_text_placeholder")}
              className="h-7 text-xs font-mono"
              data-testid="audit-add-filter-freetext"
            />
          </div>
        </>
      ) : (
        <>
          <button
            type="button"
            onClick={() => {
              setActiveKey(null)
              setSelectedValues([])
              setInlineValue("")
            }}
            className="mb-2 flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            data-testid="audit-add-filter-back"
          >
            <ArrowLeft className="size-3" aria-hidden />
            {activeDimension.label}
          </button>
          {activeDimension.values.length > 0 ? (
            <>
              <div className="mb-1.5 px-1 text-meta font-semibold uppercase tracking-wider text-muted-foreground">
                {t("audit.dimension_filter.popover_section_values")}
              </div>
              <div className="flex max-h-48 flex-col gap-0.5 overflow-y-auto">
                {activeDimension.values.map((v) => {
                  const checked = selectedValues.includes(v)
                  return (
                    <button
                      type="button"
                      key={v}
                      onClick={() => toggleValue(v)}
                      className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs hover:bg-muted"
                      data-testid={`audit-add-filter-value-${v}`}
                    >
                      <span
                        className={cn(
                          "inline-flex size-3.5 items-center justify-center rounded-sm border",
                          checked
                            ? "border-primary bg-primary text-primary-foreground"
                            : "border-border bg-card",
                        )}
                        aria-hidden
                      >
                        {checked ? "✓" : ""}
                      </span>
                      <span className="font-mono">{v}</span>
                    </button>
                  )
                })}
              </div>
              <div className="mt-2 border-t border-border pt-2">
                <Button
                  type="button"
                  size="sm"
                  className="w-full"
                  disabled={selectedValues.length === 0}
                  onClick={commitBound}
                  data-testid="audit-add-filter-apply"
                >
                  {selectedValues.length > 0
                    ? t("audit.dimension_filter.apply_with_count", { count: selectedValues.length })
                    : t("audit.dimension_filter.apply")}
                </Button>
              </div>
            </>
          ) : (
            <>
              <div className="mb-1.5 px-1 text-meta font-semibold uppercase tracking-wider text-muted-foreground">
                {t("audit.dimension_filter.popover_section_value")}
              </div>
              <Input
                autoFocus
                value={inlineValue}
                onChange={(e) => setInlineValue(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault()
                    commitInlineValue()
                  }
                }}
                placeholder={`e.g. ${activeDimension.key}-value`}
                className="h-7 text-xs font-mono"
                data-testid="audit-add-filter-inline-value"
              />
              <div className="mt-2 border-t border-border pt-2">
                <Button
                  type="button"
                  size="sm"
                  className="w-full"
                  disabled={!inlineValue.trim()}
                  onClick={commitInlineValue}
                  data-testid="audit-add-filter-apply"
                >
                  {t("audit.dimension_filter.apply")}
                </Button>
              </div>
            </>
          )}
        </>
      )}
    </div>
  )
}

function SaveViewDialog({
  onSave,
  onCancel,
  tooltip,
}: {
  onSave: (name: string) => void
  onCancel: () => void
  tooltip?: string
}): React.JSX.Element {
  const [name, setName] = useState("")
  return (
    <div
      // ENT-9 — inline non-modal composer, not a modal dialog: use role="group".
      role="group"
      aria-label="Save view"
      data-testid="audit-save-view-dialog"
      className="flex items-center gap-2 rounded-md border border-border bg-card p-2"
    >
      <Input
        autoFocus
        value={name}
        onChange={(e) => setName(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && name.trim()) {
            e.preventDefault()
            onSave(name.trim())
          } else if (e.key === "Escape") {
            e.preventDefault()
            onCancel()
          }
        }}
        placeholder={t("audit.dimension_filter.save_dialog_name")}
        className="h-7 flex-1 text-xs"
        data-testid="audit-save-view-name"
      />
      <Button
        type="button"
        size="sm"
        disabled={!name.trim()}
        onClick={() => onSave(name.trim())}
        data-testid="audit-save-view-confirm"
        className="h-7 px-2 text-xs"
        title={tooltip}
      >
        {t("audit.dimension_filter.save")}
      </Button>
      <Button
        type="button"
        size="sm"
        variant="ghost"
        onClick={onCancel}
        data-testid="audit-save-view-cancel"
        className="h-7 px-2 text-xs"
      >
        {t("audit.dimension_filter.cancel")}
      </Button>
    </div>
  )
}

// ── Client-side chip predicate helper ───────────────────────────────────────

export interface AuditLikeEvent {
  event_type?: string
  agent_id?: string
  actor?: string
  tool?: string
  resource?: string
  outcome?: string
  tenant_id?: string | null
  workspace_id?: string | null
  project_id?: string | null
  user_email?: string | null
  user_trust?: string | null
  resource_id?: string | null
  session_id?: string
  tags?: Record<string, string> | null
  detail?: Record<string, unknown>
}

/**
 * Build a predicate that filters an event stream against the active
 * chip set. Bound chips match against:
 *   - top-level audit-event columns (e.g. `tenant_id`, `agent_id`),
 *   - the `tags` map (declared tenant tag bag),
 *   - the `detail` map (raw key/values from the SDK).
 *
 * Free-text chips substring-match against a synthetic haystack of the
 * event_type, agent_id, actor, tool, and JSON-serialized `detail`.
 */
export function buildChipPredicate(
  chips: Chip[],
): (event: AuditLikeEvent) => boolean {
  if (chips.length === 0) return () => true
  return (event) =>
    chips.every((chip) => {
      if (chip.kind === "free") {
        const hay = freeTextHaystack(event)
        return hay.includes(chip.query.toLowerCase())
      }
      const actual = readEventField(event, chip.key)
      if (actual === undefined) return false
      return chip.values.includes(actual)
    })
}

function readEventField(event: AuditLikeEvent, key: string): string | undefined {
  const direct = (event as unknown as Record<string, unknown>)[key]
  if (typeof direct === "string") return direct
  const tag = event.tags?.[key]
  if (typeof tag === "string") return tag
  const detail = event.detail?.[key]
  if (typeof detail === "string") return detail
  if (typeof detail === "number" || typeof detail === "boolean")
    return String(detail)
  return undefined
}

function freeTextHaystack(event: AuditLikeEvent): string {
  const parts: string[] = []
  if (event.event_type) parts.push(event.event_type)
  if (event.agent_id) parts.push(event.agent_id)
  if (event.actor) parts.push(event.actor)
  if (event.tool) parts.push(event.tool)
  if (event.resource) parts.push(event.resource)
  if (event.outcome) parts.push(event.outcome)
  if (event.detail) {
    try {
      parts.push(JSON.stringify(event.detail))
    } catch {
      // Cyclic structures: skip silently.
    }
  }
  return parts.join(" ").toLowerCase()
}
