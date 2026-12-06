"use client"
/**
 * R34 — capability scope selector.
 *
 * Lets the operator pick the scope (a `(dimension, value)` pair) whose
 * effective capabilities the tree shows. The dimension is fixed per agent
 * (the agent's declared `scoping_dimension`); the value is one of the
 * distinct scope values observed for the agent, sourced from the same
 * `api.agents.scopes` endpoint the Customers tab uses.
 *
 * The empty selection (`value === ""`) is the agent-wide DEFAULT view: the
 * page renders the no-scope `/capabilities/defaults` catalog (read-only,
 * effective == catalog default) when no scope is picked, and switches to the
 * per-scope `listForScope` view once the operator selects a value.
 *
 * R54 — the selector is a searchable combobox (Popover + cmdk Command,
 * matching `components/workspace-switcher.tsx`) so a large per-agent customer
 * list is navigable by typing. Each option renders its classification chip
 * (`enterprise`/`free`/`unattributed`) from the scope-index `metadata`,
 * mirroring `components/agent/customers-tab.tsx`, so the operator can tell
 * this agent's real customers from anonymous/abuse/seed noise. The underlying
 * agent-scoped query is unchanged (it is correct).
 */
import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Check, ChevronsUpDown } from "lucide-react"

import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command"
import { api } from "@/lib/api"
import type { ScopeEntry } from "@/lib/types"
import { cn } from "@/lib/utils"

const FETCH_LIMIT = 500

/**
 * Server-emitted class → chip styling. Kept in sync with the Customers tab
 * (`components/agent/customers-tab.tsx`): customer = green (signal),
 * free = amber (noise but identified), unclassified = sky (has traffic,
 * awaiting operator tier), unattributed / anonymous = muted (noise +
 * unresolved / absent id).
 */
const CLASS_CHIPS: Record<
  NonNullable<ScopeEntry["class"]>,
  { label: string; className: string }
> = {
  customer: {
    label: "Customer",
    className:
      "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  free: {
    label: "Free",
    className:
      "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
  unclassified: {
    label: "Unclassified",
    className: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  },
  unattributed: {
    label: "Unattributed",
    className: "border-border bg-muted/30 text-muted-foreground",
  },
  anonymous: {
    label: "Anonymous",
    className: "border-border bg-muted/20 text-fg-secondary",
  },
}

function displayNameOf(entry: ScopeEntry): string {
  const meta = entry.metadata
  const dn = meta && typeof meta["display_name"] === "string" ? (meta["display_name"] as string) : ""
  return dn.length > 0 ? dn : entry.value
}

function ClassChip({ entry }: { entry: ScopeEntry }): React.JSX.Element | null {
  if (!entry.class) return null
  const chip = CLASS_CHIPS[entry.class]
  return (
    <span
      data-testid={`capability-scope-class-${entry.value}`}
      className={cn(
        "shrink-0 inline-flex items-center rounded-full border px-1.5 py-0 text-meta font-medium uppercase tracking-mono",
        chip.className,
      )}
      title={`Class: ${chip.label}`}
    >
      {chip.label}
    </span>
  )
}

export interface ScopeSelectorProps {
  agentId: string
  /** The agent's declared scoping dimension (e.g. `account_id`). */
  dimension: string
  /** Currently-selected scope value; `""` = agent-wide default. */
  value: string
  onChange: (value: string) => void
}

export function ScopeSelector({
  agentId,
  dimension,
  value,
  onChange,
}: ScopeSelectorProps): React.JSX.Element {
  const [open, setOpen] = useState(false)

  const { data, isLoading } = useQuery({
    queryKey: ["agents", agentId, "scopes", dimension, ""],
    queryFn: () => api.agents.scopes(agentId, dimension, { limit: FETCH_LIMIT }),
    staleTime: 60_000,
    retry: false,
  })

  const entries: ScopeEntry[] = useMemo(() => data?.entries ?? [], [data])

  const selected = useMemo(
    () => entries.find((e) => e.value === value),
    [entries, value],
  )

  const triggerLabel =
    value === ""
      ? "Default (agent-wide)"
      : selected
        ? displayNameOf(selected)
        : value

  const select = (next: string): void => {
    onChange(next)
    setOpen(false)
  }

  return (
    <div className="flex items-center gap-2" data-testid="capability-scope-selector">
      <label
        className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary"
        id="capability-scope-label"
      >
        Scope
      </label>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger
          data-testid="capability-scope-trigger"
          aria-labelledby="capability-scope-label"
          aria-expanded={open}
          className={cn(
            "inline-flex h-7 max-w-[280px] items-center gap-1.5 rounded-md border border-border bg-card px-2 text-xs",
            "hover:bg-surface-2 hover:border-fg-tertiary/40 focus:border-primary/40 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
            "transition-colors duration-150 cursor-pointer aria-expanded:bg-muted",
          )}
        >
          {value !== "" && selected ? <ClassChip entry={selected} /> : null}
          <span className="truncate">{triggerLabel}</span>
          <ChevronsUpDown className="size-3 shrink-0 opacity-60" aria-hidden />
        </PopoverTrigger>

        <PopoverContent align="start" sideOffset={6} className="w-[300px] p-0">
          <Command
            // cmdk filters on each CommandItem's `value`; we set it to
            // `${displayName} ${scopeValue}` so typing matches either.
            loop
          >
            <CommandInput
              placeholder="Filter customers…"
              data-testid="capability-scope-search"
            />
            <CommandList>
              <CommandEmpty>No scopes match.</CommandEmpty>

              {/* Default (agent-wide) — pinned at the top, search-exempt. */}
              <CommandGroup>
                <CommandItem
                  value="__default__"
                  keywords={["default", "agent-wide", "agent wide"]}
                  onSelect={() => select("")}
                  data-testid="capability-scope-option-default"
                >
                  <span className="flex-1 truncate">Default (agent-wide)</span>
                  {value === "" && (
                    <Check className="ml-2 size-3.5 opacity-70" aria-hidden />
                  )}
                </CommandItem>
              </CommandGroup>
              <CommandSeparator />

              <CommandGroup>
                {entries.map((entry) => {
                  const name = displayNameOf(entry)
                  const isCurrent = entry.value === value
                  return (
                    <CommandItem
                      key={entry.value}
                      value={`${name} ${entry.value}`}
                      onSelect={() => select(entry.value)}
                      data-testid={`capability-scope-option-${entry.value}`}
                    >
                      <span className="flex min-w-0 flex-1 flex-col">
                        <span className="flex items-center gap-1.5 min-w-0">
                          <ClassChip entry={entry} />
                          <span className="truncate">{name}</span>
                        </span>
                        {name !== entry.value && (
                          <span className="block truncate font-mono text-meta text-fg-secondary">
                            {entry.value}
                          </span>
                        )}
                      </span>
                      {isCurrent && (
                        <Check className="ml-2 size-3.5 shrink-0 opacity-70" aria-hidden />
                      )}
                    </CommandItem>
                  )
                })}
              </CommandGroup>
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>
      <span className="text-meta text-fg-tertiary">
        by <code className="font-mono">{dimension}</code>
        {isLoading ? " · loading…" : ""}
      </span>
    </div>
  )
}
