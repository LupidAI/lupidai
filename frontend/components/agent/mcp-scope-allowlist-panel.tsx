"use client"

/**
 * US-8 / R5 — per-scope MCP allowlist panel (operator-only console surface).
 *
 * Consumes the US-7c routes (`06423358`):
 *   - `GET  .../agents/:id/mcp-catalog?scope_dimension=&scope_value=`
 *   - `PUT  .../agents/:id/mcp-access`
 *
 * The operator picks a scope (`customer | tier | user`) + value, then sees the
 * MCP catalog as a checkbox list with per-server tool selection. The catalog is
 * SUBSET-constrained by the agent grant SERVER-SIDE — a server the agent does
 * not grant never appears in the catalog, so it is never selectable here. A
 * fence-mode toggle (off / strict) rides alongside. Save issues the PUT with
 * the SELECTED servers + their tool slice and re-reads the catalog so the
 * `selected_for_scope` chips reflect the new state.
 *
 * The agent's end users NEVER see this — it is the operator's governance panel.
 */

import { useEffect, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Network, Save, ShieldCheck } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useProjectContext } from "@/contexts/project-context"
import { api } from "@/lib/api"
import type {
  McpCatalogServer,
  McpFenceMode,
  McpScopeDimension,
  ProjectKind,
} from "@/lib/types"
import { cn } from "@/lib/utils"

const SCOPE_DIMENSIONS: ReadonlyArray<{ value: McpScopeDimension; label: string }> = [
  { value: "customer", label: "Customer" },
  { value: "tier", label: "Tier" },
  { value: "user", label: "User" },
] as const

const FENCE_MODES: ReadonlyArray<{ value: McpFenceMode; label: string }> = [
  { value: "off", label: "Off (no fence)" },
  { value: "strict", label: "Strict (deny non-allow-listed)" },
] as const

/**
 * W6-T10 — scopes offered per project kind. An endpoint project governs the
 * people and devices of the operator's own organisation, so it has no
 * customers: the agent page already hides End users / Sessions there, and
 * this panel likewise drops the Customer scope and defaults to User.
 */
function scopeDimensionsFor(
  kind: ProjectKind,
): ReadonlyArray<{ value: McpScopeDimension; label: string }> {
  return kind === "endpoint"
    ? SCOPE_DIMENSIONS.filter((o) => o.value !== "customer")
    : SCOPE_DIMENSIONS
}

function defaultScopeDimensionFor(kind: ProjectKind): McpScopeDimension {
  return kind === "endpoint" ? "user" : "customer"
}

/** Placeholder for the Value field — kind-neutral examples on endpoint projects. */
function scopeValuePlaceholder(
  dimension: McpScopeDimension,
  kind: ProjectKind,
): string {
  if (dimension === "customer") return "acme.com"
  if (dimension === "tier") return kind === "endpoint" ? "engineering" : "enterprise"
  return kind === "endpoint" ? "name@yourcompany.com" : "user@acme.com"
}

/** Sentence-case field label (Principle 2: no uppercase eyebrows on form fields). */
const FIELD_LABEL_CLASS = "block text-meta font-medium text-fg-secondary"

function isScopeDimension(v: unknown): v is McpScopeDimension {
  return SCOPE_DIMENSIONS.some((o) => o.value === v)
}

function isFenceMode(v: unknown): v is McpFenceMode {
  return FENCE_MODES.some((o) => o.value === v)
}

export interface McpScopeAllowlistPanelProps {
  wsId: string
  pId: string
  agentId: string
  /**
   * Optional pre-selected scope (e.g. the customer-drilldown page passes
   * `customer` + the drilled-in scope value). When provided the selector is
   * pinned to that scope so the panel reads as "MCP for THIS customer".
   * When omitted the default follows the project kind: `customer` on an
   * agent project, `user` on an endpoint project (W6-T10).
   */
  initialScopeDimension?: McpScopeDimension
  initialScopeValue?: string
  /** Hide the scope selector when the scope is fixed by the host page. */
  lockScope?: boolean
}

/** Local editable selection for one server: on/off + the chosen tool slice. */
interface Draft {
  selected: boolean
  tools: Set<string>
}

function draftFromCatalog(servers: McpCatalogServer[]): Map<string, Draft> {
  const m = new Map<string, Draft>()
  for (const s of servers) {
    m.set(s.server_id, {
      selected: s.selected_for_scope,
      tools: new Set(s.scope_allowed_tools),
    })
  }
  return m
}

function draftsEqual(
  servers: McpCatalogServer[],
  draft: Map<string, Draft>,
): boolean {
  for (const s of servers) {
    const d = draft.get(s.server_id)
    if (!d) return false
    if (d.selected !== s.selected_for_scope) return false
    const orig = new Set(s.scope_allowed_tools)
    if (d.tools.size !== orig.size) return false
    for (const t of d.tools) if (!orig.has(t)) return false
  }
  return true
}

export function McpScopeAllowlistPanel({
  wsId,
  pId,
  agentId,
  initialScopeDimension,
  initialScopeValue = "",
  lockScope = false,
}: McpScopeAllowlistPanelProps): React.JSX.Element {
  const queryClient = useQueryClient()
  const { project } = useProjectContext()
  const projectKind: ProjectKind = project.kind ?? "agent"
  const scopeDimensions = scopeDimensionsFor(projectKind)

  const [scopeDimension, setScopeDimension] =
    useState<McpScopeDimension>(
      initialScopeDimension ?? defaultScopeDimensionFor(projectKind),
    )
  const [scopeValueInput, setScopeValueInput] = useState(initialScopeValue)
  // The value the query is actually keyed on (committed on Enter / blur, or
  // pinned when `lockScope`). Prevents a fetch per keystroke.
  const [committedValue, setCommittedValue] = useState(initialScopeValue)
  const [fenceMode, setFenceMode] = useState<McpFenceMode>("off")

  // Keep the committed value in sync when the host page pins the scope.
  useEffect(() => {
    if (lockScope) {
      setScopeValueInput(initialScopeValue)
      setCommittedValue(initialScopeValue)
    }
  }, [lockScope, initialScopeValue])

  const enabled = !!agentId && committedValue.trim() !== ""

  const catalogQ = useQuery({
    queryKey: [
      "mcp",
      "scope-catalog",
      wsId,
      pId,
      agentId,
      scopeDimension,
      committedValue,
    ],
    queryFn: () =>
      api.mcp.catalog(wsId, pId, agentId, {
        scope_dimension: scopeDimension,
        scope_value: committedValue,
      }),
    enabled,
    staleTime: 15_000,
  })

  const servers = useMemo(() => catalogQ.data?.servers ?? [], [catalogQ.data])

  const [draft, setDraft] = useState<Map<string, Draft>>(new Map())

  // Re-seed the local draft from the freshest catalog whenever it arrives so a
  // background refetch (or a scope change) doesn't strand a stale selection.
  useEffect(() => {
    setDraft(draftFromCatalog(servers))
  }, [servers])

  const dirty = useMemo(
    () => enabled && !draftsEqual(servers, draft),
    [enabled, servers, draft],
  )

  const saveMutation = useMutation({
    mutationFn: () => {
      const entries = servers
        .filter((s) => draft.get(s.server_id)?.selected)
        .map((s) => ({
          server_id: s.server_id,
          // Only send tools the agent grant permits (⊆ s.tools). Defensive:
          // the checkbox universe is already s.tools, but re-filter so a stale
          // draft can never smuggle a non-granted tool past the subset fence.
          allowed_tools: [...(draft.get(s.server_id)?.tools ?? [])].filter((t) =>
            s.tools.includes(t),
          ),
        }))
      return api.mcp.setAccess(wsId, pId, agentId, {
        scope_dimension: scopeDimension,
        scope_value: committedValue,
        entries,
        fence_mode: fenceMode,
      })
    },
    onSuccess: () => {
      toast.success("MCP allowlist saved")
      void queryClient.invalidateQueries({
        queryKey: [
          "mcp",
          "scope-catalog",
          wsId,
          pId,
          agentId,
          scopeDimension,
          committedValue,
        ],
      })
    },
    onError: (e: unknown) => {
      toast.error(e instanceof Error ? e.message : "Failed to save MCP allowlist")
    },
  })

  const toggleServer = (server: McpCatalogServer, next: boolean) => {
    setDraft((prev) => {
      const m = new Map(prev)
      const cur = m.get(server.server_id) ?? {
        selected: false,
        tools: new Set<string>(),
      }
      // Selecting a server with no explicit tool picks defaults to ALL granted
      // tools; deselecting leaves the tool set untouched (restored on re-select).
      const tools =
        next && cur.tools.size === 0 ? new Set(server.tools) : cur.tools
      m.set(server.server_id, { selected: next, tools })
      return m
    })
  }

  const toggleTool = (serverId: string, tool: string, next: boolean) => {
    setDraft((prev) => {
      const m = new Map(prev)
      const cur = m.get(serverId) ?? { selected: false, tools: new Set<string>() }
      const tools = new Set(cur.tools)
      if (next) tools.add(tool)
      else tools.delete(tool)
      m.set(serverId, { ...cur, tools })
      return m
    })
  }

  const commitScopeValue = () => setCommittedValue(scopeValueInput)

  return (
    <div
      data-testid="mcp-scope-allowlist-panel"
      className="rounded-lg border border-border bg-card p-4 space-y-4"
    >
      <div className="flex items-start gap-2.5">
        <span className="mt-0.5 flex size-8 items-center justify-center rounded-md bg-primary/10 text-primary shrink-0">
          <Network className="size-4" aria-hidden />
        </span>
        <div className="min-w-0">
          <h3 className="text-sm font-semibold tracking-tight text-foreground">
            Per-scope MCP allowlist
          </h3>
          <p className="text-meta text-fg-secondary leading-relaxed">
            Grant a subset of this agent&apos;s MCP servers (and their tools) to
            a specific{" "}
            {projectKind === "endpoint" ? "tier or user" : "customer, tier, or user"}.
            Only servers already granted to the agent can be allow-listed here.
          </p>
        </div>
      </div>

      {/* Scope selector */}
      <div className="flex flex-wrap items-end gap-2">
        {!lockScope && (
          <div className="flex flex-col gap-1">
            <label htmlFor="mcp-scope-dimension" className={FIELD_LABEL_CLASS}>
              Scope
            </label>
            <Select
              id="mcp-scope-dimension"
              name="mcp-scope-dimension"
              items={scopeDimensions}
              value={scopeDimension}
              onValueChange={(v) => {
                if (isScopeDimension(v)) setScopeDimension(v)
              }}
            >
              <SelectTrigger
                data-testid="mcp-scope-dimension-select"
                className="min-w-32"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent className="w-auto min-w-(--anchor-width)">
                {scopeDimensions.map((o) => (
                  <SelectItem
                    key={o.value}
                    value={o.value}
                    data-testid={`mcp-scope-dimension-option-${o.value}`}
                  >
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        {!lockScope && (
          <div className="flex flex-1 min-w-[180px] flex-col gap-1">
            <label htmlFor="mcp-scope-value" className={FIELD_LABEL_CLASS}>
              Value
            </label>
            <Input
              id="mcp-scope-value"
              name="mcp-scope-value"
              data-testid="mcp-scope-value-input"
              value={scopeValueInput}
              onChange={(e) => setScopeValueInput(e.target.value)}
              onBlur={commitScopeValue}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault()
                  commitScopeValue()
                }
              }}
              placeholder={scopeValuePlaceholder(scopeDimension, projectKind)}
              autoComplete="off"
            />
          </div>
        )}

        <div className="flex flex-col gap-1">
          <label htmlFor="mcp-fence-mode" className={FIELD_LABEL_CLASS}>
            Fence mode
          </label>
          <Select
            id="mcp-fence-mode"
            name="mcp-fence-mode"
            items={FENCE_MODES}
            value={fenceMode}
            onValueChange={(v) => {
              if (isFenceMode(v)) setFenceMode(v)
            }}
          >
            <SelectTrigger data-testid="mcp-fence-mode-select" className="min-w-40">
              <SelectValue />
            </SelectTrigger>
            {/* W6-T10: the longest label is wider than the trigger, and the
                trigger sits at the card's right edge. Item-aligned popups
                centre over the trigger and ran past the card to the page
                scrollbar; drop below it, right-aligned, so the list grows
                leftwards inside the card. */}
            <SelectContent
              className="w-auto min-w-(--anchor-width)"
              alignItemWithTrigger={false}
              side="bottom"
              align="end"
              data-testid="mcp-fence-mode-content"
            >
              {FENCE_MODES.map((o) => (
                <SelectItem
                  key={o.value}
                  value={o.value}
                  data-testid={`mcp-fence-mode-option-${o.value}`}
                >
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {/* Catalog */}
      {!enabled ? (
        <p
          data-testid="mcp-scope-no-value"
          className="rounded-md border border-dashed border-border bg-card p-4 text-center text-xs text-muted-foreground"
        >
          Enter a scope value to load the MCP catalog.
        </p>
      ) : catalogQ.isLoading ? (
        <div className="space-y-2" data-testid="mcp-scope-loading">
          {Array.from({ length: 3 }).map((_, i) => (
            <div key={i} className="h-12 bg-muted/20 animate-pulse rounded-md" />
          ))}
        </div>
      ) : catalogQ.isError ? (
        <p
          role="alert"
          data-testid="mcp-scope-error"
          className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-meta text-rose-700 dark:text-rose-300"
        >
          Failed to load MCP catalog:{" "}
          {catalogQ.error instanceof Error
            ? catalogQ.error.message
            : "unknown error"}
        </p>
      ) : servers.length === 0 ? (
        <p
          data-testid="mcp-scope-empty"
          className="rounded-md border border-dashed border-border bg-card p-4 text-center text-xs text-muted-foreground"
        >
          No MCP servers are granted to this agent, so there is nothing to
          allow-list for this scope.
        </p>
      ) : (
        <div className="space-y-2" data-testid="mcp-scope-catalog">
          {servers.map((s) => {
            const d = draft.get(s.server_id)
            const selected = d?.selected ?? false
            return (
              <div
                key={s.server_id}
                data-testid={`mcp-scope-server-${s.server_id}`}
                className={cn(
                  "rounded-md border p-3 transition-colors",
                  selected
                    ? "border-primary/40 bg-primary/[0.04]"
                    : "border-border bg-card",
                )}
              >
                <label className="flex items-center gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    id={`mcp-scope-server-checkbox-${s.server_id}`}
                    name="mcp-scope-servers"
                    value={s.server_id}
                    data-testid={`mcp-scope-server-checkbox-${s.server_id}`}
                    checked={selected}
                    onChange={(e) => toggleServer(s, e.target.checked)}
                    className="size-4 accent-primary shrink-0"
                  />
                  <code className="text-body font-mono font-medium text-fg-secondary truncate">
                    {s.name}
                  </code>
                  {s.selected_for_scope && (
                    <span
                      data-testid={`mcp-scope-selected-chip-${s.server_id}`}
                      className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-meta font-medium text-emerald-700 dark:text-emerald-400"
                    >
                      <ShieldCheck className="size-3" aria-hidden />
                      In scope
                    </span>
                  )}
                  {s.url && (
                    <span className="ml-auto text-meta text-fg-tertiary truncate font-mono">
                      {s.url}
                    </span>
                  )}
                </label>

                {selected && s.tools.length > 0 && (
                  <div
                    data-testid={`mcp-scope-tools-${s.server_id}`}
                    className="mt-2.5 flex flex-wrap gap-2 pl-6.5"
                  >
                    {s.tools.map((tool) => {
                      const on = d?.tools.has(tool) ?? false
                      return (
                        <label
                          key={tool}
                          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-1 text-meta font-mono cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            id={`mcp-scope-tool-checkbox-${s.server_id}-${tool}`}
                            name={`mcp-scope-tools-${s.server_id}`}
                            value={tool}
                            data-testid={`mcp-scope-tool-checkbox-${s.server_id}-${tool}`}
                            checked={on}
                            onChange={(e) =>
                              toggleTool(s.server_id, tool, e.target.checked)
                            }
                            className="size-3.5 accent-primary shrink-0"
                          />
                          {tool}
                        </label>
                      )
                    })}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}

      <div className="flex items-center justify-end gap-2 pt-1">
        <Button
          type="button"
          size="sm"
          data-testid="mcp-scope-save"
          onClick={() => saveMutation.mutate()}
          disabled={!dirty || saveMutation.isPending}
        >
          <Save aria-hidden />
          {saveMutation.isPending ? "Saving…" : "Save allowlist"}
        </Button>
      </div>
    </div>
  )
}
