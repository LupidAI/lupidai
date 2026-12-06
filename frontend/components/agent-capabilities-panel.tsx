"use client"

/**
 * Agent Capabilities + per-agent MCP server hierarchy.
 *
 * Renders three nested sections inside a single Capabilities card on the
 * agent detail page:
 *
 *   1. Capability chips — eight named booleans (web_search, file_search,
 *      execute_code, image_generation, ocr, artifacts, chain, memory)
 *      shown as green-check or gray-X chips. Hover tooltips explain each.
 *   2. MCP server accordion — one collapsible row per declared MCP
 *      server, exposing transport, upstream host, and the tools it
 *      vends. Tool names have the `_mcp_<server>` suffix stripped for
 *      readability; the raw name is preserved in the `title` attr.
 *   3. Other declared tools — flat chip list ONLY for tools that are
 *      not present in any MCP server (the LibreChat case has all 18
 *      tools attributed; a CrewAI agent might mix MCP + plain tools).
 *
 * Empty handling:
 *   - All three buckets empty → return null (caller hides the card).
 *   - Any bucket empty individually → render a muted empty state.
 *
 * Aesthetic: matches the rest of the agent detail page — same rounded-lg
 * card, same uppercase-tracked section labels, same chip
 * padding/typography, same animate-fade-in-up stagger.
 */

import { useState } from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { ChevronRight, Check, X, ArrowRight } from "lucide-react"
import { cn } from "@/lib/utils"
import type { AgentCapabilities, AgentMcpServer } from "@/lib/types"

/**
 * Href of the project's Capabilities page, derived from the current project
 * route (`/workspaces/:ws/projects/:p/…`). The panel is only mounted inside a
 * project route; outside one (tests, storybook) this returns null and the
 * cross-link is omitted.
 */
export function capabilitiesHrefFromPath(pathname: string | null | undefined): string | null {
  if (!pathname) return null
  const m = /^(\/workspaces\/[^/]+\/projects\/[^/]+)(?:\/|$)/.exec(pathname)
  return m ? `${m[1]}/capabilities` : null
}

// ── Capability metadata ─────────────────────────────────────────────────────
//
// Order is the canonical UI order; tooltips are intentionally short
// (operator-facing, not docs). `key` matches the wire-format JSON key.

const CAPABILITY_DEFS: ReadonlyArray<{
  key: keyof AgentCapabilities
  label: string
  tooltip: string
}> = [
  { key: "web_search",       label: "web_search",       tooltip: "Built-in web search (e.g. browsing tool, Tavily, Bing)." },
  { key: "file_search",      label: "file_search",      tooltip: "RAG over uploaded files / vector store retrieval." },
  { key: "execute_code",     label: "execute_code",     tooltip: "Code-interpreter sandbox (Python, JS, etc.)." },
  { key: "image_generation", label: "image_gen",        tooltip: "Image generation (DALL·E, Stable Diffusion, etc.)." },
  { key: "artifacts",        label: "artifacts",        tooltip: "Generates structured artifacts (Claude artifacts, OpenAI canvases)." },
  { key: "ocr",              label: "ocr",              tooltip: "Optical character recognition / vision-to-text." },
  { key: "chain",            label: "chain",            tooltip: "Mixture-of-agents chaining or multi-step plans." },
  { key: "memory",           label: "memory",           tooltip: "Persistent long-term memory across sessions." },
] as const

// ── Transport pill colours ──────────────────────────────────────────────────
//
// stdio = local subprocess (firecrawl-mcp, etc.)
// streamable-http / sse = remote HTTP transport
// unknown = SDK couldn't determine; rare.

function transportPill(transport: string): { bg: string; text: string } {
  const t = transport.toLowerCase()
  if (t === "stdio")            return { bg: "bg-violet-500/15",  text: "text-violet-600 dark:text-violet-400" }
  if (t === "streamable-http")  return { bg: "bg-sky-500/15",     text: "text-sky-600 dark:text-sky-400" }
  if (t === "sse")              return { bg: "bg-teal-500/15",    text: "text-teal-600 dark:text-teal-400" }
  if (t === "http")             return { bg: "bg-sky-500/15",    text: "text-sky-700 dark:text-sky-400" }
  return { bg: "bg-muted/25", text: "text-fg-secondary" }
}

// ── Tool-name normalisation ─────────────────────────────────────────────────
//
// MCP-routed tools arrive as `<original>_mcp_<server>` on the wire (so the
// LLM sees a unique name across servers). The display strips that suffix
// for readability — the raw name stays available via `title`.

export function stripMcpSuffix(toolName: string, serverName: string): string {
  const suffix = `_mcp_${serverName}`
  return toolName.endsWith(suffix) ? toolName.slice(0, -suffix.length) : toolName
}

/**
 * Compute the deduplicated set of "other" tools — declared tools that
 * are NOT attributed to any MCP server. Exposed for unit tests; the
 * component uses the same logic inline.
 */
export function computeOtherTools(
  declaredTools: ReadonlyArray<string>,
  mcpServers: ReadonlyArray<{ tools: ReadonlyArray<string> }>,
): string[] {
  const mcpToolSet = new Set<string>()
  for (const s of mcpServers) for (const t of s.tools) mcpToolSet.add(t)
  return declaredTools.filter(t => !mcpToolSet.has(t))
}

/** Canonical capability keys this UI knows about. Order is the render order. */
export const KNOWN_CAPABILITY_KEYS: ReadonlyArray<string> = [
  "web_search",
  "file_search",
  "execute_code",
  "image_generation",
  "ocr",
  "artifacts",
  "chain",
  "memory",
]

// ── Capability chip ─────────────────────────────────────────────────────────

function CapabilityChip({
  label,
  on,
  tooltip,
}: {
  label: string
  on: boolean
  tooltip: string
}) {
  return (
    <span
      title={tooltip}
      data-testid={`capability-chip-${label}`}
      data-on={on ? "true" : "false"}
      className={cn(
        "inline-flex items-center gap-1.5 px-2 py-0.5 text-body font-mono border transition-colors cursor-help",
        on
          ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-400/90"
          : "bg-muted/15 border-border/30 text-fg-tertiary"
      )}
    >
      {on ? (
        <Check className="size-3 shrink-0" />
      ) : (
        <X className="size-3 shrink-0 opacity-55" />
      )}
      {label}
    </span>
  )
}

// ── MCP server accordion row ────────────────────────────────────────────────

function McpServerRow({ server }: { server: AgentMcpServer }) {
  const [open, setOpen] = useState(false)
  const pill = transportPill(server.transport)
  const toolCount = server.tools.length

  return (
    <div
      className="border border-border/30 rounded-md overflow-hidden bg-muted/[0.04]"
      data-testid={`mcp-server-row-${server.server_name}`}
    >
      {/* Header — clickable. Strict button so keyboard / screen-readers work. */}
      <button
        type="button"
        onClick={() => setOpen(o => !o)}
        aria-expanded={open}
        data-testid={`mcp-server-toggle-${server.server_name}`}
        className="w-full flex items-center gap-2.5 px-3 py-2 text-left hover:bg-muted/15 transition-colors"
      >
        <ChevronRight
          className={cn(
            "size-3.5 shrink-0 text-fg-tertiary transition-transform",
            open && "rotate-90"
          )}
        />
        <code className="text-body font-mono font-medium text-fg-secondary truncate">
          {server.server_name}
        </code>
        <span className={cn("px-1.5 py-px text-meta font-medium shrink-0", pill.bg, pill.text)}>
          {server.transport}
        </span>
        {server.upstream && (
          <span className="text-meta text-fg-tertiary truncate min-w-0 flex items-center gap-1">
            <span className="text-fg-tertiary">→</span>
            <span className="truncate font-mono">{server.upstream}</span>
          </span>
        )}
        <span className="ml-auto text-meta tabular-nums text-fg-tertiary shrink-0">
          {toolCount} tool{toolCount !== 1 ? "s" : ""}
        </span>
      </button>

      {/* Body — tool list. Flat chips, monospace, suffix stripped. */}
      {open && (
        <div
          data-testid={`mcp-server-tools-${server.server_name}`}
          className="px-3 pb-3 pt-1 border-t border-border/25 bg-background/30"
        >
          {toolCount === 0 ? (
            <p className="text-meta text-fg-tertiary italic py-1">
              No tools declared by this server.
            </p>
          ) : (
            <div className="flex flex-wrap gap-1.5 pt-2">
              {server.tools.map(t => {
                const display = stripMcpSuffix(t, server.server_name)
                return (
                  <span
                    key={t}
                    title={t}
                    className="px-1.5 py-0.5 text-meta font-mono bg-muted/20 border border-border/25 text-fg-tertiary"
                  >
                    {display}
                  </span>
                )
              })}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ── Main panel ──────────────────────────────────────────────────────────────

export interface AgentCapabilitiesPanelProps {
  capabilities?: AgentCapabilities
  mcpServers?: AgentMcpServer[]
  declaredTools: string[]
}

export function AgentCapabilitiesPanel({
  capabilities,
  mcpServers,
  declaredTools,
}: AgentCapabilitiesPanelProps) {
  const caps = capabilities ?? {}
  const servers = mcpServers ?? []
  const capabilitiesHref = capabilitiesHrefFromPath(usePathname())

  // Tools that appear in any MCP server's tool list — these are NOT shown
  // in the "Other declared tools" bucket because they're already attributed
  // under their server in the accordion above.
  const mcpToolSet = new Set<string>()
  for (const s of servers) for (const t of s.tools) mcpToolSet.add(t)
  const otherTools = declaredTools.filter(t => !mcpToolSet.has(t))

  // Determine if any of the 8 named capability flags is asserted (either
  // direction). Extra unknown keys count toward "asserted" too — operators
  // should see them rather than silently hide a forward-compat capability.
  const knownKeys = CAPABILITY_DEFS.map(d => d.key as string)
  const hasAnyCapability =
    knownKeys.some(k => caps[k] !== undefined) ||
    Object.keys(caps).some(k => !knownKeys.includes(k))

  // Hide the entire card only when ALL three buckets are empty. Anything
  // asserted at all → show the card so the operator can audit it.
  if (!hasAnyCapability && servers.length === 0 && declaredTools.length === 0) {
    return null
  }

  return (
    <div
      data-testid="agent-capabilities-panel"
      className="rounded-lg border border-border bg-card px-4 py-3.5 space-y-4 animate-fade-in-up stagger-2"
    >
      {/* ── Capability chips ─────────────────────────────────────────────── */}
      <section>
        <div className="flex items-baseline justify-between gap-3 mb-2">
          <span
            className="text-meta font-semibold uppercase tracking-[0.04em] text-fg-tertiary"
            data-testid="basic-flags-heading"
          >
            Basic flags (legacy)
          </span>
          {capabilitiesHref && (
            <Link
              href={capabilitiesHref}
              data-testid="basic-flags-capabilities-link"
              className="inline-flex items-center gap-1 text-meta text-fg-secondary hover:text-foreground underline underline-offset-[3px] decoration-border"
            >
              Per-customer switches live in Capabilities
              <ArrowRight className="size-3" aria-hidden />
            </Link>
          )}
        </div>
        {hasAnyCapability ? (
          <div className="flex flex-wrap gap-1.5" data-testid="capability-chips">
            {CAPABILITY_DEFS.map(def => (
              <CapabilityChip
                key={def.key as string}
                label={def.label}
                on={Boolean(caps[def.key])}
                tooltip={def.tooltip}
              />
            ))}
            {/* Forward-compat: surface unknown capability keys verbatim. */}
            {Object.entries(caps)
              .filter(([k]) => !knownKeys.includes(k))
              .map(([k, v]) => (
                <CapabilityChip
                  key={k}
                  label={k}
                  on={Boolean(v)}
                  tooltip={`Custom capability "${k}" — not in the standard set.`}
                />
              ))}
          </div>
        ) : (
          <p className="text-body text-fg-tertiary italic">
            No capabilities asserted.
          </p>
        )}
      </section>

      {/* ── MCP server hierarchy ─────────────────────────────────────────── */}
      <section>
        <div className="flex items-baseline justify-between mb-2">
          <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary">
            MCP Servers
          </span>
          {servers.length > 0 && (
            <span className="text-meta tabular-nums text-fg-tertiary">
              {servers.length}
            </span>
          )}
        </div>
        {servers.length === 0 ? (
          <p className="text-body text-fg-tertiary italic">
            No MCP servers declared.
          </p>
        ) : (
          <div className="space-y-1.5" data-testid="mcp-server-list">
            {servers.map(s => <McpServerRow key={s.server_name} server={s} />)}
          </div>
        )}
      </section>

      {/* ── Other declared tools (non-MCP) ───────────────────────────────── */}
      {otherTools.length > 0 && (
        <section>
          <div className="flex items-baseline justify-between mb-2">
            <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary">
              Other Declared Tools
            </span>
            <span className="text-meta tabular-nums text-fg-tertiary">
              {otherTools.length}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {otherTools.map(t => (
              <span
                key={t}
                title={t}
                className="px-2 py-0.5 text-body font-mono bg-muted/15 border border-border/25 text-fg-tertiary"
              >
                {t}
              </span>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}
