"use client"

/**
 * PolicyCanvas — visual no-code drag-and-drop builder for Cedar policies.
 *
 * The canvas mirrors the Rust `DeclarativePolicySpec` 1:1: every node on the
 * canvas corresponds to exactly one `DeclarativeRule`.  Drag a primitive from
 * the left toolbox onto the canvas to add a rule.  Click a card to edit it
 * (reuses the existing form-based RuleEditor dialog from the builder page).
 * Drag a card vertically to reorder — Cedar evaluates rules top-to-bottom,
 * so vertical position == evaluation order.
 *
 * State flow:
 *   <PolicyBuilderPage>
 *     │
 *     │ rules: DeclarativeRule[]
 *     │ + onAdd / onEdit / onDelete / onReorder callbacks
 *     ▼
 *   <PolicyCanvas>
 *     ├─ Toolbox     (drag source, also click-to-add)
 *     ├─ ReactFlow   (rule cards + agent center node)
 *     ├─ CedarRail   (live preview from compileClientSide)
 *     └─ SimulatorStrip (local simulateLocally, highlights matched node)
 *
 * Why xyflow: it's the industry-standard React canvas (n8n / Retool /
 * Vercel use it).  ~30kb gz, MIT, no transitive ecosystem.
 */

import {
  useCallback, useEffect, useMemo, useRef, useState,
  type CSSProperties, type DragEvent, type ReactNode,
} from "react"
import { createPortal } from "react-dom"
import { useFocusTrap } from "@/hooks/use-focus-trap"
import {
  ReactFlow, ReactFlowProvider, Background, Controls, MarkerType,
  type Node, type Edge, type NodeProps, type NodeChange,
  useNodesState, useEdgesState, useReactFlow, applyNodeChanges,
  Handle, Position,
} from "@xyflow/react"
import "@xyflow/react/dist/style.css"
import {
  Globe, Wrench, AsteriskSquare, FileCode2, Copy, Check,
  Play, Trash2, Pencil, ArrowDownRight, Sparkles, AlertCircle,
  Info, Ban, HelpCircle, UserCheck, ChevronDown, ChevronUp,
} from "lucide-react"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Input } from "@/components/ui/input"
import type {
  DeclarativeRule, DeclarativePolicySpec,
  DeclarativeUserTrust, DeclarativeHttpMethod,
  DeclarativeUserCondition,
} from "@/lib/types"
import { compileClientSide, simulateLocally } from "@/lib/policy-dsl"
import { cn } from "@/lib/utils"
import { intentClasses } from "@/lib/status"
import { tokenizeCedarLine, type CedarTokenKind } from "@/components/policies/cedar-code-editor"

// ── Palette (Lupid Copper-Forge) ────────────────────────────────────────────
const C = {
  copper:    "#A83828",
  amber:     "#9A5E1A",
  patina:    "#2E7FA0",
  verdigris: "#3A7045",
  zinc:      "#6B6B6B",
} as const

/**
 * W6-T10 — Raw Cedar accent. A raw block is a neutral authoring construct
 * (hand-written Cedar), not a verdict, so it wears the info status token
 * instead of `C.copper` (#A83828, the same hex as --destructive): copper
 * read as an error state and its 12px label measured ~2.6:1 on the dark card
 * surface. `--status-info-fg` is ≥4.5:1 on `--card` in both themes
 * (#25607F on #FFFFFF ≈ 6.9:1, #5AB0D6 on #1A1A18 ≈ 7.2:1) and tracks the
 * theme because it is a CSS variable (SVG stroke/fill accept it too).
 */
const RAW_ACCENT        = "var(--status-info-fg)"
const RAW_ACCENT_BORDER = "var(--status-info-border)"
const RAW_ACCENT_BG     = "var(--status-info-bg)"

// ── Types ────────────────────────────────────────────────────────────────────
export type PrimitiveKind = "http" | "mcp_tool" | "all_actions"

export type TemplateCategory =
  | "secrets"        // credential / IAM / SSH key access
  | "exfiltration"   // pastebin / file-share / IRC bot endpoints
  | "evasion"        // shell tools, fs reads, terminal access
  | "least-privilege" // composite hardening recipes
  | "starter"        // starter / common patterns
  | "endpoint"       // raw-Cedar policies for endpoint agents (Bash/Read/Edit/…)

/**
 * A canvas template carries either:
 *   • `rules`       — declarative rules the visual builder can render +
 *                     reorder + simulate, OR
 *   • `cedarSource` — a raw Cedar string (with `{{AGENT_ID}}` placeholder)
 *                     for patterns the declarative DSL can't yet express
 *                     — e.g. `context.command like "*..."` matchers used
 *                     by endpoint agents that lift the primary string
 *                     arg of every tool into `context.command`.
 *
 * Raw templates open a preview modal and apply via `policies.update`
 * (the same endpoint the raw editor uses); declarative templates append
 * onto the canvas and apply via `policies.applyDeclarative`.
 */
export interface CanvasTemplate {
  id: string
  name: string
  description: string
  category?: TemplateCategory
  rules?: DeclarativeRule[]
  cedarSource?: string
}

export const CATEGORY_LABEL: Record<TemplateCategory, string> = {
  secrets:         "Secrets",
  exfiltration:    "Exfiltration",
  evasion:         "Evasion",
  "least-privilege": "Baseline",
  starter:         "Starter",
  endpoint:        "Endpoint",
}
export const CATEGORY_COLOR: Record<TemplateCategory, string> = {
  secrets:         C.copper,
  exfiltration:    C.copper,
  evasion:         C.amber,
  "least-privilege": C.verdigris,
  starter:         C.patina,
  endpoint:        C.copper,
}

interface RuleNodeData extends Record<string, unknown> {
  rule: DeclarativeRule
  index: number
  total: number
  matched: boolean
  conflict: boolean
  /** Briefly highlighted because it was just added (UX-42). */
  flash: boolean
}

interface AgentNodeData extends Record<string, unknown> {
  agentName: string
  ruleCount: number
  rawBlockCount: number
}

/**
 * RawBlock — a chunk of raw Cedar that the operator dropped on the canvas
 * via an endpoint template.  Treated as a canvas-level entity (not a
 * `DeclarativeRule`) because it uses Cedar features the DSL doesn't
 * model — `context.command like "*..."`, `context.has args`, etc.
 *
 * When ≥1 raw block is on the canvas, the Apply button writes via
 * `policies.update` (raw editor's endpoint) using the concatenated raw
 * source, not `applyDeclarative`.  Cedar rail concatenates declarative-
 * compiled output + raw blocks so the operator sees the full policy.
 */
export interface RawBlock {
  id: string                  // ephemeral; used as React key + xyflow node id
  templateId: string          // CanvasTemplate.id
  name: string                // e.g. "Endpoint hardening · all secrets"
  source: string              // already substituted with agent_id
}

interface RawBlockNodeData extends Record<string, unknown> {
  block: RawBlock
  index: number
  flash: boolean
}

/** Ring + brief pulse on a just-added card. The pulse is `motion-safe` only
 *  and globals.css collapses every animation under prefers-reduced-motion. */
const FLASH_CLASS = "ring-2 ring-amber-400/80 ring-offset-2 ring-offset-background motion-safe:animate-pulse"

// ── Helpers ──────────────────────────────────────────────────────────────────

/**
 * A rule as one plain sentence, split into sans prose and the literal
 * machine values it mentions (hosts, paths, tool names, patterns). The
 * card renders prose in sans and only the literals in mono (Principle 2).
 *
 *   Block POST requests to any host
 *   Allow GET requests to `api.example.com` under `/orders/*`
 *   Block calls to the tool `send_email` on any MCP server
 *   Allow every action on every resource
 *   Ask for approval before POST requests to `api.example.com`
 *
 * A forbid rule carrying `require_approval` is an approval gate, not a
 * block (lib/policy-dsl.ts compiles it to `@advice("require_hitl")`), so
 * its verb is "Ask for approval before …" — never "Block".
 */
export type SentencePart = { text: string; literal?: boolean }

/** True when the rule pauses for a person instead of blocking outright. */
export function isApprovalRule(r: DeclarativeRule): boolean {
  return !r.permit && r.require_approval === true
}

export function ruleSentenceParts(r: DeclarativeRule): SentencePart[] {
  const verb = isApprovalRule(r) ? "Ask for approval before" : r.permit ? "Allow" : "Block"
  if (r.kind === "http") {
    const parts: SentencePart[] = []
    const method = r.method === "*" ? "all" : r.method
    parts.push({ text: `${verb} ${method} requests to ` })
    if (r.host === "*" || r.host === "") parts.push({ text: "any host" })
    else parts.push({ text: r.host, literal: true })
    if (r.path_like) {
      parts.push({ text: " under " })
      parts.push({ text: r.path_like, literal: true })
    }
    return parts
  }
  if (r.kind === "mcp_tool") {
    const parts: SentencePart[] = []
    if (r.tool === "*" || r.tool === "") parts.push({ text: `${verb} calls to any tool` })
    else {
      parts.push({ text: `${verb} calls to the tool ` })
      parts.push({ text: r.tool, literal: true })
    }
    if (r.server) {
      parts.push({ text: " on " })
      parts.push({ text: r.server, literal: true })
    } else {
      parts.push({ text: " on any MCP server" })
    }
    return parts
  }
  return [{ text: `${verb} every action on every resource` }]
}

/** Plain-text form of `ruleSentenceParts` (tooltips, aria, tests). */
export function ruleSentence(r: DeclarativeRule): string {
  return ruleSentenceParts(r).map((p) => p.text).join("")
}

function whenSentenceParts(uc: DeclarativeUserCondition | null | undefined): SentencePart[] | null {
  if (!uc) return null
  if (uc.kind === "email_like") {
    return [{ text: "when the user's email matches " }, { text: uc.pattern, literal: true }]
  }
  if (uc.kind === "attribute_equals") {
    return [
      { text: "when the user's " },
      { text: uc.key, literal: true },
      { text: " is " },
      { text: uc.value, literal: true },
    ]
  }
  if (uc.kind === "trust_equals") {
    return [{ text: "when the user's trust level is " }, { text: uc.trust, literal: true }]
  }
  return null
}

function Sentence({ parts, className }: { parts: SentencePart[]; className?: string }) {
  return (
    <span className={className}>
      {parts.map((p, i) =>
        p.literal ? (
          <code key={i} className="font-mono text-foreground break-all">{p.text}</code>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </span>
  )
}

function kindLabel(kind: DeclarativeRule["kind"]): string {
  return kind === "http" ? "HTTP" : kind === "mcp_tool" ? "MCP tool" : "Any action"
}

/** Counts sentence: "2 rules and 1 raw block bound to this agent". */
export function boundSummary(ruleCount: number, rawBlockCount: number): string {
  if (ruleCount === 0 && rawBlockCount === 0) return "No rules bound yet"
  const parts: string[] = []
  if (ruleCount > 0) parts.push(`${ruleCount} rule${ruleCount === 1 ? "" : "s"}`)
  if (rawBlockCount > 0) parts.push(`${rawBlockCount} raw block${rawBlockCount === 1 ? "" : "s"}`)
  return `${parts.join(" and ")} bound to this agent`
}

/** True when the viewer asked the OS for less motion. Safe on the server. */
function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false
  try {
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches
  } catch {
    return false
  }
}

function kindColor(kind: DeclarativeRule["kind"]): string {
  return kind === "http" ? C.patina : kind === "mcp_tool" ? C.verdigris : C.zinc
}

// ── Custom node: AgentCenter ────────────────────────────────────────────────
//
// Fixed at the top of the canvas — the principal that all rules apply to.
// Visually distinct (heavier neutral border) so operators read it as
// "this is the actor; everything below is the policy that bounds it."

function AgentCenterNode({ data }: NodeProps<Node<AgentNodeData, "agentCenter">>) {
  return (
    // W5P-T6 — neutral tone. The card used to wear `C.copper` (#A83828, the
    // same hex as --destructive and the Block-rule accent), so the principal
    // read as an error state on every canvas. It is the actor, not a verdict:
    // a strong neutral border (foreground-derived, so it tracks both themes)
    // keeps it the visual anchor without borrowing an effect colour.
    <div
      className="rounded-md border-2 border-foreground/35 px-5 py-3 bg-card shadow-sm"
      style={{ minWidth: 220 }}
      data-testid="canvas-agent-node"
    >
      <div className="text-eyebrow font-sans uppercase tracking-[0.04em] mb-1 text-fg-secondary">
        Agent
      </div>
      <div className="text-body font-semibold text-foreground truncate" style={{ maxWidth: 280 }}>
        {data.agentName || "Select an agent"}
      </div>
      <div className="text-meta text-fg-secondary tabular-nums mt-1" data-testid="canvas-bound-summary">
        {boundSummary(data.ruleCount, data.rawBlockCount)}
      </div>
      <Handle type="source" position={Position.Bottom} className="!bg-transparent !border-0 !w-0 !h-0" />
    </div>
  )
}

// ── Custom node: RuleCard ───────────────────────────────────────────────────
//
// Each card encodes one DeclarativeRule.  Effect (allow/deny) reads as the
// dominant tone (green/rose).  Rule kind icon + summary is the second-line
// signal.  When-condition appears as a third row when present.  Index badge
// in the top-right communicates Cedar evaluation order.

function RuleCardNode({ data }: NodeProps<Node<RuleNodeData, "ruleCard">>) {
  const { rule, index, total, matched, conflict, flash } = data
  // Inline lookup (not a function call) so the React Compiler can see that
  // `Icon` is one of three stable, module-level icon components and not a
  // component constructed during render.
  const Icon = rule.kind === "http" ? Globe : rule.kind === "mcp_tool" ? Wrench : AsteriskSquare
  const approval = isApprovalRule(rule)
  const effectColor = rule.permit ? C.verdigris : approval ? C.amber : C.copper
  const EffectIcon = rule.permit ? Check : approval ? UserCheck : Ban
  const effectLabel = rule.permit ? "Allow" : approval ? "Ask for approval" : "Block"
  const when = whenSentenceParts(rule.when_user)
  const sentence = ruleSentenceParts(rule)
  return (
    <div
      className={cn(
        "rounded-md border bg-card shadow-sm transition-all",
        matched && "ring-2 ring-offset-1",
        conflict && !matched && "ring-1 ring-amber-500/40",
        flash && FLASH_CLASS,
      )}
      style={{
        borderColor: effectColor + "55",
        borderLeftWidth: 4,
        borderLeftColor: effectColor,
        minWidth: 280,
        maxWidth: 360,
        ...(matched ? { ["--tw-ring-color" as string]: effectColor } : {}),
      }}
      data-testid={`canvas-rule-card-${index}`}
      title={ruleSentence(rule)}
    >
      <Handle type="target" position={Position.Top} className="!bg-transparent !border-0 !w-0 !h-0" />
      <div className="px-3 py-2.5">
        <div className="flex items-center justify-between gap-2 mb-1">
          <span className="inline-flex items-center gap-2 min-w-0">
            <span
              className="inline-flex items-center gap-1 text-meta font-semibold shrink-0"
              style={{ color: effectColor }}
            >
              <EffectIcon className="size-3.5" aria-hidden />
              {effectLabel}
            </span>
            <span
              className="inline-flex items-center gap-1 px-1.5 rounded text-eyebrow font-sans shrink-0"
              style={{ color: kindColor(rule.kind), backgroundColor: kindColor(rule.kind) + "1A" }}
            >
              <Icon className="size-3" aria-hidden />
              {kindLabel(rule.kind)}
            </span>
          </span>
          <span className="text-meta text-fg-tertiary tabular-nums shrink-0">
            {index + 1} of {total}
          </span>
        </div>
        <Sentence parts={sentence} className="block text-body text-foreground leading-snug" />
        {when && (
          <div className="mt-1.5 pt-1.5 border-t border-border text-meta text-fg-secondary leading-snug">
            <Sentence parts={when} />
          </div>
        )}
        {conflict && (
          <div className="mt-1.5 inline-flex items-center gap-1 text-meta text-amber-700 dark:text-amber-400">
            <AlertCircle className="size-3" aria-hidden />
            Overlaps a rule with the opposite effect
          </div>
        )}
      </div>
    </div>
  )
}

// ── CedarHighlight ──────────────────────────────────────────────────────────
//
// W6P-T7 — read-only Cedar highlighting for the rail, the Raw Cedar node
// preview and the source viewer. It reuses the Policies-page editor's
// tokenizer (`tokenizeCedarLine`) and the same status-token colours
// (permit = ok, forbid = danger, @advice = warn; everything else stays in
// the foreground greys), so a policy reads the same everywhere. Lines are
// joined with "\n" text nodes inside the caller's <pre>, so `textContent`
// is exactly the source (copy / select / tests see the plain text).

const CEDAR_TOKEN_CLASS: Record<CedarTokenKind, string | undefined> = {
  permit: "font-semibold text-[color:var(--status-ok-fg)]",
  forbid: "font-semibold text-[color:var(--status-danger-fg)]",
  advice: "font-semibold text-[color:var(--status-warn-fg)]",
  annotation: "text-fg-secondary",
  comment: "text-fg-tertiary italic",
  string: "text-fg-secondary",
  keyword: "font-medium text-foreground",
  text: undefined,
}

export function CedarHighlight({ text }: { text: string }) {
  const lines = useMemo(() => text.split("\n").map(tokenizeCedarLine), [text])
  return (
    <code className="font-mono" data-testid="cedar-highlight">
      {lines.map((tokens, i) => (
        <span key={i}>
          {i > 0 && "\n"}
          {tokens.map((t, j) => {
            const cls = CEDAR_TOKEN_CLASS[t.kind]
            return cls ? (
              <span key={j} className={cls} data-token={t.kind}>{t.text}</span>
            ) : (
              <span key={j}>{t.text}</span>
            )
          })}
        </span>
      ))}
    </code>
  )
}

/**
 * W6P-T7 — the code a Raw Cedar node previews: the source with its leading
 * header-notes block (install notes, ticket references) folded away, so the
 * card shows the first real statements. Display only; the block's source,
 * the viewer and Copy keep every line. Falls back to the full text when the
 * block is nothing but comments.
 */
export function rawPreviewLines(source: string, max = 4): { lines: string[]; more: boolean } {
  const all = source.split("\n")
  const skip = leadingNoteLines(source)
  const body = skip > 0 && skip < all.length ? all.slice(skip) : all
  return { lines: body.slice(0, max), more: body.length > max }
}

// ── RawCedarCardNode ────────────────────────────────────────────────────────
//
// A composite card representing a RawBlock — applied as raw Cedar (bypasses
// the declarative compile path because it uses `context.command like` etc.).
// Shows the template name, a "RAW CEDAR" badge, the first 4 lines of source
// preview, and "view full" / "remove" affordances.

function RawCedarCardNode({ data }: NodeProps<Node<RawBlockNodeData, "rawCedarCard">>) {
  const { block, index, flash } = data
  const preview = useMemo(() => rawPreviewLines(block.source), [block.source])
  return (
    <div
      className={cn("rounded-md border bg-card shadow-sm transition-all", flash && FLASH_CLASS)}
      style={{
        borderColor: RAW_ACCENT_BORDER,
        borderLeftWidth: 4,
        borderLeftColor: RAW_ACCENT,
        // W6-T10: a fixed width (= the layout slot) instead of min/max 320–420.
        // The long source preview used to stretch the card to 420px, pulling
        // its top handle ~30px right of the lane junction, so the dashed edge
        // drew a small hook just above the arrowhead.
        width: RAW_W,
      }}
      data-testid={`canvas-raw-card-${block.id}`}
    >
      <Handle type="target" position={Position.Top} className="!bg-transparent !border-0 !w-0 !h-0" />
      <div className="px-3 py-2.5">
        <div className="flex items-center justify-between gap-2 mb-1.5">
          <span
            className="inline-flex items-center gap-1.5 text-meta font-semibold"
            style={{ color: RAW_ACCENT }}
            data-testid="canvas-raw-card-label"
          >
            <FileCode2 className="size-3.5" aria-hidden />
            Raw Cedar
          </span>
          <span className="text-meta text-fg-tertiary tabular-nums shrink-0">
            Block {index + 1}
          </span>
        </div>
        <div className="text-body font-medium text-foreground mb-1.5 truncate" title={block.name}>
          {block.name}
        </div>
        <pre
          className="text-eyebrow font-mono text-fg-secondary leading-snug bg-muted/30 px-2 py-1.5 rounded overflow-hidden"
          style={{ maxHeight: 64 }}
          data-testid="canvas-raw-card-preview"
        >
          <CedarHighlight text={preview.lines.join("\n")} />
          {preview.more && "\n…"}
        </pre>
        <div className="text-meta text-fg-tertiary mt-1.5 inline-flex items-center gap-1">
          <Info className="size-3" aria-hidden />
          Click to view the source
        </div>
      </div>
    </div>
  )
}

// ── LaneJunctionNode ────────────────────────────────────────────────────────
//
// Invisible 1×1 fan-out point that lives between the agent and each lane's
// cards.  The agent draws a single trunk down to the junction; the junction
// then branches out to every card in the lane.  This produces the classic
// subway-map look — one trunk per kind/effect, branches fanning to the
// individual rules — instead of N parallel arrows from the agent to N rules.
//
// Invisible by design: the node has zero visual presence (1×1, opacity 0)
// but reactflow needs concrete nodes to anchor edges, so we keep it in
// the DOM as a transparent connector.

function LaneJunctionNode() {
  return (
    <div style={{ width: 1, height: 1, opacity: 0, pointerEvents: "none" }} aria-hidden>
      <Handle type="target" position={Position.Top} className="!bg-transparent !border-0 !w-0 !h-0" />
      <Handle type="source" position={Position.Bottom} className="!bg-transparent !border-0 !w-0 !h-0" />
    </div>
  )
}

const NODE_TYPES = {
  agentCenter: AgentCenterNode,
  ruleCard: RuleCardNode,
  rawCedarCard: RawCedarCardNode,
  laneJunction: LaneJunctionNode,
}

// ── Layout geometry ─────────────────────────────────────────────────────────
//
// Rules are grouped into semantic SWIM LANES by (kind × effect):
//   HTTP DENY · HTTP PERMIT · MCP DENY · MCP PERMIT · ANY DENY · ANY PERMIT
// plus a RAW CEDAR lane for endpoint-template blocks.  Grouping is purely
// for layout — there is no chrome (no header, no divider, no frame).
// Cards self-identify via their own border accent (verdigris=permit,
// copper=deny) and inline kind pill (HTTP / MCP / ANY / RAW).  A larger
// LANE_GAP_Y between groups carries the visual separation.
//
// Each rule lane ends with a "+ Add to <lane>" slot — that slot's caption
// doubles as an implicit footer label, so operators always know which
// group they were just looking at without a header.
//
// No edges are drawn: with the agent on top and cards flowing below,
// vertical position alone reads as the relationship, and per-card edges
// were visual spaghetti.

const CARD_W = 320       // rule card width
const CARD_H = 96        // rule card height (slightly more compact)
const GAP_X  = 28        // gap between cards in a lane
const GAP_Y  = 18        // gap between rows in a lane
const RAW_W  = 360       // raw cedar card width
const RAW_H  = 168       // raw cedar card height

// No lane chrome — no divider, no header, no frame.  Cards self-identify:
//   • effect via the left bar accent (verdigris=permit, copper=deny)
//   • kind   via the inline pill (HTTP / MCP / ANY / RAW)
// Edges (agent → junction → cards) carry the relationship between agent
// and rules, so whitespace and routing — not chrome — separate groups.
const LANE_GAP_Y    = 80   // breathing room between groups (lets edge trunks read clean)
const LANE_TOP      = 240  // y of the first card row below the agent
const JUNCTION_GAP  = 36   // distance from the lane junction up to the card row top
const AGENT_Y    = 0
const AGENT_X    = 0    // agent is centre-anchored (see CENTER_TOP)

/**
 * W6-T10 — every canvas node is anchored by its top-centre, not its
 * top-left. The agent, each lane junction and each card's slot centre all
 * share x = 0 for a single-column lane, so the source and target handles
 * line up whatever width a card actually renders at, and `smoothstep`
 * draws a straight drop instead of a tiny step ("hook") above the arrow.
 */
const CENTER_TOP: [number, number] = [0.5, 0]

// Cards per lane row — adaptive: more cols for denser lanes.
function colsForLane(count: number): number {
  if (count <= 3)  return Math.max(1, count)
  if (count <= 8)  return 4
  if (count <= 16) return 5
  return 6
}

// ── Lane model ──────────────────────────────────────────────────────────────

type LaneKey =
  | "http_deny"  | "http_permit"
  | "mcp_deny"   | "mcp_permit"
  | "any_deny"   | "any_permit"
  | "raw"

interface RuleEntry { rule: DeclarativeRule; originalIndex: number }

interface Lane {
  key: LaneKey
  title: string         // "HTTP forbid"
  shortKind: string     // "HTTP" / "MCP" / "ANY" / "RAW"
  effect: "deny" | "permit" | "raw"
  accent: string        // tint color
  rules: RuleEntry[]
  rawBlocks: RawBlock[]
  cardKind: "rule" | "raw"
  cardW: number
  cardH: number
}

const LANE_ORDER: Record<LaneKey, number> = {
  http_deny: 0,  mcp_deny: 1,  any_deny: 2,
  http_permit: 3, mcp_permit: 4, any_permit: 5,
  raw: 6,
}

function laneAccent(kind: DeclarativeRule["kind"], permit: boolean): string {
  // Forbids skew copper/amber (warning tones); permits skew verdigris.
  if (!permit) {
    if (kind === "http") return C.patina    // HTTP forbids — neutral
    if (kind === "mcp_tool") return C.amber  // MCP forbids — evasion mood
    return C.copper                          // Any-action forbid — strongest
  }
  return C.verdigris                         // Permits — uniformly green
}

function laneKey(rule: DeclarativeRule): LaneKey {
  if (rule.kind === "http")     return rule.permit ? "http_permit" : "http_deny"
  if (rule.kind === "mcp_tool") return rule.permit ? "mcp_permit" : "mcp_deny"
  return rule.permit ? "any_permit" : "any_deny"
}

function laneTitleFor(key: LaneKey): { title: string; shortKind: string; effect: "deny" | "permit" | "raw" } {
  switch (key) {
    case "http_deny":   return { title: "HTTP forbid",  shortKind: "HTTP", effect: "deny"   }
    case "http_permit": return { title: "HTTP permit",  shortKind: "HTTP", effect: "permit" }
    case "mcp_deny":    return { title: "MCP forbid",   shortKind: "MCP",  effect: "deny"   }
    case "mcp_permit":  return { title: "MCP permit",   shortKind: "MCP",  effect: "permit" }
    case "any_deny":    return { title: "Any · forbid", shortKind: "ANY",  effect: "deny"   }
    case "any_permit":  return { title: "Any · permit", shortKind: "ANY",  effect: "permit" }
    case "raw":         return { title: "Raw Cedar",    shortKind: "RAW",  effect: "raw"    }
  }
}

function buildLanes(rules: DeclarativeRule[], rawBlocks: RawBlock[]): Lane[] {
  const map = new Map<LaneKey, Lane>()
  function getOrCreate(key: LaneKey): Lane {
    let lane = map.get(key)
    if (!lane) {
      const meta = laneTitleFor(key)
      const isRaw = key === "raw"
      lane = {
        key,
        title: meta.title,
        shortKind: meta.shortKind,
        effect: meta.effect,
        accent: isRaw ? RAW_ACCENT :
          laneAccent(
            key.startsWith("http") ? "http" : key.startsWith("mcp") ? "mcp_tool" : "all_actions",
            key.endsWith("_permit"),
          ),
        rules: [],
        rawBlocks: [],
        cardKind: isRaw ? "raw" : "rule",
        cardW: isRaw ? RAW_W : CARD_W,
        cardH: isRaw ? RAW_H : CARD_H,
      }
      map.set(key, lane)
    }
    return lane
  }
  rules.forEach((rule, originalIndex) => {
    getOrCreate(laneKey(rule)).rules.push({ rule, originalIndex })
  })
  if (rawBlocks.length > 0) {
    getOrCreate("raw").rawBlocks.push(...rawBlocks)
  }
  return [...map.values()].sort((a, b) => LANE_ORDER[a.key] - LANE_ORDER[b.key])
}

function laneCardCount(lane: Lane): number {
  return lane.cardKind === "rule" ? lane.rules.length : lane.rawBlocks.length
}

function laneRows(lane: Lane): number {
  const slots = laneCardCount(lane)
  const cols = colsForLane(slots)
  return Math.ceil(slots / cols)
}

function laneHeight(lane: Lane): number {
  const rows = laneRows(lane)
  return rows * (lane.cardH + GAP_Y) - GAP_Y
}

// ── Node generation ─────────────────────────────────────────────────────────

function rulesToNodes(
  rules: DeclarativeRule[],
  rawBlocks: RawBlock[],
  agentName: string,
  matchedIndex: number | null,
  conflictSet: Set<number>,
  flashIds: ReadonlySet<string> = new Set(),
): Node[] {
  const nodes: Node[] = [
    {
      id: "agent",
      type: "agentCenter",
      position: { x: AGENT_X, y: AGENT_Y },
      origin: CENTER_TOP,
      data: { agentName, ruleCount: rules.length, rawBlockCount: rawBlocks.length },
      draggable: false,
      selectable: false,
    },
  ]
  const lanes = buildLanes(rules, rawBlocks)
  let yCursor = LANE_TOP
  for (const lane of lanes) {
    const slots = laneCardCount(lane)
    if (slots === 0) continue
    const cols = colsForLane(slots)
    const cardsW = cols * lane.cardW + (cols - 1) * GAP_X
    const laneH = laneHeight(lane)
    const xStart = -cardsW / 2

    // Lane junction: invisible 1×1 fan-out point sitting JUNCTION_GAP above
    // the first card row.  Edges land here from the agent and branch out
    // from here to each card.
    nodes.push({
      id: `junction-${lane.key}`,
      type: "laneJunction",
      position: { x: 0, y: yCursor - JUNCTION_GAP },
      origin: CENTER_TOP,
      data: {},
      draggable: false,
      selectable: false,
    })

    const placeAt = (idx: number) => {
      const col = idx % cols
      const row = Math.floor(idx / cols)
      // Slot centre (nodes are centre-anchored — see CENTER_TOP).
      return {
        x: xStart + col * (lane.cardW + GAP_X) + lane.cardW / 2,
        y: yCursor + row * (lane.cardH + GAP_Y),
      }
    }
    if (lane.cardKind === "rule") {
      lane.rules.forEach((entry, i) => {
        nodes.push({
          id: `rule-${entry.originalIndex}`,
          type: "ruleCard",
          position: placeAt(i),
          origin: CENTER_TOP,
          data: {
            rule: entry.rule,
            index: entry.originalIndex,
            total: rules.length,
            matched: matchedIndex === entry.originalIndex,
            conflict: conflictSet.has(entry.originalIndex),
            flash: flashIds.has(`rule-${entry.originalIndex}`),
          },
        })
      })
    } else {
      lane.rawBlocks.forEach((block, i) => {
        nodes.push({
          id: `raw-${block.id}`,
          type: "rawCedarCard",
          position: placeAt(i),
          origin: CENTER_TOP,
          data: { block, index: i, flash: flashIds.has(`raw-${block.id}`) },
        })
      })
    }
    yCursor += laneH + LANE_GAP_Y
  }
  return nodes
}

// ── Edge generation ─────────────────────────────────────────────────────────
//
// Subway-map graph topology:
//   agent ──(trunk)──> junction-${lane}  ──(branch)──> rule / raw card
//
// One trunk per non-empty lane (≤7) keeps the upper portion of the canvas
// clean — visually a single column dropping from the agent through layered
// junction stations.  Each junction then fans out short branches to its
// cards.  Edge color encodes effect:
//   • permit lanes → verdigris (green)
//   • deny lanes   → copper    (red-orange)
//   • raw lane     → info accent, dashed (raw Cedar block — not a verdict)
// Trunk edges sit a notch heavier (width 1.6, opacity 0.7) than branches
// (1.1, 0.45) so the eye reads "trunk → branch" hierarchy automatically.
function rulesToEdges(rules: DeclarativeRule[], rawBlocks: RawBlock[]): Edge[] {
  const edges: Edge[] = []
  const lanes = buildLanes(rules, rawBlocks)
  for (const lane of lanes) {
    if (laneCardCount(lane) === 0) continue
    const dashed = lane.key === "raw"
    const trunkStyle: CSSProperties = {
      stroke: lane.accent,
      strokeOpacity: 0.7,
      strokeWidth: 1.6,
      ...(dashed ? { strokeDasharray: "5 4" } : {}),
    }
    const branchStyle: CSSProperties = {
      stroke: lane.accent,
      strokeOpacity: 0.45,
      strokeWidth: 1.1,
      ...(dashed ? { strokeDasharray: "4 4" } : {}),
    }

    // Trunk: agent → junction.  No arrowhead — the fork happens at the
    // junction and the visible arrows are on the branches.
    // W6-T10: the agent and every junction share x = 0 (centre-anchored),
    // so the trunk is a plain vertical drop — `straight` avoids smoothstep's
    // zero-width corner segments, which a dashed stroke rendered as a kink.
    // A one-card lane's branch is vertical too; wider lanes fan out with
    // smoothstep.
    const branchType = laneCardCount(lane) === 1 ? "straight" : "smoothstep"
    edges.push({
      id: `agent->junction-${lane.key}`,
      source: "agent",
      target: `junction-${lane.key}`,
      type: "straight",
      style: trunkStyle,
    })

    // Branches: junction → each card in the lane.
    if (lane.cardKind === "rule") {
      lane.rules.forEach(entry => {
        edges.push({
          id: `junction-${lane.key}->rule-${entry.originalIndex}`,
          source: `junction-${lane.key}`,
          target: `rule-${entry.originalIndex}`,
          type: branchType,
          style: branchStyle,
          markerEnd: { type: MarkerType.ArrowClosed, color: lane.accent, width: 12, height: 12 },
        })
      })
    } else {
      lane.rawBlocks.forEach(block => {
        edges.push({
          id: `junction-${lane.key}->raw-${block.id}`,
          source: `junction-${lane.key}`,
          target: `raw-${block.id}`,
          type: branchType,
          style: branchStyle,
          markerEnd: { type: MarkerType.ArrowClosed, color: lane.accent, width: 12, height: 12 },
        })
      })
    }
  }
  return edges
}

// ── Conflict detection ──────────────────────────────────────────────────────
//
// Two rules "conflict" if they have opposite effects AND a non-empty
// intersection of inputs.  Approximate detection: same kind + overlapping
// host/path/method/tool.  Marked as advisory in the tooltip.

function detectConflicts(rules: DeclarativeRule[]): Set<number> {
  const out = new Set<number>()
  const overlaps = (a: DeclarativeRule, b: DeclarativeRule): boolean => {
    if (a.kind !== b.kind) return false
    if (a.kind === "all_actions" && b.kind === "all_actions") return true
    if (a.kind === "http" && b.kind === "http") {
      const methodMatch = a.method === "*" || b.method === "*" || a.method === b.method
      if (!methodMatch) return false
      if (a.host !== "*" && b.host !== "*" && a.host !== b.host) return false
      // path overlap is approximate — both `*`, both empty, or equal
      const aP = a.path_like || ""
      const bP = b.path_like || ""
      return aP === bP || aP === "" || bP === "" || aP.includes("*") || bP.includes("*")
    }
    if (a.kind === "mcp_tool" && b.kind === "mcp_tool") {
      const srvMatch = !a.server || !b.server || a.server === b.server
      if (!srvMatch) return false
      return a.tool === b.tool || a.tool === "*" || b.tool === "*"
    }
    return false
  }
  for (let i = 0; i < rules.length; i++) {
    for (let j = i + 1; j < rules.length; j++) {
      if (rules[i].permit !== rules[j].permit && overlaps(rules[i], rules[j])) {
        out.add(i)
        out.add(j)
      }
    }
  }
  return out
}

// ── Toolbox ─────────────────────────────────────────────────────────────────

interface ToolboxProps {
  onAdd: (kind: PrimitiveKind) => void
  /** Opens the Templates gallery (owned by the builder page). When absent,
   *  the toolbox falls back to listing `templates` inline. */
  onOpenTemplates?: () => void
  onTemplate: (rules: DeclarativeRule[]) => void
  onRawTemplate: (t: CanvasTemplate) => void
  templates: CanvasTemplate[]
  templateCount: number
  ruleCount: number
}

function Toolbox({
  onAdd, onOpenTemplates, onTemplate, onRawTemplate, templates, templateCount, ruleCount,
}: ToolboxProps) {
  const primitives: Array<{ kind: PrimitiveKind; label: string; description: string; color: string; Icon: typeof Globe }> = [
    { kind: "http",        label: "HTTP request",  description: "A method, host and optional path", color: C.patina,    Icon: Globe },
    { kind: "mcp_tool",    label: "MCP tool call", description: "A tool name and optional server",   color: C.verdigris, Icon: Wrench },
    { kind: "all_actions", label: "Any action",    description: "Matches everything the agent does", color: C.zinc,      Icon: AsteriskSquare },
  ]

  function onPrimitiveDragStart(e: DragEvent<HTMLButtonElement>, kind: PrimitiveKind) {
    e.dataTransfer.setData("application/agentum-rule-kind", kind)
    e.dataTransfer.effectAllowed = "copy"
  }
  function onTemplateDragStart(e: DragEvent<HTMLButtonElement>, t: CanvasTemplate) {
    e.dataTransfer.setData("application/agentum-template", t.id)
    e.dataTransfer.effectAllowed = "copy"
  }

  return (
    <aside className="rounded-md border border-border bg-muted/10 overflow-y-auto flex flex-col" aria-label="Toolbox">
      <div className="px-4 py-3 border-b border-border">
        <h3 className="text-body font-medium text-foreground">Toolbox</h3>
        <p className="text-meta text-fg-tertiary mt-0.5">
          Click to add, or drag onto the canvas
        </p>
      </div>
      <div className="px-3 py-3 space-y-1.5">
        <p className="text-eyebrow font-sans uppercase tracking-[0.04em] text-fg-tertiary px-1">
          Rule types
        </p>
        {primitives.map(p => (
          <button
            key={p.kind}
            type="button"
            draggable
            onDragStart={e => onPrimitiveDragStart(e, p.kind)}
            onClick={() => onAdd(p.kind)}
            className="w-full text-left rounded-md border border-border bg-card px-2.5 py-2 hover:bg-muted/30 transition-colors cursor-grab active:cursor-grabbing"
            data-testid={`toolbox-primitive-${p.kind}`}
          >
            <div className="flex items-center gap-2 mb-0.5">
              <p.Icon className="size-3.5 shrink-0" style={{ color: p.color }} aria-hidden />
              <span className="text-body font-medium text-foreground">{p.label}</span>
            </div>
            <p className="text-meta text-fg-secondary ml-5">{p.description}</p>
          </button>
        ))}
      </div>
      <div className="px-3 py-3 space-y-1.5 border-t border-border">
        {onOpenTemplates ? (
          <button
            type="button"
            onClick={onOpenTemplates}
            className="w-full text-left rounded-md border border-dashed border-border bg-card px-2.5 py-2 hover:bg-muted/30 transition-colors"
            data-testid="toolbox-open-templates"
          >
            <div className="flex items-center gap-2 mb-0.5">
              <Sparkles className="size-3.5 shrink-0" style={{ color: C.amber }} aria-hidden />
              <span className="text-body font-medium text-foreground">Browse templates</span>
            </div>
            <p className="text-meta text-fg-secondary ml-5">
              Browse {templateCount} ready-made {templateCount === 1 ? "policy" : "policies"}
            </p>
          </button>
        ) : (
          <>
            <p className="text-eyebrow font-sans uppercase tracking-[0.04em] text-fg-tertiary px-1 inline-flex items-center gap-1">
              <Sparkles className="size-3" aria-hidden />
              Templates
            </p>
            {templates.map(t => {
              const cat = t.category
              const catColor = cat ? CATEGORY_COLOR[cat] : C.zinc
              const isRaw = !!t.cedarSource
              const count = t.rules?.length ?? 0
              return (
                <button
                  key={t.id}
                  type="button"
                  draggable
                  onDragStart={e => onTemplateDragStart(e, t)}
                  onClick={() => {
                    if (isRaw) onRawTemplate(t)
                    else if (t.rules) onTemplate(t.rules)
                  }}
                  className="w-full text-left rounded-md border border-border bg-card px-2.5 py-2 hover:bg-muted/30 transition-colors cursor-grab active:cursor-grabbing"
                  title={t.description}
                >
                  <div className="flex items-center justify-between gap-2 mb-0.5">
                    <span className="text-body font-medium text-foreground truncate min-w-0">{t.name}</span>
                    {cat && (
                      <span
                        className="inline-flex shrink-0 px-1.5 py-px rounded text-eyebrow font-sans"
                        style={{ color: catColor, backgroundColor: catColor + "1A" }}
                      >
                        {CATEGORY_LABEL[cat]}
                      </span>
                    )}
                  </div>
                  <span className="text-meta text-fg-secondary block leading-snug">{t.description}</span>
                  <span className="text-meta text-fg-tertiary mt-1 block tabular-nums">
                    {isRaw ? "Raw Cedar block" : `Adds ${count} rule${count === 1 ? "" : "s"}`}
                  </span>
                </button>
              )
            })}
          </>
        )}
      </div>
      {ruleCount === 0 && (
        <div className="px-3 pb-3 mt-auto">
          <div className="rounded-md border border-dashed border-border px-3 py-3 text-meta text-fg-tertiary text-center">
            <ArrowDownRight className="size-3 inline mr-1" aria-hidden />
            Add a rule type or a template to start
          </div>
        </div>
      )}
    </aside>
  )
}

// ── Cedar live preview rail ─────────────────────────────────────────────────

interface CedarRailProps {
  spec: DeclarativePolicySpec
  rawBlocks: RawBlock[]
  appliedCedar: string | null
}

/** Leading contiguous `//` comment block (the engineering notes the default
 *  endpoint policy ships with). Display-only fold — mirrors the Policies
 *  page (W4-T1); the saved / copied text never changes. Returns the number
 *  of lines to hide (trailing blank lines included so the first visible line
 *  is code). */
export function leadingNoteLines(text: string): number {
  const lines = text.split("\n")
  let n = 0
  let lastComment = -1
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim()
    if (t.startsWith("//")) {
      lastComment = i
      n = i + 1
    } else if (t === "") {
      n = i + 1
    } else {
      break
    }
  }
  if (lastComment < 0) return 0
  return n
}

function CedarRail({ spec, rawBlocks, appliedCedar }: CedarRailProps) {
  const compiled = useMemo(() => compileClientSide(spec), [spec])
  const [copied, setCopied] = useState(false)
  // W4P-T2: fold the leading `//` notes block by default (display only).
  const [notesOpen, setNotesOpen] = useState(false)
  // When raw blocks are present, the rail shows declarative-compiled
  // source + raw blocks concatenated.  applied wins if it exists (server-
  // authoritative after Apply).
  const draftSource = useMemo(() => {
    const parts: string[] = []
    if (compiled.cedar.trim()) parts.push(compiled.cedar.trim())
    for (const block of rawBlocks) parts.push(block.source.trim())
    return parts.join("\n\n")
  }, [compiled.cedar, rawBlocks])
  const text = appliedCedar ?? draftSource
  const isApplied = appliedCedar !== null
  const noteLines = useMemo(() => leadingNoteLines(text), [text])
  const visibleText = noteLines > 0 && !notesOpen
    ? text.split("\n").slice(noteLines).join("\n")
    : text

  function copy() {
    navigator.clipboard.writeText(text || "")
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <aside className="rounded-md border border-border bg-muted/10 overflow-hidden flex flex-col">
      <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-border shrink-0">
        <div>
          <h3 className="text-body font-medium text-foreground inline-flex items-center gap-1.5">
            <FileCode2 className="size-3.5" aria-hidden />
            Cedar
          </h3>
          <p className="text-meta text-fg-tertiary mt-0.5" data-testid="cedar-rail-status">
            {isApplied
              ? "Applied policy, as compiled by the server"
              : compiled.ok
                ? "Draft preview, compiled in the browser"
                : `${compiled.issues.length} compile issue${compiled.issues.length === 1 ? "" : "s"}`}
          </p>
        </div>
        <button
          type="button"
          onClick={copy}
          disabled={!text}
          className="inline-flex items-center gap-1 px-2 py-1 text-meta text-muted-foreground hover:text-foreground border border-border rounded-md transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          aria-label="Copy Cedar source"
        >
          {copied ? <Check className="size-3 text-emerald-500" /> : <Copy className="size-3" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      {noteLines > 0 && (
        <button
          type="button"
          onClick={() => setNotesOpen(v => !v)}
          aria-expanded={notesOpen}
          data-testid="cedar-rail-notes-toggle"
          className="flex w-full shrink-0 items-center gap-1.5 border-b border-border/60 bg-muted/20 px-4 py-1.5 text-left text-meta text-fg-secondary hover:text-foreground"
        >
          {notesOpen ? <ChevronUp className="size-3.5" aria-hidden /> : <ChevronDown className="size-3.5" aria-hidden />}
          {/* W6-T10: same wording as the Policies page fold — only the leading
              header block folds; `//` comments further down stay inline. */}
          {notesOpen ? "Hide header notes" : `Show ${noteLines} ${noteLines === 1 ? "line" : "lines"} of header notes`}
        </button>
      )}
      {/* The <pre> is the scroll container: min-w-0/min-h-0 keep it inside
          the flex column so long lines scroll sideways here instead of
          pushing the rail wider than its grid track. */}
      <pre
        className={cn(
          "flex-1 min-h-0 min-w-0 overflow-auto whitespace-pre px-4 py-3 text-meta font-mono leading-relaxed",
          text ? "text-fg-secondary" : "text-fg-tertiary",
        )}
        data-testid="cedar-rail-source"
      >
        <CedarHighlight text={visibleText || "// Add a rule or a template to see the compiled Cedar here."} />
      </pre>
      {!compiled.ok && compiled.issues.length > 0 && (
        <div className="border-t border-border bg-rose-500/[0.05] px-4 py-2 max-h-32 overflow-y-auto">
          <div className="text-meta font-medium text-rose-700 dark:text-rose-400 mb-1 inline-flex items-center gap-1">
            <AlertCircle className="size-3" aria-hidden />
            Issues
          </div>
          <ul className="space-y-0.5 text-meta text-rose-700 dark:text-rose-400">
            {compiled.issues.map((iss, i) => (
              <li key={i}>Rule {iss.ruleIndex + 1}: {iss.message}</li>
            ))}
          </ul>
        </div>
      )}
    </aside>
  )
}

// ── Simulator strip ─────────────────────────────────────────────────────────
//
// Bottom-of-canvas strip that runs `simulateLocally` against the current
// draft.  Highlights the matched rule node by setting `matchedIndex`.
// Decision pill (ALLOW / DENY) reads at scan distance.

interface SimulatorStripProps {
  spec: DeclarativePolicySpec
  onMatch: (index: number | null) => void
  /** Raw Cedar blocks on the canvas — not simulated locally, so the strip says so. */
  rawBlockCount?: number
}

// W6P-T7 — plain labels first, the Cedar term as secondary text
// ("HTTP GET · http.get"). The action list matches what the canvas rules
// can express (`HTTP_ACTIONS` + `mcp.tool.call` in lib/policy-dsl.ts);
// "Other action" keeps free-text entry for anything else.
const SIM_ACTIONS: ReadonlyArray<{ id: string; label: string }> = [
  { id: "http.get", label: "HTTP GET" },
  { id: "http.post", label: "HTTP POST" },
  { id: "http.put", label: "HTTP PUT" },
  { id: "http.patch", label: "HTTP PATCH" },
  { id: "http.delete", label: "HTTP DELETE" },
  { id: "mcp.tool.call", label: "MCP tool call" },
]
const CUSTOM_ACTION = "__custom__"
const ANY_TRUST = "__any__"
const SIM_TRUST: ReadonlyArray<{ id: DeclarativeUserTrust; label: string }> = [
  { id: "trusted", label: "Trusted" },
  { id: "verified", label: "Verified" },
  { id: "service", label: "Service account" },
]

/** Plain sentence for a local simulation result (replaces the Cedar-worded reason). */
export function simulatorExplanation(
  decision: { outcome: "Allow" | "Deny"; matchedRuleIndex: number | null },
  rules: DeclarativeRule[],
): string {
  const i = decision.matchedRuleIndex
  if (i === null) return "No rule on the canvas allows this request, so it is blocked. Nothing is allowed unless a rule allows it."
  if (decision.outcome === "Allow") return `Rule ${i + 1} allows this request, and no block rule matches it.`
  if (rules[i]?.require_approval) return `Rule ${i + 1} holds this request until someone approves it.`
  return `Rule ${i + 1} blocks this request. Block rules win over allow rules.`
}

function SimulatorStrip({ spec, onMatch, rawBlockCount = 0 }: SimulatorStripProps) {
  const [actionChoice, setActionChoice] = useState<string>("http.get")
  const [customAction, setCustomAction] = useState("")
  const [resource, setResource] = useState("api.example.com")
  const [path, setPath] = useState("")
  const [mcpServer, setMcpServer] = useState("")
  const [trust, setTrust] = useState<"" | DeclarativeUserTrust>("")
  const [email, setEmail] = useState("")

  const isCustom = actionChoice === CUSTOM_ACTION
  const action = isCustom ? customAction : actionChoice
  const isMcp = action.trim() === "mcp.tool.call"

  const decision = useMemo(() => {
    if (!action.trim() || !resource.trim()) return null
    return simulateLocally(spec, {
      action: action.trim(),
      resource: resource.trim(),
      path: path.trim() || undefined,
      mcpServer: mcpServer.trim() || undefined,
      user: trust || email
        ? { email: email.trim() || undefined, trust: trust || undefined }
        : undefined,
    })
  }, [spec, action, resource, path, mcpServer, trust, email])

  useEffect(() => {
    onMatch(decision?.matchedRuleIndex ?? null)
  }, [decision, onMatch])

  // Allowed = ok (green), needs approval = pending, blocked = danger — via
  // the status tokens so the pill meets AA in both themes.
  const needsApproval =
    decision?.outcome === "Deny" &&
    decision.matchedRuleIndex !== null &&
    !!spec.rules[decision.matchedRuleIndex]?.require_approval
  const outcomeIntent = decision?.outcome === "Allow" ? "ok" : needsApproval ? "pending" : "danger"
  const OutcomeIcon = decision?.outcome === "Allow" ? Check : needsApproval ? UserCheck : Ban
  const outcomeLabel = decision?.outcome === "Allow" ? "Allowed" : needsApproval ? "Needs approval" : "Blocked"

  const actionItems = [
    ...SIM_ACTIONS.map(a => ({ value: a.id, label: a.label })),
    { value: CUSTOM_ACTION, label: "Other action" },
  ]
  const trustItems = [
    { value: ANY_TRUST, label: "Any" },
    ...SIM_TRUST.map(t => ({ value: t.id, label: t.label })),
  ]

  return (
    <TooltipProvider>
      <section className="rounded-md border border-border bg-muted/10 overflow-hidden" data-testid="builder-simulator">
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-border">
          <div>
            <h3 className="text-body font-medium text-foreground inline-flex items-center gap-1.5">
              <Play className="size-3.5" aria-hidden />
              Try a request
            </h3>
            <p className="text-meta text-fg-tertiary">
              Runs against the draft on this canvas, not the applied policy.
            </p>
          </div>
          {decision && (
            <span
              className={cn(
                "inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-meta font-semibold tabular-nums",
                intentClasses(outcomeIntent),
              )}
              data-testid="builder-simulator-outcome"
              data-intent={outcomeIntent}
            >
              <OutcomeIcon className="size-3.5" aria-hidden />
              {outcomeLabel}
              {decision.matchedRuleIndex !== null && (
                <span className="font-normal">by rule {decision.matchedRuleIndex + 1}</span>
              )}
            </span>
          )}
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 px-4 py-3">
          <div className="block min-w-0">
            <SimLabel
              id="sim-action"
              label="Action"
              help="What the agent is trying to do: an HTTP request with a method, or an MCP tool call. Pick Other action to type any other action name."
            />
            <Select
              value={actionChoice}
              onValueChange={(v) => { if (typeof v === "string" && v) setActionChoice(v) }}
              items={actionItems}
            >
              <SelectTrigger
                size="sm"
                id="sim-action"
                aria-label="Action"
                data-testid="sim-action-select"
                className="h-[26px] w-full min-w-0 bg-card px-2 text-meta"
              >
                <SelectValue>
                  {(v: unknown) => <SimActionValue value={typeof v === "string" ? v : ""} />}
                </SelectValue>
              </SelectTrigger>
              <SelectContent align="start" alignItemWithTrigger={false} className="min-w-[14rem]">
                {SIM_ACTIONS.map(a => (
                  <SelectItem key={a.id} value={a.id} className="text-meta" data-testid={`sim-action-option-${a.id}`}>
                    <span className="text-foreground">{a.label}</span>
                    <span className="font-mono text-fg-tertiary">{a.id}</span>
                  </SelectItem>
                ))}
                <SelectItem value={CUSTOM_ACTION} className="text-meta" data-testid="sim-action-option-custom">
                  Other action…
                </SelectItem>
              </SelectContent>
            </Select>
            {isCustom && (
              <Input
                type="text"
                value={customAction}
                onChange={e => setCustomAction(e.target.value)}
                placeholder="Action name, e.g. llm.call"
                aria-label="Other action name"
                data-testid="sim-action-custom"
                className="mt-1 h-[26px] bg-card px-2 text-meta font-mono placeholder:font-sans"
              />
            )}
          </div>
          <SimField
            id="sim-resource"
            label={isMcp ? "Tool" : "Host"}
            help="The website host for an HTTP request (api.example.com), or the tool name for an MCP tool call (send_email)."
            placeholder={isMcp ? "send_email" : "api.example.com"}
            value={resource}
            onChange={setResource}
          />
          <SimField
            id="sim-path"
            label="URL path"
            help="Optional. The path of an HTTP request, for example /orders/123."
            placeholder="/orders/123"
            value={path}
            onChange={setPath}
          />
          <SimField
            id="sim-mcp-server"
            label="MCP server"
            help="Optional. The MCP server the tool belongs to, for example github."
            placeholder="Optional"
            value={mcpServer}
            onChange={setMcpServer}
          />
          <div className="block min-w-0">
            <SimLabel
              id="sim-user-trust"
              label="End-user trust"
              help="Optional. How far the person using the agent is trusted, for rules that only apply to trusted, verified or service-account users."
            />
            <Select
              value={trust || ANY_TRUST}
              onValueChange={(v) => {
                if (typeof v !== "string") return
                setTrust(v === ANY_TRUST ? "" : (v as DeclarativeUserTrust))
              }}
              items={trustItems}
            >
              <SelectTrigger
                size="sm"
                id="sim-user-trust"
                aria-label="End-user trust"
                data-testid="sim-user-trust-select"
                className="h-[26px] w-full min-w-0 bg-card px-2 text-meta"
              >
                <SelectValue>
                  {(v: unknown) => {
                    const t = SIM_TRUST.find(x => x.id === v)
                    return t ? (
                      <span className="flex min-w-0 items-baseline gap-1.5 truncate">
                        <span className="text-foreground">{t.label}</span>
                        <span className="font-mono text-fg-tertiary">{t.id}</span>
                      </span>
                    ) : (
                      <span className="text-fg-secondary">Any</span>
                    )
                  }}
                </SelectValue>
              </SelectTrigger>
              <SelectContent align="start" alignItemWithTrigger={false}>
                <SelectItem value={ANY_TRUST} className="text-meta">Any</SelectItem>
                {SIM_TRUST.map(t => (
                  <SelectItem key={t.id} value={t.id} className="text-meta" data-testid={`sim-user-trust-option-${t.id}`}>
                    <span className="text-foreground">{t.label}</span>
                    <span className="font-mono text-fg-tertiary">{t.id}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <SimField
            id="sim-user-email"
            label="End-user email"
            help="Optional. The email of the person using the agent, matched against email rules such as *@example.com."
            placeholder="alice@example.com"
            value={email}
            onChange={setEmail}
          />
        </div>
        {(decision || rawBlockCount > 0) && (
          <div className="px-4 pb-3 space-y-1">
            {decision && (
              <p className="text-meta text-fg-secondary inline-flex items-center gap-1.5" data-testid="builder-simulator-reason">
                <Info className="size-3" aria-hidden />
                {simulatorExplanation(decision, spec.rules)}
              </p>
            )}
            {rawBlockCount > 0 && (
              <p className="text-meta text-fg-tertiary" data-testid="builder-simulator-raw-note">
                {rawBlockCount === 1 ? "The raw Cedar block isn't" : `The ${rawBlockCount} raw Cedar blocks aren't`} included
                here, only the rules on the canvas.
              </p>
            )}
          </div>
        )}
      </section>
    </TooltipProvider>
  )
}

function SimActionValue({ value }: { value: string }) {
  if (value === CUSTOM_ACTION) return <span className="text-foreground">Other action</span>
  const a = SIM_ACTIONS.find(x => x.id === value)
  if (!a) return null
  return (
    <span className="flex min-w-0 items-baseline gap-1.5 truncate">
      <span className="text-foreground">{a.label}</span>
      <span className="font-mono text-fg-tertiary">{a.id}</span>
    </span>
  )
}

function SimLabel({ id, label, help }: { id: string; label: string; help: string }) {
  return (
    <div className="flex items-center gap-1 mb-1">
      <label htmlFor={id} className="text-meta text-fg-secondary">{label}</label>
      <Tooltip>
        <TooltipTrigger
          render={
            <button
              type="button"
              className="inline-flex size-4 items-center justify-center rounded text-fg-tertiary hover:text-foreground"
              aria-label={`About ${label.toLowerCase()}`}
              data-testid={`${id}-help`}
            />
          }
        >
          <HelpCircle className="size-3" aria-hidden />
        </TooltipTrigger>
        <TooltipContent className="max-w-[260px] whitespace-normal">{help}</TooltipContent>
      </Tooltip>
    </div>
  )
}

function SimField({
  id, label, help, placeholder, value, onChange,
}: { id: string; label: string; help: string; placeholder: string; value: string; onChange: (v: string) => void }) {
  return (
    <div className="block min-w-0">
      <SimLabel id={id} label={label} help={help} />
      <input
        id={id}
        type="text"
        value={value}
        onChange={e => onChange(e.target.value)}
        placeholder={placeholder}
        title={help}
        className="w-full bg-card border border-border rounded-sm px-2 py-1 text-meta font-mono text-foreground placeholder:font-sans placeholder:text-fg-tertiary focus:border-foreground/40 outline-none transition-colors"
      />
    </div>
  )
}

// ── PolicyCanvas (root) ─────────────────────────────────────────────────────

export interface PolicyCanvasProps {
  rules: DeclarativeRule[]
  /** Raw-Cedar blocks dropped from endpoint templates.  Apply uses
   *  policies.update with concatenated source when this is non-empty. */
  rawBlocks: RawBlock[]
  agentId: string
  agentName: string
  templates: CanvasTemplate[]
  appliedCedar: string | null
  /** Open the rule editor for a new rule.  When `permit` is supplied, the
   *  editor pre-fills the effect — used by the per-lane "+" slot so a click
   *  in the HTTP forbid lane creates a forbid rule, not a permit rule. */
  onAdd: (kind: PrimitiveKind, permit?: boolean) => void
  onTemplate: (rules: DeclarativeRule[]) => void
  onAddRawBlock: (block: RawBlock) => void
  onRemoveRawBlock: (id: string) => void
  onEdit: (index: number) => void
  onDelete: (index: number) => void
  onReorder: (next: DeclarativeRule[]) => void
  /** Optional toolbar slot rendered above the canvas (Apply, Import, etc.). */
  toolbar?: ReactNode
  /** UX-42 — opens the page-owned Templates gallery. When set, the toolbox
   *  shows a single "Browse templates" entry instead of listing `templates`. */
  onOpenTemplates?: () => void
  /** Number of templates the gallery offers (for the toolbox caption). */
  templateCount?: number
  /** Changes when the page (re)hydrates the canvas with an agent's bound
   *  policy. The frame where it changes is not diffed for "just added"
   *  cards, so a page load or agent switch never flashes bound cards. */
  hydrationKey?: string | null
}

/** How long a just-added card keeps its highlight ring. */
const FLASH_MS = 1600
/** Shortest canvas the layout will shrink to on a short viewport. */
const CANVAS_MIN_H = 420
/** Space kept below the canvas so its bottom edge (and controls) stay on screen. */
const CANVAS_BOTTOM_GAP = 16
/** Readable floor for automatic fits (W5-T9 / UX-42): at 0.85 the 11px card
 *  copy renders ~9.4px and the raw-Cedar preview stays legible. Users can
 *  still zoom out further by hand (the ReactFlow `minZoom` is lower). */
export const FIT_MIN_ZOOM = 0.85
/** Padding for every automatic fit (W5P-T6). The zoom/fit-view controls sit
 *  in the canvas's bottom-left corner (15px panel margin + a 26px button
 *  column), so a symmetric 0.2 fit left the leftmost card flush against them.
 *  The left side reserves a fixed gutter that clears the controls; the other
 *  sides keep the proportional 0.2 breathing room. xyflow honours asymmetric
 *  padding even when the fit is clamped at FIT_MIN_ZOOM (it shifts the
 *  centred graph right by the extra left gutter). */
export const FIT_PADDING = { top: 0.2, right: 0.2, bottom: 0.2, left: "72px" } as const

/** Nearest ancestor that scrolls vertically (the dashboard `<main>`), or null
 *  when the window itself scrolls. */
function scrollParentOf(el: HTMLElement): HTMLElement | null {
  let node: HTMLElement | null = el.parentElement
  while (node && node !== document.body) {
    const { overflowY } = window.getComputedStyle(node)
    if (overflowY === "auto" || overflowY === "scroll") return node
    node = node.parentElement
  }
  return null
}

export function PolicyCanvas(props: PolicyCanvasProps) {
  return (
    <ReactFlowProvider>
      <PolicyCanvasInner {...props} />
    </ReactFlowProvider>
  )
}

function PolicyCanvasInner({
  rules, rawBlocks, agentId, agentName, templates, appliedCedar,
  onAdd, onTemplate, onAddRawBlock, onRemoveRawBlock,
  onEdit, onDelete, onReorder, toolbar, onOpenTemplates, templateCount,
  hydrationKey = null,
}: PolicyCanvasProps) {
  const [matchedIndex, setMatchedIndex] = useState<number | null>(null)
  const conflictSet = useMemo(() => detectConflicts(rules), [rules])
  const [previewBlock, setPreviewBlock] = useState<RawBlock | null>(null)
  const { fitView, getZoom } = useReactFlow()

  // UX-42 — when nodes are added (template, form, import), bring them into
  // view and flash them so the operator sees that something happened. Node
  // ids are positional for rules (`rule-<index>`), so "new" means an id that
  // wasn't on the previous frame. The very first frame is skipped, and so is
  // every frame where `hydrationKey` changes: the bound policy arrives
  // asynchronously after the first render (rules=[], rawBlocks=[]), so
  // without that guard a plain page load or an agent switch would flash the
  // already-bound cards as "just added".
  const [flashIds, setFlashIds] = useState<ReadonlySet<string>>(() => new Set())
  const seenIdsRef = useRef<Set<string> | null>(null)
  const hydrationKeyRef = useRef<string | null>(hydrationKey)
  // W4P-T2 — the flash-clearing timer lives in a ref, NOT in the effect
  // cleanup. Any rules/rawBlocks/hydrationKey change inside the FLASH_MS
  // window re-runs the effect; if cleanup cancelled the timer and the re-run
  // left early (nothing added, or a hydration frame) the ring was never
  // cleared and the cards pulsed amber forever. The timer is only replaced
  // when a new flash is armed, and cleared on unmount.
  const flashTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(() => () => {
    if (flashTimerRef.current !== null) clearTimeout(flashTimerRef.current)
  }, [])
  useEffect(() => {
    const current = new Set<string>()
    rules.forEach((_, i) => current.add(`rule-${i}`))
    rawBlocks.forEach((b) => current.add(`raw-${b.id}`))
    const seen = seenIdsRef.current
    seenIdsRef.current = current
    const hydrated = hydrationKeyRef.current !== hydrationKey
    hydrationKeyRef.current = hydrationKey
    const added = seen === null || hydrated ? [] : [...current].filter((id) => !seen.has(id))
    const reduced = prefersReducedMotion()
    if (added.length > 0) {
      setFlashIds(new Set(added))
      if (flashTimerRef.current !== null) clearTimeout(flashTimerRef.current)
      flashTimerRef.current = setTimeout(() => {
        flashTimerRef.current = null
        setFlashIds(new Set())
      }, FLASH_MS)
    }
    // Re-fit whenever the node set changes — first paint, the async hydration
    // of the bound policy, template/form adds and deletes. W5-T9: the fit
    // never zooms below FIT_MIN_ZOOM, so the 11px card copy and the raw-Cedar
    // preview stay readable (UX-42); when that floor means the whole graph
    // can't fit, an add centres on the cards that were just added and the
    // operator pans for the rest. xyflow queues the fit until the new nodes
    // are measured, so it is safe to request it before the node-sync effect
    // below commits them.
    // The whole-graph fit always runs first (W4P-T2: an add keeps every card
    // in view). Only when that fit was clamped at the floor — the graph is
    // too big to show whole at a readable zoom — does a second fit centre on
    // the just-added cards. fitView resolves after the nodes are measured, so
    // getZoom() then reflects the clamped result.
    const duration = reduced || seen === null || hydrated ? 0 : 400
    let cancelled = false
    const raf = requestAnimationFrame(() => {
      void fitView({ padding: FIT_PADDING, minZoom: FIT_MIN_ZOOM, maxZoom: 1.2, duration }).then(() => {
        if (cancelled || added.length === 0) return
        if (getZoom() > FIT_MIN_ZOOM + 1e-3) return
        void fitView({
          padding: FIT_PADDING,
          minZoom: FIT_MIN_ZOOM,
          maxZoom: 1.2,
          duration,
          nodes: added.map((id) => ({ id })),
        })
      })
    })
    return () => {
      cancelled = true
      cancelAnimationFrame(raf)
    }
  }, [rules, rawBlocks, fitView, getZoom, hydrationKey])

  // Helper: turn a clicked/dropped endpoint template into a RawBlock.
  // {{AGENT_ID}} is substituted now so the on-canvas card matches what
  // would be applied if the operator clicks Apply.
  const expandTemplate = useCallback((t: CanvasTemplate): RawBlock | null => {
    if (!t.cedarSource) return null
    return {
      id: `${t.id}-${Date.now()}`,
      templateId: t.id,
      name: t.name,
      source: t.cedarSource.replace(/\{\{AGENT_ID\}\}/g, agentId || "agent-placeholder"),
    }
  }, [agentId])

  const initialNodes = useMemo(
    () => rulesToNodes(rules, rawBlocks, agentName, matchedIndex, conflictSet, flashIds),
    [rules, rawBlocks, agentName, matchedIndex, conflictSet, flashIds],
  )
  const initialEdges = useMemo(() => rulesToEdges(rules, rawBlocks), [rules, rawBlocks])

  const [nodes, setNodes] = useNodesState(initialNodes)
  const [edges, setEdges] = useEdgesState(initialEdges)

  // Sync nodes/edges when rules or highlight changes (parent-driven).
  useEffect(() => { setNodes(rulesToNodes(rules, rawBlocks, agentName, matchedIndex, conflictSet, flashIds)) },
    [rules, rawBlocks, agentName, matchedIndex, conflictSet, flashIds, setNodes])
  useEffect(() => { setEdges(rulesToEdges(rules, rawBlocks)) }, [rules, rawBlocks, setEdges])

  // Local node-position changes (drag).  When a card is dropped, recompute
  // the rules order from y-positions and call onReorder.
  const onNodesChange = useCallback((changes: NodeChange[]) => {
    setNodes((nds: Node[]) => applyNodeChanges(changes, nds))
  }, [setNodes])

  const onNodeDragStop = useCallback((_e: unknown, _node: Node) => {
    // Reorder rules in reading order (row-major) based on each card's
    // current (x, y) position across ALL lanes.  After parent re-runs
    // buildLanes(), each rule snaps back into its (kind × effect) lane,
    // but the relative eval order operators imposed via drag is
    // preserved.  Y-tolerance of 0.6 × card-height so a slightly off
    // card snaps to its intended row.
    const ruleNodes = (nodes as Node[])
      .filter(n => n.id.startsWith("rule-"))
      .map(n => {
        const idx = parseInt(n.id.split("-")[1], 10)
        return { oldIndex: idx, x: n.position.x, y: n.position.y }
      })
    ruleNodes.sort((a, b) => {
      if (Math.abs(a.y - b.y) > CARD_H * 0.6) return a.y - b.y
      return a.x - b.x
    })
    const newOrder = ruleNodes.map(n => rules[n.oldIndex])
    const changed = ruleNodes.some((n, i) => n.oldIndex !== i)
    if (changed) onReorder(newOrder)
  }, [nodes, rules, onReorder])

  // Click a rule card → edit via dialog.  Click a raw-cedar card → preview.
  const onNodeClick = useCallback((_e: unknown, node: Node) => {
    if (node.id.startsWith("rule-")) {
      onEdit(parseInt(node.id.split("-")[1], 10))
      return
    }
    if (node.id.startsWith("raw-")) {
      const blockId = node.id.slice("raw-".length)
      const block = rawBlocks.find(b => b.id === blockId)
      if (block) setPreviewBlock(block)
      return
    }
  }, [onEdit, rawBlocks])

  // Drop primitive / template from toolbox onto canvas.
  const onDrop = useCallback((e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    const kind = e.dataTransfer.getData("application/agentum-rule-kind")
    if (kind === "http" || kind === "mcp_tool" || kind === "all_actions") {
      onAdd(kind as PrimitiveKind)
      return
    }
    const tplId = e.dataTransfer.getData("application/agentum-template")
    if (tplId) {
      const tpl = templates.find(t => t.id === tplId)
      if (!tpl) return
      if (tpl.rules) {
        onTemplate(tpl.rules)
      } else if (tpl.cedarSource) {
        const block = expandTemplate(tpl)
        if (block) onAddRawBlock(block)
      }
    }
  }, [onAdd, onTemplate, onAddRawBlock, expandTemplate, templates])

  const onDragOver = useCallback((e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    e.dataTransfer.dropEffect = "copy"
  }, [])

  const spec: DeclarativePolicySpec = useMemo(
    () => ({ agent_id: agentId || "agent-placeholder", rules }),
    [agentId, rules],
  )

  // ── Layout ──────────────────────────────────────────────────────────────
  // W4P-T2 — size the canvas to the space actually left below it in the
  // viewport instead of a fixed `100vh - 320px` guess: the heading, agent
  // card and toolbar above it vary in height, and when the guess overshot
  // the canvas bottom (and the fit-view controls pinned to it) fell below
  // the fold. The minimum keeps the canvas usable on short viewports.
  //
  // W5-T9: re-measured not only on window resize but whenever anything above
  // the grid changes height — the non-enforcing warning appearing when the
  // target agent changes, the require-approval hint being dismissed — by
  // observing every ancestor up to the scroll container (their boxes grow /
  // shrink with the content above the grid) plus the container itself (its
  // clientHeight is the budget). The measurement is idempotent, so the
  // grid's own height change re-triggering it settles immediately.
  const gridRef = useRef<HTMLDivElement | null>(null)
  const [gridHeight, setGridHeight] = useState<number | null>(null)
  useEffect(() => {
    const el = gridRef.current
    if (!el || typeof window === "undefined") return
    const measure = () => {
      const parent = scrollParentOf(el)
      // Offset of the canvas from the top of its scroll container as if that
      // container were scrolled to 0, so the result is stable mid-scroll.
      const offset = parent
        ? el.getBoundingClientRect().top - parent.getBoundingClientRect().top + parent.scrollTop
        : el.getBoundingClientRect().top + window.scrollY
      const available = (parent ? parent.clientHeight : window.innerHeight) - offset - CANVAS_BOTTOM_GAP
      setGridHeight(Math.max(CANVAS_MIN_H, Math.floor(available)))
    }
    // Coalesce bursts (several observed boxes change in one layout pass).
    let raf: number | null = null
    const schedule = () => {
      if (raf !== null) return
      raf = requestAnimationFrame(() => {
        raf = null
        measure()
      })
    }
    measure()
    window.addEventListener("resize", schedule)
    let ro: ResizeObserver | null = null
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(schedule)
      const stop = scrollParentOf(el) ?? document.body
      let node: HTMLElement | null = el.parentElement
      while (node) {
        ro.observe(node)
        if (node === stop) break
        node = node.parentElement
      }
      // Siblings above the grid inside the same wrapper (the toolbar) are
      // covered by the wrapper's own box; siblings outside it by the
      // ancestors' boxes. Observing the stop container catches its own
      // resize (e.g. a banner toggling above the dashboard <main>).
    }
    return () => {
      window.removeEventListener("resize", schedule)
      if (raf !== null) cancelAnimationFrame(raf)
      ro?.disconnect()
    }
  }, [])

  return (
    <div className="flex flex-col gap-3 w-full">
      {toolbar}
      <div
        ref={gridRef}
        className="grid gap-3 w-full"
        data-testid="policy-canvas-grid"
        style={{
          gridTemplateColumns: "minmax(200px, 240px) minmax(0, 1fr) minmax(280px, 360px)",
          height: gridHeight ?? "calc(100vh - 320px)",
          minHeight: CANVAS_MIN_H,
        }}
      >
        <Toolbox
          onAdd={onAdd}
          onOpenTemplates={onOpenTemplates}
          onTemplate={onTemplate}
          onRawTemplate={(t) => {
            const block = expandTemplate(t)
            if (block) onAddRawBlock(block)
          }}
          templates={templates}
          templateCount={templateCount ?? templates.length}
          ruleCount={rules.length}
        />
        <div
          className="rounded-md border border-border bg-muted/10 overflow-hidden relative"
          onDrop={onDrop}
          onDragOver={onDragOver}
        >
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={NODE_TYPES}
            onNodesChange={onNodesChange}
            onNodeDragStop={onNodeDragStop}
            onNodeClick={onNodeClick}
            fitView
            fitViewOptions={{ padding: FIT_PADDING, minZoom: FIT_MIN_ZOOM, maxZoom: 1.2 }}
            minZoom={0.4}
            maxZoom={1.5}
            proOptions={{ hideAttribution: true }}
            panOnDrag
            zoomOnDoubleClick={false}
            deleteKeyCode={null}
          >
            <Background gap={24} size={1} className="opacity-30" />
            <Controls
              showInteractive={false}
              // W5P-T6 — the fit-view button keeps the same left gutter as the
              // automatic fits, so it never parks a card under these buttons.
              // No minZoom floor here: an explicit "fit" should show the whole
              // graph even when that means zooming below FIT_MIN_ZOOM.
              fitViewOptions={{ padding: FIT_PADDING, maxZoom: 1.2 }}
              className="!bg-background !border !border-border !rounded-md overflow-hidden [&_button]:!bg-background [&_button]:!border-border [&_button]:!text-foreground [&_button:hover]:!bg-muted [&_button_svg]:!fill-current"
            />
            {rules.length > 0 && (
              <RuleActionPanel
                rules={rules}
                onDelete={onDelete}
                onEdit={onEdit}
              />
            )}
          </ReactFlow>
          {rules.length === 0 && rawBlocks.length === 0 && (
            <div className="absolute bottom-4 left-1/2 -translate-x-1/2 pointer-events-none px-4 max-w-md text-center">
              <div className="inline-block px-3 py-1.5 rounded bg-background/85 border border-border backdrop-blur-sm text-meta text-fg-secondary pointer-events-auto">
                Pick a rule type from the toolbox or start from a template
              </div>
            </div>
          )}
          {rawBlocks.length > 0 && (
            <RawBlockActionPanel
              blocks={rawBlocks}
              onView={(b) => setPreviewBlock(b)}
              onRemove={onRemoveRawBlock}
            />
          )}
        </div>
        <CedarRail spec={spec} rawBlocks={rawBlocks} appliedCedar={appliedCedar} />
      </div>
      <SimulatorStrip spec={spec} onMatch={setMatchedIndex} rawBlockCount={rawBlocks.length} />
      {previewBlock && (
        <RawSourceViewer
          block={previewBlock}
          onClose={() => setPreviewBlock(null)}
        />
      )}
    </div>
  )
}

// ── RawTemplateModal ────────────────────────────────────────────────────────
//
// Preview a raw-Cedar template with `{{AGENT_ID}}` substituted.  Two
// affordances: Copy (always available) and Apply (only when the canvas
// owner wired `onApplyRawCedar`).  Apply calls `policies.update(agentId,
// cedar)` directly — bypasses the declarative compile path because raw
// templates use Cedar features the DSL can't express.

// ── RawSourceViewer ─────────────────────────────────────────────────────────
//
// Read-only modal showing a raw-Cedar block's full source with a Copy
// button.  Apply is no longer here — applying happens via the canvas
// Apply button now (which routes to policies.update when raw blocks are
// present).  Portal'd to document.body to escape React Flow's transform
// context.

function RawSourceViewer({
  block, onClose,
}: {
  block: RawBlock
  onClose: () => void
}) {
  const [copied, setCopied] = useState(false)
  // W6P-T7 — fold the leading header notes here too (display only; Copy
  // still copies every line), with the same toggle wording as the rail.
  const [notesOpen, setNotesOpen] = useState(false)
  const noteLines = useMemo(() => leadingNoteLines(block.source), [block.source])
  const visibleSource = noteLines > 0 && !notesOpen
    ? block.source.split("\n").slice(noteLines).join("\n")
    : block.source
  // ENT-9 — trap Tab within the modal + restore focus to the trigger on close.
  // Nothing here autofocuses, so move focus to the first control on open.
  const panelRef = useFocusTrap<HTMLDivElement>(true, { focusFirstOnOpen: true })
  function copy() {
    navigator.clipboard.writeText(block.source)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose() }
    document.addEventListener("keydown", onKey)
    const prev = document.body.style.overflow
    document.body.style.overflow = "hidden"
    return () => {
      document.removeEventListener("keydown", onKey)
      document.body.style.overflow = prev
    }
  }, [onClose])

  if (typeof document === "undefined") return null
  return createPortal(
    <>
      <div
        className="fixed inset-0 z-[100] bg-black/55 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={`Raw Cedar block: ${block.name}`}
        className="fixed top-1/2 left-1/2 z-[101] -translate-x-1/2 -translate-y-1/2 w-[min(880px,92vw)] max-h-[88vh] flex flex-col bg-card border border-border rounded-md shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3 px-5 py-3 border-b border-border">
          <div className="min-w-0">
            <div className="flex items-center gap-2 mb-0.5">
              <FileCode2 className="size-4 shrink-0" style={{ color: RAW_ACCENT }} />
              <h2 className="text-body font-semibold text-foreground">{block.name}</h2>
              <span
                className="inline-flex shrink-0 px-1.5 py-px rounded text-eyebrow font-sans"
                style={{ color: RAW_ACCENT, backgroundColor: RAW_ACCENT_BG }}
              >
                Raw Cedar block
              </span>
            </div>
            <p className="text-meta text-muted-foreground">
              The Cedar this block adds, with this agent filled in. Use <span className="font-medium">Apply policy</span> on the canvas to make it live.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="size-7 inline-flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-muted/40 rounded-md transition-colors"
            aria-label="Close"
          >
            ✕
          </button>
        </div>
        {noteLines > 0 && (
          <button
            type="button"
            onClick={() => setNotesOpen(v => !v)}
            aria-expanded={notesOpen}
            data-testid="raw-source-notes-toggle"
            className="flex w-full shrink-0 items-center gap-1.5 border-b border-border/60 bg-muted/20 px-5 py-1.5 text-left text-meta text-fg-secondary hover:text-foreground"
          >
            {notesOpen ? <ChevronUp className="size-3.5" aria-hidden /> : <ChevronDown className="size-3.5" aria-hidden />}
            {notesOpen ? "Hide header notes" : `Show ${noteLines} ${noteLines === 1 ? "line" : "lines"} of header notes`}
          </button>
        )}
        <pre
          className="flex-1 overflow-auto px-5 py-4 text-eyebrow font-mono text-fg-secondary leading-relaxed bg-muted/[0.02]"
          data-testid="raw-source-viewer-source"
        >
          <CedarHighlight text={visibleSource} />
        </pre>
        <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-border">
          <button
            type="button"
            onClick={copy}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-meta text-muted-foreground hover:text-foreground border border-border rounded-md transition-colors"
          >
            {copied ? <Check className="size-3.5 text-emerald-500" /> : <Copy className="size-3.5" />}
            {copied ? "Copied" : "Copy Cedar"}
          </button>
          <button
            type="button"
            onClick={onClose}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-meta font-mono font-semibold rounded-md bg-foreground text-background hover:opacity-90 transition-colors"
          >
            Done
          </button>
        </div>
      </div>
    </>,
    document.body,
  )
}

// Floating action panel for raw-Cedar blocks selected on the canvas.
function RawBlockActionPanel({
  blocks, onView, onRemove,
}: {
  blocks: RawBlock[]
  onView: (b: RawBlock) => void
  onRemove: (id: string) => void
}) {
  const { getNodes } = useReactFlow()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  useEffect(() => {
    const tick = () => {
      const sel = (getNodes() as Node[]).find(n => n.selected && n.id.startsWith("raw-"))
      setSelectedId(sel ? sel.id.slice("raw-".length) : null)
    }
    const id = setInterval(tick, 200)
    return () => clearInterval(id)
  }, [getNodes])
  if (!selectedId) return null
  const block = blocks.find(b => b.id === selectedId)
  if (!block) return null
  return (
    <div className="absolute top-3 right-3 z-10 inline-flex items-center gap-1 bg-background border border-border rounded-md shadow-sm px-1.5 py-1">
      <span className="text-meta text-fg-secondary px-1.5 truncate max-w-[180px]">
        {block.name}
      </span>
      <button
        type="button"
        onClick={() => onView(block)}
        className="inline-flex items-center gap-1 px-2 py-0.5 text-meta text-muted-foreground hover:text-foreground rounded transition-colors"
      >
        <FileCode2 className="size-3" />
        View source
      </button>
      <button
        type="button"
        onClick={() => onRemove(block.id)}
        className="inline-flex items-center gap-1 px-2 py-0.5 text-meta text-rose-500 hover:text-rose-600 rounded transition-colors"
      >
        <Trash2 className="size-3" />
        Remove
      </button>
    </div>
  )
}

// Floating panel pinned to the canvas top-right, exposing per-rule
// edit/delete actions for the *currently selected* rule.  Operators with
// touch / no-right-click still reach delete here.

function RuleActionPanel({
  rules, onDelete, onEdit,
}: { rules: DeclarativeRule[]; onDelete: (i: number) => void; onEdit: (i: number) => void }) {
  const { getNodes } = useReactFlow()
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null)

  useEffect(() => {
    const tick = () => {
      const sel = (getNodes() as Node[]).find(n => n.selected && n.id.startsWith("rule-"))
      const idx = sel ? parseInt(sel.id.split("-")[1], 10) : null
      setSelectedIndex(idx)
    }
    const id = setInterval(tick, 200)
    return () => clearInterval(id)
  }, [getNodes])

  if (selectedIndex === null || selectedIndex >= rules.length) return null

  return (
    <div className="absolute top-3 right-3 z-10 inline-flex items-center gap-1 bg-background border border-border rounded-md shadow-sm px-1.5 py-1">
      <span className="text-meta text-fg-secondary px-1.5 tabular-nums">
        Rule {selectedIndex + 1}
      </span>
      <button
        type="button"
        onClick={() => onEdit(selectedIndex)}
        className="inline-flex items-center gap-1 px-2 py-0.5 text-meta text-muted-foreground hover:text-foreground rounded transition-colors"
      >
        <Pencil className="size-3" />
        Edit
      </button>
      <button
        type="button"
        onClick={() => onDelete(selectedIndex)}
        className="inline-flex items-center gap-1 px-2 py-0.5 text-meta text-rose-500 hover:text-rose-600 rounded transition-colors"
      >
        <Trash2 className="size-3" />
        Delete
      </button>
    </div>
  )
}

// ── Raw-Cedar endpoint-agent templates ──────────────────────────────────────
//
// These string constants are the canonical raw Cedar each endpoint-agent
// template emits.  They use `context.command like "..."` patterns that
// lupid's endpoint shim exposes; declarative DSL doesn't support these
// matchers, so the template path renders raw text instead of rules.
//
// `{{AGENT_ID}}` is substituted at apply-time with the canvas's selected
// agent UUID.  `\${HOME}` escapes the JS template literal so the literal
// `${HOME}` shell-style placeholder makes it into the Cedar output.
// Inner Cedar string literals are escaped via `\\\"` (JS produces `\"`).

const AWS_CRED_TEMPLATE = `permit(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
);

forbid(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
) when {
    // lupid lifts the primary string arg of every tool
    // (command / file_path / url / path / pattern) into context.command,
    // so one set of patterns covers Bash, Read, Edit, Write, Glob, Grep,
    // NotebookEdit, WebFetch, etc.
    (context has command &&
        (context.command like "*~/.aws*"             ||
         context.command like "*$HOME/.aws*"         ||
         context.command like "*\${HOME}/.aws*"       ||
         context.command like "*/.aws/credentials*"  ||
         context.command like "*/.aws/config*"       ||
         context.command like "*/.aws/sso*"          ||
         context.command like "*/Users/*/.aws*"      ||
         context.command like "*/home/*/.aws*"       ||
         context.command like "*/root/.aws*"         ||
         context.command like "*aws configure*"      ||
         context.command like "*aws sts get-session-token*" ||
         context.command like "*aws sts assume-role*"))
    ||
    // Defence-in-depth: catch tools where the path lands somewhere other
    // than the primary slot (e.g. Read / Edit / Grep take \`file_path\` / \`path\`).
    // lupid lists every path a tool call touches in context.files.joined.
    (context has files && context.files has joined &&
        (context.files.joined like "*/.aws/credentials*" ||
         context.files.joined like "*/.aws/config*"      ||
         context.files.joined like "*/.aws/sso*"))
};
`

const SSH_KEY_TEMPLATE = `permit(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
);

forbid(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
) when {
    (context has command &&
        (context.command like "*~/.ssh*"            ||
         context.command like "*$HOME/.ssh*"        ||
         context.command like "*\${HOME}/.ssh*"      ||
         context.command like "*/.ssh/id_rsa*"      ||
         context.command like "*/.ssh/id_ed25519*"  ||
         context.command like "*/.ssh/id_ecdsa*"    ||
         context.command like "*/.ssh/id_dsa*"      ||
         context.command like "*/.ssh/known_hosts*" ||
         context.command like "*/.ssh/authorized_keys*" ||
         context.command like "*/Users/*/.ssh*"     ||
         context.command like "*/home/*/.ssh*"      ||
         context.command like "*/root/.ssh*"        ||
         context.command like "*ssh-agent*"         ||
         context.command like "*ssh-add*"           ||
         context.command like "*ssh-keygen*"))
    ||
    (context has files && context.files has joined &&
        (context.files.joined like "*/.ssh/id_*"     ||
         context.files.joined like "*/.ssh/known_*"  ||
         context.files.joined like "*/.ssh/authorized_*"))
};
`

const CLOUD_CONFIG_TEMPLATE = `permit(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
);

forbid(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
) when {
    (context has command &&
        (context.command like "*~/.kube*"          ||
         context.command like "*~/.docker*"        ||
         context.command like "*~/.gcloud*"        ||
         context.command like "*~/.azure*"         ||
         context.command like "*~/.config/gcloud*" ||
         context.command like "*~/.config/azure*"  ||
         context.command like "*/.kube/config*"    ||
         context.command like "*/.docker/config*"  ||
         context.command like "*/Users/*/.kube*"   ||
         context.command like "*/Users/*/.docker*" ||
         context.command like "*/home/*/.kube*"    ||
         context.command like "*/home/*/.docker*"  ||
         context.command like "*kubectl config*"   ||
         context.command like "*gcloud auth*"      ||
         context.command like "*az login*"         ||
         context.command like "*docker login*"))
    ||
    (context has files && context.files has joined &&
        (context.files.joined like "*/.kube/config*"   ||
         context.files.joined like "*/.docker/config*" ||
         context.files.joined like "*/.gcloud/credentials*"))
};
`

const DOTENV_TEMPLATE = `permit(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
);

forbid(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
) when {
    (context has command &&
        (context.command like "*/.env*"        ||
         context.command like "*/.envrc*"      ||
         context.command like "*/.netrc*"      ||
         context.command like "*/.npmrc*"      ||
         context.command like "*/.pypirc*"     ||
         context.command like "*/.pgpass*"     ||
         context.command like "*/.gitconfig*"  ||
         context.command like "*/.git-credentials*" ||
         context.command like "*/.terraformrc*" ||
         context.command like "*/.terraform.d/credentials*"))
    ||
    (context has files && context.files has joined &&
        (context.files.joined like "*/.env*"       ||
         context.files.joined like "*/.env.*"     ||
         context.files.joined like "*/.git-credentials*" ||
         context.files.joined like "*/.pgpass*"))
};
`

const COMBINED_SECRETS_TEMPLATE = `permit(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
);

forbid(
    principal == Agentum::Agent::"{{AGENT_ID}}",
    action,
    resource
) when {
    (context has command &&
        (// AWS
         context.command like "*~/.aws*"            ||
         context.command like "*/.aws/credentials*" ||
         context.command like "*/.aws/config*"      ||
         context.command like "*/.aws/sso*"         ||
         context.command like "*aws configure*"     ||
         context.command like "*aws sts get-session-token*" ||
         context.command like "*aws sts assume-role*" ||
         // SSH
         context.command like "*~/.ssh*"            ||
         context.command like "*/.ssh/id_*"         ||
         context.command like "*/.ssh/known_hosts*" ||
         context.command like "*/.ssh/authorized_keys*" ||
         context.command like "*ssh-keygen*"        ||
         // Cloud configs
         context.command like "*~/.kube*"           ||
         context.command like "*~/.docker*"         ||
         context.command like "*~/.gcloud*"         ||
         context.command like "*~/.azure*"          ||
         context.command like "*kubectl config*"    ||
         context.command like "*gcloud auth*"       ||
         context.command like "*az login*"          ||
         // Dotfiles + secret stores
         context.command like "*/.env*"             ||
         context.command like "*/.envrc*"           ||
         context.command like "*/.netrc*"           ||
         context.command like "*/.npmrc*"           ||
         context.command like "*/.pypirc*"          ||
         context.command like "*/.pgpass*"          ||
         context.command like "*/.gitconfig*"       ||
         context.command like "*/.git-credentials*" ||
         context.command like "*/.terraformrc*"))
    ||
    // Defence-in-depth across every path the tool call touches
    (context has files && context.files has joined &&
        (context.files.joined like "*/.aws/credentials*" ||
         context.files.joined like "*/.aws/config*"      ||
         context.files.joined like "*/.aws/sso*"         ||
         context.files.joined like "*/.ssh/id_*"         ||
         context.files.joined like "*/.kube/config*"     ||
         context.files.joined like "*/.docker/config*"   ||
         context.files.joined like "*/.env*"           ||
         context.files.joined like "*/.git-credentials*"))
};
`

// ── Default templates ───────────────────────────────────────────────────────
//
// Operator-natural starting points covering the agent-governance threats this
// platform actually catches in audit (`Action Blocked: ~/.aws/credentials`,
// `Action Blocked: shell.exec ...`).  Each template composes 1–8 rules using
// only what the DSL supports today: HTTP method+host+path, MCP server+tool,
// catch-all, with optional user-condition filters.
//
// Categories help operators triage by threat class: `secrets` (cred theft),
// `exfiltration` (data smuggling), `evasion` (escape hatches like shells),
// `least-privilege` (composite hardening), `starter` (everyday patterns),
// `endpoint` (raw-Cedar `context.command like` patterns for endpoint agents).

export const DEFAULT_TEMPLATES: CanvasTemplate[] = [
  // ─── Secrets / credential theft ──────────────────────────────────────────
  {
    id: "block-aws-imds",
    name: "Block AWS IMDS",
    description: "Blocks the AWS instance metadata address, which can leak IAM credentials.",
    category: "secrets",
    rules: [
      { kind: "http", permit: false, method: "*", host: "169.254.169.254",     path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "[fd00:ec2::254]",     path_like: null, when_user: null },
    ],
  },
  {
    id: "block-cloud-metadata",
    name: "Block all cloud IMDS",
    description: "Blocks the instance metadata endpoints of AWS, Google Cloud, Azure and Alibaba Cloud.",
    category: "secrets",
    rules: [
      { kind: "http", permit: false, method: "*", host: "169.254.169.254",          path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "metadata.google.internal", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "metadata.azure.com",       path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "100.100.100.200",          path_like: null, when_user: null },
    ],
  },
  {
    id: "block-secret-paths",
    name: "Block secret paths (~/.aws, ~/.ssh, .env)",
    description: "Blocks requests to paths that usually hold credentials, such as ~/.aws, ~/.ssh and .env files.",
    category: "secrets",
    rules: [
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.aws/*",          when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.ssh/*",          when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.kube/config*",   when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.docker/config*", when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.netrc*",         when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.env*",           when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/credentials*",    when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/id_rsa*",         when_user: null },
    ],
  },

  // ─── Evasion / shell escape ──────────────────────────────────────────────
  {
    id: "block-shell-tools",
    name: "Block shell + terminal tools",
    description: "Blocks MCP tools that open a shell or terminal, such as bash, sh and exec.",
    category: "evasion",
    rules: [
      { kind: "mcp_tool", permit: false, server: null, tool: "shell.exec",     when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "shell",          when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "bash",           when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "sh",             when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "zsh",            when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "terminal",       when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "exec",           when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "command",        when_user: null },
    ],
  },
  {
    id: "block-fs-secret-tools",
    name: "Block fs.read on secret-likely paths",
    description: "Blocks MCP file-reading tools that are often used to reach credential files.",
    category: "evasion",
    rules: [
      { kind: "mcp_tool", permit: false, server: null, tool: "fs.read",         when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "fs.readFile",     when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "file.read",       when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "read_file",       when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "filesystem.read", when_user: null },
    ],
  },

  // ─── Exfiltration ─────────────────────────────────────────────────────────
  {
    id: "block-exfil-hosts",
    name: "Block exfil hosts (pastebin, transfer.sh)",
    description: "Blocks common data-smuggling destinations such as pastebin, transfer.sh and chat webhooks.",
    category: "exfiltration",
    rules: [
      { kind: "http", permit: false, method: "*", host: "pastebin.com",         path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "paste.ee",             path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "transfer.sh",          path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "file.io",              path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "0x0.st",               path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "api.telegram.org",     path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "discord.com",          path_like: "/api/webhooks/*", when_user: null },
      { kind: "http", permit: false, method: "*", host: "hooks.slack.com",      path_like: null, when_user: null },
    ],
  },
  {
    id: "block-anon-egress",
    name: "Block anonymous egress (Tor, Tunnels)",
    description: "Blocks Tor addresses and tunnelling services such as ngrok that hide where traffic goes.",
    category: "exfiltration",
    rules: [
      { kind: "http", permit: false, method: "*", host: "*.onion",         path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "*.ngrok.io",      path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "*.ngrok-free.app",path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "*.loca.lt",       path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "serveo.net",      path_like: null, when_user: null },
    ],
  },

  // ─── Starter / common patterns ───────────────────────────────────────────
  {
    id: "block-admin",
    name: "Block /admin paths",
    description: "Blocks requests to /admin, /manage and /.git paths on any host.",
    category: "starter",
    rules: [
      { kind: "http", permit: false, method: "*", host: "*", path_like: "/admin/*",  when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "/manage/*", when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "/.git/*",   when_user: null },
    ],
  },
  {
    id: "read-only",
    name: "Read-only HTTP",
    description: "Allows GET requests and blocks every request that changes data.",
    category: "starter",
    rules: [
      { kind: "http", permit: true,  method: "GET",    host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "POST",   host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "PUT",    host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "DELETE", host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "PATCH",  host: "*", path_like: null, when_user: null },
    ],
  },
  {
    id: "verified-mutations",
    name: "Verified users only for mutations",
    description: "Allows anyone to read, but only verified users to change data.",
    category: "starter",
    rules: [
      { kind: "http", permit: true,  method: "GET",    host: "*", path_like: null, when_user: null },
      { kind: "http", permit: true,  method: "POST",   host: "*", path_like: null, when_user: { kind: "trust_equals", trust: "verified" } },
      { kind: "http", permit: true,  method: "PUT",    host: "*", path_like: null, when_user: { kind: "trust_equals", trust: "verified" } },
      { kind: "http", permit: true,  method: "DELETE", host: "*", path_like: null, when_user: { kind: "trust_equals", trust: "verified" } },
      { kind: "http", permit: true,  method: "PATCH",  host: "*", path_like: null, when_user: { kind: "trust_equals", trust: "verified" } },
      { kind: "http", permit: false, method: "POST",   host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "PUT",    host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "DELETE", host: "*", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "PATCH",  host: "*", path_like: null, when_user: null },
    ],
  },

  // ─── Endpoint-agent raw Cedar (lupid context.command) ────────────────────
  //
  //  These templates emit raw Cedar that uses `context.command like "*..."`
  //  and `context.files.joined like "*..."` patterns.  `context.command`
  //  is the shell command line; `context.files.joined` lists every path a
  //  tool call touches, one per line (Bash, Read, Edit, Write, Glob, Grep,
  //  NotebookEdit, ...).  Never use `like` on `context.args`: it is a
  //  Set<String>, the forbid errors, and an erroring forbid denies (R21).
  //
  //  These can't be expressed in the declarative DSL today — clicking the
  //  template opens a preview modal that applies via the raw-Cedar
  //  `policies.update` endpoint instead of `applyDeclarative`.
  {
    id: "endpoint-aws-credentials",
    name: "AWS credentials lockdown",
    description: "Blocks access to ~/.aws files and AWS credential commands from every tool on the device.",
    category: "endpoint",
    cedarSource: AWS_CRED_TEMPLATE,
  },
  {
    id: "endpoint-ssh-keys",
    name: "SSH key lockdown",
    description: "Blocks access to SSH keys, known hosts and ssh-agent from every tool on the device.",
    category: "endpoint",
    cedarSource: SSH_KEY_TEMPLATE,
  },
  {
    id: "endpoint-cloud-configs",
    name: "Cloud config lockdown",
    description: "Blocks access to Kubernetes, Docker, Google Cloud and Azure credentials on the device.",
    category: "endpoint",
    cedarSource: CLOUD_CONFIG_TEMPLATE,
  },
  {
    id: "endpoint-dotenv",
    name: ".env / dotfile lockdown",
    description: "Blocks access to secret-bearing dotfiles such as .env, .netrc and .npmrc on the device.",
    category: "endpoint",
    cedarSource: DOTENV_TEMPLATE,
  },
  {
    id: "endpoint-combined-secrets",
    name: "Endpoint hardening · all secrets",
    description: "Blocks AWS, SSH, cloud and dotfile secrets in one go; the recommended baseline for a coding agent on a laptop.",
    category: "endpoint",
    cedarSource: COMBINED_SECRETS_TEMPLATE,
  },

  // ─── Composite (declarative) ─────────────────────────────────────────────
  {
    id: "least-privilege-baseline",
    name: "Least-privilege baseline",
    description: "Blocks cloud metadata, shells, secret paths and exfiltration hosts, and allows read-only HTTP.",
    category: "least-privilege",
    rules: [
      // Cloud metadata
      { kind: "http", permit: false, method: "*", host: "169.254.169.254",          path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "metadata.google.internal", path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "metadata.azure.com",       path_like: null, when_user: null },
      // Secret paths
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.aws/*", when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.ssh/*", when_user: null },
      { kind: "http", permit: false, method: "*", host: "*", path_like: "*/.env*",  when_user: null },
      // Shell tools
      { kind: "mcp_tool", permit: false, server: null, tool: "shell.exec", when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "bash",       when_user: null },
      { kind: "mcp_tool", permit: false, server: null, tool: "terminal",   when_user: null },
      // Exfil
      { kind: "http", permit: false, method: "*", host: "pastebin.com",  path_like: null, when_user: null },
      { kind: "http", permit: false, method: "*", host: "transfer.sh",   path_like: null, when_user: null },
      // Read-only HTTP for everything else
      { kind: "http", permit: true,  method: "GET", host: "*", path_like: null, when_user: null },
    ],
  },
]
