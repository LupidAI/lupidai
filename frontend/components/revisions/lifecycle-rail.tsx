/**
 * Lifecycle rail.
 *
 * Renders the horizontal lifecycle for one revision. The node set depends on
 * how the revision was proposed:
 *
 *   - **manifest-push (CLI, `proposed_via != "console"`)** — the full walk:
 *       proposed → validated → simulated → awaiting approval → approved → live
 *     The `lupid revision push` lifecycle actually walks `validating` and
 *     `simulating` (Cedar validate + simulate), so those nodes are shown.
 *
 *   - **console-authored (`proposed_via == "console"`, the `lupid_internal:`
 *     envelope path — Policies/MCP/Schema edits)** — the orchestrator jumps
 *     `draft → awaiting_approval` (queued) or `draft → applied` (fast-path),
 *     legally SKIPPING `validating`/`simulating` (see
 *     `agentum-revisions/src/state.rs::legal_transitions`). Showing VALIDATED /
 *     SIMULATED as completed stages falsely implies a Cedar simulation ran;
 *     it never did (`POST /revisions/:id/simulate` on such a revision 422s).
 *     The console's real pre-apply impact view is the separate Policies-tab
 *     Simulator. So we drop those two nodes:
 *       proposed → awaiting approval → approved → live
 *
 * Per-node status is one of:
 *   - "done"  — fully completed (verdigris fill)
 *   - "curr"  — current resting state at this node
 *   - "proc"  — in-flight on this node (amber + "in progress" chip)
 *   - "pend"  — not yet reached (muted)
 *
 * Terminal states render the rail up to a logical "stopped" point and the
 * caller is expected to layer a "reason-box" panel below.
 */
"use client"

import { cn } from "@/lib/utils"
import { Chip } from "@/components/chip"

export type RailStatus = "done" | "curr" | "proc" | "pend"

export interface RailNode {
  key: string
  label: string
  status: RailStatus
}

interface NodeDef {
  key: string
  label: string
}

const FULL_NODE_DEFS: NodeDef[] = [
  { key: "proposed", label: "Proposed" },
  { key: "validated", label: "Validated" },
  { key: "simulated", label: "Simulated" },
  { key: "awaiting_approval", label: "Awaiting approval" },
  { key: "approved", label: "Approved by quorum" },
  { key: "live", label: "Live" },
]

// Console-authored revisions never walk validating/simulating — those stages
// are dropped so the tracker doesn't advertise phantom completed steps.
const CONSOLE_NODE_DEFS: NodeDef[] = FULL_NODE_DEFS.filter(
  (n) => n.key !== "validated" && n.key !== "simulated",
)

/** True when the revision came from the console (`lupid_internal:`) path. */
export function isConsoleProposedVia(proposedVia?: string | null): boolean {
  return (proposedVia ?? "").toLowerCase() === "console"
}

function nodeDefsFor(proposedVia?: string | null): NodeDef[] {
  return isConsoleProposedVia(proposedVia) ? CONSOLE_NODE_DEFS : FULL_NODE_DEFS
}

const IN_FLIGHT = new Set<string>([
  "validating",
  "simulating",
  "applied",
])

const TERMINAL = new Set<string>([
  "superseded",
  "rejected",
  "rolled_back",
  "expired",
  "cancelled",
])

/**
 * Compute the per-node status array for the lifecycle rail. Pure function;
 * `nodeDefs` is the node list actually being rendered (full for manifest-push,
 * collapsed for console) so reached/active indices line up with what's shown.
 *
 * Mapping rules:
 *   - reached: count of nodes fully completed (green)
 *   - active: index of the node "in flight" (amber/proc) or "current" (curr)
 *   - terminal: all nodes past the failure-point render pending
 */
export function railStatuses(
  state: string,
  nodeDefs: NodeDef[] = FULL_NODE_DEFS,
): RailStatus[] {
  // Wire-state-string → the node key the revision rests at / is in flight on.
  // We resolve to the *node index within `nodeDefs`* so both the full and the
  // collapsed (console) rail compute correct positions. Unknown states fall
  // through to the safe `awaiting_approval` default at the bottom.
  const restedNodeKey: Record<string, string> = {
    draft: "proposed",
    proposed: "proposed",
    validating: "validated",
    simulating: "simulated",
    awaiting_approval: "awaiting_approval",
    approved: "approved",
    applied: "approved",
    live: "live",
  }
  // How many nodes are fully "done" (green) for a given resting state. Keyed by
  // the same node key so it is independent of which nodes are present.
  const doneUpToKey: Record<string, string> = {
    draft: "proposed",
    proposed: "proposed",
    validating: "proposed",
    simulating: "validated",
    awaiting_approval: "simulated",
    approved: "approved",
    applied: "approved",
    live: "live",
  }

  const indexOfKey = (key: string): number =>
    nodeDefs.findIndex((n) => n.key === key)

  const isTerminal = TERMINAL.has(state)
  const proc = IN_FLIGHT.has(state)

  // For non-terminal states, `lcActive` is where the node rests / is in flight,
  // and `lcReached` is how many nodes before it are fully done. Both are
  // clamped to the node set actually rendered (collapsed console rail has
  // fewer nodes, so a "done-up-to simulated" state simply lands on the last
  // present node before awaiting_approval).
  const restedKey = restedNodeKey[state] ?? "awaiting_approval"
  const doneKey = doneUpToKey[state] ?? "awaiting_approval"

  // Resolve the active index. If the resting node was dropped (e.g. a console
  // revision somehow reporting `simulating`), fall back to the first present
  // node at or after it.
  let lcActive = indexOfKey(restedKey)
  if (lcActive < 0) {
    // Collapsed node was removed — snap to awaiting_approval (or last node).
    lcActive = indexOfKey("awaiting_approval")
    if (lcActive < 0) lcActive = nodeDefs.length - 1
  }
  // `lcReached` = number of nodes strictly before the done-up-to node that are
  // present in this rail, i.e. the index of the node *after* doneKey.
  let doneIdx = indexOfKey(doneKey)
  if (doneIdx < 0) doneIdx = lcActive - 1
  const lcReached = state === "live" ? nodeDefs.length : doneIdx + 1

  // Terminal "reached" — how far the rail visually completed before stopping.
  const terminalDone = (): number => {
    if (state === "superseded" || state === "rolled_back") {
      // Completed lifecycle then reverted/replaced — show the full rail done.
      return nodeDefs.length
    }
    // Catastrophic terminals (rejected / expired / cancelled) stop at
    // awaiting_approval: everything up to and including it renders done.
    const awIdx = indexOfKey("awaiting_approval")
    return awIdx < 0 ? nodeDefs.length - 1 : awIdx + 1
  }

  return nodeDefs.map((_, i): RailStatus => {
    if (isTerminal) {
      return i < terminalDone() ? "done" : "pend"
    }
    if (i < lcReached) return "done"
    if (i === lcActive) return proc ? "proc" : "curr"
    return "pend"
  })
}

/**
 * Per-node container. `aria-current="step"` on the active node helps
 * screen readers narrate the lifecycle progression.
 */
function RailNodeView({
  node,
  state,
  isLast,
  lineDone,
  showLiveDot,
}: {
  node: { key: string; label: string }
  state: RailStatus
  isLast: boolean
  lineDone: boolean
  showLiveDot: boolean
}) {
  const dotClass =
    state === "done"
      ? "bg-emerald-500 border-emerald-500"
      : state === "curr"
        ? "bg-sky-500 border-sky-500"
        : state === "proc"
          ? "bg-amber-500 border-amber-500 animate-pulse"
          : "bg-muted/30 border-border"
  const titleClass =
    state === "pend" ? "text-fg-tertiary" : "text-foreground"

  return (
    <li
      className="flex-1 flex flex-col items-start min-w-0"
      aria-current={state === "curr" ? "step" : undefined}
      data-testid={`rail-node-${node.key}`}
      data-status={state}
    >
      <div className="flex items-center w-full">
        <span
          aria-hidden
          className={cn(
            "inline-block size-3 rounded-full border-2 shrink-0",
            dotClass,
          )}
        />
        {!isLast && (
          <span
            aria-hidden
            className={cn(
              "flex-1 h-px ml-1",
              lineDone ? "bg-emerald-500/60" : "bg-border",
            )}
          />
        )}
      </div>
      <div className="mt-2 pr-2">
        <div
          className={cn(
            "text-meta font-mono flex items-center gap-1.5",
            titleClass,
          )}
        >
          <span>{node.label}</span>
          {state === "proc" && (
            <Chip tone="warn" density="compact">
              in progress
            </Chip>
          )}
          {showLiveDot && (
            <span
              aria-hidden
              className="inline-block size-1.5 rounded-full bg-emerald-500 animate-pulse"
            />
          )}
        </div>
      </div>
    </li>
  )
}

export function LifecycleRail({
  state,
  proposedVia,
}: {
  state: string
  /**
   * The revision's `proposed_via` ("console" vs "cli"/manifest). Console
   * revisions render a collapsed rail without VALIDATED/SIMULATED, since those
   * Cedar validate/simulate stages belong to the CLI manifest-push lifecycle
   * only and are legally skipped by the console path.
   */
  proposedVia?: string | null
}) {
  const nodeDefs = nodeDefsFor(proposedVia)
  const statuses = railStatuses(state, nodeDefs)
  return (
    <ol
      aria-label="Revision lifecycle"
      data-testid="revision-lifecycle-rail"
      data-lifecycle-variant={
        isConsoleProposedVia(proposedVia) ? "console" : "manifest"
      }
      className="flex w-full items-start gap-0"
    >
      {nodeDefs.map((node, i) => {
        const status = statuses[i] ?? "pend"
        const next = statuses[i + 1]
        const lineDone = status === "done" && next !== undefined
        const showLiveDot = node.key === "live" && state === "live"
        return (
          <RailNodeView
            key={node.key}
            node={node}
            state={status}
            isLast={i === nodeDefs.length - 1}
            lineDone={lineDone}
            showLiveDot={showLiveDot}
          />
        )
      })}
    </ol>
  )
}
