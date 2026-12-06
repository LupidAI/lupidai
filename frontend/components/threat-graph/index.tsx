"use client"
import dynamic from "next/dynamic"
import { useState, useMemo } from "react"
import { useQuery } from "@tanstack/react-query"
import { Maximize2, X, Network } from "lucide-react"
import { buildGraphFromAlert } from "./build-graph"
import { NodeDetailPanel } from "./node-detail-panel"
import { api } from "@/lib/api"
import type { Alert } from "@/lib/types"
import type { GraphNode } from "./types"

// React Flow must NOT run on the server
const GraphCanvas = dynamic(
  () => import("./graph-canvas").then(m => ({ default: m.GraphCanvas })),
  {
    ssr: false,
    loading: () => (
      <div className="h-[300px] w-full bg-[#060609] rounded-lg border border-zinc-800/30 flex items-center justify-center">
        <div className="flex items-center gap-2">
          <Network className="h-3.5 w-3.5 text-zinc-700 motion-safe:animate-pulse" />
          <span className="text-meta font-mono text-zinc-700 motion-safe:animate-pulse tracking-wide">
            building graph
          </span>
        </div>
      </div>
    ),
  },
)

const LEGEND = [
  { color: "bg-rose-500",    ring: "ring-rose-500/30",    label: "Threat" },
  { color: "bg-indigo-500",  ring: "ring-indigo-500/30",  label: "Agent" },
  { color: "bg-violet-500",  ring: "ring-violet-500/30",  label: "Tool" },
  { color: "bg-rose-500",     ring: "ring-red-500/30",     label: "Policy" },
  { color: "bg-amber-500",   ring: "ring-amber-500/30",   label: "Data" },
  { color: "bg-zinc-500",    ring: "ring-zinc-500/30",    label: "Session" },
  { color: "bg-zinc-700",    ring: "ring-zinc-700/30",    label: "Context" },
] as const

export function ThreatGraph({ alert, wsId, pId }: { alert: Alert; wsId: string; pId: string }) {
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null)
  const [expanded, setExpanded] = useState(false)

  // Fetch agent metadata so the graph can render the framework brand
  // mark + human name on the agent node.  Cached aggressively — the
  // agent's framework + name don't change between alert views.
  // Falls back gracefully when agent_id is missing or fetch fails:
  // the agent node renders as a generic kind="agent" tile.
  const { data: agent } = useQuery({
    queryKey: ["agents", wsId, pId, alert.agent_id],
    queryFn: () => api.agents.get(wsId, pId, alert.agent_id!),
    enabled: !!alert.agent_id,
    staleTime: 5 * 60_000,
  })

  const { nodes, edges } = useMemo(
    () => buildGraphFromAlert(
      alert,
      {
        framework: agent?.framework,
        name: agent?.name,
      },
      { wsId, pId },
    ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [alert.alert_id, agent?.framework, agent?.name, wsId, pId],
  )

  function handleNodeClick(n: GraphNode) {
    setSelectedNode(prev => (prev?.id === n.id ? null : n))
  }

  return (
    <div className="space-y-2.5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <Network className="h-3.5 w-3.5 text-zinc-600" />
          <p className="text-meta font-mono text-zinc-500">
            Threat Graph
          </p>
          <span className="text-meta font-mono text-zinc-700">
            {nodes.length}N {edges.length}E
          </span>
        </div>
        <button
          onClick={() => setExpanded(true)}
          className="flex items-center gap-1.5 px-2 py-1 text-meta font-mono text-zinc-600 hover:text-zinc-300 hover:bg-zinc-800/40 rounded-md border border-transparent hover:border-zinc-700/30 transition-all"
        >
          <Maximize2 className="h-2.5 w-2.5" />
          EXPAND
        </button>
      </div>

      {/* Inline canvas */}
      <GraphCanvas
        key={alert.alert_id}
        nodes={nodes}
        edges={edges}
        onNodeClick={handleNodeClick}
      />

      {/* Selected node detail */}
      {selectedNode && (
        <NodeDetailPanel
          node={selectedNode}
          onClose={() => setSelectedNode(null)}
        />
      )}

      {/* ── Full-screen modal ── */}
      {expanded && (
        <div className="fixed inset-0 z-[60] bg-[#04040a]/98 flex flex-col backdrop-blur-sm">
          {/* Modal header */}
          <div className="flex items-center justify-between px-6 py-3.5 border-b border-zinc-800/30 shrink-0 bg-zinc-950/50">
            <div className="flex items-center gap-3">
              <Network className="h-3.5 w-3.5 text-zinc-600" />
              <span className="text-meta font-mono text-zinc-500">
                Threat Graph
              </span>
              <span className="text-zinc-800">/</span>
              <span className="text-meta font-mono text-zinc-400 max-w-[60ch] truncate">
                {alert.title}
              </span>
            </div>
            <button
              onClick={() => setExpanded(false)}
              className="p-1.5 rounded-md text-zinc-600 hover:text-zinc-200 hover:bg-zinc-800/40 border border-transparent hover:border-zinc-700/30 transition-all"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Full canvas */}
          <div className="flex-1 p-5 min-h-0">
            <GraphCanvas
              key={`${alert.alert_id}-expanded`}
              nodes={nodes}
              edges={edges}
              onNodeClick={handleNodeClick}
              expandedHeight
            />
          </div>

          {/* Selected node detail at bottom */}
          {selectedNode && (
            <div className="shrink-0 px-6 pb-5">
              <NodeDetailPanel
                node={selectedNode}
                onClose={() => setSelectedNode(null)}
              />
            </div>
          )}

          {/* Legend */}
          <div className="shrink-0 px-6 pb-4 flex items-center gap-5 flex-wrap">
            {LEGEND.map(({ color, ring, label }) => (
              <div key={label} className="flex items-center gap-1.5">
                <span className={`inline-block w-2 h-2 rounded-full ${color} ring-2 ${ring}`} />
                <span className="text-eyebrow text-zinc-600 uppercase tracking-[0.04em]">{label}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
