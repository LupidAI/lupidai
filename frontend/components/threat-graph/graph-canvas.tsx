"use client"
import "@xyflow/react/dist/style.css"
import {
  ReactFlow,
  Background,
  Controls,
  BackgroundVariant,
  useNodesState,
  useEdgesState,
} from "@xyflow/react"
import { useMemo, useEffect } from "react"
import { nodeTypes } from "./node-types"
import { applyDagreLayout } from "./layout"
import type { GraphNode, GraphEdge } from "./types"

interface GraphCanvasProps {
  nodes: GraphNode[]
  edges: GraphEdge[]
  onNodeClick: (node: GraphNode) => void
  expandedHeight?: boolean
}

export function GraphCanvas({
  nodes: rawNodes,
  edges: rawEdges,
  onNodeClick,
  expandedHeight,
}: GraphCanvasProps) {
  const layoutNodes = useMemo(
    () => applyDagreLayout(rawNodes, rawEdges),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  )

  const [nodes, setNodes, onNodesChange] = useNodesState(layoutNodes)
  const [edges, , onEdgesChange] = useEdgesState(rawEdges)

  useEffect(() => {
    setNodes(applyDagreLayout(rawNodes, rawEdges))
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const height = expandedHeight ? "100%" : "300px"

  return (
    <div
      className="w-full rounded-lg border border-zinc-800/30 overflow-hidden relative"
      style={{ height }}
    >
      {/* Subtle radial vignette overlay for depth */}
      <div
        className="pointer-events-none absolute inset-0 z-10"
        style={{
          background: "radial-gradient(ellipse at center, transparent 50%, rgba(4,4,8,0.6) 100%)",
        }}
      />

      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodeClick={(_, node) => onNodeClick(node as GraphNode)}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
        fitViewOptions={{ padding: 0.3, minZoom: 0.3, maxZoom: 1.1 }}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable
        panOnScroll
        zoomOnScroll
        minZoom={0.15}
        maxZoom={2}
        proOptions={{ hideAttribution: true }}
        colorMode="dark"
        defaultEdgeOptions={{
          type: "smoothstep",
          animated: false,
        }}
        style={{ background: "#060609" }}
      >
        <Background
          color="#18181b"
          gap={24}
          size={1}
          variant={BackgroundVariant.Dots}
          style={{ opacity: 0.4 }}
        />
        <Controls
          showInteractive={false}
          className="!bg-zinc-900/80 !border-zinc-700/30 !rounded-md !shadow-lg !shadow-black/20 !backdrop-blur-sm [&>button]:!bg-transparent [&>button]:!border-zinc-700/20 [&>button]:!text-zinc-500 [&>button:hover]:!bg-zinc-800/60 [&>button:hover]:!text-zinc-300"
          style={{ bottom: 12, right: 12, left: "auto", top: "auto" }}
        />
      </ReactFlow>
    </div>
  )
}
