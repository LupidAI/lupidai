/**
 * W6-T10 — Raw Cedar canvas node + edge geometry.
 *
 *  - The Raw Cedar card wears the info status token (≥4.5:1 on the card in
 *    both themes, and not the destructive red-oxide) on its label, left
 *    border and edges.
 *  - Every node is centre-anchored and the agent, junction and single-card
 *    slot share x = 0, so the dashed agent → Raw Cedar edge is a straight
 *    drop (no smoothstep "hook" above the arrowhead).
 *
 * `@xyflow/react` is mocked to a plain renderer that mounts each node's
 * custom component and records the node/edge props it was given.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { useState, type ComponentType, type ReactNode } from "react"
import type { DeclarativeRule } from "@/lib/types"

type MockNode = {
  id: string
  type?: string
  data: Record<string, unknown>
  position: { x: number; y: number }
  origin?: [number, number]
}
type MockEdge = {
  id: string
  type?: string
  style?: Record<string, unknown>
  markerEnd?: { color?: string }
}

const seen: { nodes: MockNode[]; edges: MockEdge[] } = { nodes: [], edges: [] }

vi.mock("@xyflow/react", () => {
  function ReactFlow({
    nodes, edges, nodeTypes, children,
  }: {
    nodes: MockNode[]
    edges: MockEdge[]
    nodeTypes: Record<string, ComponentType<{ id: string; data: Record<string, unknown> }>>
    children?: ReactNode
  }) {
    seen.nodes = nodes
    seen.edges = edges
    return (
      <div data-testid="mock-react-flow">
        {nodes.map((n) => {
          const C = n.type ? nodeTypes[n.type] : null
          return (
            <div key={n.id} data-id={n.id} className="react-flow__node">
              {C ? <C id={n.id} data={n.data} /> : null}
            </div>
          )
        })}
        {children}
      </div>
    )
  }
  return {
    ReactFlow,
    ReactFlowProvider: ({ children }: { children: ReactNode }) => <>{children}</>,
    Background: () => null,
    Controls: () => null,
    Handle: () => null,
    Position: { Top: "top", Bottom: "bottom", Left: "left", Right: "right" },
    MarkerType: { ArrowClosed: "arrowclosed" },
    useNodesState: (init: MockNode[]) => {
      const [n, setN] = useState(init)
      return [n, setN, vi.fn()]
    },
    useEdgesState: (init: MockEdge[]) => {
      const [e, setE] = useState(init)
      return [e, setE, vi.fn()]
    },
    useReactFlow: () => ({
      fitView: () => Promise.resolve(true),
      getZoom: () => 1,
      getNodes: () => [],
    }),
    applyNodeChanges: (_changes: unknown[], nodes: MockNode[]) => nodes,
  }
})

import { PolicyCanvas, type PolicyCanvasProps, type RawBlock } from "@/components/policy-canvas"

const RAW: RawBlock = {
  id: "blk-1",
  templateId: "endpoint-default",
  name: "Currently bound",
  source:
    "// a very long header comment line that used to stretch the card well past its 360px slot width\npermit (principal, action, resource);",
}

function httpRule(host: string, permit = false): DeclarativeRule {
  return { kind: "http", permit, method: "GET", host, path_like: null, when_user: null }
}

function baseProps(over: Partial<PolicyCanvasProps> = {}): PolicyCanvasProps {
  return {
    rules: [],
    rawBlocks: [],
    agentId: "agent-1",
    agentName: "Agent one",
    templates: [],
    appliedCedar: null,
    onAdd: vi.fn(),
    onTemplate: vi.fn(),
    onAddRawBlock: vi.fn(),
    onRemoveRawBlock: vi.fn(),
    onEdit: vi.fn(),
    onDelete: vi.fn(),
    onReorder: vi.fn(),
    hydrationKey: "k1",
    ...over,
  }
}

const node = (id: string) => {
  const n = seen.nodes.find((x) => x.id === id)
  if (!n) throw new Error(`node ${id} not rendered`)
  return n
}

describe("Raw Cedar node accent (W6-T10)", () => {
  it("uses the info status token, not the destructive red-oxide", () => {
    render(<PolicyCanvas {...baseProps({ rawBlocks: [RAW] })} />)
    const label = screen.getByTestId("canvas-raw-card-label")
    expect(label).toHaveTextContent("Raw Cedar")
    expect(label.style.color).toBe("var(--status-info-fg)")

    const card = screen.getByTestId("canvas-raw-card-blk-1")
    expect(card.style.borderLeftColor).toBe("var(--status-info-fg)")
    expect(card.getAttribute("style") ?? "").not.toMatch(/#A83828|168,\s*56,\s*40/i)

    const rawEdges = seen.edges.filter((e) => e.id.includes("raw"))
    expect(rawEdges).toHaveLength(2)
    for (const e of rawEdges) {
      expect(e.style?.stroke).toBe("var(--status-info-fg)")
      expect(e.style?.strokeDasharray).toBeTruthy()
    }
    expect(rawEdges.find((e) => e.markerEnd)?.markerEnd?.color).toBe("var(--status-info-fg)")
  })
})

describe("Canvas edge geometry (W6-T10)", () => {
  it("draws the agent → Raw Cedar path as a straight drop", () => {
    render(<PolicyCanvas {...baseProps({ rawBlocks: [RAW] })} />)
    // A fixed width keeps the card inside its layout slot.
    expect(screen.getByTestId("canvas-raw-card-blk-1").style.width).toBe("360px")

    // Agent, junction and the lone raw card are all top-centre anchored at x = 0.
    for (const id of ["agent", "junction-raw", "raw-blk-1"]) {
      expect(node(id).origin).toEqual([0.5, 0])
      expect(node(id).position.x).toBe(0)
    }
    const trunk = seen.edges.find((e) => e.id === "agent->junction-raw")
    const branch = seen.edges.find((e) => e.id === "junction-raw->raw-blk-1")
    expect(trunk?.type).toBe("straight")
    expect(branch?.type).toBe("straight")
  })

  it("centres multi-card lanes on the junction and fans them out with smoothstep", () => {
    render(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example"), httpRule("b.example")] })} />)
    const xs = ["rule-0", "rule-1"].map((id) => node(id).position.x)
    // Two 320px slots with a 28px gap, centred on x = 0.
    expect(xs).toEqual([-174, 174])
    expect(node("rule-0").origin).toEqual([0.5, 0])
    expect(seen.edges.find((e) => e.id === "agent->junction-http_deny")?.type).toBe("straight")
    expect(seen.edges.find((e) => e.id === "junction-http_deny->rule-0")?.type).toBe("smoothstep")
  })
})
