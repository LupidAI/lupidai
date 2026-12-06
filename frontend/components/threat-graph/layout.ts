import dagre from "@dagrejs/dagre"
import type { GraphNode, GraphEdge } from "./types"

const NODE_WIDTH  = 200
const NODE_HEIGHT = 68

export function applyDagreLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
): GraphNode[] {
  const g = new dagre.graphlib.Graph()
  g.setDefaultEdgeLabel(() => ({}))
  g.setGraph({
    rankdir: "TB",
    nodesep: 28,
    ranksep: 60,
    marginx: 24,
    marginy: 24,
  })

  nodes.forEach(n => g.setNode(n.id, { width: NODE_WIDTH, height: NODE_HEIGHT }))
  edges.forEach(e => g.setEdge(e.source, e.target))

  dagre.layout(g)

  return nodes.map(n => {
    const pos = g.node(n.id)
    return {
      ...n,
      position: {
        x: pos.x - NODE_WIDTH / 2,
        y: pos.y - NODE_HEIGHT / 2,
      },
    }
  })
}
