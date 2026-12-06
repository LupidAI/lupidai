/**
 * W6P-T7 — builder readability:
 *  - the Cedar rail, the Raw Cedar node preview and the source viewer render
 *    highlighted Cedar (tokens from the Policies-page editor's tokenizer),
 *    and their text content is still exactly the source;
 *  - the node preview folds the leading header notes (install notes, ticket
 *    codes) — display only;
 *  - "Try a request" uses plain labels with the Cedar term as secondary text
 *    and a plain-language explanation.
 *
 * `@xyflow/react` is mocked to a plain renderer that mounts each node's
 * custom component and forwards clicks to `onNodeClick`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { useState, type ComponentType, type MouseEvent, type ReactNode } from "react"
import type { DeclarativeRule } from "@/lib/types"

type MockNode = { id: string; type?: string; data: Record<string, unknown> }

vi.mock("@xyflow/react", () => {
  function ReactFlow({
    nodes, nodeTypes, onNodeClick, children,
  }: {
    nodes: MockNode[]
    nodeTypes: Record<string, ComponentType<{ id: string; data: Record<string, unknown> }>>
    onNodeClick?: (e: MouseEvent, n: MockNode) => void
    children?: ReactNode
  }) {
    return (
      <div data-testid="mock-react-flow">
        {nodes.map((n) => {
          const C = n.type ? nodeTypes[n.type] : null
          return (
            <div key={n.id} data-id={n.id} className="react-flow__node" onClick={(e) => onNodeClick?.(e, n)}>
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
    useEdgesState: (init: unknown[]) => {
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

import {
  PolicyCanvas, rawPreviewLines, simulatorExplanation,
  type PolicyCanvasProps, type RawBlock,
} from "@/components/policy-canvas"

const NOTES =
  "// endpoint_default.cedar — installed by WS-MC-02 at endpoint-mode project create.\n" +
  "//\n// Permits LLM-layer actions only.\n\n"
const CODE =
  'permit (\n  principal == Agentum::Agent::"x",\n  action,\n  resource\n);\n' +
  'forbid (principal, action, resource) when { context.risky };'
const BOUND: RawBlock = {
  id: "existing-policy",
  templateId: "__existing__",
  name: "Currently bound · 120 bytes",
  source: NOTES + CODE,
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

function httpRule(host: string, permit: boolean, extra: Partial<DeclarativeRule> = {}): DeclarativeRule {
  return { kind: "http", permit, method: "GET", host, path_like: null, when_user: null, ...extra } as DeclarativeRule
}

describe("W6P-T7 highlighted Cedar", () => {
  it("highlights the rail and keeps its text content identical to the source", () => {
    render(<PolicyCanvas {...baseProps({ appliedCedar: CODE })} />)
    const rail = screen.getByTestId("cedar-rail-source")
    expect(rail.textContent).toBe(CODE)
    const permit = rail.querySelector('[data-token="permit"]')
    const forbid = rail.querySelector('[data-token="forbid"]')
    expect(permit).toHaveTextContent("permit")
    expect(permit?.className).toContain("--status-ok-fg")
    expect(forbid?.className).toContain("--status-danger-fg")
    expect(rail.querySelector('[data-token="keyword"]')).not.toBeNull()
  })

  it("the Raw Cedar node preview folds the leading dev notes and highlights the code", () => {
    render(<PolicyCanvas {...baseProps({ rawBlocks: [BOUND] })} />)
    const preview = screen.getByTestId("canvas-raw-card-preview")
    expect(preview.textContent).not.toContain("WS-MC-02")
    expect(preview.textContent).not.toContain("installed by")
    expect(preview.textContent?.startsWith("permit (")).toBe(true)
    expect(preview.querySelector('[data-token="permit"]')).not.toBeNull()
    // More than four code lines → ellipsis.
    expect(preview.textContent?.endsWith("…")).toBe(true)
  })

  it("the source viewer highlights, folds the notes behind a toggle, and copies every line", () => {
    const writeText = vi.fn(() => Promise.resolve())
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true })
    render(<PolicyCanvas {...baseProps({ rawBlocks: [BOUND] })} />)
    fireEvent.click(screen.getByTestId("canvas-raw-card-existing-policy"))
    const dialog = screen.getByRole("dialog")
    const source = within(dialog).getByTestId("raw-source-viewer-source")
    expect(source.textContent).toBe(CODE)
    expect(source.querySelector('[data-token="forbid"]')).not.toBeNull()

    const toggle = within(dialog).getByTestId("raw-source-notes-toggle")
    expect(toggle).toHaveTextContent("Show 4 lines of header notes")
    fireEvent.click(toggle)
    expect(within(dialog).getByTestId("raw-source-viewer-source").textContent).toBe(NOTES + CODE)

    fireEvent.click(within(dialog).getByRole("button", { name: /Copy Cedar/ }))
    expect(writeText).toHaveBeenCalledWith(NOTES + CODE)
  })

  it("rawPreviewLines skips the notes block but falls back to the text when it is only comments", () => {
    expect(rawPreviewLines(NOTES + CODE).lines[0]).toBe("permit (")
    expect(rawPreviewLines("// only a note\n// another").lines).toEqual(["// only a note", "// another"])
    expect(rawPreviewLines("a\nb\nc\nd\ne")).toEqual({ lines: ["a", "b", "c", "d"], more: true })
    expect(rawPreviewLines("a\nb")).toEqual({ lines: ["a", "b"], more: false })
  })
})

describe("W6P-T7 Try a request — plain labels", () => {
  it("labels fields in plain words and shows the action as 'HTTP GET' with http.get as secondary text", () => {
    render(<PolicyCanvas {...baseProps()} />)
    const sim = screen.getByTestId("builder-simulator")
    for (const label of ["Action", "Host", "URL path", "MCP server", "End-user trust", "End-user email"]) {
      expect(within(sim).getByText(label)).toBeInTheDocument()
    }
    expect(within(sim).queryByText("User trust")).toBeNull()
    const trigger = within(sim).getByTestId("sim-action-select")
    expect(trigger).toHaveTextContent("HTTP GET")
    expect(trigger).toHaveTextContent("http.get")
    expect(within(sim).getByTestId("sim-user-trust-select")).toHaveTextContent("Any")
  })

  it("offers the canvas actions plus Other action, which reveals a free-text field", async () => {
    render(<PolicyCanvas {...baseProps()} />)
    fireEvent.click(screen.getByTestId("sim-action-select"))
    const mcp = await screen.findByTestId("sim-action-option-mcp.tool.call")
    expect(mcp).toHaveTextContent("MCP tool call")
    expect(mcp).toHaveTextContent("mcp.tool.call")
    fireEvent.keyDown(screen.getByTestId("sim-action-option-custom"), { key: "Enter" })
    const custom = await screen.findByTestId("sim-action-custom")
    fireEvent.change(custom, { target: { value: "llm.call" } })
    await waitFor(() =>
      expect(screen.getByTestId("builder-simulator-reason")).toHaveTextContent("No rule on the canvas allows this request"),
    )
  })

  it("explains an allow in plain words with the ok tone, and notes that raw blocks aren't simulated", () => {
    render(<PolicyCanvas {...baseProps({ rules: [httpRule("api.example.com", true)], rawBlocks: [BOUND] })} />)
    const outcome = screen.getByTestId("builder-simulator-outcome")
    expect(outcome).toHaveTextContent("Allowed")
    expect(outcome).toHaveAttribute("data-intent", "ok")
    expect(outcome.className).toContain("--status-ok-fg")
    expect(screen.getByTestId("builder-simulator-reason")).toHaveTextContent("Rule 1 allows this request")
    expect(screen.getByTestId("builder-simulator-raw-note")).toHaveTextContent("raw Cedar block isn't included")
  })

  it("simulatorExplanation never uses Cedar wording", () => {
    const rules = [httpRule("a", false, { require_approval: true }), httpRule("b", false)]
    const texts = [
      simulatorExplanation({ outcome: "Deny", matchedRuleIndex: null }, rules),
      simulatorExplanation({ outcome: "Deny", matchedRuleIndex: 0 }, rules),
      simulatorExplanation({ outcome: "Deny", matchedRuleIndex: 1 }, rules),
      simulatorExplanation({ outcome: "Allow", matchedRuleIndex: 1 }, rules),
    ]
    expect(texts[1]).toContain("until someone approves it")
    for (const t of texts) expect(t).not.toMatch(/forbid|permit|HITL|default deny|#\d/)
  })
})
