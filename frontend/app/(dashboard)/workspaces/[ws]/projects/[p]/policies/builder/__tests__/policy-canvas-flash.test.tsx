/**
 * W4P-T2 — PolicyCanvas behaviour that the reviewer caught live:
 *  - the "just added" amber ring must always clear, even when the rules,
 *    raw blocks or hydrationKey change inside the FLASH_MS window;
 *  - the whole graph is fitted on first paint / hydration / rule changes;
 *  - the Cedar rail folds the leading `//` notes block (display only).
 *
 * `@xyflow/react` is mocked to a plain renderer that mounts each node's
 * custom component with its `data`, so the real card markup (and its flash
 * class) is what we assert on.
 */
import { act, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { useState, type ComponentType, type ReactNode } from "react"
import type { DeclarativeRule } from "@/lib/types"

const fitViewMock = vi.fn<(options?: Record<string, unknown>) => Promise<boolean>>(() => Promise.resolve(true))
// Zoom after the whole-graph fit; 1 = the graph fit above the readable floor.
const getZoomMock = vi.fn<() => number>(() => 1)

vi.mock("@xyflow/react", () => {
  type MockNode = { id: string; type?: string; data: Record<string, unknown> }
  function ReactFlow({
    nodes, nodeTypes, children,
  }: { nodes: MockNode[]; nodeTypes: Record<string, ComponentType<{ id: string; data: Record<string, unknown> }>>; children?: ReactNode }) {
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
    Controls: ({ fitViewOptions }: { fitViewOptions?: Record<string, unknown> }) => (
      <div data-testid="mock-controls" data-fit-options={JSON.stringify(fitViewOptions ?? null)} />
    ),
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
    useReactFlow: () => ({ fitView: fitViewMock, getZoom: getZoomMock, getNodes: () => [] }),
    applyNodeChanges: (_changes: unknown[], nodes: MockNode[]) => nodes,
  }
})

import { FIT_MIN_ZOOM, FIT_PADDING, PolicyCanvas, leadingNoteLines, type PolicyCanvasProps } from "@/components/policy-canvas"

const FLASH_MS = 1600
const FLASH_CLASS_FRAGMENT = "ring-amber-400/80"

function httpRule(host: string): DeclarativeRule {
  return { kind: "http", permit: false, method: "GET", host, path_like: null, when_user: null }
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

function flashingCards(): string[] {
  return Array.from(document.querySelectorAll("[data-testid^='canvas-rule-card-']"))
    .filter((el) => el.className.includes(FLASH_CLASS_FRAGMENT))
    .map((el) => el.getAttribute("data-testid") ?? "")
}

describe("PolicyCanvas just-added flash", () => {
  beforeEach(() => {
    vi.useFakeTimers()
    fitViewMock.mockClear()
    getZoomMock.mockReset()
    getZoomMock.mockReturnValue(1)
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("flashes added cards and clears the ring after FLASH_MS", () => {
    const { rerender } = render(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example")] })} />)
    expect(flashingCards()).toEqual([])
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example"), httpRule("b.example"), httpRule("c.example")] })} />)
    expect(flashingCards()).toEqual(["canvas-rule-card-1", "canvas-rule-card-2"])
    act(() => { vi.advanceTimersByTime(FLASH_MS + 50) })
    expect(flashingCards()).toEqual([])
  })

  it("still clears when a rule is removed inside the flash window (reviewer repro)", () => {
    const { rerender } = render(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example")] })} />)
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example"), httpRule("b.example"), httpRule("c.example")] })} />)
    expect(flashingCards().length).toBe(2)
    // Delete rule-0 ~0.6 s in: the effect re-runs with nothing "added".
    act(() => { vi.advanceTimersByTime(600) })
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("b.example"), httpRule("c.example")] })} />)
    act(() => { vi.advanceTimersByTime(FLASH_MS + 50) })
    expect(flashingCards()).toEqual([])
    // Nothing keeps pulsing later either.
    act(() => { vi.advanceTimersByTime(9000) })
    expect(flashingCards()).toEqual([])
  })

  it("still clears when hydrationKey changes inside the flash window (Apply succeeds)", () => {
    const rules = [httpRule("a.example"), httpRule("b.example")]
    const { rerender } = render(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example")] })} />)
    rerender(<PolicyCanvas {...baseProps({ rules })} />)
    expect(flashingCards()).toEqual(["canvas-rule-card-1"])
    act(() => { vi.advanceTimersByTime(300) })
    rerender(<PolicyCanvas {...baseProps({ rules, hydrationKey: "k2" })} />)
    act(() => { vi.advanceTimersByTime(FLASH_MS + 50) })
    expect(flashingCards()).toEqual([])
  })

  it("never flashes the bound cards that arrive with a hydration frame", () => {
    const { rerender } = render(<PolicyCanvas {...baseProps({ rules: [], hydrationKey: null })} />)
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example"), httpRule("b.example")], hydrationKey: "bound" })} />)
    expect(flashingCards()).toEqual([])
  })

  it("fits the whole graph on first paint, on hydration and after rule changes", () => {
    const { rerender } = render(<PolicyCanvas {...baseProps({ rules: [], hydrationKey: null })} />)
    act(() => { vi.advanceTimersByTime(50) })
    expect(fitViewMock).toHaveBeenCalledTimes(1)
    // No `nodes` filter → every node is brought into view.
    // W5P-T6 — the left side reserves a gutter for the bottom-left controls.
    expect(fitViewMock.mock.calls[0]?.[0]).toMatchObject({ padding: FIT_PADDING, maxZoom: 1.2, duration: 0 })
    expect(FIT_PADDING.left).toBe("72px")
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example")], hydrationKey: "bound" })} />)
    act(() => { vi.advanceTimersByTime(50) })
    expect(fitViewMock).toHaveBeenCalledTimes(2)
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example"), httpRule("b.example")], hydrationKey: "bound" })} />)
    act(() => { vi.advanceTimersByTime(50) })
    expect(fitViewMock).toHaveBeenCalledTimes(3)
    expect(fitViewMock.mock.calls[2]?.[0]).not.toHaveProperty("nodes")
  })

  it("never fits below the readable floor; when clamped there, an add centres on the new cards", async () => {
    const { rerender } = render(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example")] })} />)
    await act(async () => { vi.advanceTimersByTime(50) })
    expect(fitViewMock).toHaveBeenCalledTimes(1)
    expect(fitViewMock.mock.calls[0]?.[0]).toMatchObject({ minZoom: FIT_MIN_ZOOM })
    // The whole-graph fit lands on the floor → the graph is too big to show whole.
    getZoomMock.mockReturnValue(FIT_MIN_ZOOM)
    rerender(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example"), httpRule("b.example")] })} />)
    await act(async () => { vi.advanceTimersByTime(50) })
    expect(fitViewMock).toHaveBeenCalledTimes(3)
    expect(fitViewMock.mock.calls[1]?.[0]).not.toHaveProperty("nodes")
    expect(fitViewMock.mock.calls[2]?.[0]).toMatchObject({ minZoom: FIT_MIN_ZOOM, nodes: [{ id: "rule-1" }] })
  })
})

describe("PolicyCanvas height re-measure (W5-T9)", () => {
  type ROCallback = () => void
  let roCallbacks: ROCallback[] = []
  let observed: Element[] = []
  const originalRO = globalThis.ResizeObserver

  beforeEach(() => {
    vi.useFakeTimers()
    roCallbacks = []
    observed = []
    class FakeResizeObserver {
      private cb: ROCallback
      constructor(cb: ROCallback) { this.cb = cb; roCallbacks.push(cb) }
      observe(el: Element) { observed.push(el) }
      unobserve() {}
      disconnect() { roCallbacks = roCallbacks.filter((c) => c !== this.cb) }
    }
    globalThis.ResizeObserver = FakeResizeObserver as unknown as typeof ResizeObserver
  })
  afterEach(() => {
    globalThis.ResizeObserver = originalRO
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it("re-sizes the grid when content above it changes height, not only on window resize", async () => {
    let gridTop = 300
    const rectSpy = vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
      const top = this.dataset.testid === "policy-canvas-grid" ? gridTop : 0
      return { top, left: 0, right: 0, bottom: top, width: 0, height: 0, x: 0, y: top, toJSON: () => ({}) } as DOMRect
    })
    vi.spyOn(window, "innerHeight", "get").mockReturnValue(900)
    const { unmount } = render(
      <section data-testid="wrapper">
        <PolicyCanvas {...baseProps()} />
      </section>,
    )
    const grid = screen.getByTestId("policy-canvas-grid")
    // 900 viewport − 300 offset − 16 bottom gap.
    expect(grid.style.height).toBe("584px")
    // Every ancestor up to the scroll root is observed, so a sibling above
    // the canvas growing/shrinking reaches the observer.
    expect(observed).toContain(screen.getByTestId("wrapper"))
    expect(roCallbacks.length).toBe(1)

    // A warning line appears above the canvas: it moves down 30px.
    gridTop = 330
    await act(async () => { roCallbacks.forEach((cb) => cb()); vi.advanceTimersByTime(50) })
    expect(grid.style.height).toBe("554px")

    // A hint is dismissed: the canvas moves up 60px and grows into the gap.
    gridTop = 270
    await act(async () => { roCallbacks.forEach((cb) => cb()); vi.advanceTimersByTime(50) })
    expect(grid.style.height).toBe("614px")

    unmount()
    expect(roCallbacks.length).toBe(0)
    rectSpy.mockRestore()
  })
})

describe("Cedar rail notes fold", () => {
  const NOTES = "// endpoint_default.cedar — installed by WS-MC-02\n//\n// Spec WS-MC-02 §A3 (DECIDED)\n\n"
  const CODE = 'permit (\n  principal == Agentum::Agent::"x",\n  action,\n  resource\n);'

  it("leadingNoteLines counts the leading comment block plus trailing blanks", () => {
    expect(leadingNoteLines(NOTES + CODE)).toBe(4)
    expect(leadingNoteLines(CODE)).toBe(0)
    expect(leadingNoteLines("")).toBe(0)
    expect(leadingNoteLines("\n\n" + CODE)).toBe(0)
    expect(leadingNoteLines("// only a note")).toBe(1)
  })

  it("folds the notes by default, unfolds on click, and never alters the copied text", () => {
    const writeText = vi.fn(() => Promise.resolve())
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true })
    render(<PolicyCanvas {...baseProps({ appliedCedar: NOTES + CODE })} />)
    const toggle = screen.getByTestId("cedar-rail-notes-toggle")
    expect(toggle).toHaveTextContent("Show 4 lines of header notes")
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    const source = screen.getByTestId("cedar-rail-source")
    expect(source.textContent?.startsWith("permit (")).toBe(true)
    expect(source.textContent).not.toContain("WS-MC-02")

    fireEvent.click(toggle)
    expect(toggle).toHaveTextContent("Hide header notes")
    expect(screen.getByTestId("cedar-rail-source").textContent).toContain("installed by WS-MC-02")

    fireEvent.click(screen.getByLabelText("Copy Cedar source"))
    expect(writeText).toHaveBeenCalledWith(NOTES + CODE)
  })

  it("shows no toggle when the Cedar has no leading notes", () => {
    render(<PolicyCanvas {...baseProps({ appliedCedar: CODE })} />)
    expect(screen.queryByTestId("cedar-rail-notes-toggle")).toBeNull()
    expect(screen.getByTestId("cedar-rail-source").textContent).toContain("permit (")
  })
})

describe("W5P-T6 agent node tone", () => {
  it("renders the AGENT principal in a neutral tone, not the destructive/Block red", () => {
    render(<PolicyCanvas {...baseProps({ agentName: "device:r06-host-25095fa5" })} />)
    const node = screen.getByTestId("canvas-agent-node")
    expect(node).toHaveTextContent("device:r06-host-25095fa5")
    // #A83828 is both --destructive and the Block-rule accent.
    const red = /a83828|168,\s*56,\s*40/i
    expect(node.getAttribute("style") ?? "").not.toMatch(red)
    expect(node.className).not.toMatch(/destructive|rose|red-/)
    const label = screen.getByText("Agent")
    expect(label.getAttribute("style") ?? "").not.toMatch(red)
    expect(label.className).toContain("text-fg-secondary")
  })
})

describe("W5P-T6 canvas controls clearance", () => {
  it("gives the fit-view button the same left gutter as the automatic fits", () => {
    render(<PolicyCanvas {...baseProps({ rules: [httpRule("a.example")] })} />)
    const opts = JSON.parse(screen.getByTestId("mock-controls").getAttribute("data-fit-options") ?? "null")
    expect(opts).toMatchObject({ padding: FIT_PADDING, maxZoom: 1.2 })
    // An explicit fit shows the whole graph: no readable-zoom floor.
    expect(opts).not.toHaveProperty("minZoom")
  })
})
