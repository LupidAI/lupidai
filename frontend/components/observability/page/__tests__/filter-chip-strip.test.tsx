/**
 * FilterChipStrip — Task 1.2 tests.
 *
 * Covers:
 *   1. Renders a chip per active filter (project, fleet, endpoint, kind) + horizon selector.
 *   2. Calls onRemove with the correct Chip when a remove button is clicked.
 */
import { render, screen, fireEvent } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { FilterChipStrip } from "@/components/observability/page/filter-chip-strip"
import type { ObservabilityState } from "@/components/observability/page/use-observability-state"

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeState(overrides: Partial<ObservabilityState> = {}): ObservabilityState {
  return {
    since: "24h",
    until: null,
    project: null,
    fleet: [],
    endpoint: [],
    kind: [],
    tab: "incidents",
    trend: "stacked",
    panel: null,
    ...overrides,
  }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

describe("FilterChipStrip — renders chips", () => {
  it("renders the horizon selector with the current since value", () => {
    render(
      <FilterChipStrip
        state={makeState({ since: "7d" })}
        onRemove={vi.fn()}
        onChangeSince={vi.fn()}
      />,
    )
    const select = screen.getByTestId("chip-since") as HTMLSelectElement
    expect(select.value).toBe("7d")
  })

  it("renders a project chip when project is set", () => {
    render(
      <FilterChipStrip
        state={makeState({ project: "proj-abc" })}
        onRemove={vi.fn()}
        onChangeSince={vi.fn()}
      />,
    )
    expect(screen.getByTestId("chip-project-proj-abc")).toBeTruthy()
  })

  it("renders fleet chips for each fleet value", () => {
    render(
      <FilterChipStrip
        state={makeState({ fleet: ["fleet-a", "fleet-b"] })}
        onRemove={vi.fn()}
        onChangeSince={vi.fn()}
      />,
    )
    expect(screen.getByTestId("chip-fleet-fleet-a")).toBeTruthy()
    expect(screen.getByTestId("chip-fleet-fleet-b")).toBeTruthy()
  })

  it("renders endpoint chips for each endpoint value", () => {
    render(
      <FilterChipStrip
        state={makeState({ endpoint: ["dev-1", "dev-2"] })}
        onRemove={vi.fn()}
        onChangeSince={vi.fn()}
      />,
    )
    expect(screen.getByTestId("chip-endpoint-dev-1")).toBeTruthy()
    expect(screen.getByTestId("chip-endpoint-dev-2")).toBeTruthy()
  })

  it("renders kind chips with correct tone data-testid", () => {
    render(
      <FilterChipStrip
        state={makeState({ kind: ["deny", "anom", "hitl"] })}
        onRemove={vi.fn()}
        onChangeSince={vi.fn()}
      />,
    )
    expect(screen.getByTestId("chip-kind-deny")).toBeTruthy()
    expect(screen.getByTestId("chip-kind-anom")).toBeTruthy()
    expect(screen.getByTestId("chip-kind-hitl")).toBeTruthy()
  })

  it("renders no project chip when project is null", () => {
    render(
      <FilterChipStrip
        state={makeState({ project: null })}
        onRemove={vi.fn()}
        onChangeSince={vi.fn()}
      />,
    )
    // No element matching that testid prefix
    expect(screen.queryByTestId(/^chip-project-/)).toBeNull()
  })
})

describe("FilterChipStrip — onRemove callbacks", () => {
  it("calls onRemove with { type: 'project', value } when project chip remove is clicked", () => {
    const onRemove = vi.fn()
    render(
      <FilterChipStrip
        state={makeState({ project: "proj-xyz" })}
        onRemove={onRemove}
        onChangeSince={vi.fn()}
      />,
    )
    fireEvent.click(screen.getByTestId("chip-project-proj-xyz-remove"))
    expect(onRemove).toHaveBeenCalledOnce()
    expect(onRemove).toHaveBeenCalledWith({ type: "project", value: "proj-xyz" })
  })

  it("calls onRemove with { type: 'fleet', value } when fleet chip remove is clicked", () => {
    const onRemove = vi.fn()
    render(
      <FilterChipStrip
        state={makeState({ fleet: ["fleet-a", "fleet-b"] })}
        onRemove={onRemove}
        onChangeSince={vi.fn()}
      />,
    )
    fireEvent.click(screen.getByTestId("chip-fleet-fleet-a-remove"))
    expect(onRemove).toHaveBeenCalledOnce()
    expect(onRemove).toHaveBeenCalledWith({ type: "fleet", value: "fleet-a" })
  })

  it("calls onRemove with { type: 'kind', value } when kind chip remove is clicked", () => {
    const onRemove = vi.fn()
    render(
      <FilterChipStrip
        state={makeState({ kind: ["deny"] })}
        onRemove={onRemove}
        onChangeSince={vi.fn()}
      />,
    )
    fireEvent.click(screen.getByTestId("chip-kind-deny-remove"))
    expect(onRemove).toHaveBeenCalledOnce()
    expect(onRemove).toHaveBeenCalledWith({ type: "kind", value: "deny" })
  })
})

describe("FilterChipStrip — onChangeSince callback", () => {
  it("calls onChangeSince with new value when horizon selector changes", () => {
    const onChangeSince = vi.fn()
    render(
      <FilterChipStrip
        state={makeState({ since: "24h" })}
        onRemove={vi.fn()}
        onChangeSince={onChangeSince}
      />,
    )
    fireEvent.change(screen.getByTestId("chip-since"), { target: { value: "7d" } })
    expect(onChangeSince).toHaveBeenCalledOnce()
    expect(onChangeSince).toHaveBeenCalledWith("7d")
  })
})
