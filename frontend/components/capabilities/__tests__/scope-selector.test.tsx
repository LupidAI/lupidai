/**
 * R54 — capability scope-selector RTL test.
 *
 * Proves the two UX changes:
 *   1. The selector is searchable — typing into the combobox filters the
 *      options down to the matching scope value / display name.
 *   2. Each option renders its classification chip (customer / free /
 *      unattributed) sourced from the scope-index `class` field, so the
 *      operator can tell real customers from anonymous/abuse/seed noise.
 *   3. "Default (agent-wide)" stays pinned and the underlying agent-scoped
 *      query is left untouched (value="" selects the default).
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest"

import type { AgentScopesResponse, ScopeEntry } from "@/lib/types"

// cmdk (used by the Command combobox) relies on ResizeObserver +
// Element.scrollIntoView, neither of which jsdom implements. Polyfill them
// locally so the Popover/Command tree mounts without throwing.
beforeAll(() => {
  if (!("ResizeObserver" in globalThis)) {
    class ResizeObserverStub {
      observe(): void {}
      unobserve(): void {}
      disconnect(): void {}
    }
    globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver
  }
  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = (): void => {}
  }
})

const scopesMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      scopes: (...a: unknown[]) => scopesMock(...a),
    },
  },
}))

import { ScopeSelector } from "@/components/capabilities/scope-selector"

function entry(over: Partial<ScopeEntry> & { value: string }): ScopeEntry {
  return {
    first_seen_at: "2026-06-01T00:00:00Z",
    last_seen_at: "2026-06-09T00:00:00Z",
    event_count: 10,
    metadata: {},
    ...over,
  }
}

const RESP: AgentScopesResponse = {
  entries: [
    entry({ value: "acme_corp", class: "customer", metadata: { display_name: "Acme Corp" } }),
    entry({ value: "free_abuser_9999", class: "free" }),
    entry({ value: "ghost_anon_001", class: "unattributed" }),
  ],
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  scopesMock.mockReset()
  scopesMock.mockResolvedValue(RESP)
})

describe("ScopeSelector (R54)", () => {
  it("renders classification chips and filters options by search", async () => {
    const onChange = vi.fn()
    render(
      wrap(
        <ScopeSelector
          agentId="agent-1"
          dimension="account_id"
          value=""
          onChange={onChange}
        />,
      ),
    )

    // Open the combobox.
    fireEvent.click(screen.getByTestId("capability-scope-trigger"))

    // All three scopes render with their class chips.
    await waitFor(() => {
      expect(screen.getByTestId("capability-scope-option-acme_corp")).toBeInTheDocument()
    })
    expect(screen.getByTestId("capability-scope-class-acme_corp")).toHaveTextContent("Customer")
    expect(screen.getByTestId("capability-scope-class-free_abuser_9999")).toHaveTextContent("Free")
    expect(
      screen.getByTestId("capability-scope-class-ghost_anon_001"),
    ).toHaveTextContent("Unattributed")

    // Default option is pinned.
    expect(screen.getByTestId("capability-scope-option-default")).toBeInTheDocument()

    // Type-to-filter: searching "acme" hides the non-matching scopes.
    fireEvent.change(screen.getByTestId("capability-scope-search"), {
      target: { value: "acme" },
    })

    await waitFor(() => {
      expect(
        screen.queryByTestId("capability-scope-option-free_abuser_9999"),
      ).not.toBeInTheDocument()
    })
    expect(screen.getByTestId("capability-scope-option-acme_corp")).toBeInTheDocument()
  })

  it("selecting a scope reports its value; the agent-scoped query is unchanged", async () => {
    const onChange = vi.fn()
    render(
      wrap(
        <ScopeSelector
          agentId="agent-1"
          dimension="account_id"
          value=""
          onChange={onChange}
        />,
      ),
    )

    fireEvent.click(screen.getByTestId("capability-scope-trigger"))
    await waitFor(() => {
      expect(screen.getByTestId("capability-scope-option-acme_corp")).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId("capability-scope-option-acme_corp"))
    expect(onChange).toHaveBeenCalledWith("acme_corp")

    // The query is the agent-scoped read with an empty trailing search term.
    expect(scopesMock).toHaveBeenCalledWith("agent-1", "account_id", { limit: 500 })
  })
})
