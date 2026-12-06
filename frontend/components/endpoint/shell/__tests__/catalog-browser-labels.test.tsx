/**
 * W5P-T7 — the command catalog must not print a binary name twice: a
 * one-command group shows the row label only (no `ash` header above
 * `ash  High`); a multi-command group keeps its header, and its verb-less
 * entry says what it covers instead of repeating the header.
 */
import { render, screen, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { CATALOG_SEARCH_PLACEHOLDER, CatalogBrowser } from "../catalog-browser"
import type { CatalogEntry, ShellCatalog } from "@/lib/shell-commands"

function entry(over: Partial<CatalogEntry> & { action: string; bin: string }): CatalogEntry {
  return {
    verb: null,
    tier: "high",
    catalog_tier: "high",
    tier_source: "catalog",
    hard_floor: false,
    catalogued: true,
    rationale: null,
    example_command: null,
    denied_flags: [],
    required_flags: [],
    refuses_arguments: false,
    ...over,
  }
}

function renderCatalog(entries: CatalogEntry[], canStage = true) {
  const catalog: ShellCatalog = { catalog_version: "v1", tool: "bash", tools: ["bash"], entries, bins: [] }
  return render(
    <CatalogBrowser
      catalog={catalog}
      isLoading={false}
      error={null}
      canStage={canStage}
      staged={new Set()}
      allowedNow={new Set()}
      onToggle={() => {}}
    />,
  )
}

describe("CatalogBrowser — no duplicated binary names (W5P-T7)", () => {
  it("a single-command group shows the name once, as the row label", () => {
    renderCatalog([entry({ action: "tool:bash:ash", bin: "ash", hard_floor: true })])
    const group = screen.getByTestId("shell-catalog-bin-ash")
    expect(screen.queryByTestId("shell-catalog-bin-header-ash")).not.toBeInTheDocument()
    expect(within(group).getAllByText("ash")).toHaveLength(1)
    expect(screen.getByTestId("shell-catalog-label-tool:bash:ash")).toHaveTextContent(/^ash$/)
    // The checkbox stays labelled by the row.
    expect(screen.getByLabelText("ash")).toBe(screen.getByTestId("shell-catalog-item-tool:bash:ash"))
  })

  it("a single-verb group drops the redundant header too", () => {
    renderCatalog([entry({ action: "tool:bash:systemctl:status", bin: "systemctl", verb: "status", tier: "low" })])
    expect(screen.queryByTestId("shell-catalog-bin-header-systemctl")).not.toBeInTheDocument()
    expect(screen.getByTestId("shell-catalog-label-tool:bash:systemctl:status")).toHaveTextContent("systemctl status")
  })

  it("a multi-command group keeps its header and qualifies the verb-less entry", () => {
    renderCatalog([
      entry({ action: "tool:bash:git", bin: "git" }),
      entry({ action: "tool:bash:git:log", bin: "git", verb: "log", tier: "low" }),
    ])
    expect(screen.getByTestId("shell-catalog-bin-header-git")).toHaveTextContent("git")
    expect(screen.getByTestId("shell-catalog-label-tool:bash:git")).toHaveTextContent("git with no sub-command")
    expect(screen.getByTestId("shell-catalog-label-tool:bash:git:log")).toHaveTextContent(/^git log$/)
  })

  it("the search box has an id and a name", () => {
    renderCatalog([entry({ action: "tool:bash:ls", bin: "ls" })])
    const search = screen.getByTestId("shell-catalog-search")
    expect(search).toHaveAttribute("id", "shell-catalog-search")
    expect(search).toHaveAttribute("name", "shell-catalog-search")
    expect(search).toHaveAccessibleName("Search commands")
  })

  it("uses a short search placeholder that fits the side panel (W6-T10)", () => {
    renderCatalog([entry({ action: "tool:bash:ls", bin: "ls" })])
    const search = screen.getByTestId("shell-catalog-search")
    expect(search).toHaveAttribute("placeholder", CATALOG_SEARCH_PLACEHOLDER)
    // ~234px at 14px Inter; the panel input is ~294px wide at 1440px.
    expect(CATALOG_SEARCH_PLACEHOLDER.length).toBeLessThanOrEqual(34)
  })
})
