/**
 * P-7 — refused-flag lists must not wrap mid-flag, and a bin whose verbs all
 * refuse the identical flag set should show that note once, not repeated
 * under every verb.
 */
import { render, screen, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { CatalogBrowser } from "../catalog-browser"
import type { CatalogEntry, ShellCatalog } from "@/lib/shell-commands"

function entry(over: Partial<CatalogEntry> & { action: string; bin: string }): CatalogEntry {
  return {
    verb: null,
    tier: "low",
    catalog_tier: "low",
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

function catalog(entries: CatalogEntry[]): ShellCatalog {
  return { catalog_version: "v1", tool: "bash", tools: ["bash"], entries, bins: [] }
}

function noop() {}

describe("CatalogBrowser — flag notes (P-7)", () => {
  it("collapses an identical denied-flag set shared by every verb of a bin into one shared note", () => {
    const shared = ["--kubeconfig", "--as", "--token"]
    render(
      <CatalogBrowser
        catalog={catalog([
          entry({ action: "tool:bash:kubectl:get", bin: "kubectl", verb: "get", denied_flags: shared }),
          entry({ action: "tool:bash:kubectl:logs", bin: "kubectl", verb: "logs", denied_flags: shared }),
        ])}
        isLoading={false}
        error={null}
        canStage={false}
        staged={new Set()}
        allowedNow={new Set()}
        onToggle={noop}
      />,
    )
    const shared_note = screen.getByTestId("shell-catalog-shared-denied-kubectl")
    expect(shared_note).toHaveTextContent("--kubeconfig")
    expect(shared_note).toHaveTextContent("--as")
    // Per-verb flag notes no longer repeat the shared "Refused flags" line.
    expect(screen.queryByTestId("shell-catalog-flags-tool:bash:kubectl:get")).not.toBeInTheDocument()
    expect(screen.queryByTestId("shell-catalog-flags-tool:bash:kubectl:logs")).not.toBeInTheDocument()
  })

  it("keeps the per-verb note when denied-flag sets differ across verbs", () => {
    render(
      <CatalogBrowser
        catalog={catalog([
          entry({ action: "tool:bash:kubectl:get", bin: "kubectl", verb: "get", denied_flags: ["--kubeconfig"] }),
          entry({ action: "tool:bash:kubectl:exec", bin: "kubectl", verb: "exec", denied_flags: ["--as"] }),
        ])}
        isLoading={false}
        error={null}
        canStage={false}
        staged={new Set()}
        allowedNow={new Set()}
        onToggle={noop}
      />,
    )
    expect(screen.queryByTestId("shell-catalog-shared-denied-kubectl")).not.toBeInTheDocument()
    expect(screen.getByTestId("shell-catalog-flags-tool:bash:kubectl:get")).toHaveTextContent("--kubeconfig")
    expect(screen.getByTestId("shell-catalog-flags-tool:bash:kubectl:exec")).toHaveTextContent("--as")
  })

  it("renders each denied flag as its own non-wrapping token", () => {
    render(
      <CatalogBrowser
        catalog={catalog([
          entry({ action: "tool:bash:ss", bin: "ss", denied_flags: ["--relinquish-var", "-K"] }),
        ])}
        isLoading={false}
        error={null}
        canStage={false}
        staged={new Set()}
        allowedNow={new Set()}
        onToggle={noop}
      />,
    )
    const notes = screen.getByTestId("shell-catalog-flags-tool:bash:ss")
    const token = within(notes).getByText("--relinquish-var")
    expect(token.tagName).toBe("CODE")
    expect(token.className).toContain("whitespace-nowrap")
  })
})
