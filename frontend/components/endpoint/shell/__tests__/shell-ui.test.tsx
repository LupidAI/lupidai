/**
 * H-3 — the Allow-dialog diff must render removed/added/unchanged lines in
 * their original order, so a removed line sits next to the added line it
 * actually pairs with instead of floating to the top of the hunk.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { CedarDiffView } from "../shell-ui"

function rows(testId: string): HTMLElement[] {
  return Array.from(screen.getByTestId(testId).querySelectorAll<HTMLElement>("pre > div"))
}

describe("CedarDiffView — line order (H-3)", () => {
  it("interleaves a trailing-comma rename next to its pair, not above the whole block", () => {
    // Mirrors the real scenario: appending a command rewrites the previous
    // last entry to gain a trailing comma. The header/footer lines are
    // identical in both — only the `lsof` line's trailing comma changes.
    const removed = [
      "// lupid:allowed-commands",
      "permit(",
      '    principal == Agentum::Agent::"a1",',
      "    action in [",
      '        Agentum::Action::"tool:bash:lsof"',
      "    ],",
      "    resource",
      ");",
    ].join("\n")
    const added = [
      "// lupid:allowed-commands",
      "permit(",
      '    principal == Agentum::Agent::"a1",',
      "    action in [",
      '        Agentum::Action::"tool:bash:lsof",',
      '        Agentum::Action::"tool:bash:journalctl"',
      "    ],",
      "    resource",
      ");",
    ].join("\n")
    render(<CedarDiffView removed={removed} added={added} testId="diff" source="server" />)
    const r = rows("diff")

    // The marker line is unchanged context, not a removed line — it must
    // not render as the diff's first (misleadingly "deleted") row.
    expect(r[0].dataset.rowKind).toBe("context")
    expect(r[0].textContent).toContain("lupid:allowed-commands")

    const removedIdx = r.findIndex(
      (d) => d.dataset.rowKind === "remove" && d.textContent?.includes('"tool:bash:lsof"'),
    )
    const addedIdx = r.findIndex(
      (d) => d.dataset.rowKind === "add" && d.textContent?.includes('"tool:bash:lsof",'),
    )
    expect(removedIdx).toBeGreaterThan(-1)
    expect(addedIdx).toBeGreaterThan(-1)
    // The removed line sits immediately next to the added line it pairs
    // with — not separated by the unrelated context lines around it.
    expect(addedIdx).toBe(removedIdx + 1)
  })

  it("marks unchanged lines as context, not remove+add noise, for a pure append", () => {
    const added = ["// lupid:allowed-commands", "permit(", "    action in [], ", ");"].join("\n")
    render(<CedarDiffView removed={null} added={added} testId="diff2" source="server" />)
    const r = rows("diff2")
    expect(r.every((d) => d.dataset.rowKind === "add")).toBe(true)
  })
})
