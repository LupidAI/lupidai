import { fireEvent, render, screen } from "@testing-library/react"
import { createRef, useState } from "react"
import { describe, expect, it } from "vitest"

import { CedarCodeEditor, tokenizeCedarLine, type CedarDiagnostic } from "@/components/policies/cedar-code-editor"

function Controlled({
  initial,
  mode = "enhanced",
  diagnostics,
  lineOffset,
}: {
  initial: string
  mode?: "auto" | "enhanced" | "plain"
  diagnostics?: CedarDiagnostic[]
  lineOffset?: number
}) {
  const [value, setValue] = useState(initial)
  return (
    <CedarCodeEditor
      id="policy-cedar-editor"
      name="policy-cedar-editor"
      aria-label="Cedar policy"
      data-testid="policy-cedar-editor"
      wrap="off"
      spellCheck={false}
      mode={mode}
      value={value}
      diagnostics={diagnostics}
      lineOffset={lineOffset}
      onChange={(e) => setValue(e.target.value)}
    />
  )
}

const POLICY = [
  "// allow reading",
  '@advice("require_hitl")',
  "permit (principal, action == Agentum::Action::\"http.get\", resource);",
  'forbid (principal, action, resource) when { context.url like "https://*" };',
].join("\n")

describe("tokenizeCedarLine", () => {
  it("round-trips the line and classifies permit / forbid / @advice / comments", () => {
    for (const line of POLICY.split("\n")) {
      expect(tokenizeCedarLine(line).map(t => t.text).join("")).toBe(line)
    }
    const kinds = (line: string) => tokenizeCedarLine(line).filter(t => t.kind !== "text").map(t => [t.kind, t.text])
    expect(kinds("// allow reading")).toEqual([["comment", "// allow reading"]])
    expect(kinds('@advice("require_hitl")')).toEqual([["advice", "@advice"], ["string", '"require_hitl"']])
    expect(kinds("permit (principal")[0]).toEqual(["permit", "permit"])
    expect(kinds("forbid (principal")[0]).toEqual(["forbid", "forbid"])
  })

  it("does not treat // inside a string as a comment", () => {
    const toks = tokenizeCedarLine('context.url like "https://*" // trailing')
    expect(toks.find(t => t.kind === "string")?.text).toBe('"https://*"')
    expect(toks.find(t => t.kind === "comment")?.text).toBe("// trailing")
  })

  it("marks other annotations separately from @advice", () => {
    expect(tokenizeCedarLine('@id("r1")')[0]).toEqual({ kind: "annotation", text: "@id" })
  })
})

describe("CedarCodeEditor", () => {
  it("keeps id, name, aria-label and test-id on the textarea and forwards the ref", () => {
    const ref = createRef<HTMLTextAreaElement>()
    render(
      <CedarCodeEditor
        ref={ref}
        mode="enhanced"
        id="policy-cedar-editor"
        name="policy-cedar-editor"
        aria-label="Cedar policy"
        data-testid="policy-cedar-editor"
        value="permit (principal, action, resource);"
        onChange={() => {}}
      />,
    )
    const ta = screen.getByTestId("policy-cedar-editor")
    expect(ta.tagName).toBe("TEXTAREA")
    expect(ta).toHaveAttribute("id", "policy-cedar-editor")
    expect(ta).toHaveAttribute("name", "policy-cedar-editor")
    expect(ta).toHaveAccessibleName("Cedar policy")
    expect(ref.current).toBe(ta)
    expect(document.querySelectorAll("textarea")).toHaveLength(1)
  })

  it("highlights permit, forbid, @advice and comments in the mirror", () => {
    render(<Controlled initial={POLICY} />)
    const hl = screen.getByTestId("cedar-editor-highlight")
    expect(hl.querySelector('[data-token="permit"]')).toHaveTextContent("permit")
    expect(hl.querySelector('[data-token="forbid"]')).toHaveTextContent("forbid")
    expect(hl.querySelector('[data-token="advice"]')).toHaveTextContent("@advice")
    expect(hl.querySelector('[data-token="comment"]')).toHaveTextContent("// allow reading")
    expect(hl.querySelector('[data-token="permit"]')?.className).toContain("--status-ok-fg")
    expect(hl.querySelector('[data-token="forbid"]')?.className).toContain("--status-danger-fg")
    expect(hl.querySelector('[data-token="advice"]')?.className).toContain("--status-warn-fg")
    expect(hl.querySelector('[data-token="comment"]')?.className).toContain("text-fg-tertiary")
  })

  it("updates the mirror and gutter as the user types", () => {
    render(<Controlled initial="permit (principal, action, resource);" />)
    const ta = screen.getByTestId("policy-cedar-editor")
    expect(screen.getByTestId("cedar-editor-gutter").children).toHaveLength(1)
    fireEvent.change(ta, { target: { value: "permit (principal, action, resource);\nforbid (principal, action, resource);\n" } })
    expect(screen.getByTestId("cedar-editor-gutter").children).toHaveLength(3)
    expect(screen.getByTestId("cedar-editor-highlight").querySelector('[data-token="forbid"]')).not.toBeNull()
  })

  it("numbers the gutter from lineOffset and marks diagnostics on the right line", () => {
    render(
      <Controlled
        initial={"a\nb\nc"}
        lineOffset={4}
        diagnostics={[{ line: 6, message: "unexpected token" }]}
      />,
    )
    const gutter = screen.getByTestId("cedar-editor-gutter")
    expect(Array.from(gutter.children).map(c => c.textContent)).toEqual(["5", "6", "7"])
    const marked = gutter.querySelector("[data-error-line]")
    expect(marked).toHaveAttribute("data-error-line", "6")
    expect(marked).toHaveAttribute("title", "unexpected token")
    // The error line is tinted in the mirror and described for screen readers.
    const lines = screen.getByTestId("cedar-editor-highlight").children
    expect(lines[1]).toHaveAttribute("data-error", "true")
    const ta = screen.getByTestId("policy-cedar-editor")
    expect(ta).toHaveAttribute("aria-invalid", "true")
    expect(ta).toHaveAccessibleDescription("Line 6: unexpected token")
  })

  it("syncs the mirror and gutter with the textarea scroll", () => {
    render(<Controlled initial={Array.from({ length: 80 }, (_, i) => `// line ${i}`).join("\n")} />)
    const ta = screen.getByTestId("policy-cedar-editor") as HTMLTextAreaElement
    ta.scrollTop = 90
    ta.scrollLeft = 12
    fireEvent.scroll(ta)
    expect(screen.getByTestId("cedar-editor-highlight").style.transform).toBe("translate(-12px, -90px)")
    expect(screen.getByTestId("cedar-editor-gutter").style.transform).toBe("translateY(-90px)")
  })

  it("falls back to a plain textarea under tests in auto mode, and when plain is forced", () => {
    const { unmount } = render(<Controlled initial="permit (principal, action, resource);" mode="auto" />)
    expect(screen.queryByTestId("cedar-editor-highlight")).not.toBeInTheDocument()
    expect(screen.getByTestId("policy-cedar-editor").tagName).toBe("TEXTAREA")
    unmount()
    render(<Controlled initial="x" mode="plain" />)
    expect(screen.queryByTestId("cedar-editor-gutter")).not.toBeInTheDocument()
  })

  it("handles a 5,000-character policy: one mirror line per line, quick re-render on a keystroke", () => {
    const rule = 'permit (principal, action == Agentum::Action::"http.get", resource) when { context.host == "api.example.com" };'
    const lines: string[] = []
    while (lines.join("\n").length < 5000) lines.push(rule)
    const big = lines.join("\n")
    expect(big.length).toBeGreaterThanOrEqual(5000)
    render(<Controlled initial={big} />)
    const ta = screen.getByTestId("policy-cedar-editor")
    expect(screen.getByTestId("cedar-editor-highlight").children).toHaveLength(lines.length)
    const t0 = performance.now()
    for (let i = 0; i < 20; i++) fireEvent.change(ta, { target: { value: big + "x".repeat(i + 1) } })
    const perKeystroke = (performance.now() - t0) / 20
    // Generous bound for slow CI/jsdom; in a browser this is ~1 ms.
    expect(perKeystroke).toBeLessThan(100)
    expect(screen.getByTestId("policy-cedar-editor")).toHaveValue(big + "x".repeat(20))
  })
})
