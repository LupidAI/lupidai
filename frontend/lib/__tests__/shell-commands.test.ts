/**
 * UX-21 / W4-T3 — shell wildcards never render as a bare "*", forbids say
 * what they block and when, and the product's own default posture is a
 * notice rather than an error.
 */
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"

import {
  DEFAULT_SHELL_WILDCARDS,
  actionCovers,
  allowForbidOverlap,
  describeAction,
  draftShellWarnings,
  forbiddenShellRules,
  humanAction,
  isWildcardAction,
  summarizeWildcards,
  type ShellCatalog,
} from "@/lib/shell-commands"

const AGENT = "21a252e1-e6f2-4270-96b7-e73da7d5cda4"

/** The real endpoint default policy, rendered the way the server does. */
const DEFAULT_POLICY = readFileSync(
  join(__dirname, "../../../crates/agentum-policy-bundle/src/templates/endpoint_default.cedar"),
  "utf8",
).replaceAll("<AGENT_ID>", AGENT)

const CATALOG: ShellCatalog = {
  catalog_version: "v1",
  tool: "bash",
  tools: ["bash"],
  bins: [],
  entries: [
    {
      action: "tool:bash:journalctl", bin: "journalctl", verb: null, tier: "low", catalog_tier: "low",
      tier_source: "catalog", hard_floor: false, catalogued: true, rationale: null, example_command: null,
      denied_flags: [], required_flags: [], refuses_arguments: false,
    },
  ],
}

describe("describeAction / humanAction — wildcard labels", () => {
  it("labels a whole-tool wildcard as 'Any command (via <tool>)'", () => {
    expect(describeAction("tool:Bash:*")).toEqual({
      label: "Any command (via Bash)",
      shortLabel: "Any command",
      wildcard: true,
      tool: "Bash",
    })
    expect(humanAction("tool:Bash:*")).toBe("Any command (via Bash)")
    expect(humanAction("tool:exec_command:*")).toBe("Any command (via exec_command)")
  })

  it("labels program and remote-hop wildcards in words", () => {
    expect(humanAction("tool:bash:kubectl:*")).toBe("Any kubectl command (via bash)")
    expect(humanAction("tool:bash:@ssm:*")).toBe("Any command run over ssm (via bash)")
    expect(humanAction("tool:bash:@ssm:@ssh:*")).toBe("Any command run over ssm → ssh (via bash)")
    expect(describeAction("tool:bash:kubectl:*").shortLabel).toBe("Any kubectl command")
  })

  it("never returns a bare '*' for any wildcard shape", () => {
    for (const a of [
      ...DEFAULT_SHELL_WILDCARDS,
      "tool:bash:kubectl:*",
      "tool:bash:kube*",
      "tool:*",
      "tool:bash:@ssm:*",
    ]) {
      const d = describeAction(a)
      expect(d.wildcard).toBe(true)
      expect(d.label).not.toBe("*")
      expect(d.label).not.toMatch(/^\*|\s\*$/)
      expect(d.shortLabel).not.toBe("*")
    }
    expect(humanAction("tool:bash:kube*")).toBe("Commands matching “kube*” (via bash)")
  })

  it("keeps concrete commands and the base shell unchanged", () => {
    expect(describeAction("tool:bash:kubectl:get")).toEqual({
      label: "kubectl get", shortLabel: "kubectl get", wildcard: false, tool: "bash",
    })
    expect(humanAction("tool:bash:journalctl")).toBe("journalctl")
    expect(humanAction("tool:bash")).toBe("bash (the shell itself)")
    expect(humanAction("prompt")).toBe("prompt")
    expect(isWildcardAction("tool:bash:journalctl")).toBe(false)
    expect(isWildcardAction("tool:bash:*")).toBe(true)
  })

  it("summarises the five default umbrellas as one phrase", () => {
    expect(summarizeWildcards([...DEFAULT_SHELL_WILDCARDS])).toBe(
      "Any command via bash, Bash, shell, exec_command or run_shell_command",
    )
    expect(summarizeWildcards(["tool:Bash:*"])).toBe("Any command via Bash")
    expect(summarizeWildcards(["tool:Bash:*", "tool:bash:kubectl:*"])).toBe(
      "Any command via Bash; Any kubectl command (via bash)",
    )
  })
})

describe("actionCovers / allowForbidOverlap", () => {
  it("a wildcard covers every id under its prefix, case-sensitively", () => {
    expect(actionCovers("tool:bash:*", "tool:bash:kubectl:get")).toBe(true)
    expect(actionCovers("tool:bash:kubectl:*", "tool:bash:kubectl:get")).toBe(true)
    expect(actionCovers("tool:bash:kubectl:*", "tool:bash:journalctl")).toBe(false)
    expect(actionCovers("tool:Bash:*", "tool:bash:ls")).toBe(false)
    expect(actionCovers("tool:bash:ls", "tool:bash:ls")).toBe(true)
    expect(actionCovers("tool:bash:ls", "tool:bash:ls:x")).toBe(false)
  })

  it("detects an allow and a forbid that can match the same command", () => {
    expect(allowForbidOverlap(["tool:bash:*"], ["tool:bash:rm"])).toBe(true)
    expect(allowForbidOverlap(["tool:bash:rm"], ["tool:bash:*"])).toBe(true)
    expect(allowForbidOverlap(["tool:bash:ls"], ["tool:bash:rm"])).toBe(false)
    expect(allowForbidOverlap([], ["tool:bash:*"])).toBe(false)
  })
})

describe("forbiddenShellRules", () => {
  it("reads the default floor forbid as a reason, not '*'", () => {
    const rules = forbiddenShellRules(DEFAULT_POLICY)
    expect(rules).toHaveLength(1)
    const [r] = rules
    expect(r.actions).toEqual([...DEFAULT_SHELL_WILDCARDS])
    expect(r.conditional).toBe(true)
    expect(r.floorCodes).toHaveLength(19)
    expect(r.reason).toBe(
      "when a built-in safety check trips: sensitive paths, inline code, writing output to a file and 16 more",
    )
  })

  it("keeps unconditional concrete forbids with no reason, and skips base tool ids", () => {
    const rules = forbiddenShellRules(
      [
        'forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);',
        'forbid(principal, action == Agentum::Action::"tool:bash", resource);',
        'forbid(principal, action == Agentum::Action::"tool:bash:curl", resource) unless { context.trusted };',
        '// forbid(principal, action == Agentum::Action::"tool:bash:ls", resource);',
      ].join("\n"),
    )
    expect(rules).toEqual([
      { actions: ["tool:bash:rm"], conditional: false, reason: null, floorCodes: [] },
      { actions: ["tool:bash:curl"], conditional: true, reason: "unless the rule's exception applies", floorCodes: [] },
    ])
  })
})

describe("draftShellWarnings — severity", () => {
  it("the untouched default policy's five wildcard permits are a notice with human labels", () => {
    const w = draftShellWarnings(DEFAULT_POLICY, CATALOG)
    expect(w.wildcards).toEqual([...DEFAULT_SHELL_WILDCARDS].sort())
    expect(w.wildcardSeverity).toBe("notice")
    expect(w.severity).toBe("notice")
    expect(w.wildcardLabels).toContain("Any command (via Bash)")
    expect(w.wildcardLabels.every(l => l !== "*")).toBe(true)
    expect(w.items).toHaveLength(1)
    expect(w.items[0]).toMatchObject({ kind: "wildcard", severity: "notice" })
    expect(w.items[0].message).toMatch(/^All shell commands are allowed \(default posture\): Any command via /)
  })

  it("a default policy with an extra concrete grant stays a notice for the wildcards", () => {
    const text = `${DEFAULT_POLICY}\npermit(principal, action == Agentum::Action::"tool:bash:journalctl", resource);`
    const w = draftShellWarnings(text, CATALOG)
    expect(w.wildcardSeverity).toBe("notice")
    expect(w.severity).toBe("notice")
  })

  it("any other wildcard is an error", () => {
    // A hand-added wildcard on top of the default posture.
    const extra = `${DEFAULT_POLICY}\npermit(principal, action == Agentum::Action::"tool:bash:kubectl:*", resource);`
    expect(draftShellWarnings(extra, CATALOG).wildcardSeverity).toBe("error")
    // A single hand-written whole-tool wildcard.
    const single = 'permit(principal, action == Agentum::Action::"tool:bash:*", resource);'
    const ws = draftShellWarnings(single, CATALOG)
    expect(ws.wildcardSeverity).toBe("error")
    expect(ws.items[0]).toMatchObject({ kind: "wildcard", severity: "error", labels: ["Any command (via bash)"] })
    // The default list, but conditional.
    const cond = DEFAULT_POLICY.replace(
      /(Agentum::Action::"tool:run_shell_command:\*"\n {4}\],\n {4}resource\n\))(;)/,
      "$1 when { context.trusted }$2",
    )
    expect(cond).not.toBe(DEFAULT_POLICY)
    expect(draftShellWarnings(cond, CATALOG).wildcardSeverity).toBe("error")
    // The default list with one umbrella removed is no longer the default.
    const trimmed = DEFAULT_POLICY.replace(',\n        Agentum::Action::"tool:run_shell_command:*"\n    ],\n    resource\n);', '\n    ],\n    resource\n);')
    expect(trimmed).not.toBe(DEFAULT_POLICY)
    expect(draftShellWarnings(trimmed, CATALOG).wildcardSeverity).toBe("error")
  })

  it("no wildcards → no wildcard severity; other risks are errors", () => {
    const w = draftShellWarnings('permit(principal, action == Agentum::Action::"tool:bash:docker:run", resource);', CATALOG)
    expect(w.wildcardSeverity).toBeNull()
    expect(w.severity).toBe("error")
    expect(w.items.map(i => [i.kind, i.severity])).toEqual([["uncatalogued", "error"]])
    expect(draftShellWarnings('permit(principal, action == Agentum::Action::"tool:bash:journalctl", resource);', CATALOG).severity).toBeNull()
  })
})
