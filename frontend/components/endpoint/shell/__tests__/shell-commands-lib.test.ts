/**
 * Task H — `lib/shell-commands.ts`: Cedar block helpers must match the
 * server generator (`endpoint_allow_commands.rs`) byte for byte, status /
 * copy mapping, and fail-closed schema parsing.
 */
import { describe, expect, it } from "vitest"

import {
  allowDryRunSchema,
  draftShellWarnings,
  findAllowedBlock,
  forbiddenShellActions,
  handWrittenShellPermits,
  humanAction,
  normalizeOverrideLookup,
  policyFingerprint,
  shellCatalogSchema,
  needsRiskAck,
  notAllowableCopy,
  observedCommandSchema,
  observedStatus,
  previewAllow,
  previewRemove,
  renderAllowedBlock,
  selfApprovalCopy,
  unanalyzableReasonCopy,
} from "@/lib/shell-commands"

const AGENT = "21a252e1-e6f2-4270-96b7-e73da7d5cda4"

describe("normalizeOverrideLookup (G-2)", () => {
  it("turns a bare command into a tool:bash: action id", () => {
    expect(normalizeOverrideLookup("journalctl")).toBe("tool:bash:journalctl")
  })

  it("turns a \"bin verb\" pair into a tool:bash:bin:verb action id", () => {
    expect(normalizeOverrideLookup("kubectl get")).toBe("tool:bash:kubectl:get")
  })

  it("ignores words beyond the verb", () => {
    expect(normalizeOverrideLookup("kubectl get pods")).toBe("tool:bash:kubectl:get")
  })

  it("collapses extra whitespace", () => {
    expect(normalizeOverrideLookup("  kubectl   get  ")).toBe("tool:bash:kubectl:get")
  })

  it("passes an already-prefixed tool: action id through unchanged", () => {
    expect(normalizeOverrideLookup("tool:bash:kubectl:get")).toBe("tool:bash:kubectl:get")
    expect(normalizeOverrideLookup("tool:bash:curl")).toBe("tool:bash:curl")
  })

  it("passes an empty string through unchanged", () => {
    expect(normalizeOverrideLookup("")).toBe("")
    expect(normalizeOverrideLookup("   ")).toBe("")
  })

  it("honours a non-default tool argument", () => {
    expect(normalizeOverrideLookup("get-process", "powershell")).toBe("tool:powershell:get-process")
  })
})

describe("renderAllowedBlock", () => {
  it("matches the server generator exactly", () => {
    // Literal copied from the Rust unit test in endpoint_allow_commands.rs.
    const expected = `// lupid:allowed-commands\npermit(\n    principal == Agentum::Agent::"${AGENT}",\n    action in [\n        Agentum::Action::"tool:bash:journalctl",\n        Agentum::Action::"tool:bash:uptime"\n    ],\n    resource\n);`
    expect(renderAllowedBlock(AGENT, ["tool:bash:journalctl", "tool:bash:uptime"])).toBe(expected)
  })
})

describe("previewAllow", () => {
  it("appends a block after a blank line, keeping live text byte for byte", () => {
    const live = 'permit(principal, action == Agentum::Action::"tool:bash", resource);'
    const p = previewAllow(live, AGENT, ["tool:bash:journalctl"])
    expect(p.mode).toBe("append")
    expect(p.removed).toBeNull()
    expect(p.proposed).toBe(`${live}\n\n${renderAllowedBlock(AGENT, ["tool:bash:journalctl"])}\n`)
  })

  it("merges into an existing generated block for the same agent", () => {
    const block = renderAllowedBlock(AGENT, ["tool:bash:uptime"])
    const live = `forbid(principal, action, resource) when { false };\n\n${block}\n// trailing note\n`
    const p = previewAllow(live, AGENT, ["tool:bash:journalctl", "tool:bash:uptime"])
    expect(p.mode).toBe("merge")
    expect(p.removed).toBe(block)
    expect(p.added).toBe(renderAllowedBlock(AGENT, ["tool:bash:uptime", "tool:bash:journalctl"]))
    expect(p.proposed.endsWith("// trailing note\n")).toBe(true)
  })

  it("does not merge a hand-edited block or another agent's block", () => {
    const edited = renderAllowedBlock(AGENT, ["tool:bash:uptime"]).replace("resource\n", "resource \n")
    expect(previewAllow(edited, AGENT, ["tool:bash:ls"]).mode).toBe("append")
    const other = renderAllowedBlock("00000000-0000-0000-0000-000000000000", ["tool:bash:uptime"])
    expect(previewAllow(other, AGENT, ["tool:bash:ls"]).mode).toBe("append")
  })
})

describe("previewRemove", () => {
  it("re-renders the block without the removed action", () => {
    const live = `x;\n\n${renderAllowedBlock(AGENT, ["tool:bash:uptime", "tool:bash:ls"])}\n`
    const r = previewRemove(live, AGENT, ["tool:bash:ls"])
    expect(r?.proposed).toBe(`x;\n\n${renderAllowedBlock(AGENT, ["tool:bash:uptime"])}\n`)
  })

  it("drops the whole block (inverse of append) when it empties", () => {
    const live = "x;\n"
    const appended = previewAllow(live, AGENT, ["tool:bash:ls"]).proposed
    expect(previewRemove(appended, AGENT, ["tool:bash:ls"])?.proposed).toBe("x;\n")
  })

  it("returns null without a managed block", () => {
    expect(previewRemove("permit(principal, action, resource);", AGENT, ["tool:bash:ls"])).toBeNull()
  })
})

describe("policy scans", () => {
  const live = [
    'permit(principal, action in [Agentum::Action::"tool:bash", Agentum::Action::"tool:bash:df"], resource);',
    '// permit(principal, action == Agentum::Action::"tool:bash:rm", resource);',
    'forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);',
    "",
    renderAllowedBlock(AGENT, ["tool:bash:uptime"]),
  ].join("\n")

  it("lists hand-written shell permits outside the managed block, ignoring comments", () => {
    expect(handWrittenShellPermits(live, AGENT)).toEqual(["tool:bash:df"])
    expect(findAllowedBlock(live, AGENT)?.actions).toEqual(["tool:bash:uptime"])
  })

  it("lists forbidden actions", () => {
    expect(forbiddenShellActions(live)).toEqual(["tool:bash:rm"])
  })
})

describe("copy + status", () => {
  it("humanizes action ids", () => {
    expect(humanAction("tool:bash:kubectl:get")).toBe("kubectl get")
    expect(humanAction("tool:bash:journalctl")).toBe("journalctl")
    expect(humanAction("tool:bash")).toContain("shell")
  })

  it("explains not-allowable reasons in plain words", () => {
    expect(notAllowableCopy("hard_floor")).toMatch(/Never allowed/)
    expect(notAllowableCopy("unknown_tier")).toMatch(/ask an admin to classify/)
    expect(notAllowableCopy("forbidden_by_policy")).toMatch(/forbid/)
  })

  describe("unanalyzableReasonCopy — combined `..`/`/dev/` reason", () => {
    const COMBINED_REASON =
      "unanalyzable shell command: argument has a `..` component or names a path under /dev/ (only /dev/null)"

    it("tells the operator to use an absolute path when the command has a `..` component", () => {
      const copy = unanalyzableReasonCopy(COMBINED_REASON, "cat ../secret")
      expect(copy.message).toMatch(/\.\./)
      expect(copy.hint).toMatch(/absolute path/i)
      expect(copy.hint).not.toMatch(/never readable/i)
    })

    it("still catches a `..` component buried deeper in the path", () => {
      const copy = unanalyzableReasonCopy(COMBINED_REASON, "cat logs/../../x")
      expect(copy.hint).toMatch(/absolute path/i)
    })

    it("keeps the device/proc message when there is no `..` component", () => {
      const copy = unanalyzableReasonCopy(COMBINED_REASON, "cat /dev/stdin")
      expect(copy.message).toMatch(/device or \/proc path/i)
      expect(copy.hint).toMatch(/never readable/i)
    })

    it("falls back to the device/proc message when no command text is available", () => {
      const copy = unanalyzableReasonCopy(COMBINED_REASON)
      expect(copy.message).toMatch(/device or \/proc path/i)
    })
  })

  const base = {
    agent_id: AGENT, action: "tool:bash:ls", tool: "bash", bin: "ls", verb: null, count: 1,
    last_seen: "2026-10-07T00:00:00Z", example_command_redacted: "ls", tier: "low", tier_source: "catalog",
    hard_floor: false, catalog_example: "ls",
  }

  it("derives status from the live verdict and counts", () => {
    const mk = (extra: Record<string, unknown>) => observedCommandSchema.parse({ ...base, ...extra })
    const counts = { allowed: 0, denied: 0, would_block: 0, forbid: 0 }
    expect(observedStatus(mk({ counts, current_verdict: { decision: "allow" } }))).toBe("allowed")
    expect(observedStatus(mk({ counts, current_verdict: { decision: "deny", deny_kind: "forbid" } }))).toBe("forbidden")
    // m-8: status follows the CURRENT posture + tier, not historical counts.
    const dd = { decision: "deny", deny_kind: "default_deny" }
    expect(observedStatus(mk({ counts: { ...counts, would_block: 2 }, current_verdict: dd }))).toBe("blocked")
    expect(observedStatus(mk({ counts, current_verdict: dd }), "observe")).toBe("would_block")
    expect(observedStatus(mk({ counts, tier: "medium", current_verdict: dd }), "observe")).toBe("would_block")
    expect(observedStatus(mk({ counts, tier: "high", current_verdict: dd }), "observe")).toBe("would_block")
    expect(observedStatus(mk({ counts, tier: "spicy", current_verdict: dd }), "observe")).toBe("would_block")
    expect(observedStatus(mk({ counts: { ...counts, denied: 2 }, current_verdict: { decision: "deny", deny_kind: "default_deny" } }))).toBe("blocked")
    expect(observedStatus(mk({ counts, hard_floor: true, current_verdict: null }))).toBe("never")
  })

  it("Observe is audit-only: every deny reads as would_block, whatever its tier or kind (R01)", () => {
    const mk = (extra: Record<string, unknown>) => observedCommandSchema.parse({ ...base, ...extra })
    const counts = { allowed: 0, denied: 1, would_block: 0, forbid: 0 }
    const dd = { decision: "deny", deny_kind: "default_deny" }
    for (const [bin, verb] of [["git", "log"], ["kubectl", "get"], ["env", null], ["printenv", null], ["jq", null]] as const) {
      const action = verb ? `tool:bash:${bin}:${verb}` : `tool:bash:${bin}`
      expect(observedStatus(mk({ action, bin, verb, tier: "medium", counts, current_verdict: dd }), "observe")).toBe("would_block")
    }
    expect(observedStatus(mk({ counts, current_verdict: { decision: "deny", deny_kind: "forbid" } }), "observe")).toBe("would_block")
    expect(observedStatus(mk({ counts, hard_floor: true, current_verdict: null }), "observe")).toBe("would_block")
    expect(observedStatus(mk({ counts, current_verdict: { decision: "allow" } }), "observe")).toBe("allowed")
  })

  it("fails closed: missing `allowable` is false, unknown tier strings read as unknown", () => {
    const r = observedCommandSchema.parse({ ...base, tier: "spicy", counts: { allowed: 0, denied: 0, would_block: 0, forbid: 0 }, current_verdict: null })
    expect(r.allowable).toBe(false)
    expect(r.tier).toBe("unknown")
    expect(needsRiskAck([r.tier])).toBe(true)
    expect(needsRiskAck(["low", "low"])).toBe(false)
  })
})


const CATALOG = shellCatalogSchema.parse({
  catalog_version: "2026-10-07.4", tool: "bash", tools: ["bash"], bins: [],
  entries: [
    { action: "tool:bash:curl", bin: "curl", verb: null, tier: "high", catalog_tier: "high", tier_source: "catalog", hard_floor: true, catalogued: true, rationale: "net", example_command: null },
    { action: "tool:bash:kubectl:exec", bin: "kubectl", verb: "exec", tier: "high", catalog_tier: "high", tier_source: "catalog", hard_floor: true, catalogued: true, rationale: "x", example_command: null },
    { action: "tool:bash:journalctl", bin: "journalctl", verb: null, tier: "low", catalog_tier: "low", tier_source: "catalog", hard_floor: false, catalogued: true, rationale: "r", example_command: "journalctl --no-pager" },
  ],
})

describe("m-10 draft warnings (catalog-driven, H3)", () => {
  const text = [
    'permit(principal, action in [Agentum::Action::"tool:bash:curl", Agentum::Action::"tool:bash:kubectl:exec", Agentum::Action::"tool:bash:journalctl", Agentum::Action::"tool:bash:docker:run"], resource);',
    'permit(principal, action == Agentum::Action::"tool:bash:*", resource);',
    'forbid(principal, action == Agentum::Action::"tool:bash:sudo", resource);',
    '// permit(principal, action == Agentum::Action::"tool:bash:python3", resource);',
  ].join("\n")

  it("flags catalog hard floors, wildcards and uncatalogued commands in permits only", () => {
    expect(draftShellWarnings(text, CATALOG)).toMatchObject({
      hardFloor: ["tool:bash:curl", "tool:bash:kubectl:exec"],
      wildcards: ["tool:bash:*"],
      uncatalogued: ["tool:bash:docker:run"],
      catalogUnavailable: false,
      // UX-21: a hand-written wildcard is an error, labelled in words.
      wildcardLabels: ["Any command (via bash)"],
      wildcardSeverity: "error",
      severity: "error",
    })
  })

  it("warns (never passes) when the catalog is unavailable", () => {
    const w = draftShellWarnings(text, null)
    expect(w.catalogUnavailable).toBe(true)
    expect(w.wildcards).toEqual(["tool:bash:*"])
  })
})

describe("policyFingerprint", () => {
  it("matches the server: hex sha256 of the text, or 'absent'", async () => {
    expect(await policyFingerprint(null)).toBe("absent")
    expect(await policyFingerprint("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  })
})

// Task M #8: the dry-run schema requires exactly what the Rust
// `AllowCommandsDryRunResponse` always serialises (fail-closed parse).
describe("allowDryRunSchema (Task M)", () => {
  const full = {
    dry_run: true,
    expected_state: "applied",
    self_approvable: true,
    self_approval_reason: null,
    will_self_approve: true,
    will_self_approve_blocker: null,
    added_actions: ["tool:bash:uptime"],
    cedar_diff: { mode: "append", base_policy_sha256: "absent", proposed_policy_sha256: "ab", added: "x" },
    proposed_policy: "x\n",
    policy_warnings: [],
    catalog_version: "2026-10-08.3",
  }
  it("accepts the Rust wire shape (removed is omitted unless merging)", () => {
    expect(allowDryRunSchema.safeParse(full).success).toBe(true)
    expect(allowDryRunSchema.safeParse({ ...full, cedar_diff: { ...full.cedar_diff, mode: "merge", removed: "y" } }).success).toBe(true)
  })
  it.each([
    "will_self_approve",
    "will_self_approve_blocker",
    "self_approval_reason",
    "proposed_policy",
    "policy_warnings",
    "catalog_version",
  ])("rejects a body without %s", key => {
    const body: Record<string, unknown> = { ...full }
    delete body[key]
    expect(allowDryRunSchema.safeParse(body).success).toBe(false)
  })
  it("requires both policy fingerprints", () => {
    const { proposed_policy_sha256: _p, ...noProposed } = full.cedar_diff
    expect(allowDryRunSchema.safeParse({ ...full, cedar_diff: noProposed }).success).toBe(false)
    const { base_policy_sha256: _b, ...noBase } = full.cedar_diff
    expect(allowDryRunSchema.safeParse({ ...full, cedar_diff: noBase }).success).toBe(false)
  })
})

describe("selfApprovalCopy (Task M)", () => {
  it("explains the new blockers", () => {
    expect(selfApprovalCopy("chain_risk_action")).toMatch(/git|kubectl|environment/i)
    expect(selfApprovalCopy("no_active_approval_key")).toMatch(/approval key/i)
    expect(selfApprovalCopy("internal_error")).toMatch(/couldn't check/i)
  })
})

describe("unanalyzableReasonCopy — R91/R96 parser reasons", () => {
  it("labels the jq env read specifically, not as a `$` substitution", () => {
    const copy = unanalyzableReasonCopy(
      "unanalyzable shell command: jq filter reads the process environment (env / $ENV)",
      "jq -n env",
    )
    expect(copy.message).toMatch(/jq filter reads the process environment/)
    expect(copy.message).not.toMatch(/variable or command substitution/)
    expect(copy.syntax).toBe(false)
  })

  it("shows other jq and kubectl Secrets reasons verbatim", () => {
    expect(
      unanalyzableReasonCopy(
        "unanalyzable shell command: jq -f/--from-file reads the filter from a file (cannot be analyzed)",
      ).message,
    ).toMatch(/^Jq -f\/--from-file reads the filter from a file/)
    expect(
      unanalyzableReasonCopy(
        "unanalyzable shell command: kubectl verb collides with a reserved Secrets action name",
      ).message,
    ).toMatch(/reserved Secrets action name/)
  })
})
