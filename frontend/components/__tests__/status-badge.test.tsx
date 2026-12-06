import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { Chip, CountChip, chipToneIntent } from "@/components/chip"
import { Badge } from "@/components/ui/badge"
import { StatusBadge } from "@/components/ui/status-badge"
import {
  SEV,
  SEVERITY_CLASSES,
  SEVERITY_LABELS,
  SEVERITY_LEVELS,
  SEVERITY_SCALE,
  STATUS_CLASSES,
  STATUS_LABELS,
  severityClasses,
} from "@/components/alerts/severity-styles"
import { INTENT_STYLES } from "@/lib/status"

describe("StatusBadge", () => {
  it("resolves label, intent and icon from a domain value", () => {
    render(<StatusBadge domain="device_state" value="stale_policy" data-testid="sb" />)
    const el = screen.getByTestId("sb")
    expect(el).toHaveTextContent("Policy out of date")
    expect(el).toHaveAttribute("data-intent", "warn")
    expect(el).toHaveAttribute("data-value", "stale_policy")
    expect(el.querySelector("svg")).not.toBeNull()
  })

  it("forwards data-testid via either prop", () => {
    render(
      <>
        <StatusBadge intent="ok" label="Fine" testId="via-prop" />
        <StatusBadge intent="ok" label="Fine" data-testid="via-attr" />
      </>,
    )
    expect(screen.getByTestId("via-prop")).toBeInTheDocument()
    expect(screen.getByTestId("via-attr")).toBeInTheDocument()
  })

  it("uses sans, sentence case, rounded-full — never mono or uppercase", () => {
    render(<StatusBadge domain="outcome" value="would_block" testId="sb" />)
    const el = screen.getByTestId("sb")
    expect(el).toHaveTextContent("Would block")
    expect(el.className).toMatch(/\bfont-sans\b/)
    expect(el.className).toMatch(/\brounded-full\b/)
    expect(el.className).toMatch(/\btext-meta\b/)
    expect(el.className).not.toMatch(/\bfont-mono\b/)
    expect(el.className).not.toMatch(/(^|\s)uppercase\b/)
  })

  it("renders critical severity solid by default and high as soft", () => {
    render(
      <>
        <StatusBadge domain="severity" value="crit" testId="crit" />
        <StatusBadge domain="severity" value="warning" testId="high" />
      </>,
    )
    expect(screen.getByTestId("crit")).toHaveTextContent("Critical")
    expect(screen.getByTestId("crit")).toHaveAttribute("data-variant", "solid")
    expect(screen.getByTestId("high")).toHaveTextContent("High")
    expect(screen.getByTestId("high")).toHaveAttribute("data-variant", "soft")
  })

  it("only honours solid for danger / warn / pending", () => {
    render(
      <>
        <StatusBadge intent="ok" label="Live" variant="solid" testId="ok" />
        <StatusBadge intent="danger" label="Down" variant="solid" testId="danger" />
      </>,
    )
    expect(screen.getByTestId("ok")).toHaveAttribute("data-variant", "soft")
    expect(screen.getByTestId("danger")).toHaveAttribute("data-variant", "solid")
  })

  it("dot variant renders a dot instead of an icon", () => {
    render(<StatusBadge domain="alert_status" value="open" variant="dot" testId="dot" />)
    const el = screen.getByTestId("dot")
    expect(el.querySelector("svg")).toBeNull()
    expect(el.querySelector("span[aria-hidden]")).not.toBeNull()
    expect(el).toHaveTextContent("Open")
  })

  it("explicit intent / label override the lookup; unknown values are neutral", () => {
    render(
      <>
        <StatusBadge domain="outcome" value="allowed" intent="warn" label="Allowed (observe)" testId="o" />
        <StatusBadge domain="device_state" value="hibernating" testId="u" />
      </>,
    )
    expect(screen.getByTestId("o")).toHaveAttribute("data-intent", "warn")
    expect(screen.getByTestId("o")).toHaveTextContent("Allowed (observe)")
    expect(screen.getByTestId("u")).toHaveAttribute("data-intent", "neutral")
    expect(screen.getByTestId("u")).toHaveTextContent("Hibernating")
  })

  it("never puts the raw enum in a tooltip; it lives only in data-value", () => {
    render(
      <>
        <StatusBadge domain="device_state" value="stale_policy" testId="d" />
        <StatusBadge domain="outcome" value="deny_cedar_policy" testId="o" />
        <StatusBadge domain="device_state" value="stale_policy" title="Last bundle 2h ago" testId="t" />
      </>,
    )
    expect(screen.getByTestId("d")).not.toHaveAttribute("title")
    expect(screen.getByTestId("d")).toHaveAttribute("data-value", "stale_policy")
    expect(screen.getByTestId("o")).not.toHaveAttribute("title")
    expect(screen.getByTestId("t")).toHaveAttribute("title", "Last bundle 2h ago")
  })

  it("keeps leading-4 next to text-meta so sm is 20px tall", () => {
    render(<StatusBadge intent="ok" label="Fine" testId="sb" />)
    const cls = screen.getByTestId("sb").className
    expect(cls).toMatch(/\btext-meta\b/)
    expect(cls).toMatch(/\bleading-4\b/)
    expect(cls).toMatch(/\bh-5\b/)
  })

  it("icon={null} hides the icon but keeps a dot", () => {
    render(<StatusBadge intent="info" label="Note" icon={null} testId="n" />)
    expect(screen.getByTestId("n").querySelector("svg")).toBeNull()
  })
})

describe("Chip", () => {
  it("keeps its API and passes through test-ids and attributes", () => {
    render(
      <Chip tone="danger" withDot title="t" data-testid="chip" data-value="x">
        Blocked
      </Chip>,
    )
    const el = screen.getByTestId("chip")
    expect(el).toHaveTextContent("Blocked")
    expect(el).toHaveAttribute("title", "t")
    expect(el).toHaveAttribute("data-value", "x")
    expect(el).toHaveAttribute("data-tone", "danger")
    expect(el.querySelector("span[aria-hidden]")).not.toBeNull()
  })

  it("defaults to sans, sentence case, rounded-full", () => {
    render(<Chip data-testid="chip">Label</Chip>)
    const cls = screen.getByTestId("chip").className
    expect(cls).toMatch(/\bfont-sans\b/)
    expect(cls).toMatch(/\bnormal-case\b/)
    expect(cls).toMatch(/\brounded-full\b/)
    expect(cls).toMatch(/\bfont-medium\b/)
    expect(cls).not.toMatch(/\bfont-mono\b/)
    expect(cls).not.toMatch(/\btracking-mono\b/)
  })

  it("leading-4 survives cn() after text-meta (20px tall like Badge / StatusBadge)", () => {
    render(
      <>
        <Chip data-testid="default">Label</Chip>
        <Chip variant="code" data-testid="code">abc</Chip>
        <Chip density="comfortable" data-testid="comfortable">Label</Chip>
      </>,
    )
    for (const id of ["default", "code", "comfortable"]) {
      const cls = screen.getByTestId(id).className
      expect(cls, id).toMatch(/\btext-meta\b/)
      expect(cls, id).toMatch(/\bleading-4\b/)
    }
    expect(screen.getByTestId("default").className).toMatch(/\bmin-h-5\b/)
  })

  it("variant=code is mono and normal case", () => {
    render(<Chip variant="code" data-testid="chip">r06-25095fa5</Chip>)
    const cls = screen.getByTestId("chip").className
    expect(cls).toMatch(/\bfont-mono\b/)
    expect(cls).toMatch(/\bnormal-case\b/)
    expect(cls).not.toMatch(/\bfont-sans\b/)
  })

  it("maps tones onto status intents", () => {
    expect(chipToneIntent("ok")).toBe("ok")
    expect(chipToneIntent("warn")).toBe("warn")
    expect(chipToneIntent("danger")).toBe("danger")
    expect(chipToneIntent("info")).toBe("info")
    expect(chipToneIntent("muted")).toBe("neutral")
    expect(chipToneIntent("neutral")).toBe("neutral")
    expect(chipToneIntent("pending")).toBe("pending")
    render(
      <>
        <Chip tone="ok" data-testid="ok">a</Chip>
        <Chip tone="danger" data-testid="danger">b</Chip>
      </>,
    )
    expect(screen.getByTestId("ok").className).toContain(INTENT_STYLES.ok.fg)
    expect(screen.getByTestId("danger").className).toContain(INTENT_STYLES.danger.fg)
  })

  it("lets consumer classes win", () => {
    render(<Chip tone="ok" className="text-foreground" data-testid="chip">a</Chip>)
    expect(screen.getByTestId("chip").className).not.toContain(INTENT_STYLES.ok.fg)
    expect(screen.getByTestId("chip").className).toMatch(/\btext-foreground\b/)
  })

  it("ghost renders plain text with the tone colour", () => {
    render(<Chip ghost tone="warn" data-testid="g">x</Chip>)
    const cls = screen.getByTestId("g").className
    expect(cls).toContain(INTENT_STYLES.warn.fg)
    expect(cls).not.toMatch(/\bborder\b/)
  })

  it("CountChip renders count + label", () => {
    render(<CountChip count={3} label="silent" tone="warn" data-testid="cc" />)
    expect(screen.getByTestId("cc")).toHaveTextContent("3silent")
  })
})

describe("Badge", () => {
  it("is rounded-full, sans and normal case; variant names still work", () => {
    render(
      <>
        <Badge data-testid="default">a</Badge>
        <Badge variant="secondary" data-testid="secondary">b</Badge>
        <Badge variant="destructive" data-testid="destructive">c</Badge>
        <Badge variant="outline" data-testid="outline">d</Badge>
        <Badge variant="ghost" data-testid="ghost">e</Badge>
        <Badge variant="ok" data-testid="ok">f</Badge>
      </>,
    )
    for (const id of ["default", "secondary", "destructive", "outline", "ghost", "ok"]) {
      const cls = screen.getByTestId(id).className
      expect(cls, id).toMatch(/\brounded-full\b/)
      expect(cls, id).toMatch(/\bfont-sans\b/)
      expect(cls, id).toMatch(/\bnormal-case\b/)
    }
    expect(screen.getByTestId("destructive").className).toContain(INTENT_STYLES.danger.fg)
    expect(screen.getByTestId("ok").className).toContain(INTENT_STYLES.ok.fg)
  })
})

describe("severity-styles", () => {
  it("one 5-level palette; critical solid, high soft danger, medium warn, low neutral, info info", () => {
    expect(SEVERITY_SCALE.critical).toContain(INTENT_STYLES.danger.solid)
    expect(SEVERITY_SCALE.high).toContain(INTENT_STYLES.danger.bg)
    expect(SEVERITY_SCALE.medium).toContain(INTENT_STYLES.warn.bg)
    expect(SEVERITY_SCALE.low).toContain(INTENT_STYLES.neutral.bg)
    expect(SEVERITY_SCALE.info).toContain(INTENT_STYLES.info.bg)
  })

  it("never green", () => {
    for (const level of SEVERITY_LEVELS) {
      expect(SEVERITY_SCALE[level]).not.toContain("--status-ok")
      expect(SEV[level].dot).not.toContain("--status-ok")
      expect(SEV[level].badge).not.toContain("--status-ok")
    }
  })

  it("keeps legacy keys as aliases through normalizeSeverity", () => {
    expect(SEVERITY_CLASSES.warning).toBe(SEVERITY_SCALE.high)
    expect(SEVERITY_CLASSES.critical).toBe(SEVERITY_SCALE.critical)
    expect(SEVERITY_CLASSES.info).toBe(SEVERITY_SCALE.info)
    expect(severityClasses("crit")).toBe(SEVERITY_SCALE.critical)
    expect(severityClasses("med")).toBe(SEVERITY_SCALE.medium)
    expect(SEVERITY_LABELS.critical).toBe("Critical")
    expect(SEVERITY_LABELS.warning).toBe("Warning")
    expect(SEVERITY_LABELS.high).toBe("High")
    expect(SEV.warning.dot).toBe(SEV.high.dot)
    expect(SEV.critical.short).toBe("CRIT")
  })

  it("alert statuses come from the registry", () => {
    expect(STATUS_CLASSES.open).toContain(INTENT_STYLES.danger.fg)
    expect(STATUS_CLASSES.resolved).toContain(INTENT_STYLES.ok.fg)
    expect(STATUS_LABELS.false_positive).toBe("False positive")
  })
})
