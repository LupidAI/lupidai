/**
 * W1-T1 (UX-03/04/05) — WCAG contrast guard for the design tokens.
 *
 * Parses the top-level `:root { … }` and `.dark { … }` custom-property blocks
 * of `app/globals.css`, resolves `var(--x)` references (dark falls back to
 * :root, exactly as the cascade does on <html class="dark">) and asserts the
 * contrast ratios the UX overhaul committed to, so the dark-primary 2.05:1
 * button, the alpha-grey soup and the flat card-on-page surfaces can't creep
 * back in through a token edit.
 */
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"

type Props = Record<string, string>

const CSS_PATH = join(__dirname, "..", "..", "app", "globals.css")

/** Collect custom properties from every top-level block whose selector is exactly `selector`. */
function topLevelBlocks(css: string, selector: string): Props {
  const src = css.replace(/\/\*[\s\S]*?\*\//g, "")
  const props: Props = {}
  let depth = 0
  let start = 0 // start of the current top-level selector text
  let bodyStart = -1
  let current = ""
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]
    if (ch === "{") {
      if (depth === 0) {
        current = src.slice(start, i).trim()
        bodyStart = i + 1
      }
      depth++
    } else if (ch === "}") {
      depth--
      if (depth === 0) {
        if (current === selector) {
          const body = src.slice(bodyStart, i)
          for (const m of body.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) {
            props[m[1]] = m[2].trim()
          }
        }
        start = i + 1
      }
    } else if (ch === ";" && depth === 0) {
      // top-level at-rule statements (@import, @custom-variant)
      start = i + 1
    }
  }
  return props
}

const css = readFileSync(CSS_PATH, "utf8")
const ROOT = topLevelBlocks(css, ":root")
const DARK = { ...ROOT, ...topLevelBlocks(css, ".dark") }
const THEMES = { light: ROOT, dark: DARK } as const
type Theme = keyof typeof THEMES

function resolve(props: Props, name: string, seen: Set<string> = new Set()): string {
  if (seen.has(name)) throw new Error(`cyclic var() at ${name}`)
  seen.add(name)
  const raw = props[name]
  if (raw === undefined) throw new Error(`token ${name} is not defined`)
  const m = raw.match(/^var\(\s*(--[\w-]+)\s*(?:,\s*(.+))?\)$/)
  if (!m) return raw
  if (props[m[1]] === undefined && m[2]) return m[2].trim()
  return resolve(props, m[1], seen)
}

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace("#", "")
  const full = h.length === 3 ? h.split("").map((c) => c + c).join("") : h
  if (!/^[0-9a-fA-F]{6}$/.test(full)) throw new Error(`not a hex colour: ${hex}`)
  return [0, 2, 4].map((o) => parseInt(full.slice(o, o + 2), 16)) as [number, number, number]
}

function luminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const c = v / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function ratio(a: string, b: string): number {
  const la = luminance(a)
  const lb = luminance(b)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

function contrast(theme: Theme, fg: string, bg: string): number {
  const props = THEMES[theme]
  return ratio(resolve(props, fg), resolve(props, bg))
}

const BOTH: Theme[] = ["light", "dark"]
const STATUSES = ["ok", "warn", "danger", "info", "neutral"] as const
const SURFACES = ["--background", "--card"] as const

describe("design-token contrast (WCAG)", () => {
  it("parses both theme blocks", () => {
    expect(ROOT["--background"]).toBeDefined()
    expect(topLevelBlocks(css, ".dark")["--background"]).toBeDefined()
  })

  for (const theme of BOTH) {
    describe(theme, () => {
      it("primary button text ≥ 4.5:1", () => {
        expect(contrast(theme, "--primary-foreground", "--primary")).toBeGreaterThanOrEqual(4.5)
      })

      for (const fg of ["--foreground", "--fg-secondary", "--fg-tertiary"]) {
        for (const bg of SURFACES) {
          it(`${fg} on ${bg} ≥ 4.5:1`, () => {
            expect(contrast(theme, fg, bg)).toBeGreaterThanOrEqual(4.5)
          })
        }
      }

      for (const s of STATUSES) {
        it(`status ${s} fg on its bg ≥ 4.5:1`, () => {
          expect(contrast(theme, `--status-${s}-fg`, `--status-${s}-bg`)).toBeGreaterThanOrEqual(4.5)
        })
      }

      it("card is distinguishable from the page (≥ 1.04:1)", () => {
        expect(contrast(theme, "--card", "--background")).toBeGreaterThanOrEqual(1.04)
      })

      it("warning is not the brand copper", () => {
        const props = THEMES[theme]
        expect(resolve(props, "--status-warn-fg").toLowerCase()).not.toBe(
          resolve(props, "--primary").toLowerCase(),
        )
      })
    })
  }

  describe("dark chart palette ≥ 3:1 against background and card", () => {
    const chartTokens = Object.keys(DARK).filter(
      (k) => /^--chart-\d$/.test(k) || /^--ac-chart-/.test(k),
    )
    it("found the chart tokens", () => {
      expect(chartTokens.length).toBeGreaterThanOrEqual(11)
    })
    for (const tok of chartTokens) {
      for (const bg of SURFACES) {
        it(`${tok} on ${bg}`, () => {
          expect(contrast("dark", tok, bg)).toBeGreaterThanOrEqual(3)
        })
      }
    }
  })

  it("one copper hue: dark primary is the copper, not the old indigo", () => {
    expect(resolve(DARK, "--primary").toUpperCase()).toBe("#D08A45")
  })
})
