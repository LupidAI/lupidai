// @vitest-environment node
/**
 * W1P-T1 — the hover/focus emphasis ladder used by check-design-tokens
 * (rule `hover-no-op`) and codemod-design-tokens (pass 1b). Reads the real
 * app/globals.css so a palette change that reorders the ladder shows up here.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  emphasis,
  emphasisFailures,
  hoverNoOps,
  isInteractiveVariant,
  loadThemes,
  promoteTarget,
  themesOf,
} from "../text-emphasis.mjs";

const css = readFileSync(join(__dirname, "..", "..", "app", "globals.css"), "utf8");
const themes = loadThemes(css);

describe("loadThemes", () => {
  it("reads the light and dark text ladder from globals.css", () => {
    expect(themes.light["fg-tertiary"]).toEqual([0x6b, 0x6d, 0x70]);
    expect(themes.dark["fg-secondary"]).toEqual([0xa3, 0xa3, 0x9a]);
  });

  it("captures the dark-mode collision the rule exists for", () => {
    // In dark, muted-foreground and fg-tertiary are the same colour.
    expect(themes.dark["muted-foreground"]).toEqual(themes.dark["fg-tertiary"]);
  });

  it("throws on a palette it cannot read instead of passing silently", () => {
    expect(() => loadThemes(":root { --x: 1; }")).toThrow(/text ladder/);
  });
});

describe("emphasis", () => {
  it("ranks foreground highest in both themes", () => {
    for (const t of ["light", "dark"] as const) {
      const fg = emphasis(themes, t, "text-foreground")!;
      for (const other of ["text-fg-secondary", "text-fg-tertiary", "text-muted-foreground"]) {
        expect(fg).toBeGreaterThan(emphasis(themes, t, other)!);
      }
    }
  });

  it("blends alpha over the page background", () => {
    expect(emphasis(themes, "light", "text-foreground/50")!).toBeLessThan(
      emphasis(themes, "light", "text-foreground")!,
    );
  });

  it("ignores non-ladder colours", () => {
    expect(emphasis(themes, "light", "text-primary")).toBeNull();
  });
});

describe("emphasisFailures / promoteTarget", () => {
  it.each([
    // [base, variant, failing themes]
    ["text-fg-tertiary", "text-muted-foreground", ["dark:same"]],
    ["text-muted-foreground", "text-fg-secondary", ["light:lower"]],
    ["text-fg-secondary", "text-muted-foreground", ["dark:lower"]],
    ["text-fg-secondary", "text-fg-secondary", ["light:same", "dark:same"]],
    ["text-foreground", "text-foreground", ["light:same", "dark:same"]],
    ["text-fg-tertiary", "text-fg-secondary", []],
    ["text-fg-secondary", "text-foreground", []],
    ["text-muted-foreground", "text-foreground", []],
  ])("%s → hover %s fails in %j", (base, variant, expected) => {
    const got = emphasisFailures(themes, base, variant).map(
      (f: { theme: string; kind: string }) => `${f.theme}:${f.kind}`,
    );
    expect(got).toEqual(expected);
  });

  it("steps up tertiary → secondary → foreground in both themes", () => {
    expect(promoteTarget(themes, "text-fg-tertiary")).toBe("text-fg-secondary");
    expect(promoteTarget(themes, "text-fg-secondary")).toBe("text-foreground");
    expect(promoteTarget(themes, "text-muted-foreground")).toBe("text-foreground");
    expect(promoteTarget(themes, "text-foreground")).toBeNull();
  });
});

describe("variant parsing", () => {
  it("recognises hover / focus variants anywhere in the chain", () => {
    for (const p of ["hover:", "md:hover:", "group-hover:", "group-hover/row:", "focus-visible:", "peer-focus:", "[a]:hover:", "hover:!"]) {
      expect(isInteractiveVariant(p)).toBe(true);
    }
    for (const p of ["md:", "dark:", "data-[state=active]:", "aria-selected:"]) {
      expect(isInteractiveVariant(p)).toBe(false);
    }
  });

  it("limits dark: variants to the dark theme", () => {
    expect(themesOf("dark:hover:")).toEqual(["dark"]);
    expect(themesOf("hover:")).toEqual(["light", "dark"]);
  });
});

describe("hoverNoOps", () => {
  const tokens = (s: string) => s.split(/\s+/);

  it("flags the reviewer's sites with the right fix", () => {
    const [a] = hoverNoOps(themes, tokens("text-xs text-fg-tertiary hover:text-muted-foreground underline"));
    expect(a).toMatchObject({ base: "text-fg-tertiary", variant: "text-muted-foreground", target: "text-fg-secondary" });
    const [b] = hoverNoOps(themes, tokens("text-body font-mono text-muted-foreground hover:text-fg-secondary"));
    expect(b).toMatchObject({ target: "text-foreground", prefix: "hover:" });
  });

  it("passes pairs that move up and ignores lists without a ladder base", () => {
    expect(hoverNoOps(themes, tokens("text-fg-tertiary hover:text-fg-secondary"))).toEqual([]);
    expect(hoverNoOps(themes, tokens("text-muted-foreground hover:text-foreground"))).toEqual([]);
    expect(hoverNoOps(themes, tokens("text-primary hover:text-fg-tertiary"))).toEqual([]);
    expect(hoverNoOps(themes, tokens("hover:text-foreground"))).toEqual([]);
  });

  it("checks a dark:-scoped variant only in dark", () => {
    // light-only reversal (muted → secondary) is fine when the variant is dark-only
    expect(hoverNoOps(themes, tokens("text-muted-foreground dark:hover:text-fg-secondary"))).toEqual([]);
    expect(hoverNoOps(themes, tokens("text-fg-tertiary dark:hover:text-muted-foreground"))).toHaveLength(1);
  });
});
