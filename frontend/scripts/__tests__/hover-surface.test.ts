// @vitest-environment node
/**
 * W2-T9 — same-value hover/focus surface pairs flagged by check-design-tokens
 * (rule `hover-surface-no-op`). Reads the real app/globals.css so the set of
 * semantic colours follows the palette.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import ts from "typescript";
import { branchSurfaceNoOps, classCallSites, splitVariants, surfaceColorOf, surfaceNoOps } from "../hover-surface.mjs";

const css = readFileSync(join(__dirname, "..", "..", "app", "globals.css"), "utf8");
const themeColors = new Set([...css.matchAll(/--color-([a-z0-9-]+)\s*:/g)].map((m) => m[1]));
const noOps = (classes: string) => surfaceNoOps(themeColors, classes.split(/\s+/));

describe("splitVariants", () => {
  it("separates the variant chain from the utility and keeps alpha", () => {
    expect(splitVariants("md:hover:bg-card/60")).toEqual({ variants: ["md", "hover"], utility: "bg-card/60" });
    expect(splitVariants("!border-border")).toEqual({ variants: [], utility: "border-border" });
  });

  it("does not split inside an arbitrary variant", () => {
    expect(splitVariants("[&_tr:hover]:bg-surface-2")).toEqual({ variants: ["[&_tr:hover]"], utility: "bg-surface-2" });
  });
});

describe("surfaceColorOf", () => {
  it("accepts semantic surface and border colours", () => {
    expect(surfaceColorOf(themeColors, "bg-card")).toBe("bg-card");
    expect(surfaceColorOf(themeColors, "border-border/40")).toBe("border-border/40");
    expect(surfaceColorOf(themeColors, "bg-surface-2")).toBe("bg-surface-2");
    expect(surfaceColorOf(themeColors, "bg-transparent")).toBe("bg-transparent");
  });

  it("ignores widths, sides, images and palette literals", () => {
    expect(surfaceColorOf(themeColors, "border-2")).toBeNull();
    expect(surfaceColorOf(themeColors, "border-b")).toBeNull();
    expect(surfaceColorOf(themeColors, "bg-gradient-to-r")).toBeNull();
    expect(surfaceColorOf(themeColors, "border-rose-500/60")).toBeNull();
    expect(surfaceColorOf(themeColors, "text-foreground")).toBeNull();
  });
});

describe("surfaceNoOps", () => {
  it("flags the W1-T7 flattened pairs", () => {
    expect(noOps("rounded-lg border border-border bg-card hover:bg-card hover:border-border").map((h) => h.variant)).toEqual([
      "hover:bg-card",
      "hover:border-border",
    ]);
    expect(noOps("border-border focus-visible:border-border")).toHaveLength(1);
    expect(noOps("bg-card focus-within:bg-card")).toHaveLength(1);
    expect(noOps("bg-card group-hover:bg-card")).toHaveLength(1);
  });

  it("reports the base token index so cross-argument pairs can be told apart", () => {
    const [hit] = noOps("px-2 bg-card hover:bg-card");
    expect(hit).toMatchObject({ base: "bg-card", baseIndex: 1, index: 2 });
  });

  it("accepts a real hover surface or border step", () => {
    expect(noOps("bg-card hover:bg-surface-2 border-border hover:border-fg-tertiary/40")).toEqual([]);
    expect(noOps("bg-card/60 hover:bg-card")).toEqual([]);
    expect(noOps("border-border hover:border-border/70")).toEqual([]);
  });

  it("skips palette pins, disabled pins and arbitrary-variant pins", () => {
    expect(noOps("border-rose-500/60 focus:border-rose-500/60")).toEqual([]);
    expect(noOps("bg-emerald-500/[0.08] disabled:hover:bg-emerald-500/[0.08]")).toEqual([]);
    expect(noOps("bg-surface-2 disabled:hover:bg-surface-2")).toEqual([]);
    expect(noOps("[&_tr]:bg-surface-2 [&_tr:hover]:bg-surface-2")).toEqual([]);
  });

  it("needs the base in the same class list", () => {
    expect(noOps("hover:bg-card hover:border-border")).toEqual([]);
  });
});

describe("classCallSites + branchSurfaceNoOps (base in cn() args, variant in a branch)", () => {
  const isClassList = (tokens: string[]) => tokens.length > 0 && tokens.every((t) => /^[-!a-z0-9:/._%#(),&>*=@+~[\]]+$/.test(t));
  const callNoOps = (src: string) =>
    classCallSites(ts, src, "x.tsx", isClassList).flatMap(({ base, branches }) =>
      branchSurfaceNoOps(themeColors, base, branches).map((h) => `${h.base} ${h.variant}`),
    );

  it("flags a ternary arm against the unconditional base", () => {
    expect(callNoOps(`cn("bg-card", x ? "hover:bg-card" : "")`)).toEqual(["bg-card hover:bg-card"]);
  });

  it("flags a nested cn() inside a ternary arm (the posture-stat tile shape)", () => {
    expect(
      callNoOps(`cn("border border-border bg-card p-4", clickable ? cn("cursor-pointer hover:bg-card", t.ring) : "opacity-90")`),
    ).toEqual(["bg-card hover:bg-card"]);
  });

  it("flags an && operand", () => {
    expect(callNoOps(`cn("border-border", active && "focus-visible:border-border")`)).toEqual([
      "border-border focus-visible:border-border",
    ]);
  });

  it("leaves a pair fully inside one branch to the per-literal check", () => {
    expect(callNoOps(`cn("p-4", x ? "bg-card hover:bg-card" : "")`)).toEqual([]);
  });

  it("accepts a branch that re-pins the surface or steps to a real hover", () => {
    expect(callNoOps(`cn("bg-card", x ? "bg-surface-2 hover:bg-card" : "")`)).toEqual([]);
    expect(callNoOps(`cn("bg-card", x ? "hover:bg-surface-2" : "cursor-default")`)).toEqual([]);
  });

  it("needs an unconditional base", () => {
    expect(callNoOps(`cn(x ? "bg-card" : "", y ? "hover:bg-card" : "")`)).toEqual([]);
  });

  it("reports the call line", () => {
    const [site] = classCallSites(ts, `\n\nconst c = cn("bg-card", x ? "hover:bg-card" : "")`, "x.tsx", isClassList);
    expect(site.line).toBe(3);
    expect(site.base).toEqual(["bg-card"]);
    expect(site.branches).toEqual([["hover:bg-card"]]);
  });
});
