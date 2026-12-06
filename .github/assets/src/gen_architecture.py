#!/usr/bin/env python3
"""Generates assets/architecture-{dark,light}.svg for the Lupid README.

Self-contained SVG: no external fonts, no scripts, transparent background.
Two files (rather than one SVG with a prefers-color-scheme media query) so
GitHub's <picture> theme switch picks the right one for the *GitHub* theme,
not just the OS theme.

Usage: python3 .github/assets/src/gen_architecture.py .github/assets
"""
import sys
from xml.sax.saxutils import escape

OUT = sys.argv[1]

SANS = "'Space Grotesk', ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace"

THEMES = {
    "dark": dict(fg="#ededed", muted="#a1a1a1", faint="#8a8a8a", border="#3a3a3a",
                 hair="#262626", surface="#ffffff", surface_op="0.035", chip="#ffffff",
                 chip_op="0.06", accent="#ffffff", accent_fg="#0a0a0a"),
    "light": dict(fg="#0a0a0a", muted="#525252", faint="#737373", border="#d4d4d4",
                  hair="#e5e5e5", surface="#0a0a0a", surface_op="0.02", chip="#0a0a0a",
                  chip_op="0.05", accent="#0a0a0a", accent_fg="#ffffff"),
}

W, H = 960, 612


def text(x, y, s, size=14, fill="fg", weight=400, anchor="start", family=SANS, ls=None, t=None):
    extra = f' letter-spacing="{ls}"' if ls is not None else ""
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
            f'fill="{t[fill]}" text-anchor="{anchor}"{extra}>{escape(s)}</text>')


def card(x, y, w, h, t, r=12):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{t["surface"]}" '
            f'fill-opacity="{t["surface_op"]}" stroke="{t["border"]}" stroke-width="1"/>')


def chip(x, y, w, label, t, h=28, mono=False, size=12.5):
    fam = MONO if mono else SANS
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{h/2}" fill="{t["chip"]}" '
            f'fill-opacity="{t["chip_op"]}" stroke="{t["border"]}" stroke-width="1"/>'
            + text(x + w / 2, y + h / 2 + size * 0.36, label, size=size, fill="fg", anchor="middle",
                   family=fam, t=t))


def box(x, y, w, h, t, r=8, strong=False):
    if strong:
        return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{t["accent"]}"/>'
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="none" '
            f'stroke="{t["border"]}" stroke-width="1"/>')


def varrow(x, y1, y2, t, color="muted"):
    """Vertical arrow from y1 to y2 (head at y2)."""
    d = 1 if y2 > y1 else -1
    return (f'<path d="M{x} {y1} L{x} {y2 - d*1}" stroke="{t[color]}" stroke-width="1.25" fill="none"/>'
            f'<path d="M{x-4.5} {y2 - d*7} L{x} {y2} L{x+4.5} {y2 - d*7}" stroke="{t[color]}" '
            f'stroke-width="1.25" fill="none" stroke-linecap="round" stroke-linejoin="round"/>')


def plane(x, t, num, title, where, enforce_title, enforce_lines, change):
    w, y, h = 304, 44, 296
    cx = x + w / 2
    o = [card(x, y, w, h, t)]
    o.append(text(x + 20, y + 30, num, size=12, fill="faint", family=MONO, t=t))
    o.append(text(x + 46, y + 31, title, size=18, weight=600, ls="-0.3", t=t))
    o.append(text(x + w - 20, y + 30, where, size=12.5, fill="muted", anchor="end", t=t))
    # agent box
    o.append(box(x + 20, y + 50, w - 40, 34, t))
    o.append(text(cx, y + 72, "Your agent", size=13.5, fill="muted", anchor="middle", t=t))
    o.append(varrow(cx, y + 84, y + 104, t))
    # enforcement box (accent)
    eh = 34 + 19 * len(enforce_lines) + 10
    o.append(box(x + 20, y + 104, w - 40, eh, t, strong=True))
    o.append(f'<text x="{cx}" y="{y + 127}" font-family="{MONO}" font-size="13" font-weight="600" '
             f'fill="{t["accent_fg"]}" text-anchor="middle">{escape(enforce_title)}</text>')
    for i, line in enumerate(enforce_lines):
        o.append(f'<text x="{cx}" y="{y + 148 + 19 * i}" font-family="{SANS}" font-size="12.5" '
                 f'fill="{t["accent_fg"]}" fill-opacity="0.72" text-anchor="middle">{escape(line)}</text>')
    ye = y + 104 + eh
    o.append(varrow(cx, ye, ye + 20, t))
    o.append(box(x + 20, ye + 20, w - 40, 34, t))
    o.append(text(cx, ye + 42, "LLM APIs · MCP servers · tools", size=13.5, fill="muted", anchor="middle", t=t))
    # footer
    o.append(f'<path d="M{x+20} {y+h-44} L{x+w-20} {y+h-44}" stroke="{t["hair"]}" stroke-width="1"/>')
    o.append(text(x + 20, y + h - 18, "You change", size=12, fill="faint", t=t))
    o.append(text(x + w - 20, y + h - 18, change, size=12.5, fill="fg", anchor="end", weight=500, t=t))
    return "\n".join(o)


def build(theme):
    t = THEMES[theme]
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
         f'aria-labelledby="t d">',
         '<title id="t">Lupid architecture: three enforcement planes and one control plane</title>',
         '<desc id="d">Three enforcement planes run next to the agent. The SDK plane patches LLM and MCP clients '
         'in-process. The Engine plane is a local policy decision point with an LLM reverse proxy. The Endpoint '
         'plane is a Linux daemon with TLS interception, eBPF redirect and process-exec rules. Each plane sits '
         'between the agent and the LLM APIs, MCP servers and tools it calls. Lupid Central, the control plane, '
         'sends policy and decisions to the planes and receives audit events and approval requests. Central '
         'stores state in Postgres and audit in ClickHouse; ScyllaDB and Redis are optional.</desc>']
    o.append(text(0, 22, "ENFORCEMENT PLANES", size=11.5, fill="faint", weight=600, ls="1.4", t=t))
    o.append(text(W, 22, "pick one, or run several", size=12.5, fill="faint", anchor="end", t=t))

    o.append(plane(0, t, "01", "SDK", "in-process",
                   "@lupid/agentum-sdk",
                   ["patches fetch, node:http, undici,", "OpenAI + Anthropic clients, MCP"],
                   "one init() call"))
    o.append(plane(328, t, "02", "Engine", "sidecar",
                   "agentum-pdp",
                   ["local Cedar decision point", "+ loopback LLM reverse proxy"],
                   "the LLM base URL"))
    o.append(plane(656, t, "03", "Endpoint", "Linux host",
                   "agentum-shield",
                   ["TLS interception with a local CA,", "eBPF redirect, process-exec rules"],
                   "nothing in the agent"))

    # connectors between planes and central
    yb1, yb2 = 340, 412
    for cx in (152, 480, 808):
        o.append(varrow(cx - 34, yb2, yb1 + 2, t))      # policy up
        o.append(varrow(cx + 34, yb1, yb2 - 2, t))      # audit down
    o.append(text(480 - 46, 380, "policy · decisions", size=12, fill="muted", anchor="end", t=t))
    o.append(text(480 + 46, 380, "audit · approval requests", size=12, fill="muted", t=t))

    # central
    cy, ch = 412, 200
    o.append(card(0, cy, W, ch, t))
    o.append(text(24, cy + 34, "Lupid Central", size=18, weight=600, ls="-0.3", t=t))
    o.append(text(150, cy + 34, "control plane", size=12.5, fill="muted", t=t))
    o.append(text(W - 24, cy + 33, "API :7071 · dashboard :3000", size=12.5, fill="muted", anchor="end",
                  family=MONO, t=t))

    chips = [("Identity", 84), ("Cedar policy", 112), ("DLP", 56), ("Human approvals", 136),
             ("Capability toggles", 148), ("Audit", 66), ("Kill switch", 98)]
    x = 24
    for label, w in chips:
        o.append(chip(x, cy + 56, w, label, t))
        x += w + 10

    o.append(f'<path d="M24 {cy+108} L{W-24} {cy+108}" stroke="{t["hair"]}" stroke-width="1"/>')
    o.append(text(24, cy + 136, "STORES", size=11.5, fill="faint", weight=600, ls="1.4", t=t))
    stores = [("Postgres", "state"), ("ClickHouse", "audit"), ("ScyllaDB", "sessions, leases · optional"),
              ("Redis", "cache · optional")]
    xs = [24, 252, 480, 744]
    for (name, role), sx in zip(stores, xs):
        o.append(text(sx, cy + 166, name, size=14.5, weight=600, t=t))
        o.append(text(sx, cy + 185, role, size=12.5, fill="muted", t=t))
    o.append('</svg>')
    return "\n".join(o) + "\n"


for theme in THEMES:
    with open(f"{OUT}/architecture-{theme}.svg", "w") as f:
        f.write(build(theme))
print("ok")
