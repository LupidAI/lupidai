/**
 * Print-to-PDF for compliance summaries — no PDF dependency: the summary is
 * rendered into a hidden, sandbox-free iframe as plain HTML and the browser's
 * print dialog ("Save as PDF") does the rest. All text is HTML-escaped.
 */

export interface PrintSection {
  heading: string
  /** Key/value facts, rendered as a two-column list. */
  facts?: { label: string; value: string }[]
  /** A simple table. */
  table?: { columns: string[]; rows: string[][] }
  /** A bulleted list. */
  bullets?: string[]
}

export interface PrintDocument {
  title: string
  subtitle?: string
  sections: PrintSection[]
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

export function renderPrintHtml(doc: PrintDocument): string {
  const e = escapeHtml
  const sections = doc.sections
    .map((s) => {
      const facts = s.facts?.length
        ? `<dl>${s.facts.map((f) => `<dt>${e(f.label)}</dt><dd>${e(f.value)}</dd>`).join("")}</dl>`
        : ""
      const table = s.table?.rows.length
        ? `<table><thead><tr>${s.table.columns.map((c) => `<th>${e(c)}</th>`).join("")}</tr></thead><tbody>${s.table.rows
            .map((r) => `<tr>${r.map((c) => `<td>${e(c)}</td>`).join("")}</tr>`)
            .join("")}</tbody></table>`
        : ""
      const bullets = s.bullets?.length ? `<ul>${s.bullets.map((b) => `<li>${e(b)}</li>`).join("")}</ul>` : ""
      return `<section><h2>${e(s.heading)}</h2>${facts}${table}${bullets}</section>`
    })
    .join("")
  return `<!doctype html><html><head><meta charset="utf-8"><title>${e(doc.title)}</title><style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:black;margin:32px;font-size:12px;line-height:1.45}
h1{font-size:22px;margin:0 0 4px}
.sub{color:dimgray;margin:0 0 24px}
h2{font-size:15px;margin:24px 0 8px;border-bottom:1px solid silver;padding-bottom:4px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 24px;margin:0}
dt{color:dimgray}dd{margin:0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;border-bottom:1px solid gainsboro;padding:4px 8px 4px 0;vertical-align:top}
th{color:dimgray;font-weight:600}
ul{margin:0;padding-left:18px}
</style></head><body><h1>${e(doc.title)}</h1>${doc.subtitle ? `<p class="sub">${e(doc.subtitle)}</p>` : ""}${sections}</body></html>`
}

/** Opens the browser print dialog for `doc` (the user picks "Save as PDF"). */
export function printDocument(doc: PrintDocument): void {
  if (typeof document === "undefined") return
  const iframe = document.createElement("iframe")
  iframe.setAttribute("aria-hidden", "true")
  iframe.style.position = "fixed"
  iframe.style.width = "0"
  iframe.style.height = "0"
  iframe.style.border = "0"
  iframe.style.right = "0"
  iframe.style.bottom = "0"
  document.body.appendChild(iframe)
  const win = iframe.contentWindow
  const idoc = iframe.contentDocument ?? win?.document
  if (!win || !idoc) {
    iframe.remove()
    return
  }
  idoc.open()
  idoc.write(renderPrintHtml(doc))
  idoc.close()
  const cleanup = () => setTimeout(() => iframe.remove(), 1000)
  win.addEventListener("afterprint", cleanup, { once: true })
  // Give the iframe one frame to lay out before printing.
  setTimeout(() => {
    try {
      win.focus()
      win.print()
    } finally {
      // Browsers without `afterprint` still get cleaned up.
      setTimeout(() => iframe.remove(), 60_000)
    }
  }, 50)
}

/** Saves `data` as a pretty-printed JSON file. */
export function downloadJson(data: unknown, filename: string): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" })
  downloadBlob(blob, filename)
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement("a")
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}
