"use client"

import {
  forwardRef,
  memo,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type TextareaHTMLAttributes,
  type UIEvent,
} from "react"

import { Textarea } from "@/components/ui/textarea"
import { cn } from "@/lib/utils"

// CedarCodeEditor — a lightweight Cedar editor with no new dependency
// (W6-T6, UX-41; CodeMirror is deferred, plan §7).
//
// A real <textarea> (transparent text, visible caret) sits on top of a
// highlighted <pre> mirror. Both share the font, line height, padding and
// `white-space: pre`, so every glyph lines up; scrolling the textarea moves
// the mirror and the line-number gutter with a CSS transform (no React
// render per scroll event). Lines are memoised by their text, so a keystroke
// re-renders only the line being edited — a 5,000-character policy types
// without lag.
//
// Before mount (SSR) and in unit tests (`mode="auto"`), it renders a plain
// Textarea with the same props, so the server HTML and existing tests see a
// single ordinary textarea. Every prop given to the editor (id, name,
// aria-label, data-testid, wrap, spellCheck …) lands on the textarea itself.

export interface CedarDiagnostic {
  /** 1-based line number in the text the editor shows (after `lineOffset`). */
  line: number
  message: string
}

export type CedarTokenKind =
  | "permit"
  | "forbid"
  | "advice"
  | "annotation"
  | "comment"
  | "string"
  | "keyword"
  | "text"

export interface CedarToken {
  kind: CedarTokenKind
  text: string
}

const KEYWORDS = new Set([
  "when",
  "unless",
  "principal",
  "action",
  "resource",
  "context",
  "in",
  "is",
  "has",
  "like",
  "if",
  "then",
  "else",
  "true",
  "false",
])

// One pass over a line: strings first (so `//` inside "https://…" is not a
// comment), then comments, annotations, then words.
const TOKEN_RE = /("(?:[^"\\]|\\.)*"?)|(\/\/.*$)|(@[A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*)/g

/** Split one line of Cedar into highlight tokens. Concatenating `text` gives the line back. */
export function tokenizeCedarLine(line: string): CedarToken[] {
  const out: CedarToken[] = []
  let last = 0
  TOKEN_RE.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = TOKEN_RE.exec(line)) !== null) {
    if (m.index > last) out.push({ kind: "text", text: line.slice(last, m.index) })
    const [whole, str, comment, annotation, word] = m
    let kind: CedarTokenKind = "text"
    if (str !== undefined) kind = "string"
    else if (comment !== undefined) kind = "comment"
    else if (annotation !== undefined) kind = annotation === "@advice" ? "advice" : "annotation"
    else if (word !== undefined) {
      kind = word === "permit" ? "permit" : word === "forbid" ? "forbid" : KEYWORDS.has(word) ? "keyword" : "text"
    }
    // Merge adjacent plain text so the DOM stays small.
    const prev = out[out.length - 1]
    if (kind === "text" && prev?.kind === "text") prev.text += whole
    else out.push({ kind, text: whole })
    last = m.index + whole.length
    if (whole.length === 0) TOKEN_RE.lastIndex++
  }
  if (last < line.length) {
    const rest = line.slice(last)
    const prev = out[out.length - 1]
    if (prev?.kind === "text") prev.text += rest
    else out.push({ kind: "text", text: rest })
  }
  return out
}

// Colour = status tokens for the three things that change what an agent may
// do (permit allows, forbid blocks, @advice asks a person); everything else
// stays in the foreground greys.
const TOKEN_CLASS: Record<CedarTokenKind, string | undefined> = {
  permit: "font-semibold text-[color:var(--status-ok-fg)]",
  forbid: "font-semibold text-[color:var(--status-danger-fg)]",
  advice: "font-semibold text-[color:var(--status-warn-fg)]",
  annotation: "text-fg-secondary",
  comment: "text-fg-tertiary italic",
  string: "text-fg-secondary",
  keyword: "font-medium text-foreground",
  text: undefined,
}

const LINE_HEIGHT_PX = 18

const HighlightedLine = memo(function HighlightedLine({ text, error }: { text: string; error: boolean }) {
  const tokens = useMemo(() => tokenizeCedarLine(text), [text])
  return (
    <div
      className={cn("h-[18px]", error && "bg-[color:var(--status-danger-bg)]")}
      data-error={error || undefined}
    >
      {tokens.length === 0
        ? " "
        : tokens.map((t, i) =>
            TOKEN_CLASS[t.kind] ? (
              <span key={i} className={TOKEN_CLASS[t.kind]} data-token={t.kind}>
                {t.text}
              </span>
            ) : (
              <span key={i}>{t.text}</span>
            ),
          )}
    </div>
  )
})

export interface CedarCodeEditorProps
  extends Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, "value" | "onChange" | "className"> {
  value: string
  onChange: (e: ChangeEvent<HTMLTextAreaElement>) => void
  /** Server / client diagnostics; marked in the gutter and on the line. */
  diagnostics?: CedarDiagnostic[]
  /** Lines hidden above the visible text (folded notes): the gutter starts at `lineOffset + 1`. */
  lineOffset?: number
  /**
   * `auto` (default): plain textarea before mount and under unit tests,
   * highlighted editor otherwise. `enhanced` / `plain` force one or the other.
   */
  mode?: "auto" | "enhanced" | "plain"
  /** Classes for the outer frame (size it with `flex-1` / `min-h-*`). */
  className?: string
  /** Classes for the plain-textarea fallback. */
  plainClassName?: string
}

const IS_TEST_ENV = typeof process !== "undefined" && process.env.NODE_ENV === "test"

// `useLayoutEffect` warns during SSR; this file is client-only but can still
// be pre-rendered.
const useIsoLayoutEffect = typeof window === "undefined" ? useEffect : useLayoutEffect

export const CedarCodeEditor = forwardRef<HTMLTextAreaElement, CedarCodeEditorProps>(function CedarCodeEditor(
  {
    value,
    onChange,
    diagnostics,
    lineOffset = 0,
    mode = "auto",
    className,
    plainClassName,
    onScroll,
    "aria-describedby": ariaDescribedBy,
    ...textareaProps
  },
  ref,
) {
  const [mounted, setMounted] = useState(false)
  useEffect(() => {
    setMounted(true)
  }, [])
  const enhanced = mode === "enhanced" || (mode === "auto" && mounted && !IS_TEST_ENV)

  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  // Callback ref: the plain and enhanced modes render different <textarea>
  // nodes, so the forwarded ref must follow whichever one is mounted.
  const setTextareaRef = useCallback(
    (el: HTMLTextAreaElement | null) => {
      textareaRef.current = el
      if (typeof ref === "function") ref(el)
      else if (ref) ref.current = el
    },
    [ref],
  )
  const codeRef = useRef<HTMLElement | null>(null)
  const gutterRef = useRef<HTMLDivElement | null>(null)
  const diagId = useId()

  const lines = useMemo(() => value.split("\n"), [value])
  const errorLines = useMemo(() => {
    const m = new Map<number, string[]>()
    for (const d of diagnostics ?? []) {
      const list = m.get(d.line) ?? []
      list.push(d.message)
      m.set(d.line, list)
    }
    return m
  }, [diagnostics])

  const syncScroll = useCallback(() => {
    const ta = textareaRef.current
    if (!ta) return
    const { scrollTop, scrollLeft } = ta
    if (codeRef.current) codeRef.current.style.transform = `translate(${-scrollLeft}px, ${-scrollTop}px)`
    if (gutterRef.current) gutterRef.current.style.transform = `translateY(${-scrollTop}px)`
  }, [])

  // Re-sync after every text change (typing at the end auto-scrolls) and
  // when switching from the plain fallback.
  useIsoLayoutEffect(() => {
    if (enhanced) syncScroll()
  }, [enhanced, value, syncScroll])

  const handleScroll = useCallback(
    (e: UIEvent<HTMLTextAreaElement>) => {
      syncScroll()
      onScroll?.(e)
    },
    [syncScroll, onScroll],
  )

  const hasDiagnostics = (diagnostics?.length ?? 0) > 0
  const describedBy = [ariaDescribedBy, hasDiagnostics ? diagId : undefined].filter(Boolean).join(" ") || undefined
  const diagnosticsList = hasDiagnostics ? (
    <ul id={diagId} className="sr-only" data-testid="cedar-editor-diagnostics">
      {diagnostics?.map((d, i) => (
        <li key={`${d.line}-${i}`}>
          Line {d.line}: {d.message}
        </li>
      ))}
    </ul>
  ) : null

  if (!enhanced) {
    return (
      <>
        <Textarea
          ref={setTextareaRef}
          value={value}
          onChange={onChange}
          onScroll={onScroll}
          aria-describedby={describedBy}
          aria-invalid={hasDiagnostics || undefined}
          className={plainClassName}
          {...textareaProps}
        />
        {diagnosticsList}
      </>
    )
  }

  const lastLine = lineOffset + lines.length
  const gutterCh = Math.max(2, String(lastLine).length) + 2

  return (
    <div
      data-slot="cedar-code-editor"
      className={cn(
        "relative flex min-h-[320px] overflow-hidden bg-background font-mono text-xs leading-[18px]",
        className,
      )}
    >
      {/* Gutter: line numbers + error markers (decorative; the textarea's
          aria-describedby carries the diagnostics for screen readers). */}
      <div
        aria-hidden
        className="relative shrink-0 select-none overflow-hidden border-r border-border/60 bg-muted/20 text-right tabular-nums text-fg-tertiary"
        style={{ width: `${gutterCh}ch` }}
      >
        <div ref={gutterRef} className="py-2 pr-2 will-change-transform" data-testid="cedar-editor-gutter">
          {lines.map((_, i) => {
            const n = lineOffset + i + 1
            const errs = errorLines.get(n)
            return (
              <div
                key={n}
                className={cn(
                  "relative h-[18px]",
                  errs && "font-semibold text-[color:var(--status-danger-fg)]",
                )}
                title={errs?.join("\n")}
                data-error-line={errs ? n : undefined}
              >
                {errs && (
                  <span className="absolute left-1 top-1/2 size-1.5 -translate-y-1/2 rounded-full bg-[color:var(--status-danger-fg)]" />
                )}
                {n}
              </div>
            )
          })}
        </div>
      </div>

      <div className="relative min-w-0 flex-1">
        {/* Highlighted mirror, moved with the textarea's scroll. */}
        <pre
          aria-hidden
          className="pointer-events-none absolute inset-0 m-0 overflow-hidden whitespace-pre font-mono text-xs leading-[18px] text-foreground [font-variant-ligatures:none]"
          style={{ tabSize: 4 }}
        >
          <code
            ref={(el) => {
              codeRef.current = el
            }}
            className="block min-w-max px-3 py-2 will-change-transform"
            data-testid="cedar-editor-highlight"
          >
            {lines.map((line, i) => (
              <HighlightedLine key={i} text={line} error={errorLines.has(lineOffset + i + 1)} />
            ))}
          </code>
        </pre>
        <textarea
          ref={setTextareaRef}
          value={value}
          onChange={onChange}
          onScroll={handleScroll}
          aria-describedby={describedBy}
          aria-invalid={hasDiagnostics || undefined}
          className={cn(
            "absolute inset-0 m-0 block h-full w-full resize-none overflow-auto border-0 bg-transparent px-3 py-2",
            "whitespace-pre font-mono text-xs leading-[18px] text-transparent caret-foreground outline-none [font-variant-ligatures:none]",
            "placeholder:text-muted-foreground selection:bg-primary/25 selection:text-transparent",
          )}
          style={{ tabSize: 4, lineHeight: `${LINE_HEIGHT_PX}px` }}
          {...textareaProps}
        />
      </div>
      {diagnosticsList}
    </div>
  )
})
