"use client"

/**
 * KeyboardHelp — a "?" button that opens the list of alert-page
 * shortcuts in a popover. Replaces the always-visible mono hint strips
 * ("j/k navigate · Space select · …") that used to sit in the section
 * chrome.
 */

import { Keyboard } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover"

export interface KeyboardShortcut {
  keys: readonly string[]
  label: string
}

export const ALERT_SHORTCUTS: readonly KeyboardShortcut[] = [
  { keys: ["j", "k"], label: "Move between groups" },
  { keys: ["Enter"], label: "Open the focused group" },
  { keys: ["Space"], label: "Select or deselect the focused group" },
  { keys: ["x"], label: "Resolve the focused group" },
  { keys: ["a"], label: "Select every group in view" },
  { keys: ["Shift", "A"], label: "Deselect all" },
  { keys: ["/"], label: "Search groups" },
  { keys: ["r"], label: "Refresh now" },
  { keys: ["Esc"], label: "Close the panel, clear the selection or the search" },
]

export function Kbd({ children }: { children: string }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-border bg-surface-2 px-1.5 font-mono text-meta text-fg-secondary">
      {children}
    </kbd>
  )
}

export function KeyboardHelp({ testId = "alerts-keyboard-help" }: { testId?: string }) {
  return (
    <Popover>
      <PopoverTrigger
        render={
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="Keyboard shortcuts"
            title="Keyboard shortcuts"
            data-testid={testId}
          />
        }
      >
        <Keyboard aria-hidden className="size-4" />
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 gap-3 p-3">
        <PopoverHeader>
          <PopoverTitle className="font-sans text-body">Keyboard shortcuts</PopoverTitle>
          <PopoverDescription className="font-sans text-meta text-fg-secondary">
            Work the grouped list without leaving the keyboard. Shortcuts pause while you type in a field.
          </PopoverDescription>
        </PopoverHeader>
        <ul className="flex flex-col gap-2" data-testid={`${testId}-list`}>
          {ALERT_SHORTCUTS.map((s) => (
            <li key={s.label} className="flex items-center justify-between gap-3">
              <span className="font-sans text-meta text-foreground">{s.label}</span>
              <span className="flex shrink-0 items-center gap-1">
                {s.keys.map((k) => (
                  <Kbd key={k}>{k}</Kbd>
                ))}
              </span>
            </li>
          ))}
        </ul>
      </PopoverContent>
    </Popover>
  )
}
