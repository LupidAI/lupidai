/**
 * use-focus-trap (ENT-9) — direct hook coverage.
 *
 * The command-palette suite exercises this hook end-to-end, but the other two
 * consumers (policy-canvas RawSourceViewer, alerts AlertDetailDrawer) are too
 * page-coupled to render in isolation, so the shared behavior is asserted here:
 *
 *   - focusFirstOnOpen moves focus to the first focusable in the container.
 *   - Tab from the last focusable wraps to the first (and Shift+Tab wraps back).
 *   - On unmount (close), focus is restored to the element focused on open.
 */
import { act, fireEvent, render } from "@testing-library/react"
import { afterEach, describe, expect, it } from "vitest"

import { useFocusTrap } from "@/hooks/use-focus-trap"

function TrapModal({ focusFirstOnOpen }: { focusFirstOnOpen?: boolean }) {
  const ref = useFocusTrap<HTMLDivElement>(true, { focusFirstOnOpen })
  return (
    <div ref={ref} role="dialog" aria-modal="true" aria-label="Test modal">
      <button data-testid="first">First</button>
      <button data-testid="middle">Middle</button>
      <button data-testid="last">Last</button>
    </div>
  )
}

afterEach(() => {
  document.body.innerHTML = ""
})

describe("useFocusTrap", () => {
  it("focuses the first focusable when focusFirstOnOpen is set", () => {
    const { getByTestId } = render(<TrapModal focusFirstOnOpen />)
    expect(document.activeElement).toBe(getByTestId("first"))
  })

  it("wraps Tab from last to first and Shift+Tab from first to last", () => {
    const { getByTestId } = render(<TrapModal focusFirstOnOpen />)
    const first = getByTestId("first")
    const last = getByTestId("last")
    const dialog = getByTestId("first").closest('[role="dialog"]') as HTMLElement

    // At the last element, Tab wraps to the first.
    act(() => {
      last.focus()
    })
    act(() => {
      fireEvent.keyDown(dialog, { key: "Tab" })
    })
    expect(document.activeElement).toBe(first)

    // At the first element, Shift+Tab wraps to the last.
    act(() => {
      first.focus()
    })
    act(() => {
      fireEvent.keyDown(dialog, { key: "Tab", shiftKey: true })
    })
    expect(document.activeElement).toBe(last)
  })

  it("restores focus to the trigger on unmount", () => {
    const trigger = document.createElement("button")
    document.body.appendChild(trigger)
    trigger.focus()
    expect(document.activeElement).toBe(trigger)

    const { unmount } = render(<TrapModal />)
    // Move focus inside the modal to simulate interaction.
    act(() => {
      ;(document.querySelector('[data-testid="middle"]') as HTMLElement).focus()
    })

    unmount()
    expect(document.activeElement).toBe(trigger)
  })
})
