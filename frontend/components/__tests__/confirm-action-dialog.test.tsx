import { describe, it, expect, vi } from "vitest"
import { render, screen, fireEvent, waitFor, act } from "@testing-library/react"
import { useState } from "react"
import {
  ConfirmActionDialog,
  type ConfirmActionDialogProps,
} from "@/components/confirm-action-dialog"

type HarnessProps = Partial<ConfirmActionDialogProps> & {
  onConfirm: ConfirmActionDialogProps["onConfirm"]
  onOpenChangeSpy?: (open: boolean) => void
}

function Harness({ onOpenChangeSpy, ...props }: HarnessProps) {
  const [open, setOpen] = useState(true)
  return (
    <>
      <span data-testid="open-flag">{String(open)}</span>
      <ConfirmActionDialog
        open={open}
        onOpenChange={(o) => {
          onOpenChangeSpy?.(o)
          setOpen(o)
        }}
        title="Suspend agent?"
        consequence={["The agent's tokens are revoked.", "New tool calls are denied."]}
        confirmLabel="Suspend"
        {...props}
      />
    </>
  )
}

const confirmBtn = () => screen.getByTestId("confirm-action-dialog-confirm")

describe("ConfirmActionDialog", () => {
  it("renders title and consequence as a bullet list", () => {
    render(<Harness onConfirm={vi.fn()} />)
    expect(screen.getByText("Suspend agent?")).toBeInTheDocument()
    const list = screen.getByTestId("confirm-action-dialog-consequence")
    expect(list.tagName).toBe("UL")
    expect(list.querySelectorAll("li")).toHaveLength(2)
  })

  it("danger tone uses destructive-solid; warning tone uses the primary button", () => {
    const { unmount } = render(<Harness onConfirm={vi.fn()} />)
    expect(screen.getByTestId("confirm-action-dialog")).toHaveAttribute("data-tone", "danger")
    expect(confirmBtn().className).toContain("bg-destructive")
    expect(confirmBtn().className).toContain("text-white")
    unmount()
    render(<Harness onConfirm={vi.fn()} tone="warning" />)
    expect(screen.getByTestId("confirm-action-dialog")).toHaveAttribute("data-tone", "warning")
    expect(confirmBtn().className).toContain("bg-primary")
  })

  it("shows when the action applies", () => {
    const { unmount } = render(<Harness onConfirm={vi.fn()} applies="now" />)
    expect(screen.getByTestId("confirm-action-dialog-applies")).toHaveTextContent(
      "Applies immediately",
    )
    unmount()
    render(<Harness onConfirm={vi.fn()} applies="queued" />)
    expect(screen.getByTestId("confirm-action-dialog-applies")).toHaveTextContent(
      "Will wait for a second approver",
    )
  })

  it("gates confirm on a required reason and passes it to onConfirm", async () => {
    const onConfirm = vi.fn().mockResolvedValue(undefined)
    render(<Harness onConfirm={onConfirm} requireReason />)
    expect(confirmBtn()).toBeDisabled()
    fireEvent.change(screen.getByTestId("confirm-action-dialog-reason"), {
      target: { value: "   " },
    })
    expect(confirmBtn()).toBeDisabled()
    fireEvent.change(screen.getByTestId("confirm-action-dialog-reason"), {
      target: { value: "  Leaked key  " },
    })
    expect(confirmBtn()).toBeEnabled()
    fireEvent.click(confirmBtn())
    await waitFor(() => expect(onConfirm).toHaveBeenCalledWith("Leaked key"))
  })

  it("gates confirm on typing the exact confirmation string", () => {
    const onConfirm = vi.fn()
    render(<Harness onConfirm={onConfirm} typedConfirm="prod-workspace" />)
    expect(confirmBtn()).toBeDisabled()
    const input = screen.getByTestId("confirm-action-dialog-typed")
    fireEvent.change(input, { target: { value: "prod-work" } })
    expect(confirmBtn()).toBeDisabled()
    fireEvent.change(input, { target: { value: "Prod-workspace" } })
    expect(confirmBtn()).toBeDisabled()
    fireEvent.change(input, { target: { value: "prod-workspace" } })
    expect(confirmBtn()).toBeEnabled()
  })

  it("calls onConfirm without a reason when none is required, then closes", async () => {
    const onConfirm = vi.fn().mockResolvedValue(undefined)
    const spy = vi.fn()
    render(<Harness onConfirm={onConfirm} onOpenChangeSpy={spy} />)
    fireEvent.click(confirmBtn())
    await waitFor(() => expect(spy).toHaveBeenCalledWith(false))
    expect(onConfirm).toHaveBeenCalledWith(undefined)
    expect(screen.getByTestId("open-flag")).toHaveTextContent("false")
  })

  it("shows a pending state while onConfirm is in flight and blocks dismissal", async () => {
    let resolve: () => void = () => {}
    const onConfirm = vi.fn(
      () => new Promise<void>((r) => {
        resolve = r
      }),
    )
    const spy = vi.fn()
    render(<Harness onConfirm={onConfirm} onOpenChangeSpy={spy} />)
    fireEvent.click(confirmBtn())
    await waitFor(() => expect(confirmBtn()).toHaveTextContent("Working…"))
    expect(confirmBtn()).toBeDisabled()
    expect(confirmBtn()).toHaveAttribute("aria-busy", "true")
    expect(screen.getByTestId("confirm-action-dialog-cancel")).toBeDisabled()
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })
    expect(spy).not.toHaveBeenCalledWith(false)
    await act(async () => {
      resolve()
    })
    await waitFor(() => expect(spy).toHaveBeenCalledWith(false))
  })

  it("honours the external pending flag", () => {
    render(<Harness onConfirm={vi.fn()} pending />)
    expect(confirmBtn()).toBeDisabled()
    expect(confirmBtn()).toHaveTextContent("Working…")
  })

  it("stays open with an inline error when onConfirm rejects", async () => {
    const onConfirm = vi.fn().mockRejectedValue(new Error("403: missing AgentSuspend"))
    const spy = vi.fn()
    render(<Harness onConfirm={onConfirm} onOpenChangeSpy={spy} />)
    fireEvent.click(confirmBtn())
    const err = await screen.findByTestId("confirm-action-dialog-error")
    expect(err).toHaveTextContent("403: missing AgentSuspend")
    expect(spy).not.toHaveBeenCalledWith(false)
    expect(screen.getByTestId("open-flag")).toHaveTextContent("true")
    // The user can retry once the error is shown.
    expect(confirmBtn()).toBeEnabled()
    expect(confirmBtn()).toHaveTextContent("Suspend")
  })

  it("cancel closes the dialog", () => {
    const spy = vi.fn()
    render(<Harness onConfirm={vi.fn()} onOpenChangeSpy={spy} />)
    fireEvent.click(screen.getByTestId("confirm-action-dialog-cancel"))
    expect(spy).toHaveBeenCalledWith(false)
  })
})
