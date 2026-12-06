/**
 * FiringNotes — read/edit/save tests.
 *
 * EV-FE-FIRING-DETAIL (A.5) → EV-BE-FIRING-NOTES (A.3).
 *
 * Scenarios covered:
 *   - Read mode renders the markdown body via `react-markdown` 9.x
 *     (EV-FE-MD-RENDER): headings become `<h1>`, bold becomes `<strong>`,
 *     and raw HTML is rendered as inert text (no XSS, no rehype-raw).
 *   - Edit button toggles textarea + save/cancel controls.
 *   - Save calls PUT and invalidates both the notes query and the
 *     parent firing-detail query.
 *   - 17 KiB content disables Save with an inline warning; no PUT fires.
 *   - Empty save fires PUT `{notes_md: ""}` (server interprets as clear)
 *     and the optimistic cache reads back `notes_md: null`.
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { FiringNotes as FiringNotesShape } from "@/lib/types"

// Grant the write action by default; individual tests can flip this.
let allowedActions: Set<string> | undefined = new Set([
  "ProjectAlertsAcknowledge",
])
// WS-FE-EFFECTIVE-ACTIONS-LIVE — hook returns
// `{ actions, isLoading, isError, role }`, not a bare `Set<Action>`.
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: allowedActions,
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

const getNotesMock = vi.fn()
const putNotesMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      getProjectFiringNotes: (...a: unknown[]) => getNotesMock(...a),
      putProjectFiringNotes: (...a: unknown[]) => putNotesMock(...a),
    },
  },
}))

const toastSuccess = vi.fn()
const toastError = vi.fn()
vi.mock("sonner", () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))

import { FiringNotes } from "@/components/alerts/firing-notes"

function wrap(children: ReactNode, qc?: QueryClient): ReactNode {
  const client =
    qc ??
    new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
        mutations: { retry: false },
      },
    })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

const initial = (over: Partial<FiringNotesShape>): FiringNotesShape => ({
  notes_md: null,
  notes_updated_at: null,
  notes_updated_by: null,
  ...over,
})

beforeEach(() => {
  getNotesMock.mockReset()
  putNotesMock.mockReset()
  toastSuccess.mockReset()
  toastError.mockReset()
  allowedActions = new Set(["ProjectAlertsAcknowledge"])
})

afterEach(() => {
  vi.useRealTimers()
})

describe("FiringNotes", () => {
  it("renders read mode with the existing notes body and updated-by line", () => {
    const seed = initial({
      notes_md: "# Incident summary\nthings went wrong",
      notes_updated_at: new Date(Date.now() - 5 * 60_000).toISOString(),
      notes_updated_by: "ops@example.com",
    })
    getNotesMock.mockResolvedValue(seed)

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
      ),
    )

    const body = screen.getByTestId("firing-notes-body")
    expect(body).toHaveTextContent("Incident summary")
    expect(body).toHaveTextContent("things went wrong")
    const meta = screen.getByTestId("firing-notes-meta")
    expect(meta).toHaveTextContent("ops@example.com")
  })

  it("renders markdown: `# heading` → <h1>, `**bold**` → <strong>", () => {
    const seed = initial({
      notes_md: "# Incident summary\n\nThings went **very** wrong.",
      notes_updated_at: new Date().toISOString(),
      notes_updated_by: "ops@example.com",
    })
    getNotesMock.mockResolvedValue(seed)

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
      ),
    )

    const body = screen.getByTestId("firing-notes-body")
    // `# heading` must become a real <h1> element, not just text.
    const h1 = body.querySelector("h1")
    expect(h1).not.toBeNull()
    expect(h1).toHaveTextContent("Incident summary")
    // `**bold**` must become a <strong>.
    const strong = body.querySelector("strong")
    expect(strong).not.toBeNull()
    expect(strong).toHaveTextContent("very")
  })

  it("renders raw HTML as inert text (no <script> in DOM, no XSS)", () => {
    // react-markdown ≥9 default: raw HTML is treated as text. The
    // dangerous `<script>` payload must never reach the DOM as an
    // executable element.
    const seed = initial({
      notes_md: '<script>window.__pwned = true</script>\n\nRest of notes.',
      notes_updated_at: new Date().toISOString(),
      notes_updated_by: "ops@example.com",
    })
    getNotesMock.mockResolvedValue(seed)

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
      ),
    )

    const body = screen.getByTestId("firing-notes-body")
    // No <script> element rendered into the DOM.
    expect(body.querySelector("script")).toBeNull()
    // Rest of the markdown still renders.
    expect(body).toHaveTextContent("Rest of notes.")
    // And the global the script would have set is untouched.
    expect(
      (globalThis as unknown as { __pwned?: boolean }).__pwned,
    ).toBeUndefined()
  })

  it("toggles to edit mode, saves, calls PUT, and invalidates both queries", async () => {
    const seed = initial({ notes_md: "old" })
    getNotesMock.mockResolvedValue(seed)
    putNotesMock.mockResolvedValue({
      notes_md: "new",
      notes_updated_at: new Date().toISOString(),
      notes_updated_by: "ops@example.com",
    } satisfies FiringNotesShape)

    const qc = new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
        mutations: { retry: false },
      },
    })
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
        qc,
      ),
    )

    fireEvent.click(screen.getByTestId("firing-notes-edit"))
    const ta = screen.getByTestId(
      "firing-notes-textarea",
    ) as HTMLTextAreaElement
    fireEvent.change(ta, { target: { value: "new" } })
    fireEvent.click(screen.getByTestId("firing-notes-save"))

    await waitFor(() => {
      expect(putNotesMock).toHaveBeenCalledWith("ws-1", "p-1", "firing-1", {
        notes_md: "new",
      })
    })

    await waitFor(() => {
      const calls = invalidateSpy.mock.calls.map((c) => c[0]?.queryKey)
      const hitsNotes = calls.some(
        (k) =>
          Array.isArray(k) &&
          k[0] === "project" &&
          k[2] === "firing" &&
          k[4] === "notes",
      )
      const hitsFiringDetail = calls.some(
        (k) => Array.isArray(k) && k[0] === "project" && k[2] === "alerts",
      )
      expect(hitsNotes).toBe(true)
      expect(hitsFiringDetail).toBe(true)
    })
  })

  it("disables Save with a 'Notes too long' warning when content > 16 KiB; PUT does not fire", () => {
    const seed = initial({ notes_md: "" })
    getNotesMock.mockResolvedValue(seed)

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
      ),
    )

    fireEvent.click(screen.getByTestId("firing-notes-edit"))
    const ta = screen.getByTestId(
      "firing-notes-textarea",
    ) as HTMLTextAreaElement
    // 17 KiB of ASCII — over the 16 KiB cap.
    const big = "a".repeat(17 * 1024)
    fireEvent.change(ta, { target: { value: big } })

    const save = screen.getByTestId("firing-notes-save") as HTMLButtonElement
    expect(save).toBeDisabled()
    expect(screen.getByTestId("firing-notes-bytes")).toHaveTextContent(
      /Notes too long/,
    )

    fireEvent.click(save)
    expect(putNotesMock).not.toHaveBeenCalled()
  })

  it("empty save sends `{notes_md: ''}` and optimistic cache reads as null", async () => {
    const seed = initial({ notes_md: "old" })
    getNotesMock.mockResolvedValue(seed)
    putNotesMock.mockResolvedValue({
      notes_md: null,
      notes_updated_at: new Date().toISOString(),
      notes_updated_by: "ops@example.com",
    } satisfies FiringNotesShape)

    const qc = new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
        mutations: { retry: false },
      },
    })

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
        qc,
      ),
    )

    fireEvent.click(screen.getByTestId("firing-notes-edit"))
    const ta = screen.getByTestId(
      "firing-notes-textarea",
    ) as HTMLTextAreaElement
    fireEvent.change(ta, { target: { value: "" } })
    fireEvent.click(screen.getByTestId("firing-notes-save"))

    await waitFor(() => {
      expect(putNotesMock).toHaveBeenCalledWith("ws-1", "p-1", "firing-1", {
        notes_md: "",
      })
    })

    // Inspect the optimistic cache value — A.3 server semantics: empty
    // string clears, so the FE optimistically writes notes_md: null.
    await waitFor(() => {
      const cached = qc.getQueryData<FiringNotesShape>([
        "project",
        "p-1",
        "firing",
        "firing-1",
        "notes",
      ])
      expect(cached?.notes_md).toBeNull()
    })
  })

  it("hides Edit when ProjectAlertsAcknowledge is denied", () => {
    allowedActions = new Set<string>()
    const seed = initial({ notes_md: "anything" })
    getNotesMock.mockResolvedValue(seed)

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
      ),
    )

    expect(screen.queryByTestId("firing-notes-edit")).toBeNull()
  })

  it("cancel reverts the draft to the persisted value", () => {
    const seed = initial({ notes_md: "persisted" })
    getNotesMock.mockResolvedValue(seed)

    render(
      wrap(
        <FiringNotes
          workspaceId="ws-1"
          projectId="p-1"
          firingId="firing-1"
          initialNotes={seed}
        />,
      ),
    )

    fireEvent.click(screen.getByTestId("firing-notes-edit"))
    const ta = screen.getByTestId(
      "firing-notes-textarea",
    ) as HTMLTextAreaElement
    fireEvent.change(ta, { target: { value: "scratch" } })
    expect(ta.value).toBe("scratch")

    act(() => {
      fireEvent.click(screen.getByTestId("firing-notes-cancel"))
    })

    // Back to read mode, body shows persisted value.
    expect(screen.queryByTestId("firing-notes-textarea")).toBeNull()
    expect(screen.getByTestId("firing-notes-body")).toHaveTextContent(
      "persisted",
    )
  })
})
