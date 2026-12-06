import { render, screen, within } from "@testing-library/react"
import type { ColumnDef } from "@tanstack/react-table"
import { NextIntlClientProvider } from "next-intl"
import type { ReactElement } from "react"
import { describe, expect, it } from "vitest"

import { DataTable, DATA_TABLE_SKELETON_ROWS, isEmptyCellValue } from "@/components/data-table"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { KeyValueList, KV_EMPTY_LABEL } from "@/components/ui/key-value-list"

interface Lease {
  id: string
  name: string
  note: string | null
  state: "ok" | "danger"
}

const columns: ColumnDef<Lease>[] = [
  { accessorKey: "name", header: "Name" },
  { accessorKey: "note", header: "Note", cell: ({ getValue }) => getValue<string | null>() ?? "—" },
  { id: "actions", header: "", cell: () => <button type="button">Revoke</button> },
]

const rows: Lease[] = [
  { id: "1", name: "alpha", note: null, state: "ok" },
  { id: "2", name: "beta", note: "", state: "danger" },
]

function renderIntl(ui: ReactElement) {
  // ErrorState / EmptyState read next-intl catalogues.
  return render(
    <NextIntlClientProvider locale="en" messages={{}} onError={() => {}}>
      {ui}
    </NextIntlClientProvider>,
  )
}

describe("Table primitive", () => {
  it("renders sentence-case meta headers and density-dependent rows", () => {
    render(
      <Table density="compact">
        <TableHeader sticky>
          <TableRow>
            <TableHead>Name</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow statusIntent="danger" data-testid="row">
            <TableCell>alpha</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    )
    const th = screen.getByRole("columnheader", { name: "Name" })
    expect(th.className).toContain("text-meta")
    expect(th.className).toContain("text-fg-secondary")
    expect(th.className).toContain("normal-case")
    expect(th.className).not.toContain("uppercase")

    const thead = th.closest("thead")
    expect(thead).toHaveAttribute("data-sticky", "true")
    expect(thead?.className).toContain("sticky")
    expect(thead?.className).toContain("bg-surface-2")

    expect(screen.getByRole("table")).toHaveAttribute("data-density", "compact")
    expect(screen.getByRole("cell", { name: "alpha" }).className).toContain("h-9")

    const row = screen.getByTestId("row")
    expect(row).toHaveAttribute("data-status-intent", "danger")
    expect(row.className).toContain("--status-danger-fg")
  })

  it("defaults to 44px rows and no status accent", () => {
    render(
      <Table>
        <TableBody>
          <TableRow data-testid="row">
            <TableCell>alpha</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    )
    expect(screen.getByRole("cell", { name: "alpha" }).className).toContain("h-11")
    expect(screen.getByTestId("row")).not.toHaveAttribute("data-status-intent")
  })
})

describe("DataTable", () => {
  it("keeps the existing minimal call shape working", () => {
    renderIntl(<DataTable columns={columns} data={rows} />)
    expect(screen.getByRole("cell", { name: "alpha" })).toBeInTheDocument()
    expect(screen.getAllByRole("columnheader")).toHaveLength(3)
  })

  it("renders 6 skeleton rows while loading (isLoading or loading)", () => {
    const { rerender } = renderIntl(<DataTable columns={columns} data={[]} isLoading />)
    expect(screen.getAllByTestId("data-table-skeleton-row")).toHaveLength(DATA_TABLE_SKELETON_ROWS)
    expect(DATA_TABLE_SKELETON_ROWS).toBe(6)
    rerender(
      <NextIntlClientProvider locale="en" messages={{}} onError={() => {}}>
        <DataTable columns={columns} data={[]} loading />
      </NextIntlClientProvider>,
    )
    expect(screen.getAllByTestId("data-table-skeleton-row")).toHaveLength(6)
  })

  it("uses the emptyState slot when there are no rows", () => {
    renderIntl(
      <DataTable columns={columns} data={[]} emptyState={<p data-testid="custom-empty">No leases yet</p>} />,
    )
    expect(screen.getByTestId("custom-empty")).toHaveTextContent("No leases yet")
  })

  it("falls back to emptyMessage without an emptyState", () => {
    renderIntl(<DataTable columns={columns} data={[]} emptyMessage="Nothing here" />)
    expect(screen.getByText("Nothing here")).toBeInTheDocument()
  })

  it("paints rows from statusAccessor", () => {
    renderIntl(<DataTable columns={columns} data={rows} statusAccessor={r => r.state} />)
    const alphaRow = screen.getByRole("cell", { name: "alpha" }).closest("tr")
    const betaRow = screen.getByRole("cell", { name: "beta" }).closest("tr")
    expect(alphaRow).toHaveAttribute("data-status-intent", "ok")
    expect(betaRow).toHaveAttribute("data-status-intent", "danger")
  })

  it("hideEmptyColumns drops all-empty data columns but keeps display columns", () => {
    renderIntl(<DataTable columns={columns} data={rows} hideEmptyColumns />)
    const headers = screen.getAllByRole("columnheader")
    expect(headers.map(h => h.textContent)).toEqual(["Name", ""])
    const alphaRow = screen.getByRole("cell", { name: "alpha" }).closest("tr")
    expect(alphaRow).not.toBeNull()
    expect(within(alphaRow as HTMLElement).getAllByRole("cell")).toHaveLength(2)
    expect(within(alphaRow as HTMLElement).getByRole("button", { name: "Revoke" })).toBeInTheDocument()
  })

  it("hideEmptyColumns keeps a column as soon as one row has a value", () => {
    const data = [...rows, { id: "3", name: "gamma", note: "rotated", state: "ok" as const }]
    renderIntl(<DataTable columns={columns} data={data} hideEmptyColumns />)
    expect(screen.getAllByRole("columnheader")).toHaveLength(3)
  })

  it("isEmptyCellValue treats null, '', whitespace and an em dash as empty", () => {
    expect(isEmptyCellValue(null)).toBe(true)
    expect(isEmptyCellValue(undefined)).toBe(true)
    expect(isEmptyCellValue("")).toBe(true)
    expect(isEmptyCellValue("  ")).toBe(true)
    expect(isEmptyCellValue("—")).toBe(true)
    expect(isEmptyCellValue(0)).toBe(false)
    expect(isEmptyCellValue(false)).toBe(false)
    expect(isEmptyCellValue("x")).toBe(false)
  })
})

describe("KeyValueList", () => {
  it("renders labels, values, mono only with the flag, and Not reported for empties", () => {
    render(
      <KeyValueList
        testId="kv"
        items={[
          { label: "Hostname", value: "spear-laptop", testId: "kv-host" },
          { label: "Device ID", value: "1a3032ba", mono: true, copy: true, testId: "kv-id" },
          { label: "OS", value: null, testId: "kv-os" },
          { label: "Fleet", value: "", empty: "No fleet", testId: "kv-fleet" },
        ]}
      />,
    )
    const host = screen.getByTestId("kv-host")
    expect(within(host).getByText("Hostname").closest("dt")?.className).toContain("text-fg-secondary")
    const hostValue = within(host).getByText("spear-laptop")
    expect(hostValue.className).not.toContain("font-mono")

    const idValue = within(screen.getByTestId("kv-id")).getByText("1a3032ba")
    expect(idValue.className).toContain("font-mono")
    expect(within(screen.getByTestId("kv-id")).getByRole("button", { name: "Copy device id" })).toBeInTheDocument()

    const os = within(screen.getByTestId("kv-os")).getByText(KV_EMPTY_LABEL)
    expect(os.className).toContain("italic")
    expect(os.className).toContain("text-fg-tertiary")

    expect(within(screen.getByTestId("kv-fleet")).getByText("No fleet")).toBeInTheDocument()
    // No copy button on rows without copy, nor on empty values.
    expect(within(screen.getByTestId("kv-host")).queryByRole("button")).toBeNull()
  })

  it("supports columns and stacked layout", () => {
    render(<KeyValueList testId="kv" columns={2} layout="stacked" items={[{ label: "A", value: "1" }]} />)
    const dl = screen.getByTestId("kv")
    expect(dl.tagName).toBe("DL")
    expect(dl).toHaveAttribute("data-layout", "stacked")
    expect(dl.className).toContain("md:grid-cols-2")
  })
})
