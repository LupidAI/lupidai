/**
 * R95-6 — paginator range reads "1–1 of 1" (real spaces, not margin-only),
 * and the conversations row pluralises "1 prompt".
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { Pagination } from "@/components/pagination"

describe("R95-6 pagination range text", () => {
  it("has spaces around 'of'", () => {
    const { container } = render(
      <Pagination page={1} pageSize={25} totalItems={1} onPageChange={() => {}} labelSingular="operator" labelPlural="operators" />,
    )
    expect(container.textContent).toContain("1–1 of 1 operator")
    expect(screen.queryByText(/of1/)).toBeNull()
  })
})
