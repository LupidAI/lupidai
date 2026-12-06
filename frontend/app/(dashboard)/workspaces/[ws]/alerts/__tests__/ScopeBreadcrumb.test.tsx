/**
 * ScopeBreadcrumb — Task 7.2 tests.
 *
 * Covers:
 *   1. Endpoint-scoped breadcrumb renders all four pills.
 *   2. Workspace-only breadcrumb shows the italic "workspace scope" token.
 *   3. Project-scoped breadcrumb (no fleet/endpoint) shows the italic
 *      "project scope" token.
 */
import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";

import { ScopeBreadcrumb } from "../_components/ScopeBreadcrumb";

describe("ScopeBreadcrumb", () => {
  it("renders endpoint-scoped breadcrumb fully", () => {
    render(
      <ScopeBreadcrumb
        workspace="Engineering"
        project="prod-api"
        fleet="eu-laptops"
        endpoint="laptop-spear-01"
      />,
    );
    expect(screen.getByText(/Engineering/)).toBeInTheDocument();
    expect(screen.getByText(/prod-api/)).toBeInTheDocument();
    expect(screen.getByText(/eu-laptops/)).toBeInTheDocument();
    expect(screen.getByText(/laptop-spear-01/)).toBeInTheDocument();
  });

  it("renders 'workspace scope' italic when no project", () => {
    render(<ScopeBreadcrumb workspace="Engineering" />);
    expect(screen.getByText(/workspace scope/i)).toBeInTheDocument();
  });

  it("renders 'project scope' italic when project but no endpoint", () => {
    render(<ScopeBreadcrumb workspace="Engineering" project="prod-api" />);
    expect(screen.getByText(/project scope/i)).toBeInTheDocument();
  });
});
