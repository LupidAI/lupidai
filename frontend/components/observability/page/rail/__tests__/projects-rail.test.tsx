/**
 * ProjectsRail — Task 1.9 tests.
 *
 * Covers:
 *   1. Lists projects with severity dots (red for high, green for ok).
 *   2. Highlights the selected project (bg-muted on the row button).
 *   3. Clicking a row calls onSelect(projectId).
 */
import { render, screen, fireEvent } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";
import { ProjectsRail } from "@/components/observability/page/rail/projects-rail";

const projects = [
  {
    id: "p1",
    name: "checkout",
    device_count: 4,
    open_firing_count: 2,
    severity_band: "critical",
  },
  {
    id: "p2",
    name: "billing",
    device_count: 3,
    open_firing_count: 1,
    severity_band: "high",
  },
  {
    id: "p3",
    name: "marketing",
    device_count: 5,
    open_firing_count: 0,
    severity_band: "ok",
  },
];

describe("ProjectsRail", () => {
  it("lists projects with severity dots colored by band", () => {
    render(
      <ProjectsRail projects={projects} selectedId={null} onSelect={vi.fn()} />,
    );
    expect(screen.getByText("checkout")).toBeInTheDocument();
    expect(screen.getByText("billing")).toBeInTheDocument();
    expect(screen.getByText("marketing")).toBeInTheDocument();

    expect(screen.getByTestId("project-row-p2-dot").className).toContain(
      "bg-red-500",
    );
    expect(screen.getByTestId("project-row-p3-dot").className).toContain(
      "bg-green-500",
    );
  });

  it("highlights the selected project with bg-muted", () => {
    render(
      <ProjectsRail
        projects={projects}
        selectedId="p2"
        onSelect={vi.fn()}
      />,
    );
    const selected = screen.getByTestId("project-row-p2");
    const unselected = screen.getByTestId("project-row-p3");
    expect(selected.className).toContain("bg-muted");
    expect(unselected.className).not.toContain("bg-muted");
  });

  it("calls onSelect with the project id when a row is clicked", () => {
    const onSelect = vi.fn();
    render(
      <ProjectsRail
        projects={projects}
        selectedId={null}
        onSelect={onSelect}
      />,
    );
    fireEvent.click(screen.getByTestId("project-row-p1"));
    expect(onSelect).toHaveBeenCalledWith("p1");
  });
});
