import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { smokeMessage } from "@/lib/test-only-smoke-helper";

describe("vitest smoke", () => {
  it("renders a node and finds it via jest-dom matchers (alias + jsdom + RTL + matchers)", () => {
    render(<div data-testid="smoke">{smokeMessage}</div>);
    const node = screen.getByTestId("smoke");
    expect(node).toBeInTheDocument();
    expect(node).toHaveTextContent("ok");
  });
});
