import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { useTranslations } from "next-intl";
import { renderWithProviders } from "@/lib/test-utils";

// ENT-7 — gate test for the i18n test harness. Proves that a component using
// `useTranslations()` renders the catalogue-driven English BOTH under a bare
// `render()` (via the global next-intl mock in vitest.setup.ts — the path the
// ~127 existing RTL suites take) AND under the explicit `renderWithProviders`
// helper (the real NextIntlClientProvider path). If either regresses, migrated
// P0 surfaces would throw "No intl context found".
function LoginHeading() {
  const t = useTranslations("login");
  return <h2>{t("heading")}</h2>;
}

function NavOverview() {
  const t = useTranslations("nav");
  return <span>{t("overview")}</span>;
}

describe("i18n test harness", () => {
  it("resolves useTranslations under a bare render() (global mock path)", () => {
    render(<LoginHeading />);
    expect(screen.getByRole("heading", { name: "Sign in." })).toBeInTheDocument();
  });

  it("resolves useTranslations under renderWithProviders (real provider path)", () => {
    renderWithProviders(<NavOverview />);
    expect(screen.getByText("Overview")).toBeInTheDocument();
  });
});
