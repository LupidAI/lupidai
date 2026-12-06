/**
 * ENT-7 — shared render helper that wraps components in a real
 * `NextIntlClientProvider` backed by the actual `messages/en.json` catalogue.
 *
 * Any component migrated to `useTranslations()` throws "No intl context found"
 * when rendered without a provider. Rather than edit every one of the ~127
 * existing RTL suites, `vitest.setup.ts` installs a global `next-intl` mock so
 * the hooks resolve against `messages/en.json` even under a bare `render()`
 * (see the setup file for the rationale). This helper is the explicit,
 * provider-based counterpart for NEW suites that want the genuine runtime
 * wiring — same catalogue, same locale — without relying on the global mock.
 *
 * It is NOT a fake: `NextIntlClientProvider` is the real next-intl provider and
 * the messages are the real catalogue, so translations render the exact English
 * the app ships.
 */
import type { ReactElement, ReactNode } from "react";
import { render, type RenderOptions, type RenderResult } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import enMessages from "@/messages/en.json";

const DEFAULT_LOCALE = "en";

/** The EN catalogue as next-intl expects it (a nested record of messages). */
export const messages = enMessages;

export function IntlTestProvider({ children }: { children: ReactNode }): ReactElement {
  return (
    <NextIntlClientProvider locale={DEFAULT_LOCALE} messages={messages}>
      {children}
    </NextIntlClientProvider>
  );
}

/**
 * Render a component inside the real `NextIntlClientProvider`. Use this in new
 * suites that render `useTranslations()` components and want to assert against
 * the genuine catalogue-driven copy.
 */
export function renderWithProviders(
  ui: ReactElement,
  options?: Omit<RenderOptions, "wrapper">,
): RenderResult {
  return render(ui, { wrapper: IntlTestProvider, ...options });
}
