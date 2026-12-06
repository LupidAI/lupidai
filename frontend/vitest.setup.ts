import "@testing-library/jest-dom/vitest";
import { configure } from "@testing-library/react";

// Issue #27 gate: `findBy*` / `waitFor` give up after 1s by default. A solo
// run settles well inside that, but under the full parallel suite (16 jsdom
// workers) a mocked query can take longer to resolve and a test reads the
// loading state ("Loading…", no editor yet) and fails — incident-panel and
// notes-fold-boundary did exactly that. 5s still fails a genuinely missing
// element fast, well inside the 20s `testTimeout`.
configure({ asyncUtilTimeout: 5000 });
// MISSING-6: axe accessibility matcher for jsdom component tests. Suites use
// `import { axe } from "vitest-axe"` + `expect(await axe(container)).toHaveNoViolations()`.
import { expect, vi } from "vitest";
import * as axeMatchers from "vitest-axe/matchers";
expect.extend(axeMatchers);

// ── ENT-7: global next-intl test harness ────────────────────────────────────
// Components migrated to `useTranslations()` throw "No intl context found" when
// rendered without a `NextIntlClientProvider`. The ~127 existing RTL suites all
// call bare `render()` and would redden the moment a migrated component (nav,
// error boundaries, confirm dialogs) mounts inside them.
//
// Rather than edit every suite, mock the `next-intl` hooks so they resolve the
// active catalogue directly from `messages/en.json` with NO provider required.
// This is NOT a drift-prone fake: it delegates to next-intl's own
// `createTranslator` / `createFormatter`, so lookups, ICU interpolation and
// number/date formatting behave exactly as they do at runtime. The real
// `NextIntlClientProvider` / `IntlProvider` are passed through unchanged so
// `renderWithProviders` (lib/test-utils.tsx) still exercises the genuine
// provider path for new suites.
vi.mock("next-intl", async (importActual) => {
  const actual = await importActual<typeof import("next-intl")>();
  const enMessages = (await import("./messages/en.json")).default as Record<string, unknown>;
  const LOCALE = "en";

  const useTranslations = ((namespace?: string) =>
    actual.createTranslator({
      locale: LOCALE,
      messages: enMessages,
      namespace: namespace as never,
    })) as typeof actual.useTranslations;

  const useFormatter = (() =>
    actual.createFormatter({ locale: LOCALE })) as typeof actual.useFormatter;

  const useLocale = (() => LOCALE) as typeof actual.useLocale;
  const useMessages = (() => enMessages) as typeof actual.useMessages;
  const useNow = (() => new Date()) as typeof actual.useNow;
  const useTimeZone = (() => undefined) as typeof actual.useTimeZone;

  return {
    ...actual,
    useTranslations,
    useFormatter,
    useLocale,
    useMessages,
    useNow,
    useTimeZone,
  };
});

// jsdom as configured in this project does not provide a Web Storage
// implementation, so any component that reads `localStorage` synchronously
// (e.g. AuditShell's `showTraceSiblings` useState initialiser) throws
// "localStorage.getItem is not a function" at render time. Provide a tiny
// in-memory Storage shim globally so component tests don't each have to
// re-stub it. Individual suites may still override via Object.defineProperty.
function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, String(v));
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
    clear: () => store.clear(),
    key: (i: number) => Array.from(store.keys())[i] ?? null,
    get length() {
      return store.size;
    },
  } as Storage;
}

// Node 22+ exposes an experimental native `localStorage` global (vitest runs
// with `--localstorage-file`), but it does NOT implement the DOM Storage API
// methods (`getItem` is undefined), so the bare-undefined check is not enough:
// we must also replace it when `getItem` is missing.
function needsStorageShim(value: unknown): boolean {
  return (
    typeof value === "undefined" ||
    value === null ||
    typeof (value as { getItem?: unknown }).getItem !== "function"
  );
}

if (needsStorageShim(globalThis.localStorage)) {
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: createMemoryStorage(),
  });
}
if (needsStorageShim(globalThis.sessionStorage)) {
  Object.defineProperty(globalThis, "sessionStorage", {
    configurable: true,
    value: createMemoryStorage(),
  });
}

// cmdk / Radix Popover (used by combobox-style selectors) rely on
// ResizeObserver + Element.scrollIntoView, neither of which jsdom implements.
// Polyfill them globally so Popover/Command trees mount without throwing.
if (!("ResizeObserver" in globalThis)) {
  class ResizeObserverStub {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver;
}
if (typeof Element !== "undefined" && !Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = (): void => {};
}
