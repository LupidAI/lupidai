import { describe, it, expect } from "vitest";
import {
  DEFAULT_LOCALE,
  SUPPORTED_LOCALES,
  normalizeLocale,
  localeFromAcceptLanguage,
} from "@/lib/i18n/locale";

describe("ENT-7 i18n locale resolution", () => {
  it("ships EN-only for now", () => {
    expect(SUPPORTED_LOCALES).toEqual(["en"]);
    expect(DEFAULT_LOCALE).toBe("en");
  });

  describe("normalizeLocale", () => {
    it("falls back to default for empty / unsupported input", () => {
      expect(normalizeLocale(undefined)).toBe("en");
      expect(normalizeLocale(null)).toBe("en");
      expect(normalizeLocale("")).toBe("en");
      expect(normalizeLocale("fr")).toBe("en");
      expect(normalizeLocale("de-DE")).toBe("en");
    });

    it("strips region and matches supported base locale", () => {
      expect(normalizeLocale("en")).toBe("en");
      expect(normalizeLocale("EN")).toBe("en");
      expect(normalizeLocale("en-US")).toBe("en");
      expect(normalizeLocale(" en-GB ")).toBe("en");
    });
  });

  describe("localeFromAcceptLanguage", () => {
    it("defaults when header absent", () => {
      expect(localeFromAcceptLanguage(undefined)).toBe("en");
      expect(localeFromAcceptLanguage("")).toBe("en");
    });

    it("picks the highest-priority supported locale", () => {
      expect(localeFromAcceptLanguage("en-US,en;q=0.9")).toBe("en");
      // Unsupported higher-priority entries fall through to the supported one.
      expect(localeFromAcceptLanguage("fr-CH, fr;q=0.9, en;q=0.8")).toBe("en");
    });

    it("defaults when no entry is supported", () => {
      expect(localeFromAcceptLanguage("fr-FR,fr;q=0.9,de;q=0.8")).toBe("en");
    });
  });
});
