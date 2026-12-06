/**
 * ENT-7 (Wave 2.5) — i18n locale resolution (scaffold, EN-only).
 *
 * The console ships English-only today; this module stands up the runtime so
 * future localization is a pure *content* task (add `messages/<locale>.json` +
 * an entry to SUPPORTED_LOCALES) rather than a plumbing one.
 *
 * Deliberate design: locale is resolved from a cookie / Accept-Language header,
 * NOT from a `/[locale]/` URL segment — adding a route segment would churn the
 * entire App Router. Server code resolves the locale via `resolveLocale()` in
 * `i18n/request.ts`; this file holds the shared, framework-agnostic pieces.
 */

/** Locales the console has message catalogues for. EN-only for now. */
export const SUPPORTED_LOCALES = ["en"] as const;

export type SupportedLocale = (typeof SUPPORTED_LOCALES)[number];

/** Fallback when no cookie/header matches a supported locale. */
export const DEFAULT_LOCALE: SupportedLocale = "en";

/** Cookie name a future locale-switcher would set. */
export const LOCALE_COOKIE = "AGENTUM_LOCALE";

/** Narrow an arbitrary string to a supported locale, falling back to default. */
export function normalizeLocale(candidate: string | undefined | null): SupportedLocale {
  if (!candidate) return DEFAULT_LOCALE;
  const base = candidate.trim().toLowerCase().split("-")[0];
  return (SUPPORTED_LOCALES as readonly string[]).includes(base)
    ? (base as SupportedLocale)
    : DEFAULT_LOCALE;
}

/**
 * Pick the best supported locale from an `Accept-Language` header value.
 * Parses `q`-weighted entries (e.g. `fr-CH, fr;q=0.9, en;q=0.8`) and returns
 * the highest-priority entry that maps to a supported locale.
 */
export function localeFromAcceptLanguage(header: string | undefined | null): SupportedLocale {
  if (!header) return DEFAULT_LOCALE;
  const ranked = header
    .split(",")
    .map((part) => {
      const [tag, ...params] = part.trim().split(";");
      const q = params
        .map((p) => p.trim())
        .find((p) => p.startsWith("q="))
        ?.slice(2);
      const weight = q === undefined ? 1 : Number.parseFloat(q);
      return { tag: tag.trim(), weight: Number.isNaN(weight) ? 0 : weight };
    })
    .filter((entry) => entry.tag.length > 0)
    .sort((a, b) => b.weight - a.weight);

  for (const { tag } of ranked) {
    const base = tag.toLowerCase().split("-")[0];
    if ((SUPPORTED_LOCALES as readonly string[]).includes(base)) {
      return base as SupportedLocale;
    }
  }
  return DEFAULT_LOCALE;
}
