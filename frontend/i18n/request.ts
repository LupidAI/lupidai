import { cookies, headers } from "next/headers";
import { getRequestConfig } from "next-intl/server";
import {
  DEFAULT_LOCALE,
  LOCALE_COOKIE,
  localeFromAcceptLanguage,
  normalizeLocale,
  type SupportedLocale,
} from "@/lib/i18n/locale";

/**
 * ENT-7 (Wave 2.5) — next-intl request config, cookie/header locale resolution.
 *
 * We do NOT use next-intl's `/[locale]/` routing (that would churn the whole
 * App Router). Instead the locale is resolved per-request from an explicit
 * cookie first, then the `Accept-Language` header, defaulting to `en`. The
 * `requestLocale` param from next-intl is unused because there is no locale
 * segment to read it from.
 */
async function resolveLocale(): Promise<SupportedLocale> {
  const cookieStore = await cookies();
  const cookieLocale = cookieStore.get(LOCALE_COOKIE)?.value;
  if (cookieLocale) return normalizeLocale(cookieLocale);

  const headerStore = await headers();
  const accept = headerStore.get("accept-language");
  if (accept) return localeFromAcceptLanguage(accept);

  return DEFAULT_LOCALE;
}

export default getRequestConfig(async () => {
  const locale = await resolveLocale();
  const messages = (await import(`../messages/${locale}.json`)).default;
  return { locale, messages };
});
