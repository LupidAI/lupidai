import type { Metadata } from "next";
import { Inter, Space_Grotesk, JetBrains_Mono } from "next/font/google";
import { NextIntlClientProvider } from "next-intl";
import { getLocale } from "next-intl/server";
import "./globals.css";
import { Providers } from "@/components/providers";

// UX-02 — three faces, three jobs:
//   Inter (sans, --font-sans)              body + UI copy; cv11/ss01 set in globals.css.
//   Space Grotesk (display, --font-display) page titles + KPIs via `font-display`.
//   JetBrains Mono (mono, --font-mono)     literal machine values (IDs, hashes, Cedar).
// Planned weight trim (Space Grotesk → 500/600, JetBrains Mono → 400/500) is
// verified under `next build`, but changing an already-loaded font's weights
// breaks Turbopack dev HMR ("next/font/google queries have exactly one entry")
// until the dev server restarts, so it lands at wave close.
const inter = Inter({
  variable: "--font-sans",
  subsets: ["latin"],
  weight: ["400", "500", "600"],
});

const spaceGrotesk = Space_Grotesk({
  variable: "--font-display",
  subsets: ["latin"],
  weight: ["300", "400", "500", "600", "700"],
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-mono",
  subsets: ["latin"],
  weight: ["400", "600"],
});

export const metadata: Metadata = {
  title: "Lupid — Control Plane",
  description: "Lupid Agentic IAM Dashboard",
  icons: {
    icon: "/icon.svg",
    shortcut: "/icon.svg",
  },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // ENT-7 — locale resolved server-side from cookie / Accept-Language (see
  // i18n/request.ts). NextIntlClientProvider hands the active catalogue to the
  // client boundary so useTranslations() works in both Server and Client
  // Components. EN-only today; adding a locale is a pure content task.
  const locale = await getLocale();

  return (
    <html lang={locale} className={`${inter.variable} ${spaceGrotesk.variable} ${jetbrainsMono.variable}`} suppressHydrationWarning>
      <body className="antialiased">
        <NextIntlClientProvider>
          <Providers>{children}</Providers>
        </NextIntlClientProvider>
      </body>
    </html>
  );
}
