import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    // B5 (2026-07-11): the default 5000ms testTimeout flaked ~12 tests — with
    // `isolate: true`, per-file jsdom+hydration setup for the FIRST test in a
    // file (measured 1.7–3.5s solo) exceeds 5s under full parallel worker load.
    // No real regressions (a re-run passes all); 20s gives CI headroom on
    // resource-constrained runners so `npm test` can be a blocking CI gate.
    testTimeout: 20000,
    globals: true,
    setupFiles: ["./vitest.setup.ts"],
    css: false,
    // PERF NOTE (measured 2026-06-20): `isolate: false` reuses one jsdom env per
    // worker and cuts the suite from ~57s → ~15s (env-creation dominates), BUT
    // it currently fails 159/538 tests — the suite leaks cross-file DOM/global
    // state (shared singletons, unreset module mocks, lingering timers/portals).
    // Keeping isolation ON until those files are made isolation-clean; that
    // cleanup is the highest-leverage frontend test speedup (≈4x). Tracked in
    // the test-speedup notes. Do NOT set `isolate: false` before fixing them.
    include: ["**/*.test.{ts,tsx}", "**/__tests__/**/*.{ts,tsx}"],
    exclude: ["node_modules", "tests/**", "dist", ".next"],
  },
  resolve: {
    alias: {
      "@": path.resolve(fileURLToPath(new URL(".", import.meta.url))),
    },
  },
});
