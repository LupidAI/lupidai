import { defineConfig } from "@playwright/test"
import path from "path"
import { config as loadDotenv } from "dotenv"

// Load the root .env so ZITADEL_ADMIN_PASSWORD is available in test files.
// Falls back silently if the file is absent (e.g. in CI with explicit env vars).
loadDotenv({ path: path.resolve(__dirname, "../.env") })

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: "list",
  use: {
    baseURL: "http://localhost:3000",
    trace: "on-first-retry",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  projects: [
    // Setup: login as each role, save auth cookies
    {
      name: "setup",
      testMatch: /login\.setup\.ts/,
    },
    // Admin tests: authenticated as admin
    {
      name: "admin",
      testMatch: /.*(?<!.unauth).spec.ts/,
      dependencies: ["setup"],
      use: {
        storageState: "tests/e2e/.auth/admin.json",
      },
    },
    // Unauthenticated tests (login page, redirect behaviour)
    {
      name: "unauthenticated",
      testMatch: /.*\.unauth\.spec\.ts/,
    },
  ],
  webServer: {
    command: "npm run dev",
    url: "http://localhost:3000",
    reuseExistingServer: true,
    timeout: 60_000,
  },
})
