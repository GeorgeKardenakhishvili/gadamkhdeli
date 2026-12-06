import { defineConfig } from "@playwright/test";

// Runs against the compose stack (web on :3000, MOCK payments provider). Not part of verify.sh.
export default defineConfig({
  testDir: "./e2e",
  timeout: 120_000,
  retries: 0,
  use: { baseURL: process.env.WEB_URL ?? "http://localhost:3000", trace: "retain-on-failure" },
});
