import { expect, test } from "@playwright/test";

// Smoke: the MOCK store console loads through the web proxy (DEMO_MODE stack) and lists the inbox.
test("store console loads, is labelled MOCK and shows the claim inbox", async ({ page }) => {
  await page.goto("/store");
  await expect(page.getByTestId("mock-badge").filter({ hasText: "MOCK STORE" })).toBeVisible();
  await expect(page.getByTestId("store-tab-all")).toBeVisible();
  await expect(page.getByTestId("store-tab-techno")).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId("store-inbox").or(page.getByTestId("store-empty"))).toBeVisible();
});
