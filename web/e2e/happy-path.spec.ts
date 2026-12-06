import { expect, type Page, test } from "@playwright/test";

// Happy path against `docker compose up` with the MOCK payment provider and DEMO_MODE.
// Orders are listed oldest first, so the newest purchase is the last card.
// D12: chat -> sign mandate -> authorise the payment hold once on the MOCK page -> agent run ->
// purchase paid automatically from the hold (no Pay click) -> order completes -> audit verifies.

async function signAndRun(page: Page) {
  await page.goto("/");
  await expect(page.getByTestId("mock-badge").first()).toBeVisible();
  await page.getByRole("textbox").fill("მჭირდება სამუშაო ლეპტოპი 2500 ლარამდე Gadget House-დან, ნაღდი ფულით, განვადების გარეშე");
  await page.getByRole("button", { name: "გაგზავნა" }).click();
  const draft = page.getByTestId("intent-draft-card");
  await expect(draft).toBeVisible({ timeout: 60_000 });
  await draft.getByRole("button", { name: "ხელმოწერა და გაშვება" }).click();
  return draft;
}

async function verifyAudit(page: Page) {
  await page.goto("/audit");
  await page.getByRole("button", { name: "ჯაჭვის შემოწმება" }).click();
  await expect(page.getByTestId("verify-ok")).toBeVisible();
}

test("chat, sign mandate, authorise hold once, purchase paid automatically, audit verifies", async ({ page, context }) => {
  const draft = await signAndRun(page);

  // the one human payment step: authorise the hold (MOCK hosted page)
  const holdLink = draft.getByTestId("hold-link");
  await expect(holdLink).toBeVisible({ timeout: 30_000 });
  const [holdPage] = await Promise.all([context.waitForEvent("page"), holdLink.click()]);
  await holdPage.waitForLoadState();
  await holdPage.getByRole("button", { name: /Authorise hold/ }).click();
  await holdPage.waitForLoadState();
  await holdPage.close();
  await expect(draft.getByTestId("hold-step")).toHaveAttribute("data-hold-status", /authorized|captured/, { timeout: 30_000 });

  // the run continues on its own; nobody clicks Pay
  await expect(page.getByTestId("run-event-purchase_decision")).toBeVisible({ timeout: 90_000 });

  await page.goto("/orders");
  const order = page.getByTestId("order-card").last();
  await expect
    .poll(async () => await page.getByTestId("order-card").last().getAttribute("data-status"), { timeout: 60_000, intervals: [2000] })
    .toMatch(/paid|completed/);
  await page.reload();
  await expect(order).toHaveAttribute("data-status", /paid|completed/);
  await expect(order.getByTestId("paid-from-hold")).toBeVisible();
  await expect(order.getByTestId("pay-link")).toHaveCount(0);
  await expect(order.getByTestId("hold-captured")).toBeVisible();

  await verifyAudit(page);
});

test("manual fallback: hold not authorised, user pays by redirect instead", async ({ page, context }) => {
  const draft = await signAndRun(page);
  await expect(draft.getByTestId("hold-link")).toBeVisible({ timeout: 30_000 }); // left unused
  await expect(page.getByTestId("run-event-purchase_decision")).toBeVisible({ timeout: 90_000 });

  await page.goto("/orders");
  const order = page.getByTestId("order-card").last();
  const manual = order.getByTestId("pay-manually");
  await expect(manual).toBeVisible({ timeout: 30_000 });
  await manual.click();

  const pay = page.getByTestId("order-card").last().getByTestId("pay-link");
  await expect(pay).toBeVisible({ timeout: 30_000 });
  const [checkout] = await Promise.all([context.waitForEvent("page"), pay.click()]);
  await checkout.waitForLoadState();
  // MOCK hosted page: the "Approve (test card 4444555511116666)" submit button
  await checkout.getByRole("button", { name: /Approve/ }).click();
  await checkout.waitForLoadState();
  await checkout.close();

  await expect
    .poll(async () => await page.getByTestId("order-card").last().getAttribute("data-status"), { timeout: 60_000, intervals: [2000] })
    .toMatch(/paid|completed/);
  await page.reload();
  await expect(page.getByTestId("order-card").last().getByTestId("paid-from-hold")).toHaveCount(0);

  await verifyAudit(page);
});
