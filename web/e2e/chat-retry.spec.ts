import { expect, test } from "@playwright/test";

// Regression: a task that finds nothing must not lock the chat.
// 1) MacBook under 2500 -> run ends without a purchase; 2) "try again with 3400" in the SAME chat
// gives a second draft that can be signed from the chat; 3) leaving the page keeps the chat;
// 4) "New task" starts a clean conversation.
test("after a failed task the user can give a new one in the same chat", async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto("/");
  await page.evaluate(() => window.sessionStorage.clear());
  await page.reload();

  const send = async (text: string) => {
    await page.getByRole("textbox").fill(text);
    await page.getByRole("button", { name: "გაგზავნა" }).click();
  };

  await send("მინდა MacBook ლეპტოპი 2500 ლარამდე");
  const drafts = page.getByTestId("intent-draft-card");
  await expect(drafts.first()).toBeVisible({ timeout: 60_000 });
  await drafts.first().getByRole("button", { name: "ხელმოწერა და გაშვება" }).click();
  await expect(page.getByTestId("chat-run-outcome")).toBeVisible({ timeout: 120_000 });

  await send("სცადე ისევ, ბიუჯეტი 3400 ლარი");
  await expect(drafts).toHaveCount(2, { timeout: 60_000 });
  const second = drafts.nth(1).getByRole("button", { name: "ხელმოწერა და გაშვება" });
  await expect(second).toBeEnabled();

  // Leaving the page and coming back keeps the conversation.
  await page.goto("/mandates");
  await page.goto("/");
  await expect(page.getByTestId("intent-draft-card")).toHaveCount(2);

  await page.getByTestId("intent-draft-card").nth(1).getByRole("button", { name: "ხელმოწერა და გაშვება" }).click();
  await expect(page.getByTestId("intent-draft-card").nth(1).getByRole("button", { name: "გაშვებულია" })).toBeVisible({
    timeout: 30_000,
  });
  await expect(page.getByTestId("run-timeline").locator("li").first()).toBeVisible({ timeout: 60_000 });

  await page.getByTestId("chat-new-task").click();
  await expect(page.getByTestId("intent-draft-card")).toHaveCount(0);
});
