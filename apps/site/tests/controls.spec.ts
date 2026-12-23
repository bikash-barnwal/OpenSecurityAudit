import { expect } from "@playwright/test";
import { test } from "./base";

test("each copy button copies its command", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
  const rows = page.locator("[data-command]").filter({ has: page.getByRole("button") });
  await expect(rows).toHaveCount(2);
  await page.getByRole("tab", { name: "pip", exact: true }).click();
  await expect(rows).toHaveCount(6);
  for (const row of await rows.all()) {
    await row.getByRole("button").click();
    await expect(page.locator("[data-toast]")).toContainText("Command copied.");
    await page.getByRole("button", { name: "Close message" }).click();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(await row.locator("code").innerText());
  }
});

test("a refused copy marks the text instead", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: { writeText: () => Promise.reject(new Error("refused")) } });
  });
  await page.goto("/");
  const row = page.locator("[data-command]").first();
  await row.getByRole("button").click();
  await expect(row.getByRole("status")).toHaveText("Press Ctrl+C");
  expect(await page.evaluate(() => getSelection()?.toString().trim())).toBe(await row.locator("code").innerText());
});

test("code in the docs can be copied", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/docs/");
  const block = page.locator(".code-frame").first();
  await block.getByRole("button").click();
  await expect(page.locator("[data-toast]")).toContainText("Command copied.");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("npx opensecurityaudit scan .");
});

test("a finding opens with a click and with the arrow keys", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("tab", { name: /Token signature/ }).click();
  await expect(page.getByRole("tabpanel", { name: /Token signature/ })).toContainText("verify_signature");
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("tab", { name: /Privileged workflow/ })).toBeFocused();
  await expect(page.getByRole("tabpanel", { name: /Privileged workflow/ })).toBeVisible();
  await expect(page.locator("#SEC-001")).toBeHidden();
});

test("the dock works with the arrow keys", async ({ page }) => {
  await page.goto("/");
  const dock = page.locator("[data-dock]");
  await dock.getByRole("link", { name: "Home" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(dock.getByRole("link", { name: "Commands" })).toBeFocused();
  await page.keyboard.press("End");
  await expect(dock.getByRole("button", { name: /theme/ })).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(dock.getByRole("link", { name: "Home" })).toBeFocused();
});

test("the dock marks the part that is being read", async ({ page }) => {
  await page.goto("/#results");
  await expect(page.locator("[data-dock] [aria-current]")).toHaveAccessibleName("Results");
  await page.goto("/docs/report/");
  await expect(page.locator("[data-dock] [aria-current]")).toHaveAccessibleName("Docs");
});

test("the theme can be switched and is remembered", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await page.getByRole("button", { name: "Dark theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.goto("/docs/");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByRole("button", { name: "Light theme" })).toBeVisible();
});

test("search opens with the keyboard and leads to a heading", async ({ page }) => {
  await page.goto("/");
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "Search" });
  await expect(dialog.getByRole("searchbox")).toBeFocused();
  await page.keyboard.type("exit codes");
  await page.keyboard.press("ArrowDown");
  await expect(dialog.getByRole("link", { name: "Exit codes", exact: false }).first()).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/docs\/commands\/#exit-codes$/);
  // The new page listens for the keys once its search button shows.
  await expect(page.locator("[data-dock] [data-open-search]")).toBeVisible();
  await page.keyboard.press("Control+k");
  await page.keyboard.type("zzzz");
  await expect(dialog.getByText("Nothing found")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
});

test("the cookie notice goes away and stays away", async ({ page }) => {
  await page.goto("/");
  const notice = page.getByRole("complementary", { name: "Cookies" });
  await notice.getByRole("button", { name: "Okay" }).click();
  await expect(notice).toBeHidden();
  await page.goto("/docs/");
  await expect(page.locator("[data-dock] [data-theme-switch]")).toBeVisible();
  await expect(notice).toBeHidden();
  expect(await page.context().cookies()).toEqual([]);
});

test("a question mark opens its picture on hover, click and by keyboard", async ({ page }) => {
  await page.goto("/");
  const ask = page.getByRole("button", { name: "About: Every download is checked" });
  const tip = page.locator("#tip-install");
  await ask.hover();
  await expect(tip).toBeVisible();
  await expect(tip).toHaveAttribute("data-side", /above|below/);
  await expect(ask).toHaveCSS("cursor", "pointer");
  const [from, to] = [await ask.boundingBox(), await tip.boundingBox()];
  expect(Math.abs((from?.y ?? 0) - (to?.y ?? 0))).toBeLessThan(250);
  await page.mouse.move(5, 5);
  await expect(tip).toBeHidden();
  await ask.click();
  await page.mouse.move(5, 5);
  await page.waitForTimeout(400);
  await expect(tip).toBeVisible(); // a click keeps it open
  await page.keyboard.press("Escape");
  await expect(tip).toBeHidden();
  await ask.focus();
  await page.keyboard.press("Enter");
  await expect(tip).toBeVisible();
});

test("the page says when the connection is lost and when it is back", async ({ page, context }) => {
  await page.goto("/");
  const toast = page.locator("[data-toast]");
  let answer = false;
  await page.route("**/logo.svg?check=*", (route) => (answer ? route.fulfill({ contentType: "image/svg+xml", body: '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>' }) : route.abort()));
  await context.setOffline(true);
  await expect(toast).toContainText("Connection lost.");
  await context.setOffline(false);
  await expect(toast).toContainText("Reconnecting");
  answer = true;
  await expect(toast).toContainText("Back online.");
  await expect(toast).toBeEmpty({ timeout: 6000 });
});

test("the film loads only when it is started, and starts at a chapter", async ({ page }) => {
  const asked: string[] = [];
  page.on("request", (request) => request.url().includes("/video/") && asked.push(new URL(request.url()).pathname));
  await page.goto("/", { waitUntil: "networkidle" });
  await page.locator("#video").scrollIntoViewIfNeeded();
  await page.waitForTimeout(300);
  expect(asked).not.toContain("/video/explainer.mp4");
  await page.getByRole("link", { name: /The report/ }).click();
  const video = page.locator("#video video");
  await expect(video).toBeVisible();
  await expect.poll(() => video.evaluate((node: HTMLVideoElement) => (node.readyState > 1 ? node.currentTime : 0))).toBeGreaterThan(66);
  await expect(page.locator("#video [aria-current]")).toContainText("The report");
});

test("names in the first column of a docs table stay on one line", async ({ page }) => {
  for (const width of [700, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/docs/commands/");
    const heights = await page.locator(".article td:first-child > code:only-child").evaluateAll((names) => names.map((name) => name.getClientRects().length));
    expect(Math.max(...heights)).toBe(1);
  }
});

test("the sample report shows its four parts and opens a finding", async ({ page }) => {
  await page.goto("/sample/");
  await expect(page.locator("#fix-first")).toContainText("Token signature is not checked");
  await page.getByRole("tab", { name: "All findings" }).click();
  await expect(page.locator("#fix-first")).toBeHidden();
  const row = page.locator("#all-findings details").first();
  await row.locator("summary").click();
  await expect(row.locator("dl")).toBeVisible();
  await page.getByRole("tab", { name: "All findings" }).press("End");
  await expect(page.locator("#coverage")).toContainText("Checked, nothing found");
});

test("each attack on the sandbox shows what stops it", async ({ page }) => {
  await page.goto("/");
  for (const [name, answer] of [["Change your code", "read-only"], ["Run your code", "only read"], ["Upload your code", "No network"]] as const) {
    await page.getByRole("tab", { name }).click();
    await expect(page.getByRole("tabpanel", { name })).toContainText(answer);
  }
});
