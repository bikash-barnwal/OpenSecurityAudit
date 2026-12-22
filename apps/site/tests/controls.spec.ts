import { expect } from "@playwright/test";
import { test } from "./base";

test("each copy button copies its command", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
  const rows = page.locator("[data-command]").filter({ has: page.getByRole("button") });
  await expect(rows).toHaveCount(5);
  for (const row of await rows.all()) {
    await row.getByRole("button").click();
    await expect(row.getByRole("status")).toHaveText("Copied");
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
  await expect(block.getByRole("status")).toHaveText("Copied");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("python3 -m venv ~/osa && . ~/osa/bin/activate");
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
