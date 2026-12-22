import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

interface VercelConfig {
  headers: { headers: { key: string; value: string }[] }[];
}

const config = JSON.parse(readFileSync("vercel.json", "utf8")) as VercelConfig;
const headers = Object.fromEntries(config.headers.flatMap((rule) => rule.headers).map(({ key, value }) => [key.toLowerCase(), value]));

test.beforeEach(async ({ page }) => {
  // The preview server doesn't send the headers that Vercel will send.
  await page.route("**/*", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, headers: { ...response.headers(), ...headers } });
  });
});

for (const width of [320, 768, 1280, 1920]) {
  for (const colorScheme of ["light", "dark"] as const) {
    test(`${width}px, ${colorScheme}`, async ({ page }, info) => {
      const problems: string[] = [];
      page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme });
      await page.goto("/", { waitUntil: "networkidle" });

      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      expect(problems).toEqual([]);
      const { violations } = await new AxeBuilder({ page }).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
      await page.screenshot({ path: info.outputPath("page.png"), fullPage: true });
    });
  }
}

test("links lead somewhere", async ({ page }) => {
  await page.goto("/");
  const targets = await page.locator("a[href]").evaluateAll((links) => links.map((link) => link.getAttribute("href") ?? ""));
  for (const target of new Set(targets)) {
    if (target.startsWith("mailto:")) expect(target).toContain("bikashprasadbarnwal@gmail.com");
    else if (target.includes("#")) await expect(page.locator(target.slice(target.indexOf("#")))).toHaveCount(1);
    else expect((await page.request.get(target)).ok(), target).toBe(true);
  }
});
