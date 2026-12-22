import { readFileSync } from "node:fs";
import { test as base } from "@playwright/test";

interface VercelConfig {
  headers: { headers: { key: string; value: string }[] }[];
}

const config = JSON.parse(readFileSync("vercel.json", "utf8")) as VercelConfig;
const headers = Object.fromEntries(config.headers.flatMap((rule) => rule.headers).map(({ key, value }) => [key.toLowerCase(), value]));

/** The preview server doesn't send the headers that Vercel will send, so they are added here. */
export const test = base.extend({
  page: async ({ page }, use) => {
    await page.route("**/*", async (route) => {
      try {
        const response = await route.fetch();
        await route.fulfill({ response, headers: { ...response.headers(), ...headers } });
      } catch {
        // The test left the page while this file was loading. A file that a page still needs would fail its test.
        await route.abort().catch(() => undefined);
      }
    });
    await use(page);
  },
});
