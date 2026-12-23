import AxeBuilder from "@axe-core/playwright";
import { expect } from "@playwright/test";
import { docs } from "../src/data/docs";
import { test } from "./base";

const layouts = [
  ...[320, 768, 1280, 1920].map((width) => ({ path: "/", width })),
  ...[320, 768, 1440].map((width) => ({ path: "/sample/", width })),
  ...docs.flatMap(({ href }) => [320, 1440].map((width) => ({ path: href, width }))),
];

for (const { path, width } of layouts) {
  for (const colorScheme of ["light", "dark"] as const) {
    test(`${path} at ${width}px, ${colorScheme}`, async ({ page }, info) => {
      const problems: string[] = [];
      page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
      page.on("pageerror", (error) => problems.push(error.message));
      await page.setViewportSize({ width, height: 900 });
      // Windows can switch see-through surfaces off. Most visitors see them, so the test always does too.
      const session = await page.context().newCDPSession(page);
      await session.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-transparency", value: "no-preference" }, { name: "prefers-color-scheme", value: colorScheme }] });
      await page.goto(path, { waitUntil: "networkidle" });

      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      expect(problems).toEqual([]);
      const { violations } = await new AxeBuilder({ page }).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
      await page.screenshot({ path: info.outputPath("page.png"), fullPage: true });
    });
  }
}

test("links lead somewhere", async ({ page }) => {
  const targets = new Set<string>();
  for (const path of ["/", "/sample/", ...docs.map(({ href }) => href)]) {
    await page.goto(path);
    for (const link of await page.locator("a[href]").evaluateAll((links) => links.map((link) => (link as HTMLAnchorElement).href))) targets.add(link);
  }
  for (const target of targets) {
    if (target.startsWith("mailto:")) {
      expect(target).toContain("bikashprasadbarnwal@gmail.com");
      continue;
    }
    const { origin, pathname, hash } = new URL(target);
    if (origin !== new URL(page.url()).origin) {
      expect(target).toMatch(/^https:\/\//); // other sites aren't asked, so the tests work offline
      continue;
    }
    const answer = await page.request.get(pathname);
    expect(answer.ok(), target).toBe(true);
    // "#t=33" is a time in a video, not a place on a page.
    if (hash && !hash.startsWith("#t=")) expect(await answer.text(), target).toContain(`id="${hash.slice(1)}"`);
  }
});
