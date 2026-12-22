import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://opensecurityaudit.vercel.app",
  trailingSlash: "ignore",
  devToolbar: { enabled: false },
  // The content security policy allows no inline code, so everything goes into files.
  build: { inlineStylesheets: "never" },
  // Colored code needs inline styles, which the policy forbids.
  markdown: { syntaxHighlight: false },
  vite: { build: { assetsInlineLimit: 0, sourcemap: false } },
});
